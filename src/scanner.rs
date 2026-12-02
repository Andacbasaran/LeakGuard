//! Parallel file & content scanning engine powered by `ignore` and `rayon`.

use anyhow::Result;
use ignore::WalkBuilder;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use crate::config::Config;
use crate::rules::{Rule, Severity};

const DEFAULT_MAX_FILE_SIZE: u64 = 5 * 1024 * 1024; // 5 MiB
const INLINE_IGNORE_MARKER: &str = "leakguard:ignore";

/// A single detected secret or PII finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub column: usize,
    /// Redacted preview of the matched secret (never prints the full secret by default).
    pub redacted_match: String,
    /// Trimmed source line with the secret masked.
    pub snippet: String,
    /// Unredacted match (only populated when `--unredacted` is explicitly passed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_match: Option<String>,
}

/// Aggregated result of a scan run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub duration_ms: u128,
    pub findings: Vec<Finding>,
}

/// Runtime options controlling how `Scanner` traverses and evaluates files.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub min_severity: Severity,
    pub include_hidden: bool,
    pub respect_gitignore: bool,
    pub unredacted: bool,
    pub max_file_size: u64,
    pub ignore_paths: Vec<String>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            min_severity: Severity::Low,
            include_hidden: false,
            respect_gitignore: true,
            unredacted: false,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            ignore_paths: Vec::new(),
        }
    }
}

/// Compiled, thread-safe secret & PII scanner.
pub struct Scanner {
    rules: Vec<Rule>,
    allowlist: Vec<Regex>,
    options: ScanOptions,
}

impl Scanner {
    /// Creates a new `Scanner` from a `Config` and `ScanOptions`.
    pub fn from_config(config: &Config, mut options: ScanOptions) -> Result<Self> {
        let rules = config.build_rules()?;
        let allowlist = config.compile_allowlist()?;

        if let Some(cfg_sev) = config.min_severity {
            if cfg_sev > options.min_severity {
                options.min_severity = cfg_sev;
            }
        }
        if let Some(max_bytes) = config.max_file_size_bytes {
            options.max_file_size = max_bytes;
        }
        options
            .ignore_paths
            .extend(config.ignore_paths.iter().cloned());

        Ok(Self {
            rules,
            allowlist,
            options,
        })
    }

    /// Returns a slice of all active rules.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Scans a file or directory recursively in parallel across CPU cores.
    pub fn scan_path(&self, target: &Path) -> Result<ScanReport> {
        let start = Instant::now();
        let files_skipped = AtomicUsize::new(0);

        let files: Vec<PathBuf> = if target.is_file() {
            vec![target.to_path_buf()]
        } else {
            let mut builder = WalkBuilder::new(target);
            builder
                .hidden(!self.options.include_hidden)
                .git_ignore(self.options.respect_gitignore)
                .git_global(self.options.respect_gitignore)
                .git_exclude(self.options.respect_gitignore)
                .ignore(self.options.respect_gitignore);

            builder
                .build()
                .filter_map(|entry| match entry {
                    Ok(e) if e.file_type().is_some_and(|ft| ft.is_file()) => {
                        let p = e.into_path();
                        if self.should_ignore_path(&p) {
                            files_skipped.fetch_add(1, Ordering::Relaxed);
                            None
                        } else {
                            Some(p)
                        }
                    }
                    _ => None,
                })
                .collect()
        };

        let files_scanned = AtomicUsize::new(0);

        let mut findings: Vec<Finding> = files
            .par_iter()
            .flat_map(|path| match self.scan_file(path) {
                Ok(Some(file_findings)) => {
                    files_scanned.fetch_add(1, Ordering::Relaxed);
                    file_findings
                }
                Ok(None) | Err(_) => {
                    files_skipped.fetch_add(1, Ordering::Relaxed);
                    Vec::new()
                }
            })
            .collect();

        // Deterministic sort: file path, then line, then column.
        findings.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then(a.line.cmp(&b.line))
                .then(a.column.cmp(&b.column))
        });

        Ok(ScanReport {
            files_scanned: files_scanned.load(Ordering::Relaxed),
            files_skipped: files_skipped.load(Ordering::Relaxed),
            duration_ms: start.elapsed().as_millis(),
            findings,
        })
    }

    /// Scans a single file on disk, returning `Ok(None)` if skipped (binary or too large).
    pub fn scan_file(&self, path: &Path) -> Result<Option<Vec<Finding>>> {
        let meta = fs::metadata(path)?;
        if meta.len() > self.options.max_file_size || meta.len() == 0 {
            return Ok(None);
        }

        let bytes = fs::read(path)?;
        if is_probably_binary(&bytes) {
            return Ok(None);
        }

        let content = String::from_utf8_lossy(&bytes);
        let display_path = path.to_string_lossy().into_owned();
        Ok(Some(self.scan_text(&display_path, &content)))
    }

    /// Scans an arbitrary text buffer (useful for library callers or git diffs).
    pub fn scan_text(&self, source_name: &str, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            findings.extend(self.scan_line(source_name, idx + 1, line));
        }
        findings
    }

    /// Scans a single line at a given 1-based line number.
    pub fn scan_line(&self, source_name: &str, line_num: usize, line: &str) -> Vec<Finding> {
        if line.contains(INLINE_IGNORE_MARKER) || line.len() > 16_384 {
            return Vec::new();
        }

        let mut findings = Vec::new();

        for rule in &self.rules {
            if rule.severity < self.options.min_severity {
                continue;
            }

            for caps in rule.regex.captures_iter(line) {
                let matched = match rule.secret_group.and_then(|g| caps.get(g)) {
                    Some(m) => m,
                    None => match caps.get(0) {
                        Some(m) => m,
                        None => continue,
                    },
                };

                let secret = matched.as_str();
                if self.is_allowlisted(secret) || !rule.validator.check(secret) {
                    continue;
                }

                let redacted = redact_secret(secret);
                let snippet = build_masked_snippet(line, matched.start(), matched.end(), &redacted);

                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    category: rule.category.clone(),
                    severity: rule.severity,
                    file: source_name.to_string(),
                    line: line_num,
                    column: matched.start() + 1,
                    redacted_match: redacted,
                    snippet,
                    raw_match: if self.options.unredacted {
                        Some(secret.to_string())
                    } else {
                        None
                    },
                });
            }
        }

        findings
    }

    fn should_ignore_path(&self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        if s.contains("/.git/") || s.contains("\\.git\\") {
            return true;
        }
        self.options
            .ignore_paths
            .iter()
            .any(|pattern| !pattern.is_empty() && s.contains(pattern.as_str()))
    }

    fn is_allowlisted(&self, candidate: &str) -> bool {
        self.allowlist.iter().any(|re| re.is_match(candidate))
    }
}

/// Checks the first 8 KiB for NUL bytes to quickly skip binary files.
fn is_probably_binary(bytes: &[u8]) -> bool {
    let sample_len = bytes.len().min(8192);
    bytes[..sample_len].contains(&0)
}

/// Redacts a secret while keeping a tiny prefix/suffix hint for debugging.
pub fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let len = chars.len();
    if len <= 8 {
        return "*".repeat(len);
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[len - 4..].iter().collect();
    format!("{prefix}…{suffix}")
}

fn build_masked_snippet(line: &str, start: usize, end: usize, redacted: &str) -> String {
    let mut masked = String::with_capacity(line.len());
    masked.push_str(&line[..start]);
    masked.push_str(redacted);
    masked.push_str(&line[end..]);

    let trimmed = masked.trim();
    if trimmed.chars().count() > 140 {
        let truncated: String = trimmed.chars().take(137).collect();
        format!("{truncated}...")
    } else {
        trimmed.to_string()
    }
}
