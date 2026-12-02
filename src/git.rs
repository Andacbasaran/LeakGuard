//! Git integration: staged diff scanning and pre-commit hook management.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::scanner::{Finding, ScanReport, Scanner};

const HOOK_MARKER: &str = "# Managed by LeakGuard";
const PRE_COMMIT_SCRIPT: &str = r#"#!/bin/sh
# Managed by LeakGuard — https://github.com/Andacbasaran/LeakGuard
# Blocks commits containing leaked secrets or PII. Bypass with: git commit --no-verify

if command -v leakguard >/dev/null 2>&1; then
    leakguard staged
    status=$?
    if [ "$status" -ne 0 ]; then
        echo ""
        echo "Commit blocked by LeakGuard. Remove the secret(s) or add '# leakguard:ignore' for false positives."
        exit "$status"
    fi
else
    echo "Warning: 'leakguard' binary not found in PATH; skipping secret scan."
fi
"#;

/// Scans only the added lines currently staged in the Git index (`git diff --cached`).
pub fn scan_staged(scanner: &Scanner, repo_dir: &Path) -> Result<ScanReport> {
    let start = Instant::now();

    let output = Command::new("git")
        .args(["diff", "--cached", "--unified=0", "--no-color"])
        .current_dir(repo_dir)
        .output()
        .context("failed to execute `git diff --cached` (is git installed?)")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git diff --cached failed: {}", stderr.trim());
    }

    let diff_text = String::from_utf8_lossy(&output.stdout);
    let (findings, files_scanned) = scan_unified_diff(scanner, &diff_text);

    Ok(ScanReport {
        files_scanned,
        files_skipped: 0,
        duration_ms: start.elapsed().as_millis(),
        findings,
    })
}

/// Parses a unified diff (`--unified=0`) and scans every added (`+`) line with
/// its exact file path and line number.
pub fn scan_unified_diff(scanner: &Scanner, diff: &str) -> (Vec<Finding>, usize) {
    let mut findings = Vec::new();
    let mut current_file = String::new();
    let mut current_line: usize = 0;
    let mut files_seen = std::collections::HashSet::new();

    for raw_line in diff.lines() {
        if let Some(path) = raw_line.strip_prefix("+++ b/") {
            current_file = path.to_string();
            files_seen.insert(current_file.clone());
            continue;
        }
        if raw_line.starts_with("+++ /dev/null") {
            current_file.clear();
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("@@ ") {
            if let Some(new_line) = parse_hunk_new_start(rest) {
                current_line = new_line;
            }
            continue;
        }
        if raw_line.starts_with('+') && !raw_line.starts_with("+++") && !current_file.is_empty() {
            let content = &raw_line[1..];
            findings.extend(scanner.scan_line(&current_file, current_line, content));
            current_line += 1;
        }
    }

    (findings, files_seen.len())
}

fn parse_hunk_new_start(hunk_rest: &str) -> Option<usize> {
    // Format: `-old_start,old_count +new_start,new_count @@ ...`
    let plus_part = hunk_rest.split_whitespace().find(|s| s.starts_with('+'))?;
    let line_str = plus_part.trim_start_matches('+').split(',').next()?;
    line_str.parse::<usize>().ok()
}

/// Resolves the `.git/hooks/pre-commit` path for the repository containing `repo_dir`.
fn pre_commit_hook_path(repo_dir: &Path) -> Result<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .current_dir(repo_dir)
        .output()
        .context("failed to execute `git rev-parse --git-dir`")?;

    if !output.status.success() {
        bail!("not inside a Git repository: {}", repo_dir.display());
    }

    let git_dir_raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let git_dir = if Path::new(&git_dir_raw).is_absolute() {
        PathBuf::from(git_dir_raw)
    } else {
        repo_dir.join(git_dir_raw)
    };

    Ok(git_dir.join("hooks").join("pre-commit"))
}

/// Installs the LeakGuard Git pre-commit hook.
pub fn install_pre_commit_hook(repo_dir: &Path, force: bool) -> Result<PathBuf> {
    let hook_path = pre_commit_hook_path(repo_dir)?;
    if let Some(parent) = hook_path.parent() {
        fs::create_dir_all(parent)?;
    }

    if hook_path.exists() && !force {
        let existing = fs::read_to_string(&hook_path).unwrap_or_default();
        if !existing.contains(HOOK_MARKER) {
            bail!(
                "an existing pre-commit hook was found at {}. Pass --force to overwrite it.",
                hook_path.display()
            );
        }
    }

    fs::write(&hook_path, PRE_COMMIT_SCRIPT)
        .with_context(|| format!("failed to write hook at {}", hook_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&hook_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms)?;
    }

    Ok(hook_path)
}

/// Uninstalls the LeakGuard Git pre-commit hook if it was installed by LeakGuard.
pub fn uninstall_pre_commit_hook(repo_dir: &Path) -> Result<bool> {
    let hook_path = pre_commit_hook_path(repo_dir)?;
    if !hook_path.exists() {
        return Ok(false);
    }

    let content = fs::read_to_string(&hook_path)?;
    if !content.contains(HOOK_MARKER) {
        bail!(
            "hook at {} was not installed by LeakGuard; refusing to delete it.",
            hook_path.display()
        );
    }

    fs::remove_file(&hook_path)?;
    Ok(true)
}
