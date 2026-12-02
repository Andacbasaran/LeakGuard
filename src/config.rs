//! Configuration file (`.leakguard.toml`) loading and custom rule support.

use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::rules::{builtin_rules, Rule, Severity, Validator};

pub const DEFAULT_CONFIG_FILE: &str = ".leakguard.toml";

/// User-defined configuration loaded from `.leakguard.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Minimum severity to report (`low`, `medium`, `high`, `critical`).
    pub min_severity: Option<Severity>,
    /// Maximum file size to scan in bytes (default: 5 MiB).
    pub max_file_size_bytes: Option<u64>,
    /// Rule IDs to disable.
    pub disabled_rules: Vec<String>,
    /// Regex patterns for values that should always be ignored.
    pub allowlist_patterns: Vec<String>,
    /// Substrings or path fragments to skip during scanning.
    pub ignore_paths: Vec<String>,
    /// Custom project-specific regex rules.
    pub custom_rules: Vec<CustomRuleConfig>,
}

/// Custom rule definition inside `.leakguard.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRuleConfig {
    pub id: String,
    pub name: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    pub pattern: String,
    #[serde(default)]
    pub description: String,
    /// Optional Shannon entropy minimum (e.g., 3.8).
    pub min_entropy: Option<f64>,
}

fn default_category() -> String {
    "Custom".to_string()
}

fn default_severity() -> Severity {
    Severity::High
}

impl Config {
    /// Loads a `.leakguard.toml` file if it exists, otherwise returns defaults.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let parsed: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        Ok(parsed)
    }

    /// Builds the active rule set (built-ins minus `disabled_rules`, plus `custom_rules`).
    pub fn build_rules(&self) -> Result<Vec<Rule>> {
        let mut rules: Vec<Rule> = builtin_rules()
            .into_iter()
            .filter(|r| !self.disabled_rules.iter().any(|d| d == &r.id))
            .collect();

        for custom in &self.custom_rules {
            let regex = Regex::new(&custom.pattern)
                .with_context(|| format!("invalid regex in custom rule '{}'", custom.id))?;
            let validator = match custom.min_entropy {
                Some(e) => Validator::HighEntropy {
                    min_entropy: (e * 100.0).round() as u32,
                },
                None => Validator::None,
            };
            rules.push(Rule {
                id: custom.id.clone(),
                name: custom.name.clone(),
                category: custom.category.clone(),
                severity: custom.severity,
                regex,
                secret_group: None,
                validator,
                description: custom.description.clone(),
            });
        }

        Ok(rules)
    }

    /// Compiles all allowlist regex patterns.
    pub fn compile_allowlist(&self) -> Result<Vec<Regex>> {
        self.allowlist_patterns
            .iter()
            .map(|p| {
                Regex::new(p).with_context(|| format!("invalid allowlist regex pattern '{p}'"))
            })
            .collect()
    }

    /// Returns a clean starter `.leakguard.toml` template.
    pub fn starter_template() -> &'static str {
        r#"# LeakGuard Configuration (.leakguard.toml)
# Documentation: https://github.com/Andacbasaran/LeakGuard

# Minimum severity to report: "low" | "medium" | "high" | "critical"
min_severity = "low"

# Skip files larger than 5 MiB (in bytes)
max_file_size_bytes = 5242880

# Built-in rule IDs to disable (run `leakguard rules` to list all IDs)
disabled_rules = []

# Path substrings to ignore in addition to .gitignore
ignore_paths = [
  "fixtures/",
  "testdata/",
]

# Regex patterns matching known-safe values to allow
allowlist_patterns = [
  "AKIAIOSFODNN7EXAMPLE",
]

# Example custom rule:
# [[custom_rules]]
# id = "internal-service-token"
# name = "Internal Service Token"
# category = "Internal"
# severity = "high"
# pattern = "MYCORP_[A-Za-z0-9]{32}"
# description = "Internal microservice authentication token."
"#
    }
}
