//! Built-in and custom detection rules for secrets, credentials, and PII.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::validators::{
    is_likely_placeholder, is_valid_iban, is_valid_luhn, is_valid_tckn, is_valid_vkn,
    shannon_entropy,
};

/// Severity classification for a detected leak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Maps severity to SARIF 2.1.0 level.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Optional algorithmic post-filter applied after a regex match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validator {
    None,
    Luhn,
    Iban,
    Tckn,
    Vkn,
    HighEntropy { min_entropy: u32 }, // stored as entropy * 100 (e.g., 380 => 3.80)
}

impl Validator {
    pub fn check(self, candidate: &str) -> bool {
        if is_likely_placeholder(candidate) {
            return false;
        }
        match self {
            Validator::None => true,
            Validator::Luhn => is_valid_luhn(candidate),
            Validator::Iban => is_valid_iban(candidate),
            Validator::Tckn => is_valid_tckn(candidate),
            Validator::Vkn => is_valid_vkn(candidate),
            Validator::HighEntropy { min_entropy } => {
                let threshold = f64::from(min_entropy) / 100.0;
                shannon_entropy(candidate) >= threshold
            }
        }
    }
}

/// A compiled detection rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: Severity,
    pub regex: Regex,
    /// Optional capture group index that isolates the secret value itself.
    pub secret_group: Option<usize>,
    pub validator: Validator,
    pub description: String,
}

struct BuiltinSpec {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    severity: Severity,
    pattern: &'static str,
    secret_group: Option<usize>,
    validator: Validator,
    description: &'static str,
}

const BUILTIN_SPECS: &[BuiltinSpec] = &[
    // --- Cloud & AI Providers ---
    BuiltinSpec {
        id: "aws-access-key",
        name: "AWS Access Key ID",
        category: "Cloud",
        severity: Severity::Critical,
        pattern: r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Amazon Web Services IAM access key identifier.",
    },
    BuiltinSpec {
        id: "aws-secret-key",
        name: "AWS Secret Access Key",
        category: "Cloud",
        severity: Severity::Critical,
        pattern: r#"(?i)aws_secret_access_key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"#,
        secret_group: Some(1),
        validator: Validator::HighEntropy { min_entropy: 360 },
        description: "Amazon Web Services secret access key assignment.",
    },
    BuiltinSpec {
        id: "openai-api-key",
        name: "OpenAI API Key",
        category: "AI",
        severity: Severity::Critical,
        pattern: r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})\b",
        secret_group: Some(1),
        validator: Validator::HighEntropy { min_entropy: 350 },
        description: "OpenAI API secret key.",
    },
    BuiltinSpec {
        id: "anthropic-api-key",
        name: "Anthropic API Key",
        category: "AI",
        severity: Severity::Critical,
        pattern: r"\b(sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{40,})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Anthropic Claude API secret key.",
    },
    BuiltinSpec {
        id: "google-api-key",
        name: "Google / Gemini API Key",
        category: "Cloud",
        severity: Severity::High,
        pattern: r"\b(AIza[0-9A-Za-z_-]{35})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Google Cloud / Firebase / Gemini API key.",
    },
    BuiltinSpec {
        id: "huggingface-token",
        name: "Hugging Face Access Token",
        category: "AI",
        severity: Severity::High,
        pattern: r"\b(hf_[A-Za-z0-9]{30,})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Hugging Face Hub API token.",
    },
    // --- Source Control & Package Registries ---
    BuiltinSpec {
        id: "github-pat",
        name: "GitHub Personal Access Token",
        category: "VCS",
        severity: Severity::Critical,
        pattern: r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "GitHub OAuth or Personal Access Token.",
    },
    BuiltinSpec {
        id: "gitlab-pat",
        name: "GitLab Personal Access Token",
        category: "VCS",
        severity: Severity::Critical,
        pattern: r"\b(glpat-[A-Za-z0-9_-]{20,})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "GitLab personal or project access token.",
    },
    BuiltinSpec {
        id: "npm-token",
        name: "npm Access Token",
        category: "Registry",
        severity: Severity::High,
        pattern: r"\b(npm_[A-Za-z0-9]{36})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "npm registry publish/access token.",
    },
    BuiltinSpec {
        id: "pypi-token",
        name: "PyPI API Token",
        category: "Registry",
        severity: Severity::High,
        pattern: r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Python Package Index (PyPI) upload token.",
    },
    // --- Payments & SaaS ---
    BuiltinSpec {
        id: "stripe-live-key",
        name: "Stripe Live Secret Key",
        category: "Payments",
        severity: Severity::Critical,
        pattern: r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Stripe live secret or restricted API key.",
    },
    BuiltinSpec {
        id: "slack-token",
        name: "Slack API Token",
        category: "Messaging",
        severity: Severity::High,
        pattern: r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Slack bot, user, or app token.",
    },
    BuiltinSpec {
        id: "slack-webhook",
        name: "Slack Incoming Webhook",
        category: "Messaging",
        severity: Severity::Medium,
        pattern: r"(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,})",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Slack incoming webhook URL.",
    },
    BuiltinSpec {
        id: "discord-webhook",
        name: "Discord Webhook URL",
        category: "Messaging",
        severity: Severity::Medium,
        pattern: r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,})",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Discord webhook endpoint containing secret token.",
    },
    BuiltinSpec {
        id: "sendgrid-api-key",
        name: "SendGrid API Key",
        category: "Messaging",
        severity: Severity::High,
        pattern: r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "SendGrid email delivery API key.",
    },
    BuiltinSpec {
        id: "twilio-api-key",
        name: "Twilio API Key",
        category: "Messaging",
        severity: Severity::High,
        pattern: r"\b(SK[0-9a-fA-F]{32})\b",
        secret_group: Some(1),
        validator: Validator::HighEntropy { min_entropy: 320 },
        description: "Twilio API key SID.",
    },
    BuiltinSpec {
        id: "telegram-bot-token",
        name: "Telegram Bot Token",
        category: "Messaging",
        severity: Severity::High,
        pattern: r"\b([0-9]{8,10}:AA[A-Za-z0-9_-]{33})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Telegram Bot API authentication token.",
    },
    // --- Cryptography & Infrastructure ---
    BuiltinSpec {
        id: "private-key-pem",
        name: "Private Key (PEM)",
        category: "Crypto",
        severity: Severity::Critical,
        pattern: r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Unencrypted PEM-encoded private cryptographic key header.",
    },
    BuiltinSpec {
        id: "jwt-token",
        name: "JSON Web Token (JWT)",
        category: "Auth",
        severity: Severity::Medium,
        pattern: r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
        secret_group: Some(1),
        validator: Validator::None,
        description: "Hardcoded JSON Web Token.",
    },
    BuiltinSpec {
        id: "database-uri",
        name: "Database Connection URI with Credentials",
        category: "Database",
        severity: Severity::Critical,
        pattern: r#"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s/]+@[^\s'"`]+)"#,
        secret_group: Some(1),
        validator: Validator::None,
        description: "Database connection string containing embedded username and password.",
    },
    // --- Generic High-Entropy Secret Assignments ---
    BuiltinSpec {
        id: "generic-secret-assignment",
        name: "High-Entropy Secret Assignment",
        category: "Generic",
        severity: Severity::Medium,
        pattern: r#"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|db[_-]?password|password)\s*[:=]\s*['"]([A-Za-z0-9+/=_\-!@#$%^&*]{16,128})['"]"#,
        secret_group: Some(1),
        validator: Validator::HighEntropy { min_entropy: 380 },
        description: "High-entropy literal assigned to a sensitive variable name.",
    },
    // --- Checksum-Verified PII ---
    BuiltinSpec {
        id: "credit-card-number",
        name: "Credit Card Number (Luhn-Verified)",
        category: "PII",
        severity: Severity::High,
        pattern: r"\b((?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2}|6(?:011|5[0-9]{2}))(?:[ -]?[0-9]{4}){2,3}(?:[ -]?[0-9]{3,4})?)\b",
        secret_group: Some(1),
        validator: Validator::Luhn,
        description: "Payment card number verified with the Luhn checksum.",
    },
    BuiltinSpec {
        id: "iban",
        name: "IBAN (ISO 13616 MOD-97 Verified)",
        category: "PII",
        severity: Severity::High,
        pattern: r"\b([A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]{4}){3,7}(?:[ -]?[A-Z0-9]{1,4})?)\b",
        secret_group: Some(1),
        validator: Validator::Iban,
        description: "International Bank Account Number verified with MOD-97.",
    },
    BuiltinSpec {
        id: "turkish-tckn",
        name: "Turkish National ID (TCKN Verified)",
        category: "PII",
        severity: Severity::High,
        pattern: r#"(?i)(?:tckn|tc[_ -]?kimlik|tcno|tc_no|kimlik[_ -]?no)\s*[:=#]?\s*['"]?([1-9][0-9]{10})['"]?\b"#,
        secret_group: Some(1),
        validator: Validator::Tckn,
        description:
            "Turkish Republic Identity Number verified with official 10th/11th digit checksum.",
    },
    BuiltinSpec {
        id: "turkish-vkn",
        name: "Turkish Tax ID (VKN Verified)",
        category: "PII",
        severity: Severity::Medium,
        pattern: r#"(?i)(?:vkn|vergi[_ -]?no|vergi[_ -]?kimlik)\s*[:=#]?\s*['"]?([0-9]{10})['"]?\b"#,
        secret_group: Some(1),
        validator: Validator::Vkn,
        description: "Turkish Tax Identification Number verified with official GİB checksum.",
    },
];

/// Returns all built-in compiled detection rules.
pub fn builtin_rules() -> Vec<Rule> {
    BUILTIN_SPECS
        .iter()
        .map(|spec| Rule {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            category: spec.category.to_string(),
            severity: spec.severity,
            regex: Regex::new(spec.pattern)
                .unwrap_or_else(|e| panic!("invalid builtin regex for {}: {}", spec.id, e)),
            secret_group: spec.secret_group,
            validator: spec.validator,
            description: spec.description.to_string(),
        })
        .collect()
}
