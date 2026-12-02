use std::fs;
use tempfile::tempdir;

use leakguard::config::{Config, CustomRuleConfig};
use leakguard::git::scan_unified_diff;
use leakguard::report::{build_sarif, render_report, OutputFormat};
use leakguard::rules::Severity;
use leakguard::scanner::{redact_secret, ScanOptions, Scanner};

fn default_scanner() -> Scanner {
    Scanner::from_config(&Config::default(), ScanOptions::default()).expect("scanner init")
}

#[test]
fn detects_cloud_vcs_and_crypto_secrets() {
    let scanner = default_scanner();

    // Constructed dynamically so secret scanners (including LeakGuard itself)
    // do not flag this test file statically.
    let aws_key = format!("{}{}", "AKIA", "9X8Y7Z6W5V4U3T2S");
    let gh_token = format!("{}_{}", "ghp", "9xK2mP4qR7sT1vW8yZ3aB6cD0eF5gH2jK4lM");
    let db_uri = format!(
        "{}://admin:Sup3rS3cr3tP@ss@db.internal.local:5432/prod",
        "postgres"
    );
    let pem_header = format!("-----{} RSA PRIVATE KEY-----", "BEGIN");

    let sample = format!(
        "AWS_ACCESS_KEY_ID={aws_key}\n\
         GITHUB_TOKEN={gh_token}\n\
         DATABASE_URL={db_uri}\n\
         {pem_header}\n"
    );

    let findings = scanner.scan_text("config.env", &sample);
    let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();

    assert!(rule_ids.contains(&"aws-access-key"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"github-pat"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"database-uri"), "got: {rule_ids:?}");
    assert!(rule_ids.contains(&"private-key-pem"), "got: {rule_ids:?}");

    // Ensure secrets are redacted by default.
    for f in &findings {
        assert!(f.raw_match.is_none());
        assert!(!f.redacted_match.is_empty());
    }
}

#[test]
fn detects_checksum_verified_pii_and_rejects_invalid() {
    let scanner = default_scanner();

    let valid_text = [
        "card = 4532-0151-1283-0366",              // leakguard:ignore
        "iban = TR33 0006 1005 1978 6457 8413 26", // leakguard:ignore
        "tckn = 10000000146",                      // leakguard:ignore
        "vkn = 4827193561",                        // leakguard:ignore
    ]
    .join("\n");
    let findings = scanner.scan_text("customer.txt", &valid_text);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();

    assert!(ids.contains(&"credit-card-number"), "got: {ids:?}");
    assert!(ids.contains(&"iban"), "got: {ids:?}");
    assert!(ids.contains(&"turkish-tckn"), "got: {ids:?}");
    assert!(ids.contains(&"turkish-vkn"), "got: {ids:?}");

    let invalid_text = "\
        card = 4532-0151-1283-0367\n\
        iban = TR33 0006 1005 1978 6457 8413 27\n\
        tckn = 10000000147\n\
        vkn = 1234567891\n\
    ";
    let invalid_findings = scanner.scan_text("invalid.txt", invalid_text);
    assert!(
        invalid_findings.is_empty(),
        "invalid checksums should not match, got: {invalid_findings:?}"
    );
}

#[test]
fn respects_inline_ignore_and_placeholders() {
    let scanner = default_scanner();
    let aws_key = format!("{}{}", "AKIA", "9X8Y7Z6W5V4U3T2S");
    let content = format!(
        "AWS_KEY={aws_key} # leakguard:ignore\n\
         api_key = \"your_api_key_placeholder_here_12345\"\n"
    );

    let findings = scanner.scan_text("safe.env", &content);
    assert!(findings.is_empty(), "expected 0 findings, got {findings:?}");
}

#[test]
fn scans_directory_in_parallel_and_skips_binaries() {
    let dir = tempdir().expect("tempdir");
    let leak_file = dir.path().join("app.rs");
    let bin_file = dir.path().join("image.bin");

    let stripe_key = format!("{}_live_{}", "sk", "9a8b7c6d5e4f3g2h1i0j9k8l7m6n");
    fs::write(&leak_file, format!("const KEY: &str = \"{stripe_key}\";\n")).unwrap();
    fs::write(&bin_file, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").unwrap();

    let scanner = default_scanner();
    let report = scanner.scan_path(dir.path()).expect("scan_path");

    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.files_skipped, 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "stripe-live-key");
}

#[test]
fn supports_custom_rules_and_allowlists() {
    let config = Config {
        allowlist_patterns: vec!["INTERNAL_SAFE_TOKEN_000000000000".to_string()],
        custom_rules: vec![CustomRuleConfig {
            id: "corp-token".to_string(),
            name: "Corp Internal Token".to_string(),
            category: "Custom".to_string(),
            severity: Severity::High,
            pattern: r"INTERNAL_[A-Z0-9_]{20,}".to_string(),
            description: "Internal token".to_string(),
            min_entropy: None,
        }],
        ..Default::default()
    };

    let scanner = Scanner::from_config(&config, ScanOptions::default()).unwrap();
    let text = "a = INTERNAL_SAFE_TOKEN_000000000000\nb = INTERNAL_PROD_9X8Y7Z6W5V4U3T2S\n";
    let findings = scanner.scan_text("service.toml", text);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "corp-token");
    assert_eq!(findings[0].line, 2);
}

#[test]
fn scans_unified_git_diff_with_exact_line_numbers() {
    let scanner = default_scanner();
    let hf_token = format!("{}_{}", "hf", "k9M2pQ7xR4vW8nB3cZ6yT1jL5hG0fD2sA4eU");
    let diff = format!(
        "diff --git a/src/client.rs b/src/client.rs\n\
         --- a/src/client.rs\n\
         +++ b/src/client.rs\n\
         @@ -10,0 +42,2 @@ fn init() {{\n\
         +let ok = true;\n\
         +let token = \"{hf_token}\";\n"
    );

    let (findings, files_scanned) = scan_unified_diff(&scanner, &diff);
    assert_eq!(files_scanned, 1);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].file, "src/client.rs");
    assert_eq!(findings[0].line, 43);
    assert_eq!(findings[0].rule_id, "huggingface-token");
}

#[test]
fn formats_json_and_sarif_reports() {
    let scanner = default_scanner();
    let dir = tempdir().unwrap();
    let file = dir.path().join("leak.txt");
    let aws_key = format!("{}{}", "AKIA", "9X8Y7Z6W5V4U3T2S");
    fs::write(&file, format!("key={aws_key}\n")).unwrap();

    let report = scanner.scan_path(dir.path()).unwrap();

    let json_out = render_report(&report, OutputFormat::Json).unwrap();
    assert!(json_out.contains("aws-access-key"));

    let sarif = build_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "LeakGuard");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "aws-access-key");
    assert_eq!(redact_secret("1234567890abcdef"), "1234…cdef");
}
