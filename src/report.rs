//! Output formatters: colored terminal (pretty), JSON, and SARIF 2.1.0.

use anyhow::Result;
use colored::Colorize;
use serde_json::json;

use crate::rules::{Rule, Severity};
use crate::scanner::ScanReport;

/// Supported report output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Pretty,
    Json,
    Sarif,
}

/// Renders a `ScanReport` in the requested format.
pub fn render_report(report: &ScanReport, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Pretty => Ok(render_pretty(report)),
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Sarif => Ok(serde_json::to_string_pretty(&build_sarif(report))?),
    }
}

fn render_pretty(report: &ScanReport) -> String {
    let mut out = String::new();

    if report.findings.is_empty() {
        out.push_str(&format!(
            "{} No secrets or PII leaks found ({} files scanned, {} skipped in {} ms).\n",
            "✓".green().bold(),
            report.files_scanned,
            report.files_skipped,
            report.duration_ms
        ));
        return out;
    }

    out.push_str(&format!(
        "\n{} {} potential leak(s) detected across {} scanned file(s) ({} ms):\n\n",
        "✗".red().bold(),
        report.findings.len().to_string().red().bold(),
        report.files_scanned,
        report.duration_ms
    ));

    for finding in &report.findings {
        let badge = match finding.severity {
            Severity::Critical => "CRITICAL".on_red().white().bold().to_string(),
            Severity::High => "HIGH".red().bold().to_string(),
            Severity::Medium => "MEDIUM".yellow().bold().to_string(),
            Severity::Low => "LOW".cyan().bold().to_string(),
        };

        out.push_str(&format!(
            "  [{}] {} ({})\n",
            badge,
            finding.rule_name.bold(),
            finding.rule_id.dimmed()
        ));
        out.push_str(&format!(
            "    {} {}:{}:{}\n",
            "Location:".dimmed(),
            finding.file.cyan(),
            finding.line,
            finding.column
        ));
        let displayed_match = finding
            .raw_match
            .as_deref()
            .unwrap_or(&finding.redacted_match);
        out.push_str(&format!(
            "    {} {}\n",
            "Match:   ".dimmed(),
            displayed_match.yellow()
        ));
        out.push_str(&format!(
            "    {} {}\n\n",
            "Snippet: ".dimmed(),
            finding.snippet.dimmed()
        ));
    }

    let critical = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Low)
        .count();

    out.push_str(&format!(
        "Summary: {} critical, {} high, {} medium, {} low | {} files scanned ({} ms)\n",
        critical.to_string().red().bold(),
        high.to_string().red(),
        medium.to_string().yellow(),
        low.to_string().cyan(),
        report.files_scanned,
        report.duration_ms
    ));

    out
}

/// Builds a SARIF 2.1.0 JSON object compatible with GitHub Code Scanning.
pub fn build_sarif(report: &ScanReport) -> serde_json::Value {
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": {
                    "text": format!("{} detected ({})", f.rule_name, f.redacted_match)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file.replace('\\', "/")
                        },
                        "region": {
                            "startLine": f.line,
                            "startColumn": f.column
                        }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LeakGuard",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/Andacbasaran/LeakGuard"
                }
            },
            "results": results
        }]
    })
}

/// Renders a formatted table of active rules for `leakguard rules`.
pub fn render_rules_table(rules: &[Rule]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<28} {:<10} {:<11} {}\n",
        "RULE ID".bold(),
        "SEVERITY".bold(),
        "CATEGORY".bold(),
        "NAME".bold()
    ));
    out.push_str(&format!("{}\n", "─".repeat(80).dimmed()));

    for rule in rules {
        let sev = match rule.severity {
            Severity::Critical => format!("{:<10}", "critical").red().bold().to_string(),
            Severity::High => format!("{:<10}", "high").red().to_string(),
            Severity::Medium => format!("{:<10}", "medium").yellow().to_string(),
            Severity::Low => format!("{:<10}", "low").cyan().to_string(),
        };
        out.push_str(&format!(
            "{:<28} {} {:<11} {}\n",
            rule.id, sev, rule.category, rule.name
        ));
    }

    out.push_str(&format!("\nTotal active rules: {}\n", rules.len()));
    out
}
