//! Command-line interface definitions (`clap` derive).

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

use crate::report::OutputFormat;
use crate::rules::Severity;

#[derive(Debug, Parser)]
#[command(
    name = "leakguard",
    version,
    about = "Ultra-fast, 100% offline Rust secret & PII scanner for Git repos and local codebases",
    long_about = None
)]
pub struct Cli {
    /// Path to a custom `.leakguard.toml` configuration file
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Recursively scan a directory or file in parallel
    Scan {
        /// Target file or directory to scan (defaults to current directory)
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format
        #[arg(short, long, value_enum, default_value_t = FormatArg::Pretty)]
        format: FormatArg,

        /// Minimum severity to report
        #[arg(short = 's', long, value_enum, default_value_t = SeverityArg::Low)]
        min_severity: SeverityArg,

        /// Include hidden files and directories (e.g. `.env`)
        #[arg(long)]
        hidden: bool,

        /// Do not respect `.gitignore` rules
        #[arg(long)]
        no_ignore: bool,

        /// Display unredacted secrets in output (use with caution)
        #[arg(long)]
        unredacted: bool,

        /// Exit with code 0 even if findings are detected
        #[arg(long)]
        no_fail: bool,
    },

    /// Scan only staged Git changes (`git diff --cached`)
    Staged {
        /// Path to the Git repository (defaults to current directory)
        #[arg(default_value = ".")]
        repo: PathBuf,

        /// Output format
        #[arg(short, long, value_enum, default_value_t = FormatArg::Pretty)]
        format: FormatArg,

        /// Minimum severity to report
        #[arg(short = 's', long, value_enum, default_value_t = SeverityArg::Low)]
        min_severity: SeverityArg,

        /// Display unredacted secrets in output
        #[arg(long)]
        unredacted: bool,

        /// Exit with code 0 even if findings are detected
        #[arg(long)]
        no_fail: bool,
    },

    /// Manage the Git pre-commit hook
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// List all active built-in and custom detection rules
    Rules,

    /// Generate a starter `.leakguard.toml` configuration file in the current directory
    Init {
        /// Overwrite existing `.leakguard.toml`
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum HookAction {
    /// Install LeakGuard as `.git/hooks/pre-commit`
    Install {
        /// Path to the Git repository
        #[arg(default_value = ".")]
        repo: PathBuf,

        /// Overwrite any existing pre-commit hook
        #[arg(long)]
        force: bool,
    },
    /// Remove the LeakGuard `.git/hooks/pre-commit` hook
    Uninstall {
        /// Path to the Git repository
        #[arg(default_value = ".")]
        repo: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FormatArg {
    Pretty,
    Json,
    Sarif,
}

impl From<FormatArg> for OutputFormat {
    fn from(val: FormatArg) -> Self {
        match val {
            FormatArg::Pretty => OutputFormat::Pretty,
            FormatArg::Json => OutputFormat::Json,
            FormatArg::Sarif => OutputFormat::Sarif,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SeverityArg {
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(val: SeverityArg) -> Self {
        match val {
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}
