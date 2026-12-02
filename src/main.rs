use anyhow::{bail, Result};
use clap::Parser;
use colored::Colorize;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use leakguard::cli::{Cli, Commands, HookAction};
use leakguard::config::{Config, DEFAULT_CONFIG_FILE};
use leakguard::git::{install_pre_commit_hook, scan_staged, uninstall_pre_commit_hook};
use leakguard::report::{render_report, render_rules_table};
use leakguard::scanner::{ScanOptions, Scanner};

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{} {err:#}", "error:".red().bold());
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let config_path = cli
        .config
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_FILE));
    let config = Config::load_from_path(&config_path)?;

    match cli.command {
        Commands::Scan {
            path,
            format,
            min_severity,
            hidden,
            no_ignore,
            unredacted,
            no_fail,
        } => {
            let options = ScanOptions {
                min_severity: min_severity.into(),
                include_hidden: hidden,
                respect_gitignore: !no_ignore,
                unredacted,
                ..Default::default()
            };
            let scanner = Scanner::from_config(&config, options)?;
            let report = scanner.scan_path(&path)?;
            print!("{}", render_report(&report, format.into())?);

            if !report.findings.is_empty() && !no_fail {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Staged {
            repo,
            format,
            min_severity,
            unredacted,
            no_fail,
        } => {
            let options = ScanOptions {
                min_severity: min_severity.into(),
                unredacted,
                ..Default::default()
            };
            let scanner = Scanner::from_config(&config, options)?;
            let report = scan_staged(&scanner, &repo)?;
            print!("{}", render_report(&report, format.into())?);

            if !report.findings.is_empty() && !no_fail {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Hook { action } => match action {
            HookAction::Install { repo, force } => {
                let hook_path = install_pre_commit_hook(&repo, force)?;
                println!(
                    "{} Installed LeakGuard pre-commit hook at {}",
                    "✓".green().bold(),
                    hook_path.display()
                );
                Ok(ExitCode::SUCCESS)
            }
            HookAction::Uninstall { repo } => {
                if uninstall_pre_commit_hook(&repo)? {
                    println!("{} Removed LeakGuard pre-commit hook.", "✓".green().bold());
                } else {
                    println!("No pre-commit hook found.");
                }
                Ok(ExitCode::SUCCESS)
            }
        },

        Commands::Rules => {
            let scanner = Scanner::from_config(&config, ScanOptions::default())?;
            print!("{}", render_rules_table(scanner.rules()));
            Ok(ExitCode::SUCCESS)
        }

        Commands::Init { force } => {
            let target = PathBuf::from(DEFAULT_CONFIG_FILE);
            if target.exists() && !force {
                bail!(
                    "{} already exists. Pass --force to overwrite.",
                    target.display()
                );
            }
            fs::write(&target, Config::starter_template())?;
            println!(
                "{} Created starter configuration at {}",
                "✓".green().bold(),
                target.display()
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}
