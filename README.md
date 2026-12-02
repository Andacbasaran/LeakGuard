<div align="center">

<img src="assets/logo.svg" alt="LeakGuard Logo" width="96" height="96" />

# 🛡️ LeakGuard v1.0 — Ultra-Fast, 100% Offline Rust Secret &amp; PII Scanner

**🇬🇧 English (Active)** · **🇹🇷 [Türkçe README](README.tr.md)** · **[💻 Compatibility Matrix](COMPATIBILITY.md)** · **[🤝 Contributing](CONTRIBUTING.md)** · **[🛡️ Security](SECURITY.md)** · **[📜 Changelog](CHANGELOG.md)**

**Scan Git repositories, staged commits, and local codebases for leaked API keys, private keys, database URIs, and checksum-verified PII in milliseconds — powered by Rust, `rayon` work-stealing parallelism, and `ignore`. Single native binary, zero telemetry, `0 MB VRAM`.**

[![Official Website](https://img.shields.io/badge/🌐_Official_Website-leakguard.andacbasaran.com-F97316?style=for-the-badge)](https://leakguard.andacbasaran.com)
[![Windows Download](https://img.shields.io/badge/⬇️_Windows_x64-LeakGuard.exe_(v1.0.0)-2563EB?style=for-the-badge&logo=windows&logoColor=white)](https://leakguard.andacbasaran.com/downloads/LeakGuard.exe)
[![macOS Download](https://img.shields.io/badge/⬇️_macOS_Apple_Silicon-LeakGuard--macOS.tar.gz_(v1.0.0)-18181B?style=for-the-badge&logo=apple&logoColor=white)](https://leakguard.andacbasaran.com/downloads/LeakGuard-macOS-arm64.tar.gz)
[![Linux Download](https://img.shields.io/badge/⬇️_Linux_x86__64-LeakGuard--Linux.tar.gz_(v1.0.0)-E95420?style=for-the-badge&logo=linux&logoColor=white)](https://leakguard.andacbasaran.com/downloads/LeakGuard-Linux-x86_64.tar.gz)
[![GitHub Releases](https://img.shields.io/badge/📦_All_Releases-Win_%2F_macOS_%2F_Linux_%2F_ARM64-0EA5E9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Andacbasaran/LeakGuard/releases/latest)

[![CI](https://github.com/Andacbasaran/LeakGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Andacbasaran/LeakGuard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Andacbasaran/LeakGuard?style=flat-square&color=F97316)](https://github.com/Andacbasaran/LeakGuard/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-DEA584?style=flat-square&logo=rust&logoColor=black)](https://www.rust-lang.org/)
[![Offline](https://img.shields.io/badge/100%25_Offline-Zero_Telemetry-10B981?style=flat-square)](#)
[![Output](https://img.shields.io/badge/Output-Pretty_%7C_JSON_%7C_SARIF_2.1-0EA5E9?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square)](LICENSE)

<br/>

[**✨ Why LeakGuard?**](#-why-leakguard) · [**🔍 Detection Rules**](#-built-in-detection-coverage-25-rules) · [**⚡ Quick Start**](#-quick-start) · [**⚙️ Configuration**](#️-configuration-leakguardtoml) · [**🤖 GitHub Actions**](#-github-actions-sarif-upload) · [**📊 Performance**](#-performance)

</div>

---

## ✨ Why LeakGuard?

**LeakGuard** is a single-binary, zero-telemetry secret & PII scanner written in pure Rust. It sits directly in your local Git `pre-commit` hook and CI pipelines so credentials, tokens, and customer PII never leave your machine or enter Git history.

<table>
  <tr>
    <td width="50%">
      <b>⚡ Parallel Multi-Core Scanning</b><br/>
      Built on <code>ignore</code> (the same directory walker behind <code>ripgrep</code>) and <code>rayon</code> for lock-free parallel scanning across all CPU cores while automatically respecting <code>.gitignore</code> and skipping binary files.
    </td>
    <td width="50%">
      <b>✅ Checksum-Verified PII &amp; Entropy</b><br/>
      Eliminates noisy false positives with algorithmic validation: <b>Luhn</b> (credit cards), <b>ISO 13616 MOD-97</b> (IBAN), <b>Turkish TCKN &amp; VKN</b> checksums, plus <b>Shannon entropy</b> analysis for generic secret assignments.
    </td>
  </tr>
  <tr>
    <td width="50%">
      <b>🪝 Native Git Pre-Commit &amp; Diff Mode</b><br/>
      Run <code>leakguard staged</code> to scan only newly added lines in <code>git diff --cached</code>, or install a managed hook in one command with <code>leakguard hook install</code>.
    </td>
    <td width="50%">
      <b>📊 Pretty, JSON &amp; SARIF 2.1.0 Output</b><br/>
      Redacted colored terminal reports locally, structured JSON for scripts, and native <b>SARIF 2.1.0</b> for GitHub Code Scanning / Security tab alerts.
    </td>
  </tr>
</table>

---

## 🔍 Built-in Detection Coverage (25+ Rules)

| Category | Rules Included |
| :--- | :--- |
| **Cloud & AI** | AWS Access Key (`AKIA...`), AWS Secret Access Key, OpenAI (`sk-...`, `sk-proj-...`), Anthropic (`sk-ant-...`), Google / Gemini (`AIza...`), Hugging Face (`hf_...`) |
| **VCS & Registries** | GitHub PAT / OAuth (`ghp_`, `github_pat_`), GitLab PAT (`glpat-`), npm (`npm_`), PyPI (`pypi-...`) |
| **Payments & SaaS** | Stripe Live Keys (`sk_live_`, `rk_live_`), Slack Tokens & Webhooks, Discord Webhooks, SendGrid, Twilio, Telegram Bot Tokens |
| **Crypto & Infra** | PEM Private Keys (RSA / EC / DSA / OPENSSH / PGP), JWTs, Database Connection URIs with embedded credentials (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`) |
| **Generic Entropy** | High-entropy literals assigned to sensitive variable names (`api_key`, `secret_key`, `access_token`, `password`, etc.) with placeholder filtering |
| **Verified PII** | Credit Cards (**Luhn**), IBAN (**ISO 13616 MOD-97**), Turkish National ID (**TCKN**), Turkish Tax ID (**VKN**) |

Run `leakguard rules` to inspect all active rules, severities, and IDs.

---

## ⚡ Quick Start

### One-Line Install (macOS & Linux)

```bash
curl -fsSL https://leakguard.andacbasaran.com/install.sh | sh
```

### Install from Source (Cargo)

```bash
cargo install --git https://github.com/Andacbasaran/LeakGuard
```

### Pre-Built Binaries (Windows / macOS / Linux / ARM64)

Download directly from **[leakguard.andacbasaran.com](https://leakguard.andacbasaran.com)** or **[GitHub Releases](https://github.com/Andacbasaran/LeakGuard/releases/latest)** (includes `SHA256SUMS.txt`).

### Basic Usage

```bash
# Scan the current directory in parallel (respects .gitignore)
leakguard scan .

# Include hidden files (e.g. .env) and filter to high/critical findings only
leakguard scan . --hidden --min-severity high

# Scan only staged Git changes before committing
leakguard staged

# Install the managed Git pre-commit hook
leakguard hook install

# Output SARIF 2.1.0 for GitHub Code Scanning
leakguard scan . --format sarif > leakguard.sarif

# Output structured JSON
leakguard scan . --format json

# Generate a starter .leakguard.toml config file
leakguard init
```

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Clean — no leaks detected (or `--no-fail` was passed) |
| `1` | One or more secrets / PII leaks detected |
| `2` | Invalid arguments, config error, or runtime error |

---

## 📊 Performance

Measured on Apple Silicon (`aarch64-apple-darwin`, release build with LTO):

| Workload | Files Scanned | Elapsed Time | Memory / GPU |
| :--- | :---: | :---: | :---: |
| Standard repository (`leakguard scan .`) | 13 files | **~6 ms** | 0 MB VRAM |
| Large tree (unignored `target/` + source) | 1,166 files | **~223 ms** | 0 MB VRAM |
| Staged Git diff (`leakguard staged`) | Changed lines only | **< 10 ms** | 0 MB VRAM |

---

## ⚙️ Configuration (`.leakguard.toml`)

Create a `.leakguard.toml` in your repository root (or run `leakguard init`):

```toml
min_severity = "low"
max_file_size_bytes = 5242880

disabled_rules = []

ignore_paths = [
  "fixtures/",
  "testdata/",
]

allowlist_patterns = [
  "AKIAIOSFODNN7EXAMPLE",
]

[[custom_rules]]
id = "internal-service-token"
name = "Internal Service Token"
category = "Internal"
severity = "high"
pattern = "MYCORP_[A-Za-z0-9]{32}"
description = "Internal microservice authentication token."
```

### Inline Suppression

Add `leakguard:ignore` anywhere on a line to suppress an intentional test fixture or false positive:

```rust
let example_key = "AKIA..."; // leakguard:ignore
```

---

## 🤖 GitHub Actions (SARIF Upload)

```yaml
name: Secret Scan
on: [push, pull_request]

jobs:
  leakguard:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Install LeakGuard
        run: curl -fsSL https://leakguard.andacbasaran.com/install.sh | sh
      - name: Run LeakGuard (SARIF)
        run: ~/.local/bin/leakguard scan . --format sarif --no-fail > results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## 📦 Using LeakGuard as a Rust Library

```rust
use std::path::Path;
use leakguard::config::Config;
use leakguard::scanner::{ScanOptions, Scanner};

fn main() -> anyhow::Result<()> {
    let scanner = Scanner::from_config(&Config::default(), ScanOptions::default())?;
    let report = scanner.scan_path(Path::new("."))?;
    println!("Scanned {} files in {} ms ({} findings)",
        report.files_scanned, report.duration_ms, report.findings.len());
    Ok(())
}
```

---

## 🏗️ Architecture

```
src/
├── main.rs        # CLI entry point & exit code handling
├── lib.rs         # Public library exports
├── cli.rs         # clap v4 subcommands & arguments
├── config.rs      # .leakguard.toml loader & custom rule builder
├── rules.rs       # 25+ compiled regex rules & severity classification
├── validators.rs  # Luhn, ISO 13616 MOD-97, Turkish TCKN/VKN, Shannon entropy
├── scanner.rs     # Parallel directory walker (ignore + rayon) & redactor
├── git.rs         # git diff --cached parser & pre-commit hook manager
└── report.rs      # Pretty terminal, JSON, and SARIF 2.1.0 formatters
```

---

## 📄 License

Licensed under the [MIT License](LICENSE). Built by [Andaç Başaran](https://andacbasaran.com).
