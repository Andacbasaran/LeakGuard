# Changelog

All notable changes to **LeakGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-02

### Added
- **Parallel Multi-Core Scanning Engine (`ignore` + `rayon`)**: Scans 1,100+ files in ~220 ms while automatically respecting `.gitignore`, `.ignore`, and skipping binary files via NUL-byte sniffing.
- **25+ Built-in Secret & PII Rules**: Covers AWS, OpenAI, Anthropic, Google/Gemini, Hugging Face, GitHub, GitLab, npm, PyPI, Stripe, Slack, Discord, SendGrid, Twilio, Telegram, PEM private keys, JWTs, database URIs, and high-entropy generic assignments.
- **Algorithmic Checksum Validators**: Zero-false-positive verification for Credit Cards (**Luhn**), IBANs (**ISO 13616 MOD-97**), Turkish National ID (**TCKN**), Turkish Tax ID (**VKN**), plus **Shannon Entropy** and placeholder filtering.
- **Git Native Workflows**: `leakguard staged` (`git diff --cached` unified diff parser with exact line numbers) and managed `leakguard hook install` / `uninstall` pre-commit hooks.
- **Multiple Output Formats**: Redacted colored terminal output (`pretty`), machine-readable `json`, and GitHub Code Scanning compatible **SARIF 2.1.0** (`sarif`).
- **Project Configuration (`.leakguard.toml`)**: Custom regex rules, per-rule entropy thresholds, allowlist regexes, disabled rules, path exclusions, and inline `leakguard:ignore` suppression.
- **Cross-Platform Release Packaging**: Pre-built single static binaries for Windows x64 (`.exe` / `.zip`), macOS Apple Silicon (`arm64`), macOS Intel (`x86_64`), Linux `x86_64`, and Linux `aarch64` with `SHA256SUMS.txt` and one-line `install.sh`.
- **Subdomain Landing Page & Interactive Playground**: Live client-side scanner demo and direct download proxy at `https://leakguard.andacbasaran.com`.
