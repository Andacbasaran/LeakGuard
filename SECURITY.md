# Security Policy

## 100% Offline & Zero-Telemetry Guarantee
**LeakGuard** is built so your source code, credentials, and customer PII **never leave your machine**:
- The CLI and library make **0 outbound network requests** during scanning, validation, or reporting.
- Detected secrets are **redacted by default** (`AKIA…T2S`) in terminal, JSON, and SARIF outputs unless `--unredacted` is explicitly passed.
- The live playground on `https://leakguard.andacbasaran.com` runs **100% client-side in your browser** with a strict `Content-Security-Policy` and transmits zero scanned text over the network.

## Supported Versions
| Version | Supported |
| :--- | :---: |
| `1.x` | ✅ |

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories at:
`https://github.com/Andacbasaran/LeakGuard/security/advisories/new`

Please do **not** open a public GitHub issue for security vulnerabilities.
