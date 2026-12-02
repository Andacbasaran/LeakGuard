# Compatibility Matrix

| Platform | Architecture | Release Artifact | Status |
| :--- | :--- | :--- | :---: |
| **Windows 10 / 11** | `x86_64` | `LeakGuard-v1.0.0-Windows-x64.exe` / `.zip` | ✅ Tested (CI) |
| **macOS 13+** | Apple Silicon (`arm64`) | `LeakGuard-v1.0.0-macOS-arm64.tar.gz` | ✅ Tested (CI) |
| **macOS 13+** | Intel (`x86_64`) | `LeakGuard-v1.0.0-macOS-x86_64.tar.gz` | ✅ Built (CI) |
| **Linux (glibc)** | `x86_64` | `LeakGuard-v1.0.0-Linux-x86_64.tar.gz` | ✅ Tested (CI) |
| **Linux (glibc)** | `aarch64` / ARM64 | `LeakGuard-v1.0.0-Linux-aarch64.tar.gz` | ✅ Tested (CI) |
| **Cargo (Source)** | Any Rust 1.80+ target | `cargo install --git https://github.com/Andacbasaran/LeakGuard` | ✅ Supported |

## Runtime Requirements
- **Dependencies:** None (single self-contained native binary)
- **GPU / VRAM:** `0 MB` (100% CPU, multi-core `rayon`)
- **Network Access:** None (`100% offline`)
- **Git:** Optional — required only for `leakguard staged` and `leakguard hook`
