# Contributing to LeakGuard

Thank you for your interest in contributing to **LeakGuard**!

## Development Setup

```bash
git clone https://github.com/Andacbasaran/LeakGuard.git
cd LeakGuard
cargo test --all-targets
```

## Quality Checks (Required for All PRs)

Before opening a pull request, please ensure all checks pass locally:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo run -- scan .
```

## Adding a New Detection Rule
1. Add the rule specification in `src/rules.rs` with a clear `id`, `category`, `severity`, and optional `Validator`.
2. Add unit/integration tests in `tests/integration_test.rs` using dynamically constructed fixtures (`format!`) so neither GitHub Push Protection nor `leakguard scan .` flags the test file statically.
3. Include both positive matches and negative/false-positive test cases.
