//! **LeakGuard** — Ultra-fast, 100% offline secret & PII scanner in Rust.
//!
//! Can be used both as a standalone CLI binary (`leakguard`) and as an embedded
//! Rust library for scanning files, text buffers, or Git diffs.

pub mod cli;
pub mod config;
pub mod git;
pub mod report;
pub mod rules;
pub mod scanner;
pub mod validators;
