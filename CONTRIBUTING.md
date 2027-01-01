# Contributing to Ward

Thank you for your interest in Ward!

Ward is open-source software licensed under the [MIT License](LICENSE). No CLA
is required to contribute.

## Required Checks Before Opening a PR

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## Contribution Rules

1. Keep changes minimal, focused, and free of external Rust crates (`[dependencies]` stays empty unless explicitly approved).
2. Never weaken capability checks, SSRF protections, path normalization, or resource limits.
3. Add regression tests for every bug fix or security change.
