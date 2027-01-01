# Contributing to Ward

Thank you for your interest in Ward.

> **Important:** Ward is **not** open-source licensed. All rights are reserved
> under [LICENSE](LICENSE). You must agree to [CLA.md](CLA.md) before any
> pull request can be merged.

## Required Checks Before Opening a PR

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## Contribution Rules

1. Sign the CLA in [CLA.md](CLA.md) on your pull request.
2. Keep changes minimal, focused, and free of external Rust crates (`[dependencies]` stays empty unless explicitly approved).
3. Never weaken capability checks, SSRF protections, path normalization, or resource limits.
4. Add regression tests for every bug fix or security change.
