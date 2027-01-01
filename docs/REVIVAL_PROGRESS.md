# Ward Revival Progress

Status log grounded strictly in commits and verified commands in `D:\New_lang`.

| Item | Status | Notes |
| --- | --- | --- |
| `src/lib.rs` | Done | Exposes core modules for CLI and integration tests |
| `src/fmt.rs` + `ward fmt [--check]` | Done | Syntax-checked 2-space formatter preserving `"""..."""` |
| `src/lint.rs` + `ward lint [--deny-warnings]` | Done | Checks `W001`–`W006` |
| `src/sandbox.rs` + `ward sandbox` | Done | Reports active language guards and unimplemented OS isolation |
| `tests/security.rs` | Done | Sandbox honesty, SSRF, userinfo/CRLF, 16 MB `fs.read`, uncatchable cap |
| `tests/language_dx.rs` | Done | Formatter idempotency/triple-quotes, CLI fmt, linter rules |
| `tests/fuzz_props.rs` | Done | Deterministic SplitMix64 fuzzing for lexer/parser/fmt/json |
| `docs/` suite | Done | `REVIVAL_AUDIT.md`, `REVIVAL_PROGRESS.md`, `LANGUAGE_SPEC.md`, `CLI_REFERENCE.md` |
| `LICENSE` + `CLA.md` + `CONTRIBUTING.md` | Done | Proprietary All-Rights-Reserved + required contributor CLA |
| `https://` TLS client | Deferred | Not yet implemented (zero-crate policy) |
| OS-level child isolation | Deferred | Not yet implemented |
| Floats / map literals / modules | Deferred | Not in Ward 0.6.0 grammar |
