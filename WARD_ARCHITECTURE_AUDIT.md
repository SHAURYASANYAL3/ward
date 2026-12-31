# Ward 0.4.0 Architecture Audit

Inspected `D:\New_lang` directly before planning Project Hyperion (`0.5.0`).

## Source Layout (Pure Rust `std`, Zero External Crates)
| File | Responsibility | Thread-Safety Note |
|---|---|---|
| `src/ast.rs` | `Span`, `WardError`, `Cap`, `Program`, `Stmt`, `Expr` | Immutable once parsed; `Clone + Send + Sync` |
| `src/lexer.rs` | Line/col tokenizer | Stateless pure function |
| `src/parser.rs` | Recursive-descent parser + `allow` header validation | Stateless pure function |
| `src/checker.rs` | Static arity, cap-header, loop/fn/return checks | Stateless pure function |
| `src/effects.rs` | Single trust-boundary gate (`fs.*`, `env.*`, `http.get`, `exec`, `--dry-run`) | All fields read-only (`&self`), safe to share via `Arc<Effects>` |
| `src/json.rs` | Pure JSON parser & serializer | Stateless pure functions |
| `src/crypto.rs` | Pure FIPS 180-4 SHA-256 | Stateless pure function |
| `src/vm.rs` | Stack-based bytecode compiler + VM | `Compiler` is immutable after compile; runtime stack/frames/globals are per-execution |
| `src/main.rs` | CLI (`caps`, `check`, `eval`, `run`, `repl`, `version`, `help`) | Entry point & granular `--allow-*` grant checks |
| `tests/cli.rs` | 20 end-to-end & security integration tests | Verifies actual `ward` binary |

## Key Findings for Concurrency (`0.5.0`)
1. **Clean fit for `std::thread::scope`:** Because `CompiledProgram` and `Effects` are both read-only during execution, workers can share `Arc<Compiler>` + `Arc<Effects>` with zero mutex contention on instructions or capability checks.
2. **Isolation by construction:** Each worker runs with its own operand stack, frame list, globals snapshot, and `AtomicBool` cancel flag — no data races possible.
3. **Identified Windows gap in `effects.rs`:** On `exec` timeout, `child.kill()` terminates only the parent process on Windows. Fixing with `taskkill /T /F /PID <pid>` prevents orphaned child trees.
4. **No external crates needed:** `std::thread`, `std::sync::Arc`, `std::sync::atomic::AtomicBool`, and `std::sync::Mutex` (only for the work queue index / first-error slot) give bounded, deterministic, race-free parallelism with zero dependency bloat.
