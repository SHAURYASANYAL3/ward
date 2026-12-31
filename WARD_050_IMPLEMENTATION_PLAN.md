# Ward 0.5.0 Implementation Plan (Project Hyperion)

## Design Decision
Use **bounded native OS threads** (`std::thread::scope`) sharing immutable `Arc<Compiler>` + `Arc<Effects>` — the smallest, safest, zero-dependency concurrency engine that fits Ward's existing bytecode VM.

- **Default max workers:** `min(available_parallelism, 8)`, hard-clamped to `[1, 64]`.
- **Deterministic order:** Results are written to pre-allocated index slots by task index.
- **Cooperative cancellation:** Shared `Arc<AtomicBool>` checked in the VM dispatch loop (zero locking overhead on hot ops) and before dequeuing each task.
- **Error propagation:** First failure records task index + error message and triggers cancel; `cap` and `limit` errors remain uncatchable and propagate immediately.
- **Zero orphaned workers/processes:** `std::thread::scope` guarantees all worker threads join before returning; `exec` timeout on Windows uses `taskkill /T /F /PID <pid>` to clean up process trees.

## New Ward 0.5.0 API (module `par` + `exec_timeout`)
| Call | Cap Needed | Behavior |
|---|---|---|
| `par.map(list, fn_name)` | Same as `fn_name` | Parallel map preserving order |
| `par.map_limit(list, fn_name, max_workers)` | Same as `fn_name` | Parallel map with explicit worker cap `[1, 64]` |
| `par.map_timeout(list, fn_name, timeout_ms)` | Same as `fn_name` | Parallel map with timeout + cooperative cancellation |
| `par.filter(list, fn_name)` | Same as `fn_name` | Parallel predicate filter preserving order |
| `par.exec(cmds_list)` | `allow exec(bin)` for each bin | Concurrent subprocess execution (`[[bin, arg1, ...], ...]`) |
| `exec_timeout(bin, args, timeout_ms)` | `allow exec(bin)` | Per-call timeout override for `exec` |

## Minimal File Changes
1. `Cargo.toml` — bump `0.4.0` -> `0.5.0`.
2. `src/parser.rs` & `src/checker.rs` — add `par` namespace & arity checks for `par.*` and `exec_timeout`.
3. `src/effects.rs` — add `exec_with_timeout(...)` + Windows `taskkill /T /F /PID` process-tree cleanup.
4. `src/vm.rs` — wrap `Compiler` in `Arc`, add `AtomicBool` cancel check, implement `par.map`, `par.map_limit`, `par.map_timeout`, `par.filter`, `par.exec`, `exec_timeout`.
5. `tests/cli.rs` — add concurrency, determinism, limit, timeout, cancellation, error propagation, cap-isolation, and backward-compatibility tests.
6. `uslbs/benchmarks.py` — enable Ward `CON-01` and run USLBS validation.
7. Docs — `README.md`, `CHANGELOG.md`, `CONCURRENCY.md`.
