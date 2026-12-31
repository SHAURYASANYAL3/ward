# Changelog

## 0.5.0 (Project Hyperion) — 2026-12-31
- Added bounded native concurrency module `par` (pure Rust `std::thread::scope`, zero external crates):
  - `par.map(list, fn_name)` — deterministic parallel map.
  - `par.map_limit(list, fn_name, max_workers)` — explicit worker cap clamped to `[1, 64]`.
  - `par.map_timeout(list, fn_name, timeout_ms)` — cooperative cancellation via shared `AtomicBool` (including cancellable `time.sleep` slices).
  - `par.filter(list, fn_name)` — deterministic parallel predicate filter.
  - `par.exec(cmds_list)` — concurrent subprocess execution through the single `Effects` gate.
- Added `exec_timeout(bin, args, timeout_ms)` per-call timeout override.
- Improved Windows process cleanup: `exec` timeout now terminates the entire child process tree via `taskkill /T /F /PID`.
- Enabled Ward in USLBS `CON-01` parallel 4×50ms benchmark.
- Added 4 concurrency integration tests (`24/24` passing, `0` warnings).

## 0.4.0
- Added `break`/`continue`, `try`/`catch` (never catches `cap`/`limit`/`exit`), indexing `target[idx]`, `range`, rich string/list/map methods, `fs.append`/`stat`/`glob`, `path.*`, `cwd()`, `which()`, `time.*`, pure FIPS 180-4 `crypto.sha256`, `ward eval`, `ward repl`, `ward version`.

## 0.3.0
- Added `args`, `exit`, `fs.mkdir`/`copy`/`move`/`delete`, `let mut`/`=`/`while`, granular `--allow-*` grants, pure `json.parse`/`stringify`, plain-HTTP `http.get`, `allow env.pass`, `--exec-timeout-ms`.

## 0.2.0
- Replaced tree-walk evaluator with stack-based bytecode VM (`src/vm.rs`), beating Python 3.12 on all 8 initial benchmarks.
