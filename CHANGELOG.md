# Changelog

## 0.7.0 — 2027-01-01
- Adopted `MIT` license (`LICENSE`, `Cargo.toml`).
- Added floating-point literals and exact int/float comparisons (`src/json.rs`, RFC 8259 leading-zero rejection).
- Added native zero-dependency regex builtins: `regex.match`, `regex.find`, `regex.find_all`, `regex.replace` (with `MAX_STRING_BYTES` replace limit).
- Added opt-in Windows AppContainer isolation (`--appcontainer`) with per-invocation profiles, cross-process ACL mutex, self-read ACL, Job Objects, and crash cleanup (Linux Landlock not yet implemented).
- Upgraded interactive REPL to raw-mode with streaming pipes, wide-char / ZWJ / skin-tone cursor width, ANSI color gating (`NO_COLOR`/`FORCE_COLOR`), alias expansion, quoted exe paths, Ctrl+C handling, and UTF-8 BOM stripping.
- Added `.github/workflows/release.yml` (prebuilt binaries + `SHA256SUMS.txt` on `v*` tags), `.github/workflows/benchmark.yml` (manual 30-rep USLBS runs on Linux/macOS/Windows), `docs/CHEAT_SHEET.md`, and CI `ward check` across all `examples/**/*.ward`.

## 0.6.0 — 2026-12-31
- Security hardening: `fs.glob` skips symlinks (`symlink_metadata`), `normalize_for_policy` resolves dangling symlinks (16-hop cap), `http.get` validates resolved IPs against SSRF (incl. IPv4-mapped IPv6, NAT64, CGNAT, TEST-NET-1/2/3), rejects CRLF/userinfo, handles `[::1]` and `?query` without `/`, enforces 4 MB response cap, `exec` kills immediately on 4 MB stdout/stderr overflow with `child.kill()` fallback on Windows.
- Added `fs.read` 16 MB cap, `MAX_STRING_BYTES` 16 MB concat cap, `MAX_TIMEOUT_MS` (600 s) fail-closed bound, `i128` `range()` overflow guard, `try/catch` unwind on `break`/`continue`/`return`, per-task `par.*` globals isolation, immutable global & `args` redeclaration guards, `par.*` 1-arg arity check, and `ward check` full compile-time scope verification.
- Added `"""..."""` triple-quoted multi-line raw strings, `ward eval -` stdin mode, loopback-only `http.serve(dir, port)` (`allow net.serve`), capability-gated `proc.list()` / `proc.kill(pid)` (`allow proc.read("*")` / `allow proc.kill("*")`), and interactive ANSI REPL shell commands.
- Added `rust-version = "1.88"` to `Cargo.toml` and `WARD_SECURITY_MODEL.md`.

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
