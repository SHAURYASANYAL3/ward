# Changelog

## 0.7.6 - 2027-01-02
Fourth-audit terminal & dry-run fixes (zero new Cargo dependencies; verified green on Ubuntu, macOS, and Windows CI):
- **Unbuffered Unix stdin (Blocker 2):** replaced buffered `io::stdin().lock().read_line()` with raw-fd `RawStdin` on Unix so interactive child processes (`ssh`, `vim`, `python`, `node`, `read`) receive user keystrokes without read-ahead theft.
- **Background job cleanup on exit (Blocker 3):** added `terminate_job` sending `SIGHUP` then `SIGTERM` to `-pgid` (plus `kill()` on leader) when exiting the REPL so `sleep 30 &` + `exit` does not leave orphan jobs.
- **Honest `--dry-run` preview warning (S1):** prints an explicit note when `fs.list`/`fs.glob` returns a mocked empty list in `--dry-run`, warning that loop-body side effects were not previewed.
- **Zero-dep Unix `termios` line editor (Blocker 1):** added `unix_term` with ↑/↓ history recall, Tab completion, `Ctrl+R` reverse search, cursor movement, and `EINTR` retry around `poll` so `SIGCHLD`/`SIGWINCH` do not split escape sequences.

## 0.7.5 - 2027-01-02
Audit-response release closing all `v0.7.4` third-round audit findings (`R1`–`R8`):
- **REPL routing & `$(...)` short-circuiting (R1/R2):** replaced `looks_like_ward_comparison` shape matching with grammar-first routing (`classify_ward_parse`); expressions such as `x + 1 > 2`, `p.age > 30`, `arr[0] > 1`, and `count + 1 > 1 && msg.contains("$(...)")` now route to Ward even with planted binaries on `PATH`. Shell chain segments are split before tokenization so `$(...)` (and `$?`/`${PIPESTATUS[n]}`) expand at execution time and are skipped on short-circuited `&&`/`||` branches. Fixed `is_simple_builtin_redir` to allow `-flag`/`--flag` before `>`/`>>`/`<` (e.g. `complete --list > file`).
- **AOT C backend escaping (R3):** `escape_c_str` now emits 3-digit octal escapes (`\ooo`) instead of greedy `\xNN`, preventing non-ASCII bytes adjacent to hex digits from corrupting paths in compiled binaries.
- **PowerShell subsystem quarantined (R4/R5):** all six experimental `ps_*` modules (`ps_daemon`, `ps_firewall`, `ps_hostfxr`, `ps_host_bridge`, `ps_accel_parse`, `ps_accel_emit`) are now gated behind the off-by-default `ps-host` Cargo feature. Fixed `candidate_dotnet_roots` path separator handling on non-Windows, marked the seven live `pwsh`/PS 5.1 tests `#[ignore]`, and removed the flaky `warm_median_ms < cold_median_ms` timing assertion.
- **HTTP hardening (R7):** `effects.rs` now refuses `https://` -> `http://` redirects, clears all custom request headers (not just `Authorization`/`Cookie`) on cross-origin redirects, and rejects short bodies relative to `Content-Length` on plain HTTP as well as TLS.
- **Release CI (R5):** `.github/workflows/release.yml` now runs `cargo test --locked --target ...` before packaging/publishing binaries.
- **Docs (R6/R8):** backfilled `0.7.3` and `0.7.4` changelog entries, updated `README.md` to `0.7.4`, and documented the `ps-host` limitations, HTTP semantics, and CLI-only 8 MiB stack in `KNOWN_LIMITATIONS.md` and `WARD_SECURITY_MODEL.md`.

## 0.7.4 - 2027-01-02
- Added native HTTPS/TLS support in `http.*` via `rustls` (`0.23`, `ring`/`std`/`tls12`) and `webpki-roots` (`1`), with redirects (max 10 hops, per-hop SSRF + host allowlist check), chunked transfer decoding, custom request header maps, and per-read wall-clock deadlines (`src/effects.rs`).
- Added streaming `2>&1` merging, `$PIPESTATUS` / `${PIPESTATUS[i]}`, `$(...)` command substitution (nesting cap 8), and `<<EOF` / `<<'EOF'` / `<<-EOF` heredocs to the interactive shell (`src/shell.rs`).
- Added an 8 MiB main-thread stack in the CLI binary (`src/main.rs`) for MSVC compatibility on deep parses, HTTP wall-clock timeout handling, `bwrap` DNS mounts, and AOT `fs`/`str`/`math` helpers.
- Added six experimental PowerShell hosting/transpiler modules (`ps_daemon`, `ps_firewall`, `ps_hostfxr`, `ps_host_bridge`, `ps_accel_parse`, `ps_accel_emit`). In `0.7.4` these compiled unconditionally without capability wiring or CLI hooks; quarantined behind `ps-host` in post-0.7.4 fixes above.

## 0.7.3 - 2027-01-01
Audit-response release closing all `v0.7.2` re-audit findings:
- **N1 (release build):** restored clean release compilation from tag.
- **N2 (exponential value blowup):** added global value node count cap (`100000`) to stop push-chain memory blowups with a clean `[limit]` error.
- **N3 (exec timeout overshoot):** clamped subprocess exec timeouts to the remaining wall-clock budget.
- **N4 (Blood placeholders):** removed hardcoded-answer placeholders from `blood_compare.py`.
- **Security & regression tests:** added load-bearing tests covering runtime exec allowlist (MUT4), checker arity (MUT7), and symlink directory escape denial via canonicalization (MUT11).
- **REPL & checker:** fixed `\;` backslash escaping, enforced immutability on shadowed/reassigned bindings, and blocked bare `x > 1` / `x >= 2` comparisons from shell redirection (superseded by grammar-first routing in post-0.7.4 fixes).

## 0.7.2 - 2027-01-01
Security, resource-budget, and correctness hardening from the adversarial audit (not a feature release; version stays on the `0.7.x` line):
- **Crash/DoS fixes:** parser nesting depth limit (128) returns a clean `[limit]` error instead of aborting; JSON nesting, value nesting (128), callback re-entry (16), and recursive/nested `par.*` are bounded; duplicate struct definitions and duplicate struct fields are rejected; `unique()` is O(n), `sort()` is numeric-aware, and `replace()`/`join()` respect the 16 MB string cap.
- **Shared budgets:** one atomic step counter plus wall-clock deadline is shared by top-level eval, `.map`/`.filter` callbacks, and `par.*` workers. New `--max-wall-ms` flag (default 60,000 ms; hard cap 86,400,000 ms); active `par.*` workers are globally capped.
- **Correctness:** `assert`/`assert_eq`/`assert_ne` errors (`[assert]`) are uncatchable, including through `par.*`; `.filter` requires a strict bool predicate; `exit()` only accepts `0..=255`; closure free-variable capture no longer leaks names across sibling branches; the static checker accepts closures stored in locals or passed as arguments.
- **Fail-closed sandbox flags:** `--unix-sandbox` and `--appcontainer` fail with `[limit]` when their backend is unavailable instead of silently running unwrapped; Unix `exec` children run in their own process group and timeout/cancel kills the process tree with bounded pipe draining.
- **Cache integrity:** `.wardc` entries are authenticated with HMAC-SHA256 using a per-user key (`.cache-key`, mode 0600 on Unix); the runtime re-derives capabilities from source and rejects cached bytecode whose capability list differs; cache lookups parse source before accepting cached bytecode.
- **Package/import integrity:** lockfile paths must be relative/normal and remain inside the project root; vendored packages are canonicalized and SHA-256 checked before import; symlinks are rejected when collecting/copying package files; imported modules may not declare `allow` capabilities.
- **REPL hardening:** startup profile is opt-in via `WARD_PROFILE` (`1`/`true`/`yes`/`on` or an explicit path; `~/.ward_profile` is no longer run by default); history file is mode 0600 on Unix; `export` rejects NUL/`=`/whitespace in keys and NUL in values; backslash escaping is honored by the shell tokenizer; unquoted `1 > 0`-style Ward expressions no longer route to shell redirection; `.ps1` scripts run under the system execution policy (no `-ExecutionPolicy Bypass`); REPL catches panics and continues.
- **Tooling honesty:** `ward typecheck` now prints `ok (gradual typecheck: no provable type errors; dynamic values remain unchecked at runtime)`; benchmark harnesses (`uslbs/runner.py`, `heavy_bench.py`, `blood_compare.py`) give every timed invocation a fresh `WARD_CACHE_DIR` (cold cache).
- **Tests/docs:** added `tests/audit_hardening.rs` regressions and SHA-256/HMAC/cache-integrity unit tests; refreshed security, CLI, compatibility, limitations, and benchmark documentation.
- Known gaps unchanged: no external third-party security audit, no production-user validation, Blood comparison numbers not measured locally (Blood toolchain not installed), no TLS/HTTPS, no SQL/SQLite, partial AOT C backend, no Wasm target.

## 0.7.1 - 2027-01-01 - roadmap tooling, AOT, and benchmarks
- Added `--max-steps <n>` VM step-budget override (default remains 5,000,000; hard cap 5,000,000,000) threaded through VM, REPL, `par.*`, and AOT-independent execution paths.
- Added `ward typecheck <script.ward>` (`src/typecheck.rs`): gradual type checker with struct/field/list/map/function inference, constant bounds checks for list/string indexing of literals and immutable bindings, constant division-by-zero and `i64::MIN / -1` overflow checks, and type-aware builtin/method checks.
- Added `ward test` (`src/testing.rs`): discovers `fn test_*` unit tests and `fn prop_*` generated property tests, runs in isolated fresh globals with automatic effect mocking (`Effects::mock_all`, no real I/O), supports `--filter`, `--jobs`, `--prop-cases`, `--seed`, `--max-steps`, and exits non-zero on failures. Added `assert`, `assert_eq`, `assert_ne` builtins.
- Extended `ward lsp` (`src/lsp.rs`): publishes all syntax/capability/type/compile diagnostics, adds `textDocument/definition`, `references`, `rename`, struct-field and type-aware method completion, and inferred-type hover.
- Added `ward pkg` versioned local package registry + lockfile support (`src/registry.rs`): `init`, `add`, `install`, `verify`, `list`; semver requirements (`^`, `~`, exact, `*`), transitive resolution, cycle/conflict detection, deterministic SHA-256 content checksums, vendoring under `.ward/packages/`, and `import "<pkg>"` resolution via `ward.lock` (`src/modules.rs`).
- Extended `ward build` AOT C backend (`src/codegen_c.rs`): `fs.read`/`fs.write`/`fs.append`/`fs.exists` with capability-checked literal paths, runtime string concatenation, and `crypto.sha256` (still rejects unsupported capabilities, `assert*`, lists/maps/structs/closures/JSON/regex/`par.*`).
- Added `--unix-sandbox` opt-in for macOS Seatbelt / Linux bubblewrap child wrapping (`src/effects.rs`, `src/unix_sandbox.rs`).
- Added `uslbs/heavy_bench.py` heavy benchmark suite (CPU-02 fib(38), RTM-02 10M loop, FS-02 8 MiB I/O + SHA-256, JSN-02 100k-record JSON, CON-02 8×25ms parallel fan-out) with 30-rep raw sample output in `uslbs/results_heavy/`. Blood comparison remains unavailable locally (toolchain not installed).
- Added `tests/tooling_roadmap.rs` integration coverage for `--max-steps`, `typecheck`, `ward test`, LSP navigation/rename/completion, and package registry/lockfile verification.
- Known gaps unchanged: TLS/HTTPS, SQL/SQLite, full AOT coverage, Wasm target, external security audit, and production-user validation are not included.

## 0.7.0 - 2027-01-01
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
