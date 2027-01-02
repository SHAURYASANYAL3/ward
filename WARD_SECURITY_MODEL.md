# Ward Security Model (`0.7.2`)

## Scope
Ward provides **deny-by-default capability enforcement** inside its bytecode runtime. It is **not** yet an OS-level sandbox for hostile native code or arbitrary child executables, has not undergone an independent external security audit, and has no production-user validation yet.

## Assets Protected
- Host filesystem outside explicitly declared `allow fs.read(...)` / `allow fs.write(...)` prefixes.
- Host environment variables outside `allow env.read(...)` / `allow env.pass(...)`.
- Network destinations outside `allow net.get(...)` and restricted SSRF IP ranges.
- Host memory/CPU against runaway scripts and unbounded child-process output.
- Bytecode cache integrity and package/import integrity.

## Trust Boundaries
```text
Ward Script -> Runtime API -> Effects Gate (caps + path + SSRF + limits) -> OS
```
No builtin bypasses `src/effects.rs`. Capability denials (`cap`), resource limits (`limit`), `assert*` failures (`assert`), and `exit(code)` are **uncatchable** by `try / catch` and propagate out of `par.*` worker threads.

## Hardening Added in `0.7.2`
- **Crash/DoS resistance:** parser nesting depth limit (128) returns clean `[limit]` errors instead of stack-overflow aborts; value nesting depth (128), callback re-entry (16), recursive `par.*`, JSON nesting, and `MAX_STRING_BYTES` (16 MB) bound recursion/allocation. `unique()`, `sort()`, `replace()`, and `join()` are bounded and no longer pathological.
- **Shared absolute budgets:** one atomic step counter plus a wall-clock deadline (`--max-steps`, `--max-wall-ms`) are shared across top-level eval, `.map`/`.filter` callbacks, and `par.*` workers; nested `par.*` is rejected; active `par.*` workers are globally capped; `time.sleep` is the only non-interruptible wait (capped at 60 s per call) and wall budget is checked around it.
- **Fail-closed isolation flags:** `--unix-sandbox` and `--appcontainer` fail with `[limit]` when the requested backend is unavailable instead of silently running children unwrapped. Unix children run in their own process group; timeout/cancel kills the whole group and pipe readers are bounded.
- **Cache authentication:** `.wardc` bytecode entries carry an HMAC-SHA256 trailer keyed by a per-user key (`.cache-key`, mode 0600 on Unix, 0700 dir); decoding re-checks the format version, embedded source digest, and bytecode jump/function/global indices; the runtime parses source first and re-derives capabilities, rejecting any cached capability list that differs. Any mismatch falls back to recompilation.
- **Package/import integrity:** lockfile package paths must be relative/normal and resolve inside the project root; vendored directories are canonicalized and SHA-256 verified before import; symlinks are rejected when collecting/copying package files; imported modules may not declare `allow` capabilities (only the entry file may).
- **REPL hardening:** startup profile is opt-in via `WARD_PROFILE` (default skips `~/.ward_profile`); history file is mode 0600 on Unix; `export` validates keys/values and rejects NUL; backslash escaping is honored in shell operator detection/tokenization; bare expressions like `1 > 0` are not misrouted to shell redirection; `.ps1` execution no longer passes `-ExecutionPolicy Bypass`; REPL evaluation catches panics and continues.
- **Language semantics:** assert failures are uncatchable; `.filter` requires strict bool; `exit()` is limited to `0..=255`; duplicate struct definitions/fields are rejected; closure free-variable capture no longer leaks sibling-branch bindings.

## Security Audit Findings & Remediation Status
| # | Finding | Status in `0.7.2` |
|---|---|---|
| 1 | Symlink traversal in `fs.glob` (`is_dir()` followed symlinks) | **FIXED** - uses `fs::symlink_metadata` and skips symlinks |
| 2 | Filesystem TOCTOU race between check and open | **PARTIAL / OPEN** - canonicalized component-wise prefix check is enforced; kernel-level handle-relative `openat2` / equivalent is planned for future OS isolation layer |
| 3 | HTTP SSRF via hostname resolving to private/loopback/link-local IP | **FIXED** - every resolved IP is validated against `is_disallowed_ssrf_ip` before connecting, unless that exact literal IP was explicitly allowed |
| 4 | Unbounded stdout/stderr capture in `exec` | **FIXED** - capped independently at `4 MB` each (`MAX_EXEC_OUTPUT_BYTES`); returns `[limit]` error if exceeded |
| 5 | Child process escapes Ward capabilities (e.g., `exec("python")`) | **OPEN (architectural)** - requires OS-level sandbox (Landlock/seccomp, AppContainer/Job Objects, macOS Sandbox); `--unix-sandbox`/`--appcontainer` now fail closed when unavailable |
| 6 | Plain HTTP only (no TLS) | **FIXED (0.7.4)** - native HTTPS via `rustls` + `webpki-roots` with cert/hostname verification; `https->http` downgrades refused |
| 7 | Stack-overflow / panic aborts on deeply nested scripts, callbacks, or `par.*` | **FIXED** - parser/value/callback/nesting limits, recursive `par.*` rejection, shared step/wall budgets |
| 8 | Cache poisoning / stale capability trust | **FIXED** - HMAC-SHA256 authenticated entries with per-user key, runtime source-derived capability comparison, parse-before-cache |
| 9 | Lockfile path traversal, symlink import, checksum bypass, imported `allow` escalation | **FIXED** - containment, canonicalization, symlink rejection, SHA-256 check before import, imported-module capability ban |
| 10 | REPL profile auto-execution / shell misrouting / `export` injection | **MITIGATED** - opt-in `WARD_PROFILE`, validated `export`, backslash-aware routing, grammar-first Ward parse before shell fallback, execution-time `$(...)` expansion, panic recovery (simple `<builtin> > target` forms still route to shell) |

## Remaining Gaps (Honest)
- No external third-party penetration test, formal verification, or production deployment validation.
- Filesystem TOCTOU against concurrent mutation remains open (no `openat2`-equivalent backend).
- Direct Linux Landlock/seccomp syscall backend is not implemented; Linux relies on optional `bwrap`.
- No TLS/HTTPS, no SQL/SQLite integration, partial AOT C backend, no Wasm target.
- Shell commands typed into the interactive REPL/lib run with the user's ambient OS privileges; Ward capability headers apply only to Ward scripts (`ward run`, `ward eval`, `ward test`).
- Dry-run (`--dry-run`) is an execution preview tool, **not** a security sandbox.

## Non-Claims
- Language-level guards are not a substitute for OS-level isolation against native child processes.
- SHA-256 script verification (`ward verify` / `--verify-sha256`) checks integrity, not authorship (no asymmetric PKI code signing).
