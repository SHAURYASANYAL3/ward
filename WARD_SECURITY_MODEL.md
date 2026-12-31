# Ward Security Model (`0.6.0`)

## Scope
Ward provides **deny-by-default capability enforcement** inside its bytecode runtime. It is **not** yet an OS-level sandbox for hostile native code or arbitrary child executables.

## Assets Protected
- Host filesystem outside explicitly declared `allow fs.read(...)` / `allow fs.write(...)` prefixes.
- Host environment variables outside `allow env.read(...)` / `allow env.pass(...)`.
- Network destinations outside `allow net.get(...)` and restricted SSRF IP ranges.
- Host memory/CPU against runaway scripts and unbounded child-process output.

## Trust Boundaries
```text
Ward Script -> Runtime API -> Effects Gate (caps + path + SSRF + limits) -> OS
```
No builtin bypasses `src/effects.rs`. Capability denials (`cap`), resource limits (`limit`), and `exit(code)` are **uncatchable** by `try / catch` and propagate out of `par.*` worker threads.

## Security Audit Findings & Remediation Status
| # | Finding | Status in `0.6.0` |
|---|---|---|
| 1 | Symlink traversal in `fs.glob` (`is_dir()` followed symlinks) | **FIXED** — uses `fs::symlink_metadata` and skips symlinks |
| 2 | Filesystem TOCTOU race between check and open | **PARTIAL / OPEN** — canonicalized component-wise prefix check is enforced; kernel-level handle-relative `openat2` / equivalent is planned for future OS isolation layer |
| 3 | HTTP SSRF via hostname resolving to private/loopback/link-local IP | **FIXED** — every resolved IP is validated against `is_disallowed_ssrf_ip` before connecting, unless that exact literal IP was explicitly allowed |
| 4 | Unbounded stdout/stderr capture in `exec` | **FIXED** — capped independently at `4 MB` each (`MAX_EXEC_OUTPUT_BYTES`); returns `[limit]` error if exceeded |
| 5 | Child process escapes Ward capabilities (e.g., `exec("python")`) | **OPEN (architectural)** — requires OS-level sandbox (Landlock/seccomp, AppContainer/Job Objects, macOS Sandbox) |
| 6 | Plain HTTP only (no TLS) | **OPEN (intentional zero-dep limit)** — `https://` returns an explicit error until TLS dependency policy is approved |

## Non-Claims
- Dry-run (`--dry-run`) is an execution preview tool, **not** a security sandbox.
- Ward has not undergone an external third-party penetration test or formal verification.
