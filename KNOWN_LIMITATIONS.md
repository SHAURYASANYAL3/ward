# Ward `0.7.0` Known Limitations

Every item below is backed by direct inspection of `src/` or live test execution.

## Language & Data Types
- **Floating-point literals & JSON numbers** (*Supported*): Ward syntax supports decimal and scientific-notation float literals (e.g. `3.14`, `1e5`, `2.5e-3`) and `json.parse`/`json.stringify` support finite IEEE 754 `f64` floats via `Value::Float(f64)` (`src/lexer.rs`, `src/json.rs`, `src/vm.rs`).
- **No shell-string execution or raw command piping syntax** (*Known limitation*): Ward intentionally rejects raw `sh -c`/`cmd /c` strings to prevent command injection; commands take typed arg arrays via `exec(bin, [args...])`.
- **Native regex engine** (*Supported, bounded subset*): `src/regex.rs` implements a linear-time Thompson NFA (zero ReDoS risk) exposed as `regex.match`, `regex.find`, `regex.find_all`, and `regex.replace`. Supports literals, `.`, character classes, `\d`/`\w`/`\s` escapes, `*`/`+`/`?`, `|`, `(...)`, and `^`/`$`. Backreferences, lookarounds, and `{m,n}` repetition are not implemented.
- **Local modules vs. package registry** (*Partially implemented*): local `import "path.ward"` works (`src/modules.rs`) with cycle detection and `allow` hoisting. There is no package manager or hosted registry.
- **Immutability semantics on `.push`** (*Known limitation*): `list.push(x)` returns a new list rather than mutating in place (`src/vm.rs`).

## Networking & Standard Library
- **No HTTPS / TLS in `http.get`** (*Not implemented*): `http.get` uses plain `http://` over `std::net::TcpStream` with a 15 s timeout and 4 MB response cap (`src/effects.rs`). `https://` returns an explicit error to keep zero external crates.
- **No PowerShell WMI / EventLog / ActiveDirectory cmdlets or `.NET`/COM interop** (*Not implemented*).

## Concurrency & Resource Management
- **Isolated worker globals** (*Known limitation*): `par.map` / `par.filter` workers run against a snapshot of top-level globals; mutations inside workers do not write back to the parent (`src/vm.rs`).
- **Hard limits** (*Known limitation*): `MAX_STEPS = 5_000_000`, `MAX_CALL_DEPTH = 64`, `MAX_WORKERS_CAP = 64`, `MAX_RANGE_LEN = 1_000_000`, `MAX_SLEEP_MS = 60_000` (`src/vm.rs`).
- **Child-process capability boundary** (*Known limitation*): once `allow exec("python")` is granted, the child binary runs with the OS user's permissions by default; on Windows, Job Objects (`KILL_ON_JOB_CLOSE`) are always active and AppContainer isolation is opt-in via `--appcontainer` (with crash-recovery journals in `%TEMP%\ward-appcontainer-journals` that revoke orphaned ACEs and profiles on the next AppContainer spawn). Linux Landlock/seccomp and macOS Seatbelt are not implemented yet. No external security audit has been performed.

## Interactive Shell / REPL
- **Raw-mode line editing & streaming pipes** (*Supported on Windows*): `ward` / `ward repl` enables Windows raw console input (`ReadConsoleInputW`) when stdin/stdout are TTYs, supporting `Tab` live completion, `Ctrl+R` reverse incremental history search, `Up`/`Down` history navigation, `Left`/`Right`/`Home`/`End`, `Backspace`/`Delete`, `Ctrl+C`, `Ctrl+D`, and `Ctrl+L` (`src/win_sandbox.rs`, `src/main.rs`). Cursor repositioning uses approximate terminal display width (`char_display_width` / `slice_display_width`) for CJK, fullwidth, emoji, combining marks, skin-tone modifiers, and ZWJ sequences. Console mode is restored via RAII before running child commands. External-only multi-stage pipelines stream through kernel OS pipes (`src/shell.rs`); pipelines containing in-process builtins still buffer between stages. Persistent history (`~/.ward_history`), background jobs (`&`, `jobs`, `fg`, `kill`, `wait`), and Windows `SetConsoleCtrlHandler` Ctrl+C forwarding are implemented. Non-Windows raw-mode line editing is not implemented yet (falls back to `read_line()`).

## Platform Coverage & Testing
- **Linux and macOS runtime validation** (*Not tested*): all live tests and USLBS runs so far executed on Windows 11 Pro 10.0.26300 only. `.github/workflows/ci.yml` covers `ubuntu-latest` and `macos-latest` once pushed to GitHub.
- **`cargo fmt` / `cargo clippy` locally** (*Verified on Windows*): both pass locally (`cargo fmt --all -- --check` and `cargo clippy --all-targets -- -D warnings`).
- **Process-tree timeout kill** (*Platform-dependent*): Windows uses `taskkill /T /F /PID <pid>`; non-Windows calls `child.kill()` (`src/effects.rs`).
- **Windows extended-path prefix** (*Platform-dependent*): `fs.list`/`fs.glob`/`which` strip `\\?\` on Windows for readability while preserving canonicalized checks inside `effects.rs`.
- **Memory RSS in USLBS** (*Platform-dependent*): reported as `N/A` on Windows via Python stdlib.
