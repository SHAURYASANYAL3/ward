# Ward `0.5.0-rc` Known Limitations

Every item below is backed by direct inspection of `src/` or live test execution.

## Language & Data Types
- **No floating-point numbers** (*Not implemented*): Ward supports `int` (`i64`) only; `json.parse` returns `[json]` error on floats/exponents (`src/json.rs`).
- **No shell-string execution or raw command piping syntax** (*Known limitation*): Ward intentionally rejects raw `sh -c`/`cmd /c` strings to prevent command injection; commands take typed arg arrays via `exec(bin, [args...])`.
- **No native regex engine** (*Not implemented*): text matching uses literal methods (`.contains`, `.starts_with`, `.ends_with`, `.replace`) and `*`/`?` globbing (`fs.glob`).
- **No module/import system** (*Not implemented*): scripts are single-file programs.
- **Immutability semantics on `.push`** (*Known limitation*): `list.push(x)` returns a new list rather than mutating in place (`src/vm.rs`).

## Networking & Standard Library
- **No HTTPS / TLS in `http.get`** (*Not implemented*): `http.get` uses plain `http://` over `std::net::TcpStream` with a 15 s timeout and 4 MB response cap (`src/effects.rs`). `https://` returns an explicit error to keep zero external crates.
- **No PowerShell WMI / EventLog / ActiveDirectory cmdlets** (*Not implemented*).

## Concurrency & Resource Management
- **Isolated worker globals** (*Known limitation*): `par.map` / `par.filter` workers run against a snapshot of top-level globals; mutations inside workers do not write back to the parent (`src/vm.rs`).
- **Hard limits** (*Known limitation*): `MAX_STEPS = 5_000_000`, `MAX_CALL_DEPTH = 64`, `MAX_WORKERS_CAP = 64`, `MAX_RANGE_LEN = 1_000_000`, `MAX_SLEEP_MS = 60_000` (`src/vm.rs`).
- **Child-process capability boundary** (*Known limitation*): once `allow exec("python")` is granted, the child binary runs with the OS user's permissions by default; on Windows, Job Objects (`KILL_ON_JOB_CLOSE`) are always active and AppContainer isolation is opt-in via `--appcontainer` (Linux Landlock/seccomp and macOS Seatbelt are not implemented yet).

## Interactive Shell / REPL
- **Line-based REPL** (*Known limitation*): `ward` / `ward repl` uses `std::io::stdin().read_line()`, so interactive Tab and `Ctrl+R` raw-mode keybindings are not wired up yet (`complete <prefix>` and `search <query>` are available as builtins instead). Persistent history (`~/.ward_history`), background jobs (`&`, `jobs`, `fg`, `kill`, `wait`), streaming redirection for single external commands, and Windows `SetConsoleCtrlHandler` Ctrl+C forwarding are implemented (`src/main.rs`, `src/shell.rs`, `src/win_sandbox.rs`).

## Platform Coverage & Testing
- **Linux and macOS runtime validation** (*Not tested*): all live tests and USLBS runs so far executed on Windows 11 Pro 10.0.26300 only. `.github/workflows/ci.yml` covers `ubuntu-latest` and `macos-latest` once pushed to GitHub.
- **`cargo fmt` / `cargo clippy` locally** (*Not tested*): those components are not installed on the local `stable-x86_64-pc-windows-gnu` toolchain.
- **Process-tree timeout kill** (*Platform-dependent*): Windows uses `taskkill /T /F /PID <pid>`; non-Windows calls `child.kill()` (`src/effects.rs`).
- **Windows extended-path prefix** (*Platform-dependent*): `fs.list`/`fs.glob`/`which` strip `\\?\` on Windows for readability while preserving canonicalized checks inside `effects.rs`.
- **Memory RSS in USLBS** (*Platform-dependent*): reported as `N/A` on Windows via Python stdlib.
