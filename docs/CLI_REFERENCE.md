# Ward 0.7.2 CLI Reference

```text
ward                                  Start interactive REPL
ward repl                             Start interactive REPL
ward version | --version | -V         Print version
ward help | --help | -h               Print usage
ward caps <script.ward>               List declared capabilities
ward check <script.ward>              Parse, static-check, and verify compilation
ward typecheck <script.ward>          Gradual type check + constant bounds/div-by-zero checks
ward test [flags] [paths...]          Run fn test_* unit tests and fn prop_* property tests
ward fmt [--check] <script.ward>      Format source (or verify formatting)
ward lint [--deny-warnings] <file>    Run static lint checks
ward verify <script.ward> <sha256>    Verify a script's SHA-256 digest
ward lsp                              Run JSON-RPC LSP server over stdio
ward build [--emit-c] [-o <out>] <script.ward>   AOT compile to a native binary (C backend)
ward pkg init [<name>]                Create ward.toml + src/lib.ward
ward pkg add <name>[@<req>]           Add dependency and install lockfile
ward pkg install [dir]                Resolve, vendor, and write ward.lock
ward pkg verify [dir]                 Verify vendored packages against ward.lock SHA-256
ward pkg list [dir]                   Show manifest and locked dependency versions
ward sandbox                          Show active language guards & OS isolation status
ward shell-profile                    Print Windows Terminal / VS Code profile snippets
ward eval [flags] <code|-> [-- args]  Evaluate inline code or stdin ('-')
ward run [flags] <script> [-- args]   Run a Ward script file
```

`ward typecheck` is a conservative gradual checker: when it finds no provable type error it prints
`ok (gradual typecheck: no provable type errors; dynamic values remain unchecked at runtime)`.
It is not wired into `ward check` or `ward run`.

## `ward test` Flags

| Flag | Purpose |
| --- | --- |
| `--filter <substr>` | Run only tests whose name contains `<substr>` |
| `--jobs <n>` | Run tests in parallel with up to `<n>` worker threads |
| `--prop-cases <n>` | Generated cases per `prop_*` property test (default 24) |
| `--max-steps <n>` | Per-test VM step budget (default 5,000,000) |
| `--seed <n>` | Deterministic seed for property generation |

Tests run with all capabilities open and effects mocked (dry-run, no-op, silent), so `fn test_*` bodies can call `fs.read(...)` without `allow` declarations or real disk access. `fn prop_*` functions receive generated small integers; returning `false` or raising a runtime error fails the case. `assert`/`assert_eq`/`assert_ne` failures cannot be caught by `try/catch`.

## `ward pkg` Flags

| Flag | Purpose |
| --- | --- |
| `--dir <dir>` | Project directory for `init` / `add` |
| `--registry <dir>` | Local versioned registry directory (default `$WARD_REGISTRY` or `~/.ward/registry`) |
| `--no-install` | `pkg add`: only edit `ward.toml` |

Registry layout: `<registry>/<name>/<semver>/ward.toml` + `src/lib.ward`. Supported requirement forms: exact (`1.2.3`), caret (`^1.2.0`), tilde (`~1.2.0`), and `*`. Vendored packages live in `.ward/packages/<name>-<version>/`; `import "<name>"` resolves through the nearest ancestor `ward.lock`. Lockfile package paths must be relative/normal and resolve inside the project root; vendored files are SHA-256 verified and symlinks are rejected before import. Only the entry script may declare `allow` capabilities - imported modules cannot.

## Run / Eval Flags

| Flag | Purpose |
| --- | --- |
| `--dry-run` | Print side effects without performing them |
| `--allow-all` | Grant all capabilities declared in the script header |
| `--time` | Print elapsed execution time to stderr |
| `--exec-timeout-ms <ms>` | Override default 30,000 ms per-subprocess timeout |
| `--max-steps <n>` | Shared VM step budget (default 5,000,000; valid range 1..=5,000,000,000) |
| `--max-wall-ms <ms>` | Shared wall-clock deadline for one evaluation (default 60,000; valid range 1..=86,400,000) |
| `--max-fs-read-mb <n>` | Override 16 MB `fs.read` cap (`>= 1`) |
| `--max-exec-output-mb <n>` | Override 4 MB per-stream `exec` stdout/stderr cap (`>= 1`) |
| `--appcontainer` | Run `exec` children in a Windows AppContainer (opt-in; fails closed if unavailable) |
| `--unix-sandbox` | Wrap `exec` children with macOS Seatbelt / Linux bubblewrap (opt-in; fails closed if unavailable) |
| `--verify-sha256 <hex>` | `run`: abort unless the script's SHA-256 matches `<hex>` |
| `--allow-fs-read <path>` | Grant `fs.read` under `<path>` |
| `--allow-fs-write <path>` | Grant `fs.write` under `<path>` |
| `--allow-env <key>` | Grant `env.read("<key>")` |
| `--allow-env-pass <key>` | Grant `env.pass("<key>")` to child processes |
| `--allow-net <host>` | Grant `net.get("<host>")` |
| `--allow-net-serve <port>` | Grant `net.serve("<port>")` (loopback-only) |
| `--allow-proc-read` | Grant `proc.read("*")` |
| `--allow-proc-kill` | Grant `proc.kill("*")` |
| `--allow-exec <bin>` | Grant `exec("<bin>")` |

Step and wall-clock budgets are shared across top-level evaluation, `.map`/`.filter` callbacks, and `par.*` workers. Nested `par.*` calls are rejected with `[limit]`, callback re-entry is capped (16), parser/value nesting is capped (128), and parsed JSON nesting is bounded.

`--unix-sandbox` and `--appcontainer` fail closed with a `[limit]` error when the requested backend is unavailable; they never silently run children unwrapped. On Unix, `exec` children run in their own process group so timeout/cancellation terminates the whole tree.

## Environment Variables

| Variable | Effect |
| --- | --- |
| `WARD_CACHE_DIR` | Directory for HMAC-authenticated `.wardc` bytecode cache entries and the per-user `.cache-key` (mode 0600 on Unix). Each entry is authenticated with HMAC-SHA256 and its capability list is re-checked against parsed source before use. |
| `WARD_PROFILE` | REPL startup profile opt-in. `1`/`true`/`yes`/`on` runs `~/.ward_profile`; any other non-empty value is treated as an explicit profile path. Unset means no profile is loaded. |
| `WARD_REGISTRY` | Local package registry directory for `ward pkg` (default `~/.ward/registry`). |
| `NO_COLOR` / `FORCE_COLOR` | Control ANSI color output in the REPL. |

## Interactive REPL

Shell commands: `ls`/`dir`, `cd`, `pwd`, `mkdir`, `cat`/`type`, `touch`, `rm [-r|-rf]`, `cp`, `mv`, `echo`, `export`, `alias`, `man`, `clear`/`cls`, `version`, `help`, `exit`/`quit`, plus pipelines (`|`), redirections (`>`, `>>`, `<`, `2>`, `2>>`, `2>&1`), chaining (`;`, `&&`, `||`), and background jobs (`&`, `jobs`, `fg`, `kill`, `wait`).

Notes:
- Bare shell commands invoke host `std::fs`/processes with the user's OS privileges; Ward expressions entered in the REPL run with zero grants (deny-by-default).
- Persistent history is stored in `~/.ward_history` (mode 0600 on Unix).
- `export` rejects NUL bytes in values and NUL/`=`/whitespace in keys.
- Backslash escapes shell operators (`echo a\>b` prints `a>b`); unquoted lines beginning with a digit/`[`/`{` route to Ward rather than shell redirection (so `1 > 0` is a Ward comparison).
- `.ps1` scripts are launched without overriding the system execution policy.
- A panic in one REPL evaluation is caught and the session continues.
