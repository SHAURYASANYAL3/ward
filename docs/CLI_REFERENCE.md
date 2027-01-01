# Ward 0.7.0 CLI Reference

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
ward lint [--deny-warnings] <file>    Run static lint checks (W001-W006)
ward lsp                              Run JSON-RPC LSP server over stdio
ward build [-o <out>] <script.ward>   AOT compile to a native binary (C backend)
ward pkg init [<name>]                Create ward.toml + src/lib.ward
ward pkg add <name>[@<req>]           Add dependency and install lockfile
ward pkg install [dir]                Resolve, vendor, and write ward.lock
ward pkg verify [dir]                 Verify vendored packages against ward.lock SHA-256
ward pkg list [dir]                   Show manifest and locked dependency versions
ward sandbox                          Show active language guards & OS isolation status
ward eval [flags] <code|-> [-- args]  Evaluate inline code or stdin ('-')
ward run [flags] <script> [-- args]   Run a Ward script file
```

## `ward test` Flags

| Flag | Purpose |
| --- | --- |
| `--filter <substr>` | Run only tests whose name contains `<substr>` |
| `--jobs <n>` | Run tests in parallel with up to `<n>` worker threads |
| `--prop-cases <n>` | Generated cases per `prop_*` property test (default 24) |
| `--max-steps <n>` | Per-test VM step budget (default 5,000,000) |
| `--seed <n>` | Deterministic seed for property generation |

Tests run with all capabilities open and effects mocked (dry-run, no-op, silent), so `fn test_*` bodies can call `fs.read(...)` without `allow` declarations or real disk access. `fn prop_*` functions receive generated small integers; returning `false` or raising a runtime error fails the case.

## `ward pkg` Flags

| Flag | Purpose |
| --- | --- |
| `--dir <dir>` | Project directory for `init` / `add` |
| `--registry <dir>` | Local versioned registry directory (default `$WARD_REGISTRY` or `~/.ward/registry`) |
| `--no-install` | `pkg add`: only edit `ward.toml` |

Registry layout: `<registry>/<name>/<semver>/ward.toml` + `src/lib.ward`. Supported requirement forms: exact (`1.2.3`), caret (`^1.2.0`), tilde (`~1.2.0`), and `*`. Vendored packages live in `.ward/packages/<name>-<version>/`; `import "<name>"` resolves through the nearest ancestor `ward.lock`.

## Run / Eval Flags

| Flag | Purpose |
| --- | --- |
| `--dry-run` | Print side effects without performing them |
| `--allow-all` | Grant all capabilities declared in the script header |
| `--time` | Print elapsed execution time to stderr |
| `--exec-timeout-ms <ms>` | Override default 30,000 ms subprocess timeout |
| `--max-steps <n>` | VM step budget (default 5,000,000; hard cap 5,000,000,000) |
| `--appcontainer` | Run `exec` children in a Windows AppContainer (opt-in) |
| `--unix-sandbox` | Wrap `exec` children with macOS Seatbelt / Linux bubblewrap when present |
| `--allow-fs-read <path>` | Grant `fs.read` under `<path>` |
| `--allow-fs-write <path>` | Grant `fs.write` under `<path>` |
| `--allow-env <key>` | Grant `env.read("<key>")` |
| `--allow-env-pass <key>` | Grant `env.pass("<key>")` to child processes |
| `--allow-net <host>` | Grant `net.get("<host>")` |
| `--allow-net-serve <port>` | Grant `net.serve("<port>")` (loopback-only) |
| `--allow-proc-read` | Grant `proc.read("*")` |
| `--allow-proc-kill` | Grant `proc.kill("*")` |
| `--allow-exec <bin>` | Grant `exec("<bin>")` |

## Interactive REPL Commands

`ls`/`dir`, `cd`, `pwd`, `mkdir`, `cat`/`type`, `touch`, `rm [-r|-rf]`, `cp`, `mv`, `echo`, `clear`/`cls`, `version`, `help`, `exit`/`quit`.
Note: bare REPL shell commands invoke host `std::fs` directly; Ward expressions entered in the REPL run with zero grants (deny-by-default).
