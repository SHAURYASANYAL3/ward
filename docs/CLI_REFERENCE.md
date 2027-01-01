# Ward 0.6.0 CLI Reference

```text
ward                                  Start interactive REPL
ward repl                             Start interactive REPL
ward version | --version | -V         Print version
ward help | --help | -h               Print usage
ward caps <script.ward>               List declared capabilities
ward check <script.ward>              Parse, static-check, and verify compilation
ward fmt [--check] <script.ward>      Format source (or verify formatting)
ward lint [--deny-warnings] <file>    Run static lint checks (W001-W006)
ward sandbox                          Show active language guards & OS isolation status
ward eval [flags] <code|-> [-- args]  Evaluate inline code or stdin ('-')
ward run [flags] <script> [-- args]   Run a Ward script file
```

## Run / Eval Flags

| Flag | Purpose |
| --- | --- |
| `--dry-run` | Print side effects without performing them |
| `--allow-all` | Grant all capabilities declared in the script header |
| `--time` | Print elapsed execution time to stderr |
| `--exec-timeout-ms <ms>` | Override default 30,000 ms subprocess timeout |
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
