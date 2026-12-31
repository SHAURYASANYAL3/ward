# Ward

Fast, capability-locked, dry-run-first automation scripting language built in pure Rust `std` (zero external crates).

## Core Guarantees
1. **Deny-by-default capabilities** declared at the top of every file (`allow fs.read(...)`, `fs.write(...)`, `env.read(...)`, `env.pass(...)`, `net.get(...)`, `exec(...)`).
2. **Built-in `--dry-run` & `ward caps`** — audit every capability and preview every side effect before executing.
3. **Zero shell-string injection** — commands execute directly via OS APIs with typed argument lists, never `sh -c` or `cmd /c`.
4. **Uncatchable security** — `try / catch` cannot swallow `cap` denials, `limit` errors, or `exit(code)`.
5. **Bounded native concurrency (`0.5.0`)** — `par.map`, `par.map_limit`, `par.map_timeout`, `par.filter`, and `par.exec`.

## CLI Usage
```bash
ward                          # interactive REPL (pwd, cd, help, exit)
ward version                  # print version
ward caps script.ward         # audit declared capabilities
ward check script.ward        # static check with line:col errors
ward eval "print(1 + 2)"      # inline one-liner
ward run --dry-run script.ward
ward run --allow-fs-read ./src --allow-exec git script.ward -- arg1 arg2
```

## Build & Test
```bash
cargo test
cargo build --release
```

See [CONCURRENCY.md](CONCURRENCY.md), [CHANGELOG.md](CHANGELOG.md), and [uslbs/README.md](uslbs/README.md) for details.
