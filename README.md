# Ward

> **Write. Automate. Restrict. Deploy.**  
> A fast, capability-locked automation scripting language built in pure Rust `std` (zero external crates).

[![CI](https://github.com/SHAURYASANYAL3/ward/actions/workflows/ci.yml/badge.svg)](https://github.com/SHAURYASANYAL3/ward/actions/workflows/ci.yml)

---

## Part 1 — For Humans

### What is Ward?
Ward lets you write small automation scripts (backups, log scans, file organization, JSON transforms, local HTTP checks, parallel commands) that **cannot secretly read your files, leak your environment variables, hit private IPs, or run random commands** unless you explicitly allow it.

- **Safe by default:** Scripts declare what they need at the top of the file (`allow fs.read("./src")`). Nothing runs without your grant.
- **Preview before running:** `--dry-run` prints every file write, command, and request without actually doing it.
- **No Bash quoting nightmares:** External commands take argument lists (`exec("git", ["status"])`), never raw shell strings (`sh -c` / `cmd /c`).
- **Fast:** Single **~670 KB** native binary with a stack-based bytecode VM and bounded multi-threaded concurrency (`par.*`).

### Quick Start
```bash
# Build & install from source
cargo install --path . --force

# Run a one-liner
ward eval "print(1 + 2)"

# Audit a script's requested permissions before running it
ward caps examples/status.ward

# Static check (catches syntax, arity, and missing allow headers)
ward check examples/status.ward

# Preview side effects without touching disk
ward run --dry-run examples/status.ward

# Run with least-privilege grants
ward run --allow-fs-read ./src --allow-env WARD_MODE examples/status.ward
```

### Example Script
```ward
allow fs.read("./src")
allow fs.write("./backup")

fs.mkdir("./backup")
for f in fs.glob("./src", "*.rs") {
  let name = path.basename(f)
  let dst = path.join("./backup", name)
  fs.copy(f, dst)
  fs.append("./backup/manifest.txt", name + " " + crypto.sha256(fs.read(f)) + "\n")
}
print("done")
```

### What Ward Does NOT Do Yet (Honest Limits)
- No `https://` TLS yet (plain `http://` only to keep zero external crates).
- No floating-point numbers (`int` only).
- No OS-level container sandbox for allowed child binaries like `exec("python")`.
- REPL is line-based (no tab-completion or POSIX `fg`/`bg` job control).

See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) and [WARD_SECURITY_MODEL.md](WARD_SECURITY_MODEL.md) for full details.

---

## Part 2 — For AI Agents (Compact Spec)

> Use this section to emit valid, first-try Ward `0.6.0` scripts with zero syntax or capability errors.

### Hard Syntax Rules
- **No semicolons.** Statements are newline-delimited.
- **No floats.** Integers are `i64` (`int`).
- **No implicit coercion.** `+` accepts `(int, int)` or `(string, string)` only.
- **No string interpolation.** Use `+` concatenation.
- **Top-only capability headers.** Every `allow ...` declaration must precede all statements.
- **Immutability by default.** `let x = 1` is immutable; reassignment (`x = 2`) requires `let mut x = 1`.
- **No lambdas/closures.** `par.map`, `par.map_limit`, `par.map_timeout`, and `par.filter` take a **string function name** (`"fn_name"`).
- **Comments:** `//` line comments only.

### Capability Headers
| Declaration | Authorizes |
|---|---|
| `allow fs.read("<path>")` | `fs.read`, `fs.list`, `fs.exists`, `fs.stat`, `fs.glob`, source of `fs.copy` |
| `allow fs.write("<path>")` | `fs.write`, `fs.append`, `fs.mkdir`, `fs.move`, `fs.delete`, dest of `fs.copy` |
| `allow env.read("<KEY>")` | `env.get("<KEY>")` |
| `allow env.pass("<KEY>")` | forwards host env `<KEY>` into `exec`/`exec_timeout`/`par.exec` children |
| `allow net.get("<host>")` | `http.get("http://<host>[:port]/...")` (blocks private/loopback/link-local IPs unless exact literal IP) |
| `allow exec("<bin>")` | `exec("<bin>", [...])`, `exec_timeout("<bin>", [...], ms)`, `par.exec(...)` |

### Language Grammar (Surface)
- **Types:** `int`, `bool`, `string`, `list`, `map`, `result` (`{ ok, code, stdout, stderr }`), `null`.
- **Prebound global:** `args` (immutable `list<string>` of CLI args after `--`).
- **Statements:** `let [mut] ident = expr`, `ident = expr`, `if cond { ... } [else { ... }]`, `for x in list { ... }`, `while cond { ... }`, `break`, `continue`, `fn name(p1, p2) { ... }`, `return [expr]`, `try { ... } catch err { ... }`, `expr`.
- **Operators (low -> high):** `??`, `||`, `&&`, `== !=`, `< <= > >=`, `+ -`, `* /`, unary `! -`, postfix `.field` / `.method(...)` / `[index]` / `(args)`.

### Builtin Signatures
- **Pure:** `print(...)`, `len(x)`, `exit(code:int)`, `range(n)` / `range(a, b)`, `cwd()`, `which(bin)`, `json.parse(s)`, `json.stringify(v)`, `crypto.sha256(s)`, `time.now()`, `time.sleep(ms)`, `path.join(a, b)`, `path.dirname(p)`, `path.basename(p)`, `path.ext(p)`, `path.abs(p)`.
- **Gated FS:** `fs.read(p)`, `fs.write(p, s)`, `fs.append(p, s)`, `fs.list(dir)`, `fs.exists(p)`, `fs.stat(p)` -> `{is_file, is_dir, size}`, `fs.glob(dir, pat)`, `fs.mkdir(dir)`, `fs.copy(src, dst)`, `fs.move(src, dst)`, `fs.delete(p)`.
- **Gated Env/Net/Proc:** `env.get(k)`, `http.get(url)` -> `result`, `exec(bin, args_list)` -> `result`, `exec_timeout(bin, args_list, ms)` -> `result`.
- **Concurrency (`par`):** `par.map(list, fn_name)`, `par.map_limit(list, fn_name, max_workers)`, `par.map_timeout(list, fn_name, ms)`, `par.filter(list, fn_name)`, `par.exec([[bin, arg...], ...])`.
- **Methods:**
  - `string`: `.len()`, `.trim()`, `.lower()`, `.upper()`, `.lines()`, `.split(sep)`, `.replace(from, to)`, `.starts_with(p)`, `.ends_with(s)`, `.contains(sub)`, `.reverse()`, `.slice(a, b)`.
  - `list`: `.len()`, `.join(sep)`, `.sort()`, `.reverse()`, `.unique()`, `.push(x)` *(returns new list)*, `.slice(a, b)`.
  - `map`: `.len()`, `.keys()`, `.values()`, `.has(k)`.

### Error Kinds & Runtime Invariants
- **Error format:** `[kind] [line:col:] message`.
- **Catchable by `try/catch`:** `io`, `json`, `math`, `net`, `exec`, `par`, `type`, `bounds`, `runtime`.
- **UNCATCHABLE (always abort/propagate):** `cap`, `limit`, `exit(code)`.
- **Hard limits (`src/vm.rs`, `src/effects.rs`):** `MAX_STEPS = 5_000_000`, `MAX_CALL_DEPTH = 64`, `MAX_WORKERS_CAP = 64`, `MAX_RANGE_LEN = 1_000_000`, `MAX_SLEEP_MS = 60_000`, `MAX_EXEC_OUTPUT_BYTES = 4 MB` (stdout & stderr each), `MAX_HTTP_BYTES = 4 MB`, `HTTP_TIMEOUT_SECS = 15`.
- **Concurrency isolation:** `par.*` workers run via `std::thread::scope` with isolated stacks, frames, and cloned globals snapshot; shared read-only `Effects` gate; cooperative `AtomicBool` cancel; deterministic result ordering.
- **Process safety:** no `sh -c`/`cmd /c`; minimal OS env forwarding (`env_clear()`); Windows timeout kills process tree via `taskkill /T /F /PID`; `fs.glob` uses `symlink_metadata()` and skips symlinks.

### CLI & Repo Map
- **CLI:** `ward [repl]`, `ward version`, `ward help`, `ward caps <file>`, `ward check <file>`, `ward eval [flags] <code> [-- args...]`, `ward run [flags] <file> [-- args...]`.
- **Grant/Control flags:** `--dry-run`, `--allow-all`, `--time`, `--exec-timeout-ms <ms>`, `--allow-fs-read <p>`, `--allow-fs-write <p>`, `--allow-env <k>`, `--allow-env-pass <k>`, `--allow-net <host>`, `--allow-exec <bin>`.
- **Source map:** `src/ast.rs` | `src/lexer.rs` | `src/parser.rs` | `src/checker.rs` | `src/effects.rs` | `src/json.rs` | `src/crypto.rs` | `src/vm.rs` | `src/main.rs` | `tests/cli.rs` | `tests/real_world.rs` | `uslbs/`.
