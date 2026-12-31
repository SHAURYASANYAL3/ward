<div align="center">

# WARD

**Write. Automate. Restrict. Deploy.**

A fast, capability-locked automation scripting language built in pure Rust `std` (zero external crates).

[![CI](https://github.com/SHAURYASANYAL3/ward/actions/workflows/ci.yml/badge.svg)](https://github.com/SHAURYASANYAL3/ward/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.6.0-2563eb)
![Dependencies](https://img.shields.io/badge/rust%20deps-0%20(std%20only)-16a34a)
![Platforms](https://img.shields.io/badge/CI-Windows%20%7C%20Linux%20%7C%20macOS-0f172a)
![Binary](https://img.shields.io/badge/release%20binary-~672%20KB-7c3aed)

[For Humans](#-part-1--for-humans) • [Architecture Flowcharts](#-how-ward-works-architecture) • [For AI Agents](#-part-2--for-ai-agents-compact-spec) • [Security Model](WARD_SECURITY_MODEL.md) • [Benchmarks](uslbs/results_050_full/report.md)

</div>

---

## 👤 Part 1 — For Humans

### Why Ward?
> [!NOTE]
> Traditional shell scripts (Bash / PowerShell) let any script silently read `~/.ssh`, exfiltrate env vars, or blow up via raw string injection (`sh -c` / `cmd /c`).  
> **Ward** makes permissions explicit, previews destructive actions before running, and compiles to a single tiny native binary with a stack-based bytecode VM.

| Feature | Benefit |
| :--- | :--- |
| **Deny-by-default capabilities** | Scripts declare `allow fs.read("./src")`, `allow exec("git")`, etc. at the top of the file. Nothing runs without your grant. |
| **Built-in `--dry-run` & `ward caps`** | Audit requested permissions and preview every file write, command, and HTTP call before touching disk. |
| **Zero shell-string injection** | Commands take typed argument arrays (`exec("git", ["status"])`), never `sh -c` or `cmd /c`. |
| **Bounded native concurrency** | `par.map`, `par.filter`, and `par.exec` run across bounded OS threads with deterministic order and timeouts. |
| **Fast & tiny** | Single **~672 KB** binary, zero external crates, sub-millisecond in-process execution on core ops. |

### Quick Start

```bash
# 1. Install from source
cargo install --path . --force

# 2. Run a one-liner
ward eval "print(1 + 2)"

# 3. Audit permissions before running an unknown script
ward caps examples/status.ward

# 4. Static check (syntax, arity, missing allow headers)
ward check examples/status.ward

# 5. Preview every side effect without touching disk
ward run --dry-run examples/status.ward

# 6. Run with least-privilege grants
ward run --allow-fs-read ./src --allow-env WARD_MODE examples/status.ward
```

### Real-World Example: Safe Backup with SHA-256 Manifest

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

> [!WARNING]
> **Honest Limits (Ward `0.6.0`):**
> - Plain `http://` only (`https://` TLS is not implemented yet to keep zero external crates).
> - `int` (`i64`) only — no floating-point numbers.
> - Once `allow exec("python")` is granted, Ward cannot confine that child executable (OS sandboxing is planned).
> - REPL is line-based (no tab-completion or POSIX `fg`/`bg` job control).
>
> See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) and [WARD_SECURITY_MODEL.md](WARD_SECURITY_MODEL.md).

---

## 🏗️ How Ward Works (Architecture)

### 1. Compiler & Execution Pipeline

```mermaid
flowchart LR
    SRC["script.ward"] --> LEX["Lexer (src/lexer.rs)"]
    LEX --> PAR["Parser (src/parser.rs)"]
    PAR --> AST["AST (src/ast.rs)"]
    AST --> CHK["Static Checker (src/checker.rs)"]
    CHK --> COMP["Bytecode Compiler (src/vm.rs)"]
    COMP --> VM["Stack VM (src/vm.rs)"]
    VM --> EFF["Effects Gate (src/effects.rs)"]
    EFF --> OS["Operating System"]
```

### 2. Capability & Trust-Boundary Flow

```mermaid
flowchart TD
    START["ward run script.ward"] --> PARSE["Parse allow headers & check arity"]
    PARSE --> DRY{"--dry-run?"}
    DRY -- "Yes" --> LOG["Print [dry-run] preview only"]
    DRY -- "No" --> GRANT{"All declared caps granted?"}
    GRANT -- "No" --> FAIL["Fail closed (exit 1)"]
    GRANT -- "Yes" --> EXEC["Execute in bytecode VM"]
    EXEC --> OP{"Side effect called?"}
    OP -- "Pure op" --> EXEC
    OP -- "fs / env / net / exec" --> GATE{"Effects Gate check"}
    GATE -- "Path escape / SSRF / denied" --> UNCATCH["Uncatchable [cap] or [limit] error"]
    GATE -- "Allowed" --> RUN["Perform OS call safely"]
    RUN --> EXEC
```

### 3. Bounded Parallel Execution (`par.map` / `par.exec`)

```mermaid
sequenceDiagram
    participant M as Main VM
    participant S as std::thread::scope
    participant W as Worker Pool (1..64)
    participant E as Shared Effects Gate
    M->>S: Spawn min(max_workers, len(items))
    loop Until queue empty or cancel flag set
        W->>W: Run isolated stack + globals snapshot
        W->>E: Check cap / path / SSRF / timeout
        alt Normal error
            W-->>S: Record task idx + set AtomicBool cancel
        else Success
            W-->>S: Write result to pre-allocated slot[idx]
        end
    end
    S-->>M: Join all workers (zero orphans)
    M->>M: Return deterministically ordered list
```

### 4. Error Propagation & Catchability

```mermaid
flowchart LR
    ERR["Runtime Error"] --> KIND{"Error Kind"}
    KIND -- "cap / limit / exit" --> ABORT["UNCATCHABLE -> unwind & exit"]
    KIND -- "io / json / math / net / exec / par / type / bounds" --> TRY{"Inside try/catch?"}
    TRY -- "Yes" --> CATCH["Bind message string in catch e"]
    TRY -- "No" --> ABORT
```

---

## 🤖 Part 2 — For AI Agents (Compact Spec)

> [!IMPORTANT]
> Read this section to generate valid, first-try **Ward `0.6.0`** scripts with zero syntax or capability errors.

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
| :--- | :--- |
| `allow fs.read("<path>")` | `fs.read`, `fs.list`, `fs.exists`, `fs.stat`, `fs.glob`, source of `fs.copy` |
| `allow fs.write("<path>")` | `fs.write`, `fs.append`, `fs.mkdir`, `fs.move`, `fs.delete`, dest of `fs.copy` |
| `allow env.read("<KEY>")` | `env.get("<KEY>")` |
| `allow env.pass("<KEY>")` | forwards host env `<KEY>` into `exec` / `exec_timeout` / `par.exec` children |
| `allow net.get("<host>")` | `http.get("http://<host>[:port]/...")` (blocks private/loopback/link-local IPs unless exact literal IP) |
| `allow exec("<bin>")` | `exec("<bin>", [...])`, `exec_timeout("<bin>", [...], ms)`, `par.exec(...)` |

### Language Grammar & Types
- **Types:** `int`, `bool`, `string`, `list`, `map`, `result` (`{ ok, code, stdout, stderr }`), `null`.
- **Prebound global:** `args` (immutable `list<string>` of CLI args after `--`).
- **Statements:** `let [mut] ident = expr`, `ident = expr`, `if cond { ... } [else { ... }]`, `for x in list { ... }`, `while cond { ... }`, `break`, `continue`, `fn name(p1, p2) { ... }`, `return [expr]`, `try { ... } catch err { ... }`, `expr`.
- **Precedence (low → high):** `??`, `||`, `&&`, `== !=`, `< <= > >=`, `+ -`, `* /`, unary `! -`, postfix `.field` / `.method(...)` / `[index]` / `(args)`.

<details>
<summary><b>Complete Builtin & Method Signatures</b></summary>

- **Pure:** `print(...)`, `len(x)`, `exit(code:int)`, `range(n)` / `range(a, b)`, `cwd()`, `which(bin)`, `json.parse(s)`, `json.stringify(v)`, `crypto.sha256(s)`, `time.now()`, `time.sleep(ms)`, `path.join(a, b)`, `path.dirname(p)`, `path.basename(p)`, `path.ext(p)`, `path.abs(p)`.
- **Gated FS:** `fs.read(p)`, `fs.write(p, s)`, `fs.append(p, s)`, `fs.list(dir)`, `fs.exists(p)`, `fs.stat(p)` → `{is_file, is_dir, size}`, `fs.glob(dir, pat)`, `fs.mkdir(dir)`, `fs.copy(src, dst)`, `fs.move(src, dst)`, `fs.delete(p)`.
- **Gated Env/Net/Proc:** `env.get(k)`, `http.get(url)` → `result`, `exec(bin, args_list)` → `result`, `exec_timeout(bin, args_list, ms)` → `result`.
- **Concurrency (`par`):** `par.map(list, fn_name)`, `par.map_limit(list, fn_name, max_workers)`, `par.map_timeout(list, fn_name, ms)`, `par.filter(list, fn_name)`, `par.exec([[bin, arg...], ...])`.
- **`string` methods:** `.len()`, `.trim()`, `.lower()`, `.upper()`, `.lines()`, `.split(sep)`, `.replace(from, to)`, `.starts_with(p)`, `.ends_with(s)`, `.contains(sub)`, `.reverse()`, `.slice(a, b)`.
- **`list` methods:** `.len()`, `.join(sep)`, `.sort()`, `.reverse()`, `.unique()`, `.push(x)` *(returns new list)*, `.slice(a, b)`.
- **`map` methods:** `.len()`, `.keys()`, `.values()`, `.has(k)`.

</details>

<details>
<summary><b>Hard Runtime Limits & Security Invariants</b></summary>

| Constant / Guard | Value / Behavior |
| :--- | :--- |
| Error format | `[kind] [line:col:] message` |
| Catchable kinds | `io`, `json`, `math`, `net`, `exec`, `par`, `type`, `bounds`, `runtime` |
| Uncatchable kinds | `cap`, `limit`, `exit(code)` |
| `MAX_STEPS` | `5_000_000` per VM run |
| `MAX_CALL_DEPTH` | `64` |
| `MAX_WORKERS_CAP` | `64` (default `min(available_parallelism, 8)`) |
| `MAX_RANGE_LEN` | `1_000_000` |
| `MAX_SLEEP_MS` | `60_000` |
| `MAX_EXEC_OUTPUT_BYTES` | `4 MB` stdout + `4 MB` stderr |
| `MAX_HTTP_BYTES` / timeout | `4 MB` / `15 s` |
| `fs.glob` symlinks | Skipped via `fs::symlink_metadata()` |
| Windows `exec` timeout | Kills process tree via `taskkill /T /F /PID` |

</details>

<details>
<summary><b>CLI Flags & Repository Map</b></summary>

- **Commands:** `ward [repl]`, `ward version`, `ward help`, `ward caps <file>`, `ward check <file>`, `ward eval [flags] <code> [-- args...]`, `ward run [flags] <file> [-- args...]`.
- **Flags:** `--dry-run`, `--allow-all`, `--time`, `--exec-timeout-ms <ms>`, `--allow-fs-read <p>`, `--allow-fs-write <p>`, `--allow-env <k>`, `--allow-env-pass <k>`, `--allow-net <host>`, `--allow-exec <bin>`.
- **Source map:** `src/ast.rs` · `src/lexer.rs` · `src/parser.rs` · `src/checker.rs` · `src/effects.rs` · `src/json.rs` · `src/crypto.rs` · `src/vm.rs` · `src/main.rs` · `tests/cli.rs` · `tests/real_world.rs` · `uslbs/`.

</details>
