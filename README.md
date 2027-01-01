<div align="center">

<img src="assets/ward-logo.jpg" alt="WARD Logo" width="140" />

# WARD

**Write. Automate. Restrict. Deploy.**

A capability-based automation scripting language and bytecode VM written in pure Rust `std` — built for explicit permissions, dry-run inspection, and predictable execution.

[![CI](https://github.com/SHAURYASANYAL3/ward/actions/workflows/ci.yml/badge.svg)](https://github.com/SHAURYASANYAL3/ward/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.7.0-2563eb)
![License](https://img.shields.io/badge/license-MIT-16a34a)
![Dependencies](https://img.shields.io/badge/cargo%20deps-0%20(std%20only)-16a34a)
![CI Matrix](https://img.shields.io/badge/CI-Windows%20%7C%20Linux%20%7C%20macOS-0f172a)

[Overview](#what-is-ward) · [Quick Start](#quick-start) · [Examples](#verified-examples) · [Architecture](#architecture) · [Security Model](#capability-security-model) · [Maturity Matrix](#feature-maturity-matrix) · [Benchmarks](#performance-and-benchmarks) · [AI Agent Spec](#ai-agent-reference)

</div>

---

## What is WARD?

**WARD** is an early-stage, security-oriented automation scripting language implemented in Rust with zero external Cargo dependencies. It pairs a statically checked bytecode compiler and stack-based virtual machine with **deny-by-default capability declarations**, **typed process argument lists**, **built-in `--dry-run` preview**, and **bounded native concurrency** (`par.*`).

**Development status:** `0.7.0` (active pre-`1.0` development; not yet tagged `v1.0.0`). Automated CI covers `ubuntu-latest`, `macos-latest`, and `windows-latest`. WARD is **not** a production-certified sandbox and has not undergone an external third-party security audit.

> **Read before relying on WARD:** [Known Limitations](KNOWN_LIMITATIONS.md) · [Security Model & Threat Boundaries](WARD_SECURITY_MODEL.md) · [Bash / PowerShell → Ward Cheat Sheet](docs/CHEAT_SHEET.md)

## Why WARD Exists

Conventional automation scripts (Bash, PowerShell, ad-hoc Python) run with **ambient authority**: a script meant to organize `./src` can silently read unrelated files, inspect environment secrets, contact arbitrary hosts, or break via raw shell-string interpolation (`sh -c` / `cmd /c`).

WARD addresses that gap by requiring scripts to **declare every side effect upfront** and routing all filesystem, environment, network, and subprocess operations through a single runtime gate (`src/effects.rs`).

## Core Design Philosophy

- **Secure by default:** No filesystem, environment, network, or process access without an explicit `allow` header *and* a matching runtime grant flag.
- **Explicit and auditable:** `ward caps` lists every requested permission; `--dry-run` previews every side effect without touching disk or spawning processes.
- **Predictable execution:** Checked integer arithmetic, step and recursion caps, bounded worker pools, and bounded stdout/stderr capture.
- **Zero-dependency core:** Implemented solely with Rust's standard library (`edition = "2021"`).
- **Honest security boundaries:** Language-level capability checks are documented separately from OS-level process isolation.

---

## Quick Start

### Prerequisites
- Rust stable toolchain (`rustc` / `cargo`, edition `2021`).
- Optional: Python 3.12+ to run the `uslbs/` benchmark framework.

### Installation (crates.io)
```bash
cargo install ward-lang
ward version
```

### Installation (from source)
```bash
git clone https://github.com/SHAURYASANYAL3/ward.git
cd ward
cargo install --path . --force
ward version
```

Expected output:
```text
ward 0.7.0
```

### First Program
```bash
ward eval "print(1 + 2)"
# Output: 3

ward caps examples/status.ward
ward check examples/status.ward
ward run --dry-run examples/status.ward
ward run --allow-fs-read ./src --allow-env WARD_MODE examples/status.ward
```

---

## Verified Examples

All examples below use actual implemented `0.7.0` syntax verified by `tests/cli.rs`, `tests/real_world.rs`, and `examples/real_world/`.

### 1. Hello World & Variables
```ward
let name = "ward"
let mut count = 1
count = count + 1
print("hello", name, count)
```
Run: `ward eval ...` (no capabilities required). Expected output: `hello ward 2`.

### 2. Functions, Conditions & Loops
```ward
fn is_even(x) {
  return (x / 2) * 2 == x
}

let mut sum = 0
for i in range(10) {
  if i == 2 { continue }
  if i == 6 { break }
  if is_even(i) {
    sum = sum + i
  }
}
print(sum)
```
Expected output: `4` (`0 + 4`).

### 3. Capability-Locked Filesystem Backup with SHA-256 Manifest
From [`examples/real_world/fs_backup.ward`](examples/real_world/fs_backup.ward):
```ward
allow fs.read("./src")
allow fs.write("./backup")

fs.mkdir("./backup")
let files = fs.glob("./src", "*.rs")
let mut count = 0
for f in files {
  let name = path.basename(f)
  let dst = path.join("./backup", name)
  fs.copy(f, dst)
  let h = crypto.sha256(fs.read(f))
  fs.append("./backup/manifest.txt", name + " " + h + "\n")
  count = count + 1
}
print("backed_up=" + json.stringify(count))
```
Run:
```bash
ward run --allow-fs-read ./src --allow-fs-write ./backup examples/real_world/fs_backup.ward
```

### 4. Error Handling (Catchable vs. Uncatchable)
```ward
try {
  let x = 1 / 0
  print(x)
} catch e {
  print("caught:" + e)
}
```
Expected output: `caught:division by zero`. Capability denials (`[cap]`), resource limits (`[limit]`), and `exit(code)` **cannot** be caught by `try/catch`.

### 5. Bounded Parallel Execution (`par.map`, `par.filter`, `par.exec`)
```ward
fn square(x) { return x * x }
fn is_even(x) { return (x / 2) * 2 == x }

let out = par.map([1, 2, 3, 4, 5, 6], "square")
let ev = par.filter([1, 2, 3, 4, 5, 6], "is_even")
print(out.join(",")) // 1,4,9,16,25,36
print(ev.join(","))  // 2,4,6
```

### 6. CLI Usage
```text
ward                          # start interactive REPL (pwd, cd, help, exit)
ward repl                     # start interactive REPL
ward version | help           # print version or usage
ward caps <script.ward>       # print declared capabilities
ward check <script.ward>      # lex, parse, and statically verify
ward typecheck <script.ward>  # gradual type checker + constant bounds/div-by-zero
ward test [paths...]          # built-in test & property runner (auto-mocks effects)
ward lsp                      # JSON-RPC LSP over stdio (diagnostics, hover, completion, definition, references, rename)
ward build [-o <bin>] <script.ward>   # AOT compile to a native binary via C backend
ward pkg init|add|install|verify|list  # versioned local registry + SHA-256 lockfile
ward eval [flags] <code> [-- <args>...]
ward run  [flags] <script.ward> [-- <args>...]
```

Flags for `run` / `eval`: `--dry-run`, `--allow-all`, `--time`, `--exec-timeout-ms <ms>`, `--max-steps <n>` (default 5,000,000; hard cap 5,000,000,000), `--appcontainer`, `--unix-sandbox`, `--allow-fs-read <path>`, `--allow-fs-write <path>`, `--allow-env <key>`, `--allow-env-pass <key>`, `--allow-net <host>`, `--allow-exec <bin>`.

---

## Architecture

### Current Implementation Pipeline

```mermaid
flowchart LR
    SRC["script.ward"] --> LEX["Lexer (src/lexer.rs)"]
    LEX --> PAR["Parser (src/parser.rs)"]
    PAR --> AST["AST (src/ast.rs)"]
    AST --> CHK["Static Checker (src/checker.rs)"]
    CHK --> COMP["Bytecode Compiler (src/vm.rs)"]
    COMP --> VM["Stack VM (src/vm.rs)"]
    VM --> EFF["Effects Gate (src/effects.rs)"]
    EFF --> OS["Host OS"]
```

- **Frontend:** Hand-written tokenizer (`src/lexer.rs`) with `line:col` spans, recursive-descent parser (`src/parser.rs`) producing typed AST nodes (`src/ast.rs`), and static checker (`src/checker.rs`) validating top-only `allow` headers, arity, duplicate functions, `return` placement, and loop-only `break`/`continue`.
- **Compiler & VM (`src/vm.rs`):** Compiles AST directly to stack-based bytecode (`Op`) with integer-indexed local and global slots (no per-call `HashMap` lookups). Supports checked `i64` arithmetic, `try/catch` handler frames, and cooperative cancellation via `AtomicBool`. There is no separate IR or native machine-code backend yet.
- **Runtime Modules:** Pure JSON parser/serializer (`src/json.rs`) and pure FIPS 180-4 SHA-256 (`src/crypto.rs`).
- **Effects Gate (`src/effects.rs`):** Central read-only trust boundary shared by the main VM and `par.*` worker threads. Enforces canonicalized component-wise path checks, symlink skipping during `fs.glob`, SSRF IP validation on `http.get`, minimal child env (`env_clear()`), `4 MB` stdout/stderr capture limits, and execution timeouts.

### Trust-Boundary & Execution Flow

```mermaid
flowchart TD
    CMD["ward run script.ward"] --> CHK["Parse allow headers + static check"]
    CHK --> DRY{"--dry-run?"}
    DRY -- "Yes" --> PRV["Print [dry-run] preview only"]
    DRY -- "No" --> GR{"All declared caps granted?"}
    GR -- "No" --> DENY["Fail closed (exit 1)"]
    GR -- "Yes" --> VM["Bytecode VM"]
    VM --> SIDE{"Side effect?"}
    SIDE -- "Pure op" --> VM
    SIDE -- "fs / env / net / exec" --> GATE{"Effects Gate"}
    GATE -- "Denied / traversal / SSRF / limit" --> ABORT["Uncatchable [cap] or [limit]"]
    GATE -- "Permitted" --> CALL["OS syscall / subprocess"]
    CALL --> VM
```

### Concurrency Model (`src/vm.rs`)

```mermaid
sequenceDiagram
    participant M as Main VM
    participant S as std::thread::scope
    participant W as Worker Pool (1..64)
    participant E as Shared Effects Gate
    M->>S: Spawn min(max_workers, len(items))
    loop Until queue empty or cancel set
        W->>W: Run isolated stack + globals snapshot
        W->>E: Enforce identical caps & timeouts
        alt Error
            W-->>S: Store root error & set AtomicBool cancel
        else Success
            W-->>S: Write result to slot[idx]
        end
    end
    S-->>M: Join all workers (zero orphans)
    M->>M: Return deterministically ordered list
```

See [CONCURRENCY.md](CONCURRENCY.md) for verified examples and cancellation semantics.

---

## Capability Security Model

> [!IMPORTANT]
> **Three distinct layers — do not conflate them:**
> - **A. Language-level capability enforcement (Implemented):** WARD restricts what *its own runtime builtins* can access (`fs.*`, `env.*`, `http.get`, `exec`).
> - **B. OS-level process isolation (Not implemented):** WARD does not yet wrap execution in Landlock/seccomp/namespaces (Linux), AppContainer/Job Objects (Windows), or sandbox profiles (macOS).
> - **C. Child-process security (Host OS bound):** Once `allow exec("python")` is granted, that child binary runs with the OS user's permissions.

### Controls Implemented in `0.7.0`
- **Deny-by-default:** Scripts with declared capabilities fail closed unless `--dry-run`, `--allow-all`, or matching `--allow-*` flags are supplied.
- **Filesystem:** Component-wise `Path::starts_with` after canonicalization (blocks `../` traversal and `./src` vs `./src2` prefix collisions). `fs.glob` uses `fs::symlink_metadata()` and skips symlinks.
- **Networking (`http.get`):** Exact host allowlist plus resolved IP validation (`is_disallowed_ssrf_ip`) blocking loopback, private, link-local, unspecified, multicast, broadcast, and IPv6 ULA/link-local addresses unless that exact literal IP is explicitly allowed. Plain `http://` only; `https://` returns an explicit error.
- **Process execution:** Direct `Command::new(bin).args(args)` (no `sh -c` / `cmd /c`), `env_clear()` with minimal OS vars plus explicit `allow env.pass(...)`, per-call/default timeout with Windows `taskkill /T /F /PID` process-tree cleanup, and `4 MB` per-stream stdout/stderr capture caps.
- **Resource & error limits:** `MAX_STEPS = 5_000_000`, `MAX_CALL_DEPTH = 64`, `MAX_WORKERS_CAP = 64`, `MAX_RANGE_LEN = 1_000_000`, `MAX_SLEEP_MS = 60_000`. `cap`, `limit`, and `exit(code)` bypass `try/catch`.

### Known Security Limitations
- **Filesystem TOCTOU:** Canonicalization before opening is not race-free against concurrent filesystem mutation; kernel-level handle-relative opens (`openat2` / equivalents) are not implemented yet.
- **No TLS (`https://`):** Plain HTTP provides no confidentiality or server authentication.
- **Dry-run is a preview, not a sandbox.**
- **No external penetration test or formal verification has been performed.**

Full details: [WARD_SECURITY_MODEL.md](WARD_SECURITY_MODEL.md) and [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

---

## Feature Maturity Matrix

| Feature | Status | Evidence |
| :--- | :--- | :--- |
| Lexer, recursive-descent parser, AST | Implemented | `src/lexer.rs`, `src/parser.rs`, `src/ast.rs`, `tests/cli.rs` |
| Static checker (caps, arity, loop/return) | Implemented | `src/checker.rs`, `tests/cli.rs` |
| Bytecode compiler & stack VM | Implemented | `src/vm.rs`, `tests/cli.rs` |
| Capability permissions & granular CLI flags | Implemented | `src/effects.rs`, `src/main.rs`, `tests/cli.rs` |
| `--dry-run` preview & `ward caps` audit | Implemented | `src/effects.rs`, `src/main.rs`, `tests/cli.rs` |
| Filesystem ops (`read`/`write`/`append`/`list`/`exists`/`stat`/`glob`/`mkdir`/`copy`/`move`/`delete`) | Implemented | `src/effects.rs`, `tests/cli.rs`, `tests/real_world.rs` |
| Pure JSON (`parse`/`stringify`, integers only) | Implemented | `src/json.rs`, `tests/cli.rs` |
| Pure SHA-256 (`crypto.sha256`) | Implemented | `src/crypto.rs`, FIPS 180-4 vector in `tests/cli.rs` |
| `exec`, `exec_timeout`, `par.exec` | Implemented | `src/effects.rs`, `src/vm.rs`, `tests/cli.rs` |
| `par.map`, `par.map_limit`, `par.map_timeout`, `par.filter` | Implemented | `src/vm.rs`, `tests/cli.rs` |
| Plain HTTP client (`http.get`) with SSRF IP guard | Partially implemented | `src/effects.rs`, `tests/cli.rs` (no HTTPS/TLS) |
| Interactive REPL (`ward` / `ward repl`) | Partially implemented | `src/main.rs` (line-based; no history/tab-complete/grant flags) |
| USLBS benchmark suite | Implemented | `uslbs/`, `uslbs/tests/test_uslbs.py` |
| Floating-point numbers | Not implemented | `src/json.rs`, `KNOWN_LIMITATIONS.md` |
| Module / import system | Not implemented | `KNOWN_LIMITATIONS.md` |
| Regex engine | Not implemented | `KNOWN_LIMITATIONS.md` |
| OS-level sandboxing (Landlock / AppContainer) | Planned | `WARD_SECURITY_MODEL.md` |
| Intermediate Representation (IR) & LSP / formatter | Planned | Roadmap below |

---

## Testing and Quality Assurance

- **Rust tests:** `cargo test` (`tests/cli.rs` + `tests/real_world.rs`) — **27/27 passing** locally and on GitHub Actions CI (`ubuntu-latest`, `macos-latest`, `windows-latest`, including `#[cfg(unix)] fs_glob_skips_symlink_escape`).
- **Formatting & lint:** `cargo fmt --all -- --check` and `cargo clippy --all-targets -- -D warnings` enforced in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Latest green CI run:** [run `52924301652`](https://github.com/SHAURYASANYAL3/ward/actions/runs/52924301652) (`8c5ce21`: Ubuntu 30s, macOS 43s, Windows 53s).
- **USLBS framework tests:** `python -m unittest discover -s uslbs/tests -v`.

---

## Performance and Benchmarks

The repository includes **USLBS** (`uslbs/`), a reproducible Python stdlib benchmark suite. All numbers below are **hardware-specific Windows measurements from Ward `0.5.0`** (30 repetitions, 3 warmups, 20k log lines, 300 tree files, 1k JSON records) — prior to the `0.6.0` security hardening changes. Re-run `uslbs/runner.py` on your own hardware before drawing conclusions.

- **Environment:** Windows 11 Pro 10.0.26300, Intel i5-11260H (12 logical), 7.7 GB RAM.
- **Full report & raw samples:** [`uslbs/results_050_full/report.md`](uslbs/results_050_full/report.md) · [`raw_samples.csv`](uslbs/results_050_full/raw_samples.csv) · [`report.json`](uslbs/results_050_full/report.json).

| Benchmark ID | Ward 0.5.0 | Nushell 0.118 | Bash 5.3 | pwsh 7.7 | PS 5.1 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `STR-01` Startup | 27.79 ms | 50.35 ms | 64.81 ms | 468.41 ms | 313.73 ms |
| `RTM-01` Loop 1..5000 | 25.49 ms | 48.43 ms | 87.90 ms | 484.06 ms | 312.97 ms |
| `CPU-01` `fib(18)` | 23.56 ms | 64.25 ms | 257.61 ms | 645.99 ms | 839.67 ms |
| `FS-01` File lifecycle | 29.84 ms | unsupported | 324.06 ms | 544.41 ms | 355.73 ms |
| `PRC-01` `git --version` | 103.94 ms | 136.78 ms | 132.07 ms | 400.85 ms | 312.57 ms |
| `JSN-01` JSON parse | 26.49 ms | 61.29 ms | unsupported | 549.27 ms | 435.59 ms |
| `ERR-01` Error recovery | 27.39 ms | 61.96 ms | 116.70 ms | 511.11 ms | 321.36 ms |
| `TXT-01` Log scan (20k) | 42.64 ms | 77.62 ms | 164.44 ms | 485.08 ms | 337.78 ms |
| `PIP-01` Glob `*.rs` (300) | 40.06 ms | 69.52 ms | 186.87 ms | 588.41 ms | 386.48 ms |
| `DAT-01` JSON filter (1k) | 30.31 ms | 62.91 ms | unsupported | 598.32 ms | 441.41 ms |
| `CON-01` Parallel 4×50 ms | 77.13 ms | 100.06 ms | 308.72 ms | 605.84 ms | unsupported |

*Caveats:* Memory RSS is reported as `N/A` on Windows via Python stdlib. Linux and macOS USLBS benchmark runs have not been executed yet.

---

## Roadmap

No fixed release dates are promised; milestones advance on verified engineering completion.

1. **Implemented (`0.2–0.6`):** Bytecode VM, capability engine, `--dry-run`, granular grants, JSON, plain HTTP with SSRF IP guard, SHA-256, `try/catch`, bounded `par.*` concurrency, `fs.glob` symlink defense, `exec` output caps, cross-platform CI.
2. **Current focus (`0.6.x–0.7`):** Parser/lexer fuzzing, adversarial filesystem/network tests, handle-relative TOCTOU hardening, dogfooding on daily scripts.
3. **Planned (`0.8–0.9`):** Stable Intermediate Representation (IR), module/import system, optional TLS for `https://`, floats, improved REPL & developer tooling (formatter, linter, LSP).
4. **Long-term research (`0.10+`):** OS-enforced isolation backends (Landlock/seccomp, AppContainer/Job Objects, macOS Sandbox), package ecosystem with integrity checks, `1.0` specification after independent security review.

---

## Project Structure

```text
ward/
├── .github/workflows/ci.yml   # Windows, Ubuntu, macOS CI matrix
├── src/
│   ├── main.rs                # CLI, granular grants, REPL
│   ├── ast.rs                 # Span, WardError, Cap, AST enums
│   ├── lexer.rs               # Tokenizer with line:col spans
│   ├── parser.rs              # Recursive-descent parser
│   ├── checker.rs             # Static capability/arity/control checks
│   ├── effects.rs             # Single side-effect & policy gate
│   ├── json.rs                # Pure JSON parser & serializer
│   ├── crypto.rs              # Pure FIPS 180-4 SHA-256
│   └── vm.rs                  # Bytecode compiler, stack VM, par.* engine
├── tests/
│   ├── cli.rs                 # Integration & security tests
│   └── real_world.rs          # Repeatable real-world regression tests
├── examples/                  # Sample & real-world .ward scripts
├── uslbs/                     # Cross-shell benchmark framework & reports
├── WARD_SECURITY_MODEL.md     # Threat model & findings status
├── KNOWN_LIMITATIONS.md       # Source-verified limits
├── CONCURRENCY.md             # par.* guide & guarantees
├── CHANGELOG.md               # Release history
└── MIGRATION_040_TO_050.md    # Upgrade & rollback guide
```

---

## Contributing

1. Fork/branch from `main`.
2. Run the full local verification suite before opening a PR:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --all-targets -- -D warnings
   cargo test
   cargo build --release
   python -m unittest discover -s uslbs/tests -v
   ```
3. Changes touching `src/effects.rs`, capability checks, or `par.*` isolation require corresponding regression tests.

> [!NOTE]
> Ward is MIT-licensed; see [LICENSE](LICENSE) and [CONTRIBUTING.md](CONTRIBUTING.md). Please avoid posting sensitive exploit details in public issues until a `SECURITY.md` policy is added.

---

<details>
<summary><h2>AI Agent Reference (Compact Spec — Ward 0.7.0)</h2></summary>

- **Hard rules:** newline-delimited (no `;`); `"""..."""` multi-line raw strings supported; `i64` only (no floats); no implicit coercion (`+` is int+int or str+str); no string interpolation; all `allow ...` headers must precede all statements; `let` is immutable unless `let mut`; `par.*` takes string function name `"fn_name"` (no closures); `//` line comments only.
- **Capabilities:** `allow fs.read("<p>")`, `allow fs.write("<p>")`, `allow env.read("<KEY>")`, `allow env.pass("<KEY>")`, `allow net.get("<host>")`, `allow net.serve("<port>")`, `allow proc.read("*")`, `allow proc.kill("*")`, `allow exec("<bin>")`.
- **Types:** `int`, `bool`, `string`, `list`, `map`, `result` (`{ ok, code, stdout, stderr }`), `null`. Prebound global: `args` (immutable `list<string>`).
- **Pure builtins:** `print(...)`, `len(x)`, `exit(code)`, `range(n|[a,b])`, `cwd()`, `which(bin)`, `json.parse(s)`, `json.stringify(v)`, `crypto.sha256(s)`, `time.now()`, `time.sleep(ms)`, `path.join(a,b)`, `path.dirname(p)`, `path.basename(p)`, `path.ext(p)`, `path.abs(p)`.
- **Gated builtins:** `fs.read`, `fs.write`, `fs.append`, `fs.list`, `fs.exists`, `fs.stat`, `fs.glob`, `fs.mkdir`, `fs.copy`, `fs.move`, `fs.delete`, `env.get`, `http.get`, `http.serve(dir, port)` *(loopback `127.0.0.1` only, traversal/symlink-safe)*, `proc.list()` -> `[{pid, name}]`, `proc.kill(pid)` -> `bool`, `exec(bin, [args])`, `exec_timeout(bin, [args], ms)`.
- **CLI stdin eval:** `ward eval -` reads code from stdin (avoids PowerShell quote stripping).
- **Concurrency:** `par.map(list, fn)`, `par.map_limit(list, fn, n)`, `par.map_timeout(list, fn, ms)`, `par.filter(list, fn)`, `par.exec([[bin, arg...], ...])`.
- **Methods:** `string`: `len`, `trim`, `lower`, `upper`, `lines`, `split`, `replace`, `starts_with`, `ends_with`, `contains`, `reverse`, `slice`. `list`: `len`, `join`, `sort`, `reverse`, `unique`, `push` *(returns new list)*, `slice`. `map`: `len`, `keys`, `values`, `has`.
- **Errors:** `[kind] [line:col:] message`. Catchable: `io`, `json`, `math`, `net`, `exec`, `par`, `type`, `bounds`, `runtime`. **Uncatchable:** `cap`, `limit`, `exit(code)`.
- **Hard limits:** `MAX_STEPS = 5_000_000`, `MAX_CALL_DEPTH = 64`, `MAX_WORKERS_CAP = 64`, `MAX_RANGE_LEN = 1_000_000`, `MAX_SLEEP_MS = 60_000`, `MAX_EXEC_OUTPUT_BYTES = 4 MB` (per stream), `MAX_HTTP_BYTES = 4 MB`, `HTTP_TIMEOUT_SECS = 15`.

</details>

---

## License

MIT License — see [LICENSE](LICENSE). Copyright (c) 2026-2027 Shaurya Sanyal.

## Acknowledgements

Built using the Rust standard library and validated with the repository's `uslbs/` benchmark harness and GitHub Actions.
