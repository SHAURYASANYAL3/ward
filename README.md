<div align="center">

<img src="assets/ward-logo.jpg" alt="WARD Logo" width="140" />

# WARD

**Write. Automate. Restrict. Deploy.**

A capability-based automation scripting language and bytecode VM written in Rust — built for explicit permissions, dry-run inspection, and predictable execution.

[![CI](https://github.com/SHAURYASANYAL3/ward/actions/workflows/ci.yml/badge.svg)](https://github.com/SHAURYASANYAL3/ward/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.7.4-2563eb)
![License](https://img.shields.io/badge/license-MIT-16a34a)
![Dependencies](https://img.shields.io/badge/cargo%20deps-rustls%20%2B%20webpki--roots-2563eb)
![CI Matrix](https://img.shields.io/badge/CI-Windows%20%7C%20Linux%20%7C%20macOS-0f172a)

[Overview](#what-is-ward) · [Quick Start](#quick-start) · [Examples](#verified-examples) · [Architecture](#architecture) · [Security Model](#capability-security-model) · [Maturity Matrix](#feature-maturity-matrix) · [Benchmarks](#performance-and-benchmarks) · [AI Agent Spec](#ai-agent-reference)

</div>

---

## What is WARD?

**WARD** is an early-stage, security-oriented automation scripting language implemented in Rust (`std` plus `rustls` + `webpki-roots` for TLS/HTTPS). It pairs a statically checked bytecode compiler and stack-based virtual machine with **deny-by-default capability declarations**, **typed process argument lists**, **built-in `--dry-run` preview**, and **bounded native concurrency** (`par.*`).

**Development status:** `0.7.4` (active pre-`1.0` development; not yet tagged `v1.0.0`; `0.8` is held back until Ward has a realistic chance of fully replacing PowerShell for the project's workflows). Automated CI covers `ubuntu-latest`, `macos-latest`, and `windows-latest`. WARD is **not** a production-certified sandbox, has no real production-user validation yet, and has not undergone an external third-party security audit.

> **Read before relying on WARD:** [Known Limitations](KNOWN_LIMITATIONS.md) · [Security Model & Threat Boundaries](WARD_SECURITY_MODEL.md) · [Bash / PowerShell → Ward Cheat Sheet](docs/CHEAT_SHEET.md)

## Why WARD Exists

Conventional automation scripts (Bash, PowerShell, ad-hoc Python) run with **ambient authority**: a script meant to organize `./src` can silently read unrelated files, inspect environment secrets, contact arbitrary hosts, or break via raw shell-string interpolation (`sh -c` / `cmd /c`).

WARD addresses that gap by requiring scripts to **declare every side effect upfront** and routing all filesystem, environment, network, and subprocess operations through a single runtime gate (`src/effects.rs`).

## Core Design Philosophy

- **Secure by default:** No filesystem, environment, network, or process access without an explicit `allow` header *and* a matching runtime grant flag.
- **Explicit and auditable:** `ward caps` lists every requested permission; `--dry-run` previews every side effect without touching disk or spawning processes.
- **Predictable execution:** Checked integer arithmetic, step and recursion caps, bounded worker pools, and bounded stdout/stderr capture.
- **Minimal dependency footprint:** Uses Rust's standard library (`edition = "2021"`) plus `rustls` (`ring`, `std`, `tls12`) and `webpki-roots` for verified HTTPS/TLS.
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
ward 0.7.3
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

All examples below use actual implemented `0.7.3` syntax verified by `tests/cli.rs`, `tests/real_world.rs`, `tests/audit_hardening.rs`, and `examples/real_world/`.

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
Expected output: `caught:division by zero`. Capability denials (`[cap]`), resource limits (`[limit]`), assertion failures (`[assert]`), and `exit(code)` **cannot** be caught by `try/catch` (including from `par.*` workers).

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

Flags for `run` / `eval`: `--dry-run`, `--allow-all`, `--time`, `--exec-timeout-ms <ms>`, `--max-steps <n>` (default 5,000,000; hard cap 5,000,000,000), `--max-wall-ms <ms>` (default 60,000; hard cap 86,400,000), `--max-fs-read-mb <n>`, `--max-exec-output-mb <n>`, `--verify-sha256 <hex>`, `--appcontainer`, `--unix-sandbox`, `--allow-fs-read <path>`, `--allow-fs-write <path>`, `--allow-env <key>`, `--allow-env-pass <key>`, `--allow-net <host>`, `--allow-net-serve <port>`, `--allow-proc-read`, `--allow-proc-kill`, `--allow-exec <bin>`. The sandbox flags are opt-in and fail closed when the backend is unavailable. See [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md).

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

- **Frontend:** Hand-written tokenizer (`src/lexer.rs`) with `line:col` spans, recursive-descent parser (`src/parser.rs`, nesting depth cap 128, duplicate struct/field rejection) producing typed AST nodes (`src/ast.rs`), and static checker (`src/checker.rs`) validating top-only `allow` headers, arity (including closures in locals/arguments), duplicate functions/structs, `return` placement, and loop-only `break`/`continue`.
- **Compiler & VM (`src/vm.rs`):** Compiles AST directly to stack-based bytecode (`Op`) with integer-indexed local and global slots (no per-call `HashMap` lookups), behind an HMAC-authenticated `.wardc` cache. Supports checked `i64` arithmetic, floats, closures, structs, `try/catch` handler frames, and cooperative cancellation via `AtomicBool`. A shared `RunBudget` (atomic step counter + wall-clock deadline) spans top-level eval, callbacks, and `par.*` workers. There is no separate IR or native machine-code backend beyond the partial AOT C backend (`src/codegen_c.rs`).
- **Runtime Modules:** Pure JSON parser/serializer with finite floats (`src/json.rs`), pure FIPS 180-4 SHA-256 + HMAC-SHA256 (`src/crypto.rs`), linear-time NFA regex subset (`src/regex.rs`), local imports (`src/modules.rs`), local package registry/lockfile (`src/registry.rs`), gradual typechecker (`src/typecheck.rs`), formatter/linter/LSP (`src/fmt.rs`, `src/lint.rs`, `src/lsp.rs`), and test runner (`src/testing.rs`).
- **Effects Gate (`src/effects.rs`):** Central read-only trust boundary shared by the main VM and `par.*` worker threads. Enforces canonicalized component-wise path checks, symlink skipping during `fs.glob`, SSRF IP validation on `http.get`, minimal child env (`env_clear()`), `4 MB` stdout/stderr capture limits, execution timeouts, and fail-closed opt-in OS wrappers (`--unix-sandbox` / `--appcontainer`). On Unix, children run in their own process group and timeouts kill the group with bounded pipe drains.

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
> - **B. OS-level process isolation (Opt-in wrappers, not default):** `--appcontainer` (Windows AppContainer + Job Objects) and `--unix-sandbox` (Linux bubblewrap / macOS Seatbelt) wrap `exec` children when explicitly requested and **fail closed** if the backend is unavailable. There is no direct Landlock/seccomp syscall backend yet, and default execution is not OS-isolated.
> - **C. Child-process security (Host OS bound):** Once `allow exec("python")` is granted, that child binary runs with the OS user's permissions (unless an opt-in sandbox wrapper is active).

### Controls Implemented in `0.7.2`
- **Deny-by-default:** Scripts with declared capabilities fail closed unless `--dry-run`, `--allow-all`, or matching `--allow-*` flags are supplied.
- **Filesystem:** Component-wise `Path::starts_with` after canonicalization (blocks `../` traversal and `./src` vs. `./src2` prefix collisions). `fs.glob` uses `fs::symlink_metadata()` and skips symlinks. Lockfile package paths must stay inside the project root; symlinks are rejected in vendored package collection, and vendored SHA-256 is verified before import.
- **Networking (`http.get` / `http.request`):** Supports `http://` and `https://` via `rustls` + `webpki-roots` with redirects, chunked decoding, custom header maps (`http.request` optional 5th arg), per-read wall-clock deadlines, and exact host allowlist plus resolved IP validation (`is_disallowed_ssrf_ip`) blocking loopback, private, link-local, unspecified, multicast, broadcast, and IPv6 ULA/link-local addresses unless that exact literal IP is explicitly allowed. `http.serve` binds loopback only and uses traversal/symlink-safe static file serving.
- **Process execution:** Direct `Command::new(bin).args(args)` (no `sh -c` / `cmd /c`), `env_clear()` with minimal OS vars plus explicit `allow env.pass(...)`, per-call/default timeout with Windows `taskkill /T /F /PID` process-tree cleanup (Unix process-group kill), and `4 MB` per-stream stdout/stderr capture caps.
- **Resource & error limits (`0.7.2`):** One shared absolute step budget (`--max-steps`, default 5,000,000, hard cap 5,000,000,000) and wall-clock deadline (`--max-wall-ms`, default 60,000 ms, hard cap 86,400,000 ms) across eval, callbacks, and `par.*` workers; parser/value nesting cap 128; callback re-entry cap 16; nested `par.*` rejected; active `par.*` workers globally capped; `MAX_CALL_DEPTH = 64`; `MAX_RANGE_LEN = 1_000_000`; `MAX_SLEEP_MS = 60_000`; `MAX_STRING_BYTES = 16 MB`. `cap`, `limit`, `assert`, and `exit(code)` bypass `try/catch`; `exit()` is restricted to `0..=255`.
- **Bytecode cache integrity (`0.7.2`):** `.wardc` entries are HMAC-SHA256 authenticated with a per-user key (`.cache-key`, mode 0600 on Unix); Ward parses source and re-derives capabilities before accepting cached bytecode. Tampered/stale entries fall back to recompilation.
- **REPL hardening (`0.7.2`):** `~/.ward_profile` loads only when `WARD_PROFILE` opts in (`1`/`true`/`yes`/`on` or an explicit path); history file is mode 0600 on Unix; `export` rejects malformed keys/NUL; backslash escaping and `1 > 0`-style routing are fixed; `.ps1` respects system execution policy; REPL catches panics per line.
- **Imports/packages:** only the entry script may declare `allow`; imported modules declaring capabilities are rejected; lockfile path/checksum rules enforced at runtime (`src/modules.rs`, `src/registry.rs`).

### Known Security Limitations
- **Filesystem TOCTOU:** Canonicalization before opening is not race-free against concurrent filesystem mutation; kernel-level handle-relative opens (`openat2` / equivalents) are not implemented yet.
- **No external audit or production validation:** Ward has not undergone an independent security audit, formal verification, or real production-user validation.
- **Dry-run is a preview, not a sandbox.**
- **Remaining gaps:** no SQL/SQLite engine, partial AOT C backend (no closures/structs/collections), no Wasm target; the Linux direct Landlock/seccomp backend is not implemented (optional `bwrap` only); Blood comparison was not run locally because the Blood toolchain is missing.

Full details: [WARD_SECURITY_MODEL.md](WARD_SECURITY_MODEL.md) and [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

---

## Feature Maturity Matrix

| Feature | Status | Evidence |
| :--- | :--- | :--- |
| Lexer, recursive-descent parser, AST | Implemented (depth cap 128, duplicate struct rejection) | `src/lexer.rs`, `src/parser.rs`, `src/ast.rs`, `tests/audit_hardening.rs` |
| Static checker (caps, arity, closures, loop/return) | Implemented | `src/checker.rs`, `tests/cli.rs`, `tests/audit_hardening.rs` |
| Bytecode compiler & stack VM (checked ints, floats, closures, structs) | Implemented | `src/vm.rs`, `tests/cli.rs` |
| Capability permissions & granular CLI flags | Implemented | `src/effects.rs`, `src/main.rs`, `tests/cli.rs` |
| `--dry-run` preview & `ward caps` audit | Implemented | `src/effects.rs`, `src/main.rs`, `tests/cli.rs` |
| Filesystem ops (`read`/`write`/`append`/`read_chunk`/`write_bytes`/`list`/`exists`/`stat`/`glob`/`mkdir`/`copy`/`move`/`delete`) | Implemented | `src/effects.rs`, `tests/cli.rs`, `tests/real_world.rs` |
| Pure JSON (`parse`/`stringify`, finite floats) | Implemented | `src/json.rs`, `tests/cli.rs` |
| Pure SHA-256 + HMAC-SHA256 | Implemented | `src/crypto.rs`, RFC vectors in `tests/audit_hardening.rs` |
| Regex (linear-time Thompson NFA subset) | Implemented | `src/regex.rs`, `tests/cli.rs` |
| Local modules/imports | Partially implemented | `src/modules.rs` (local files + lockfile packages; no remote registry) |
| Local package registry + lockfile | Implemented (local only) | `src/registry.rs`, `tests/tooling_roadmap.rs`, `tests/audit_hardening.rs` |
| `exec`, `exec_timeout`, `par.exec` | Implemented | `src/effects.rs`, `src/vm.rs`, `tests/cli.rs` |
| `par.map`, `par.map_limit`, `par.map_timeout`, `par.filter` | Implemented | `src/vm.rs`, `tests/cli.rs`, shared budgets in `tests/audit_hardening.rs` |
| HTTP/HTTPS client (`http.get`, `http.post`, `http.put`, `http.delete`, `http.request`) with SSRF IP guard | Implemented (`rustls` + `webpki-roots`, redirects, chunked, custom headers) | `src/effects.rs`, `src/vm.rs`, `tests/cli.rs` |
| Loopback HTTP server (`http.serve`) | Implemented | `src/effects.rs`, live client test in `tests/audit_hardening.rs` |
| Interactive REPL (`ward` / `ward repl`) | Implemented on Windows raw console; line-based elsewhere | `src/shell.rs`, `src/main.rs` history/completion/profile opt-in (see `KNOWN_LIMITATIONS.md`) |
| `ward test` runner (unit + property, mocked effects) | Implemented | `src/testing.rs`, `tests/tooling_roadmap.rs` |
| Gradual type checker (`ward typecheck`) | Opt-in, conservative | `src/typecheck.rs`, `tests/tooling_roadmap.rs` |
| Formatter / linter / LSP | Implemented (single-document LSP) | `src/fmt.rs`, `src/lint.rs`, `src/lsp.rs`, `tests/tooling_roadmap.rs` |
| AOT C backend (`ward build`) | Partial | `src/codegen_c.rs`, `tests/perf_cache_build.rs`, `tests/audit_hardening.rs` |
| OS child isolation (`--appcontainer`, `--unix-sandbox`) | Opt-in wrappers, fail-closed; Linux direct Landlock/seccomp not implemented | `src/win_sandbox.rs`, `src/unix_sandbox.rs`, `src/effects.rs`, `tests/audit_hardening.rs` |
| Intermediate Representation (IR), Wasm target, SQL/SQLite | Not implemented | `KNOWN_LIMITATIONS.md` |

---

## Testing and Quality Assurance

- **Rust tests:** `cargo test` covers `tests/cli.rs`, `tests/real_world.rs`, `tests/tooling_roadmap.rs`, `tests/perf_cache_build.rs`, `tests/audit_hardening.rs`, `tests/security.rs`, and `tests/shell_and_platform.rs` (including `#[cfg(unix)]` tests). Internal unit tests cover crypto vectors and cache HMAC integrity.
- **Formatting & lint:** `cargo fmt --all -- --check` and `cargo clippy --all-targets -- -D warnings` enforced in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **CI matrix:** `ubuntu-latest`, `macos-latest`, and `windows-latest` plus `ward check` across `examples/**/*.ward`. See the Actions tab for the latest run details.
- **USLBS framework tests:** `python -m unittest discover -s uslbs/tests -v`.

---

## Performance and Benchmarks

The repository includes **USLBS** (`uslbs/`), a reproducible Python stdlib benchmark suite. Reports and raw samples live under `uslbs/results_050_full/`, `uslbs/results_heavy/`, and [`docs/BENCHMARKS_070.md`](docs/BENCHMARKS_070.md). Re-run `uslbs/runner.py` or `uslbs/heavy_bench.py` on your own hardware before drawing conclusions.

Cross-OS `v0.7.0` GitHub Actions summary (30 reps, 3 warmups):

| Platform | Ward Score | Bash | PowerShell (`pwsh`) | Windows PowerShell |
| --- | ---: | ---: | ---: | ---: |
| Ubuntu (`ubuntu-latest`) | 79.84/80 | 41.96/80 | 25.16/80 | unavailable |
| macOS (`macos-latest`) | 80.0/80 | 42.03/80 | 26.03/80 | 24.69/80 |
| Windows (`windows-latest`) | 80.0/80 | 28.56/80 | 26.44/80 | 25.31/80 |

*Caveats:*
- The `v0.7.0` harness did not isolate `WARD_CACHE_DIR`, so repeated invocations may have reused warm `.wardc` bytecode. Since `0.7.2`, `uslbs/runner.py`, `uslbs/heavy_bench.py`, and `uslbs/blood_compare.py` give every timed invocation a fresh empty `WARD_CACHE_DIR` (cold cache), so newer numbers are not directly comparable to the `v0.7.0` table above.
- Older Windows-only `v0.5.0` numbers are historical and remain in [`uslbs/results_050_full/report.md`](uslbs/results_050_full/report.md).
- Memory RSS is reported as `N/A` on Windows via Python stdlib. Blood comparison was not run locally because the Blood toolchain is not installed.

---

## Roadmap

No fixed release dates are promised; milestones advance on verified engineering completion.

1. **Implemented (`0.2-0.7.3`):** Bytecode VM, capability engine, `--dry-run`, granular grants, JSON (with floats), HTTP & HTTPS (`rustls` + `webpki-roots`) with redirects, chunked decoding, custom headers, and SSRF guard, `http.serve`, SHA-256/HMAC, regex subset, `try/catch`, bounded `par.*` concurrency with shared budgets, `fs.glob` symlink defense, `exec` output caps, cross-platform CI, modules/imports, local package registry/lockfile, `ward test`, `ward typecheck`, `fmt`/`lint`/LSP, partial AOT C backend, opt-in fail-closed Windows AppContainer / Unix sandbox wrappers, authenticated bytecode cache, REPL hardening (streaming `2>&1`, `PIPESTATUS`, `$(...)`, heredocs), and audit regression tests.
2. **Current focus (`0.7.x`):** Independent external security audit, adversarial filesystem/network tests, handle-relative TOCTOU hardening, cold-cache benchmark reruns, Blood comparison when the toolchain is available, and dogfooding on daily scripts.
3. **Planned (`0.8+`):** Held on the `0.7.x` line until Ward has a realistic chance of fully replacing PowerShell for the project's workflows. Candidates: SQL/SQLite integration, direct Landlock/seccomp backend on Linux, full AOT coverage, Wasm target, IR, and further REPL/tooling parity.
4. **Long-term research (`1.0`):** Independent security review, production-user validation, and a stable specification.

---

## Project Structure

```text
ward/
├── .github/workflows/ci.yml   # Windows, Ubuntu, macOS CI matrix
├── src/
│   ├── main.rs                # CLI, granular grants, REPL
│   ├── ast.rs                 # Span, WardError, Cap, AST enums
│   ├── lexer.rs               # Tokenizer with line:col spans
│   ├── parser.rs              # Recursive-descent parser (depth guard)
│   ├── checker.rs             # Static capability/arity/control checks
│   ├── effects.rs             # Single side-effect & policy gate
│   ├── json.rs                # Pure JSON parser & serializer (floats)
│   ├── crypto.rs              # Pure SHA-256 + HMAC-SHA256
│   ├── regex.rs               # Linear-time NFA regex subset
│   ├── vm.rs                  # Bytecode compiler, stack VM, par.* engine
│   ├── cache.rs               # HMAC-authenticated .wardc bytecode cache
│   ├── modules.rs             # Local/package import expansion
│   ├── registry.rs            # Local package registry + lockfile
│   ├── parser.rs, typecheck.rs, testing.rs, lsp.rs, fmt.rs, lint.rs
│   ├── codegen_c.rs           # Partial AOT C backend
│   ├── shell.rs               # Interactive shell tokenizer/builtins
│   └── win_sandbox.rs, unix_sandbox.rs, sandbox.rs
├── tests/
│   ├── cli.rs                 # Integration & security tests
│   ├── real_world.rs          # Repeatable real-world regression tests
│   ├── audit_hardening.rs     # Audit regressions (budgets, cache, lockfile, REPL)
│   ├── tooling_roadmap.rs     # test runner, typecheck, LSP, registry
│   ├── perf_cache_build.rs    # cache integrity, AOT emit/build
│   ├── security.rs            # sandbox report & capability tests
│   └── shell_and_platform.rs  # shell/platform behavior
├── examples/                  # Sample & real-world .ward scripts
├── docs/                      # CLI reference, benchmark reports, cheat sheet, spec
├── uslbs/                     # Cross-shell benchmark framework & reports
├── WARD_SECURITY_MODEL.md     # Threat model & findings status
├── KNOWN_LIMITATIONS.md       # Source-verified limits
├── CONCURRENCY.md             # par.* guide & guarantees
├── CHANGELOG.md               # Release history
└── MIGRATION_040_TO_050.md    # Historical upgrade guide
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
<summary><h2>AI Agent Reference (Compact Spec - Ward 0.7.3)</h2></summary>

- **Hard rules:** newline-delimited (no `;`); `"""..."""` multi-line raw strings supported; `i64` integers plus finite `f64` floats (no implicit coercion; `+` is int+int/float+float/str+str); no string interpolation; all `allow ...` headers must precede all statements, only in the entry file (imported modules may not declare capabilities); `let` is immutable unless `let mut`; closures `|x| ...` and structs are VM-only; `par.*` takes a string function name `"fn_name"` and rejects nested `par.*`; `//` line comments only.
- **Capabilities:** `allow fs.read("<p>")`, `allow fs.write("<p>")`, `allow env.read("<KEY>")`, `allow env.pass("<KEY>")`, `allow net.get("<host>")`, `allow net.serve("<port>")`, `allow proc.read("*")`, `allow proc.kill("*")`, `allow exec("<bin>")`.
- **Types:** `int`, `float`, `bool`, `string`, `list`, `map`, `struct`, `closure`, `result` (`{ ok, code, stdout, stderr }`), `null`. Prebound global: `args` (immutable `list<string>`).
- **Pure builtins:** `print(...)`, `len(x)`, `exit(code: 0..=255)`, `range(n|[a,b])`, `cwd()`, `which(bin)`, `json.parse(s)`, `json.stringify(v)`, `crypto.sha256(s)`, `regex.match/find/find_all/replace`, `assert`, `assert_eq`, `assert_ne`, `time.now()`, `time.sleep(ms)`, `path.join(a,b)`, `path.dirname(p)`, `path.basename(p)`, `path.ext(p)`, `path.abs(p)`.
- **Gated builtins:** `fs.read`, `fs.write`, `fs.append`, `fs.read_chunk`, `fs.write_bytes`, `fs.list`, `fs.exists`, `fs.stat`, `fs.glob`, `fs.mkdir`, `fs.copy`, `fs.move`, `fs.delete`, `env.get`, `http.get`, `http.serve(dir, port)` *(loopback `127.0.0.1` only, traversal/symlink-safe)*, `proc.list()` -> `[{pid, name}]`, `proc.kill(pid)` -> `bool`, `exec(bin, [args])`, `exec_timeout(bin, [args], ms)`.
- **CLI:** `ward run/eval [--dry-run] [--allow-all] [--max-steps <n>] [--max-wall-ms <ms>] [--appcontainer|--unix-sandbox] ...`; `ward eval -` reads code from stdin. Sandbox flags are opt-in and fail closed when the backend is unavailable.
- **Concurrency:** `par.map(list, fn)`, `par.map_limit(list, fn, n)`, `par.map_timeout(list, fn, ms)`, `par.filter(list, fn)`, `par.exec([[bin, arg...], ...])`.
- **Methods:** `string`: `len`, `trim`, `lower`, `upper`, `lines`, `split`, `replace`, `starts_with`, `ends_with`, `contains`, `reverse`, `slice`. `list`: `len`, `join`, `sort` (numeric-aware), `reverse`, `unique` (O(n)), `push` *(returns new list)*, `slice`. `map`: `len`, `keys`, `values`, `has`.
- **Errors:** `[kind] [line:col:] message`. Catchable: `io`, `json`, `math`, `net`, `exec`, `par`, `type`, `bounds`, `runtime`. **Uncatchable:** `cap`, `limit`, `assert`, `exit(code)` (including through `par.*`).
- **Hard limits:** `MAX_STEPS = 5_000_000` (`--max-steps` up to 5,000,000,000), wall-clock default 60,000 ms (`--max-wall-ms` up to 86,400,000), `MAX_CALL_DEPTH = 64`, parser/value nesting 128, callback re-entry 16, `MAX_WORKERS_CAP = 64`, `MAX_RANGE_LEN = 1_000_000`, `MAX_SLEEP_MS = 60_000`, `MAX_STRING_BYTES = 16 MB`, `MAX_EXEC_OUTPUT_BYTES = 4 MB` (per stream), `MAX_HTTP_BYTES = 4 MB`, `HTTP_TIMEOUT_SECS = 15`.

</details>

---

## License

MIT License — see [LICENSE](LICENSE). Copyright (c) 2026-2027 Shaurya Sanyal.

## Acknowledgements

Built using the Rust standard library and validated with the repository's `uslbs/` benchmark harness and GitHub Actions.
