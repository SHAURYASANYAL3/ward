# Ward Compatibility Matrix (0.5 → 0.7.2)

This matrix summarizes what changed between the `0.5.0` concurrency release and `0.7.2`.
The older `0.4.0 → 0.5.0` table is preserved at the bottom as historical reference.

## 0.7.2 Compatibility

| Feature Area | Behavior Change in 0.7.2 | Breaking? |
|---|---|---|
| CLI flags (`run`/`eval`) | Added `--max-wall-ms` (default 60,000; cap 86,400,000); existing `--max-steps` bounds unchanged | No (additive) |
| Resource limits | One shared absolute step + wall budget across callbacks and `par.*`; nested `par.*` rejected; callback re-entry cap 16; parser/value nesting cap 128 | Potentially (programs relying on unbounded recursion/nested par now fail cleanly) |
| Sandbox flags | `--unix-sandbox` / `--appcontainer` fail closed when backend unavailable | Yes for users who relied on silent fallback |
| `.filter` | Predicate must return strict `bool` | Yes for truthy non-bool predicates |
| `assert`, `assert_eq`, `assert_ne` | Failures are uncatchable (`[assert]`), including through `par.*` | Yes for code that caught assertions |
| `exit(code)` | Only `0..=255` accepted | Yes for out-of-range codes |
| Structs | Duplicate struct type definitions and duplicate fields rejected | Yes for previously tolerated duplicates |
| Imports | Imported modules may not declare `allow` capabilities; lockfile paths must stay inside project root; symlinks rejected | Yes for unsupported dependency capability headers |
| Bytecode cache | `.wardc` entries HMAC-SHA256 authenticated with per-user key; added `.cache-key`; source parsed and capabilities re-derived before cache use | Old caches are ignored and rebuilt |
| REPL profile | `~/.ward_profile` is opt-in via `WARD_PROFILE` | Yes for users expecting automatic profile loading |
| REPL shell | Backslash-escaping honored; bare `1 > 0` routes to Ward; `.ps1` respects system execution policy; history 0600 Unix | Mostly compatible; `-ExecutionPolicy Bypass` no longer forced |
| `ward typecheck` | Success message states it is a gradual typecheck with runtime-unchecked dynamic values | Output text only |
| `ward pkg` / lockfile | Path containment + checksum + symlink checks before import | Tightening |
| Language features | `0.7.0`/`0.7.1` additions remain: floats, regex, `http.serve`, AppContainer, `ward test`, `ward typecheck`, `ward lsp`, AOT `ward build`, `ward fmt`/`lint`, modules | No |

## 0.5.0 → 0.7.1 Feature Summary

| Feature Area | 0.5.0 | 0.7.1 |
|---|---|---|
| `par.*` concurrency | `map`, `map_limit`, `map_timeout`, `filter`, `exec` | Same, plus shared budgets/nested-par guards and strict bool `.filter` in 0.7.2 |
| Language | ints, strings, lists, maps, closures, structs | Added floats, regex subset, `http.serve`, `assert*`, `import` modules, `ward.pkg` registry |
| Tooling | core CLI + REPL | Added `ward test`, `typecheck`, `fmt`, `lint`, `lsp`, `pkg`, `build` (partial C AOT), `sandbox`, `verify`, `shell-profile` |
| Sandbox | language-level caps | Added opt-in Windows AppContainer and Unix sandbox wrapping (fail-closed since 0.7.2) |
| Tests | 20 integration tests | Expanded suite including `tests/tooling_roadmap.rs`, `tests/audit_hardening.rs`, cache/HMAC tests, USLBS tests |

## Historical: Ward 0.4.0 → 0.5.0

| Feature Area | Ward 0.4.0 | Ward 0.5.0 | Breaking? |
|---|---|---|---|
| `allow` capability headers | Supported | Unchanged | No |
| `let`, `let mut`, `=`, `if/else`, `for`, `while`, `break`, `continue`, `fn`, `return`, `try/catch` | Supported | Unchanged | No |
| `fs.*`, `env.*`, `http.get`, `json.*`, `path.*`, `time.*`, `crypto.sha256` | Supported | Unchanged | No |
| `exec(bin, args)` | Supported | Unchanged (process-tree cleanup improved on Windows timeout) | No |
| `exec_timeout(bin, args, timeout_ms)` | N/A | **New** | No |
| `par.map`, `par.map_limit`, `par.map_timeout`, `par.filter`, `par.exec` | N/A | **New** | No |
| CLI (`caps`, `check`, `eval`, `run`, `repl`, `version`, `help`) | Supported | Unchanged | No |
| Existing 20 integration tests | 20/20 pass | Must remain 20/20 pass | No |
