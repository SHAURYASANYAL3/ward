# Ward Revival Audit (0.6.0)

Baseline audit of the actual `D:\New_lang` repository at `8721765`.

## Architecture Verified on Disk

- `src/lib.rs` — library entry exposing all modules for tests and tools.
- `src/ast.rs` — AST, `Cap` capability enum, `Span`, `WardError`.
- `src/lexer.rs` — tokenizer including `"""..."""` raw multi-line strings.
- `src/parser.rs` — recursive-descent parser for headers, statements, expressions.
- `src/checker.rs` — static capability, loop-control, and function-arity checks.
- `src/vm.rs` — stack-based bytecode compiler, `check_compile`, VM execution, `par.*`.
- `src/effects.rs` — central runtime trust boundary (fs, env, net, proc, exec).
- `src/crypto.rs` — pure-Rust SHA-256.
- `src/json.rs` — zero-dependency JSON parser and serializer.
- `src/fmt.rs` — canonical 2-space source formatter (`ward fmt [--check]`).
- `src/lint.rs` — static linter (`W001`–`W006`, `ward lint [--deny-warnings]`).
- `src/sandbox.rs` — honest OS isolation detector (`ward sandbox`).
- `src/main.rs` — CLI dispatcher and interactive REPL.

## Key Security Controls Present

- Deny-by-default capability declarations + explicit CLI `--allow-*` grants.
- Component-wise path normalization and 16-hop dangling symlink resolution.
- `fs.read` capped at 16 MB; string concatenation capped at 16 MB.
- `exec` direct argv spawning (no shell interpolation), cleared environment + `allow env.pass`, 4 MB stdout/stderr cap with immediate kill, Windows `taskkill` fallback to `child.kill()`.
- `http.get` CRLF/userinfo rejection, IPv4/IPv6 SSRF blocking (including IPv4-mapped IPv6, TEST-NET-2/3, NAT64 `64:ff9b::/96`), `User-Agent: ward/<ver>`, `[limit]` on >4 MB responses.
- `ward check` runs full `checker::check` + `vm::check_compile`.

## Open Gaps (Honest)

- Plain `http://` only (no TLS/`https://`).
- No OS-level child-process sandbox (`Landlock`/`AppContainer`/`Seatbelt` not implemented).
- No floats (`f64`), map literals, closures, regex, or module imports.
- Single-threaded loopback-only `http.serve`.
- `proc.read("*")` / `proc.kill("*")` are host-wide when granted.
