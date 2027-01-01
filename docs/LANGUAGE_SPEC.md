# Ward 0.7.2 Language Specification

Only syntax verified in `src/lexer.rs`, `src/parser.rs`, `src/ast.rs`, and `src/vm.rs` is documented here.

## Capability Headers

All `allow` declarations must appear at the top of the file before executable statements:

```ward
allow fs.read("./src")
allow fs.write("./out")
allow env.read("HOME")
allow env.pass("CI")
allow net.get("example.com")
allow net.serve("8080")
allow proc.read("*")
allow proc.kill("*")
allow exec("git")
```

## Types & Literals

- Integers: 64-bit signed (`i64`).
- Floats: finite IEEE 754 `f64` literals (decimal/scientific), `json.parse`/`json.stringify`; ints remain exact.
- Booleans: `true`, `false`.
- Null: `null`.
- Strings: `"..."` (escaped) and `"""..."""` (multi-line raw).
- Lists: `[a, b, c]`; Maps: `{ "key": value, ... }`.
- Structs: `struct Name { field: type, ... }` (VM only; AOT C backend does not support structs).
- Closures: `|x| x + 1` (VM only; AOT does not support closures).
- Result: `{ ok, code, stdout, stderr }`.

## Bindings & Functions

```ward
let x = 1          // immutable
let mut y = 2      // mutable
y = y + x

fn add(a, b) {
  return a + b
}
```

`args` is a reserved built-in list of script arguments after `--`.

## Control Flow

- `if cond { ... } else { ... }`
- `for item in expr { ... }`
- `while cond { ... }`
- `break`, `continue` (only inside loops)
- `try { ... } catch e { ... }` (note: `[cap]`, `[limit]`, `[assert]` (`assert`/`assert_eq`/`assert_ne`), and `exit(code)` bypass `catch`)

## Operators

- Arithmetic: `+`, `-`, `*`, `/`
- Comparison: `==`, `!=`, `<`, `<=`, `>`, `>=`
- Logical: `&&`, `||`, `!`
- Null-coalescing: `??`

## Built-in Namespaces

- `fs.*`: `read`, `write`, `append`, `exists`, `list`, `glob`, `mkdir`, `copy`, `move`, `delete`, `stat`, `read_chunk`, `write_bytes`
- `env.*`: `get`
- `path.*`: `join`, `basename`, `dirname`, `ext`, `abs`
- `json.*`: `parse`, `stringify`
- `crypto.*`: `sha256` (and HMAC-SHA256 primitives used by the cache)
- `regex.*`: `match`, `find`, `find_all`, `replace` (linear-time NFA subset)
- `http.*`: `get` (plain HTTP, SSRF-checked), `serve` (loopback-only static files)
- `proc.*`: `list`, `kill`
- `par.*`: `map`, `map_limit`, `map_timeout`, `filter`, `exec` (nested `par.*` rejected)
- `time.*`: `now`, `sleep`
- Core: `print`, `range`, `exec`, `exec_timeout`, `exit`, `cwd`, `which`, `assert`, `assert_eq`, `assert_ne`
- Modules: `import "./local.ward"` and `import "<package>"` (resolved via `ward.lock`); only the entry file may declare `allow` capabilities.

## Limits (0.7.2)
- Shared step budget: default 5,000,000 (`--max-steps`, hard cap 5,000,000,000).
- Shared wall-clock deadline: default 60,000 ms (`--max-wall-ms`, hard cap 86,400,000 ms).
- Parser nesting depth 128; value nesting depth 128; callback re-entry 16; call depth 64; range length 1,000,000; `time.sleep` 60,000 ms; string size 16 MB.
- `exit(code)` accepts only `0..=255`; `.filter` predicates must return strict `bool`; duplicate struct definitions/fields are rejected.
