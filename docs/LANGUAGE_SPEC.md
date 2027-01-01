# Ward 0.6.0 Language Specification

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

- Integers: 64-bit signed (`i64`) — no floats in 0.6.0.
- Booleans: `true`, `false`.
- Null: `null`.
- Strings: `"..."` (escaped) and `"""..."""` (multi-line raw).
- Lists: `[a, b, c]`.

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
- `try { ... } catch e { ... }` (note: `[cap]`, `[limit]`, and `exit(code)` bypass `catch`)

## Operators

- Arithmetic: `+`, `-`, `*`, `/`
- Comparison: `==`, `!=`, `<`, `<=`, `>`, `>=`
- Logical: `&&`, `||`, `!`
- Null-coalescing: `??`

## Built-in Namespaces

- `fs.*`: `read`, `write`, `append`, `exists`, `list`, `glob`, `mkdir`, `copy`, `move`, `delete`, `stat`
- `env.*`: `get`
- `path.*`: `join`, `basename`, `dirname`, `ext`, `abs`
- `json.*`: `parse`, `stringify`
- `crypto.*`: `sha256`
- `http.*`: `get` (plain HTTP, SSRF-checked), `serve` (loopback-only static files)
- `proc.*`: `list`, `kill`
- `par.*`: `map`, `map_timeout`, `exec`
- `time.*`: `sleep`, `now_ms`
- Core: `print`, `range`, `exec`, `exec_timeout`, `exit`, `cwd`, `which`
