# Ward 0.4.0 -> 0.5.0 Compatibility Matrix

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
