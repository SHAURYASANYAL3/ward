# Bash / PowerShell → Ward Cheat Sheet (v0.7.2)

Quick 1-page reference for the top 20 daily automation tasks.
All side effects in Ward require a matching `allow` header in the script **and** a runtime grant flag (or `--allow-all`).

| # | Task | Bash | PowerShell | Ward |
|---|---|---|---|---|
| 1 | Read file | `cat a.txt` | `Get-Content a.txt -Raw` | `let s = fs.read("a.txt")` |
| 2 | Write file | `printf hi > a.txt` | `Set-Content a.txt "hi"` | `fs.write("a.txt", "hi")` |
| 3 | Append file | `printf hi >> a.txt` | `Add-Content a.txt "hi"` | `fs.append("a.txt", "hi")` |
| 4 | File exists | `[ -e a.txt ]` | `Test-Path a.txt` | `fs.exists("a.txt")` |
| 5 | List directory | `ls src` | `Get-ChildItem src` | `fs.list("src")` |
| 6 | Glob files | `ls src/*.rs` | `Get-ChildItem src -Filter *.rs` | `fs.glob("src", "*.rs")` |
| 7 | Copy / move / delete | `cp / mv / rm` | `Copy/Move/Remove-Item` | `fs.copy(a, b)` / `fs.move(a, b)` / `fs.delete(a)` |
| 8 | File stat | `stat -c %s a.txt` | `(Get-Item a.txt).Length` | `fs.stat("a.txt")` |
| 9 | Create directory | `mkdir -p out` | `New-Item -ItemType Directory out` | `fs.mkdir("out")` |
| 10 | Path join / basename | `dirname`/`basename` | `Join-Path` / `Split-Path` | `path.join("a", "b")`, `path.basename(p)`, `path.dirname(p)` |
| 11 | `for` loop & range | `for i in {0..4}; do ...; done` | `foreach ($i in 0..4) { ... }` | `for i in range(5) { print(i) }` |
| 12 | `while` / `break` / `continue` | `while cond; do ...; done` | `while ($cond) { ... }` | `while cond { if done { break } }` |
| 13 | JSON parse / stringify | `jq . a.json` | `ConvertFrom-Json` / `ConvertTo-Json` | `json.parse(raw)` / `json.stringify(val)` |
| 14 | Regex match / replace | `grep -E` / `sed -E` | `-match` / `-replace` | `regex.match(pat, s)`, `regex.find(pat, s)`, `regex.find_all(pat, s)`, `regex.replace(pat, s, repl)` |
| 15 | Run command | `git status --short` | `git status --short` | `let r = exec("git", ["status", "--short"])` |
| 16 | Run with timeout | `timeout 5s git fetch` | `Start-Job` + `Wait-Job` | `let r = exec_timeout("git", ["fetch"], 5000)` |
| 17 | Read env var | `$HOME` | `$env:HOME` | `env.get("HOME")` |
| 18 | Pipes (interactive REPL) | `ls \| grep .rs` | `ls \| Select-String .rs` | `ls \| grep .rs` (in `ward` REPL; streams stdout) |
| 19 | Dry-run preview | *(none)* | `-WhatIf` (partial) | `ward run --dry-run script.ward` |
| 20 | OS sandbox (Windows) | *(none)* | *(none)* | `ward run --appcontainer --allow-exec git script.ward` |

## Common Workflow

```bash
ward caps script.ward                                    # 1. Inspect declared permissions
ward check script.ward                                   # 2. Static-check caps, arity, scope, compilation
ward run --dry-run script.ward                           # 3. Preview side effects without running
ward run --allow-fs-read ./src --allow-exec git script.ward
```

## Notes

- Capability headers must appear at the top of the file: `allow fs.read("./src")`, `allow fs.write("./out")`, `allow env.read("HOME")`, `allow exec("git")`, `allow net.get("example.com")`, `allow net.serve("8080")`.
- `exec` passes typed argument lists directly — no `sh -c` or `cmd /c` shell interpolation.
- `--appcontainer` (Windows) and `--unix-sandbox` (Linux bubblewrap / macOS Seatbelt) are opt-in OS isolation wrappers for child processes and **fail closed** when the backend is unavailable; check current host status with `ward sandbox`.
- Resource budgets: `--max-steps` (default 5,000,000) and `--max-wall-ms` (default 60,000) are shared across callbacks and `par.*` workers; nested `par.*` is rejected.
- Known gaps and threat boundaries: see [`../KNOWN_LIMITATIONS.md`](../KNOWN_LIMITATIONS.md) and [`../WARD_SECURITY_MODEL.md`](../WARD_SECURITY_MODEL.md).
