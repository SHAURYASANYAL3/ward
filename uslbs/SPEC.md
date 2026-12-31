# USLBS Benchmark Specification

## Primary Rules
1. Never fabricate or extrapolate benchmark results.
2. Separate startup latency (`STR-01`) from work execution; distinguish native builtins from external process spawns.
3. Missing runtimes are recorded as `unavailable`; missing language features are recorded as `unsupported` and penalized fairly in compatibility/capability scoring — never hidden.
4. All security tests run non-destructively against isolated temporary directories and harmless payloads.
5. Every reported metric traces back to its benchmark ID and raw measurement list in `report.json`.

## Modules (16)
1. `STR` Startup Latency
2. `RTM` Runtime Core (arithmetic, loops, functions)
3. `MEM` Memory Consumption (reported via `rusage` on POSIX; `null` on Windows stdlib)
4. `CPU` CPU Utilization & Compute
5. `FS` File-System Operations & Traversal
6. `PRC` Process Spawning & Exit Codes
7. `PIP` Pipeline Throughput
8. `CON` Concurrency (tracked explicitly; `unsupported` when runtime lacks native concurrency)
9. `DAT` Structured Data Processing
10. `JSN` JSON Parsing & Serialization
11. `TXT` Text Processing & Scanning
12. `NET` Networking (loopback HTTP only, no external internet dependency)
13. `ERR` Error Handling & Propagation
14. `SEC` Security & Reliability (non-destructive isolation checks)
15. `XPL` Cross-Platform Compatibility Matrix
16. `RWL` Real-World Workloads (backup, log analysis, tree walk)

## Difficulty Levels (5)
- **Level 1 (Foundation):** startup, arithmetic/loops, functions, strings, lists, basic file I/O.
- **Level 2 (Advanced):** directory traversal, env vars, subprocess `exec`, error handling, JSON, text scanning, exit codes.
- **Level 3 (Professional):** large log scan (50k lines), structured data transform, multi-step file lifecycle, dependency/backup workflow.
- **Level 4 (Extreme):** large directory tree (500 files), heavy JSON/text throughput, parameterized scale runs.
- **Level 5 (God Tier):** fault injection (malformed inputs, missing files, timeouts), security isolation (path traversal, command injection, env leak, uncatchable cap denial).

## Weighted 100-Point Scoring System
| Category | Weight | Source |
|---|---:|---|
| Execution performance | 15 | Geometric-mean speed ratio vs fastest measured competitor across `RTM`, `CPU`, `PRC` |
| Startup performance | 10 | Median ratio on `STR-01` |
| Memory efficiency | 10 | Peak RSS ratio when measured; marked `low confidence` / neutral if unavailable on OS |
| Pipeline performance | 10 | `PIP` / `TXT` streaming & filtering ratio |
| Data processing | 10 | `DAT` + `JSN` ratio |
| Language capabilities | 15 | Fraction of executable benchmarks supported |
| Reliability | 10 | Pass rate on `ERR` + validation accuracy |
| Security | 10 | Pass rate on `SEC` suite |
| Cross-platform support | 5 | Documented platform support matrix |
| Developer experience | 5 | Transparent rubric (dry-run/audit, structured errors, inline eval, REPL) |

Performance and capability leaderboards are **always reported separately** alongside confidence indicators.
