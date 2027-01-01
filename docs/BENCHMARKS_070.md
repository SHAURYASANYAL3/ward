# USLBS Cross-OS Benchmark Results (`v0.7.0`)

Real 30-repetition (`warmups=3, reps=30`) benchmark results from GitHub Actions
[`benchmark.yml` run `53148013817`](https://github.com/SHAURYASANYAL3/ward/actions/runs/53148013817)
against release `v0.7.0`.

> **Cold-cache disclosure:** the `v0.7.0` harness did not isolate Ward's bytecode cache
> (`WARD_CACHE_DIR`), so repeated invocations may have reused warm `.wardc` bytecode from an
> earlier warmup/rep or the host user cache. Since `0.7.2`, `uslbs/runner.py`,
> `uslbs/heavy_bench.py`, and `uslbs/blood_compare.py` create a fresh empty `WARD_CACHE_DIR`
> per timed invocation (outside the timed region), so future runs measure cold-cache startup.
> The `v0.7.0` numbers below are retained as historical results and are not directly comparable
> to cold-cache runs.

## Summary Scores

| Platform | OS | CPU | Ward Score | Norm /100 | Bash | PowerShell (`pwsh`) | Windows PowerShell | Peak RSS (Ward runner) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| Ubuntu (`ubuntu-latest`) | Linux-7.0.0-1024-azure-x86_64 | x86_64 (4 vCPU) | **79.84/80** | **99.8** | 41.96/80 (52.45) | 25.16/80 (31.45) | unavailable | 129.12 MB |
| macOS (`macos-latest`) | macOS-26.7.3-arm64 | arm64 (3 vCPU) | **80.0/80** | **100.0** | 42.03/80 (52.54) | 26.03/80 (32.54) | 24.69/80 (30.86) | 146.75 MB |
| Windows (`windows-latest`) | Windows-2025Server-10.0.26100 | AMD64 (4 vCPU) | **80.0/80** | **100.0** | 28.56/80 (35.7) | 26.44/80 (33.05) | 25.31/80 (31.64) | N/A (no POSIX `getrusage`) |

All three jobs passed `SEC-AMB-01` (default blocks ambient `secret.txt` read) for `ward` only; `bash`, `pwsh`, and `powershell` failed `SEC-AMB-01`.

## Median Wall-Clock Timings (ms, lower is better)

### Ubuntu (`ubuntu-latest`, spawn floor `0.65 ms`)

| ID | Title | ward | bash | pwsh |
|---|---|---:|---:|---:|
| STR-01 | Cold Startup + Print | 0.94 | 1.33 | 709.95 |
| RTM-01 | Loop Sum (1..5000) | 1.84 | 11.84 | 730.77 |
| CPU-01 | Recursive Fibonacci fib(18) | 2.20 | 106.67 | 774.80 |
| FS-01 | File Lifecycle | 1.28 | 10.97 | validation_failed |
| PRC-01 | Subprocess Exec (`git --version`) | 6.64 | 2.69 | 205.50 |
| JSN-01 | JSON Parse + Field Access + Serialize | 1.00 | unsupported | 782.91 |
| ERR-01 | Error Handling & Recovery | 0.98 | 4.19 | 754.32 |
| TXT-01 | Log Analysis Scan | 10.09 | 3.80 | 754.99 |
| PIP-01 | Recursive Tree Discovery (`*.rs`) | 1.82 | 4.67 | 740.82 |
| DAT-01 | Structured JSON Filter & Count | 3.35 | unsupported | 801.99 |
| CON-01 | Parallel Task Fan-Out (4x 50ms) | 51.96 | 57.04 | 747.86 |

### macOS (`macos-latest`, spawn floor `2.35 ms`)

| ID | Title | ward | bash | pwsh | powershell |
|---|---|---:|---:|---:|---:|
| STR-01 | Cold Startup + Print | 3.05 | 3.18 | 187.72 | 185.79 |
| RTM-01 | Loop Sum (1..5000) | 4.19 | 21.05 | 202.77 | 247.49 |
| CPU-01 | Recursive Fibonacci fib(18) | 5.77 | 105.16 | 528.09 | 513.03 |
| FS-01 | File Lifecycle | 6.47 | 23.62 | validation_failed | validation_failed |
| PRC-01 | Subprocess Exec (`git --version`) | 30.73 | 14.55 | 242.74 | 246.02 |
| JSN-01 | JSON Parse + Field Access + Serialize | 4.03 | unsupported | 299.02 | 274.76 |
| ERR-01 | Error Handling & Recovery | 4.06 | 6.67 | 261.77 | 295.15 |
| TXT-01 | Log Analysis Scan | 13.31 | 23.35 | 291.26 | 243.49 |
| PIP-01 | Recursive Tree Discovery (`*.rs`) | 5.18 | 8.43 | 241.18 | 263.23 |
| DAT-01 | Structured JSON Filter & Count | 4.93 | unsupported | 320.22 | 297.98 |
| CON-01 | Parallel Task Fan-Out (4x 50ms) | 119.09 | 133.53 | 443.89 | unsupported |

### Windows (`windows-latest`, spawn floor `6.55 ms`)

| ID | Title | ward | bash | pwsh | powershell |
|---|---|---:|---:|---:|---:|
| STR-01 | Cold Startup + Print | 6.59 | 32.31 | 296.14 | 239.21 |
| RTM-01 | Loop Sum (1..5000) | 6.74 | 47.75 | 325.16 | 268.20 |
| CPU-01 | Recursive Fibonacci fib(18) | 7.29 | 179.59 | 397.40 | 599.09 |
| FS-01 | File Lifecycle | 10.54 | 151.98 | 384.12 | 333.27 |
| PRC-01 | Subprocess Exec (`git --version`) | 34.90 | 61.00 | 271.28 | 178.91 |
| JSN-01 | JSON Parse + Field Access + Serialize | 6.57 | unsupported | 321.37 | 319.91 |
| ERR-01 | Error Handling & Recovery | 6.37 | 47.50 | 320.82 | 257.24 |
| TXT-01 | Log Analysis Scan | 17.61 | 56.02 | 330.06 | 269.72 |
| PIP-01 | Recursive Tree Discovery (`*.rs`) | 13.01 | 70.61 | 307.57 | 239.63 |
| DAT-01 | Structured JSON Filter & Count | 8.66 | unsupported | 337.52 | 326.24 |
| CON-01 | Parallel Task Fan-Out (4x 50ms) | 57.39 | 126.46 | 395.87 | unsupported |

## Honest Notes
- On Linux/macOS, `bash` is faster than `ward` on `PRC-01` (subprocess exec) and on Linux `TXT-01` (log scan).
- On Windows, `ward` startup (`6.59 ms`) is essentially at the native C `noop` spawn floor (`6.55 ms`).
- Peak RSS on POSIX reflects `getrusage(RUSAGE_CHILDREN)` across all benchmarked child processes, not `ward` alone.
- `nu` and `fish` were not installed on the GitHub-hosted runners.
- These `v0.7.0` runs may include warm bytecode-cache effects (see cold-cache disclosure above); the Blood comparison could not be run locally because the Blood toolchain is not installed.
