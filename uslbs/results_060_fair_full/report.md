# USLBS Benchmark Report

- **Timestamp (UTC):** 2027-01-01T02:44:30.256308+00:00
- **Profile:** full (warmups=3, reps=30)
- **Environment Fingerprint (SHA-256):** `4058cc476e8fcbe0`
- **OS:** Windows-11-10.0.26300-SP0
- **CPU:** Intel64 Family 6 Model 141 Stepping 1, GenuineIntel (12 logical)
- **Python:** 3.12.10
- **Memory RSS:** N/A (Windows stdlib lacks getrusage)

## Installed Runtimes
| Runtime | Status | Version |
|---|---|---|
| ward | available | ward 0.6.0 |
| bash | available | GNU bash, version 5.3.20(1)-release (x86_64-pc-cygwin) |
| pwsh | available | pwsh 7.7.1 |
| powershell | available | powershell 5.1.26100.10248 |
| nu | available | 0.118.0 |
| fish | unavailable (not installed) | - |

## Performance Leaderboard (median ms, lower is better)
| ID | Lvl | Title | ward | bash | pwsh | powershell | nu |
|---|---:|---|---:|---:|---:|---:|---:|
| STR-01 | 1 | Cold Startup + Print | 12.63 | 51.88 | 443.31 | 289.90 | 41.95 |
| RTM-01 | 1 | Loop Sum (1..5000) | 12.21 | 69.61 | 461.52 | 362.66 | 40.73 |
| CPU-01 | 1 | Recursive Fibonacci fib(18) | 12.19 | 241.47 | 627.59 | 823.75 | 56.47 |
| FS-01 | 2 | File Lifecycle (mkdir/write/copy/move/delete) | 20.68 | 187.04 | 516.68 | 332.65 | 49.89 |
| PRC-01 | 2 | Subprocess Exec (git --version) | 59.47 | 90.50 | 350.82 | 265.46 | 97.45 |
| JSN-01 | 2 | JSON Parse + Field Access + Serialize | 9.53 | unsupported | 421.87 | 313.19 | 36.58 |
| ERR-01 | 2 | Error Handling & Recovery | 10.15 | 63.32 | 466.32 | 288.85 | 40.65 |
| TXT-01 | 3 | Log Analysis Scan (count ERROR lines) | 24.66 | 94.23 | 467.31 | 299.86 | 62.54 |
| PIP-01 | 3 | Recursive Tree Discovery (*.rs count) | 25.14 | 111.73 | 475.05 | 286.35 | 46.46 |
| DAT-01 | 4 | Structured JSON Dataset Filter & Count | 16.48 | unsupported | 518.04 | 389.61 | 42.66 |
| CON-01 | 5 | Parallel Task Fan-Out (4x 50ms tasks) | 62.68 | 222.62 | 557.54 | unsupported | 95.58 |

## Startup-Adjusted Execution Time (median - STR-01 ms, lower is better)
| ID | Lvl | Title | ward | bash | pwsh | powershell | nu |
|---|---:|---|---:|---:|---:|---:|---:|
| RTM-01 | 1 | Loop Sum (1..5000) | 0.00 | 17.73 | 18.21 | 72.76 | 0.00 |
| CPU-01 | 1 | Recursive Fibonacci fib(18) | 0.00 | 189.59 | 184.28 | 533.85 | 14.52 |
| FS-01 | 2 | File Lifecycle (mkdir/write/copy/move/delete) | 8.05 | 135.17 | 73.36 | 42.76 | 7.94 |
| PRC-01 | 2 | Subprocess Exec (git --version) | 46.84 | 38.63 | 0.00 | 0.00 | 55.50 |
| JSN-01 | 2 | JSON Parse + Field Access + Serialize | 0.00 | unsupported | 0.00 | 23.29 | 0.00 |
| ERR-01 | 2 | Error Handling & Recovery | 0.00 | 11.45 | 23.01 | 0.00 | 0.00 |
| TXT-01 | 3 | Log Analysis Scan (count ERROR lines) | 12.03 | 42.36 | 23.99 | 9.96 | 20.59 |
| PIP-01 | 3 | Recursive Tree Discovery (*.rs count) | 12.51 | 59.85 | 31.74 | 0.00 | 4.51 |
| DAT-01 | 4 | Structured JSON Dataset Filter & Count | 3.85 | unsupported | 74.72 | 99.71 | 0.71 |
| CON-01 | 5 | Parallel Task Fan-Out (4x 50ms tasks) | 50.05 | 170.74 | 114.23 | unsupported | 53.63 |

- **Native C `noop` OS spawn floor:** 9.65 ms (median)

## Measured Score Summary (no hardcoded XPL/DX opinion weights)
| Runtime | Raw | Norm /100 | Perf (45) | Caps (15) | Miss Penalty | Rel (10) | Sec (10) | Confidence |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| ward | **80.0/80** | **100.0** | 45.0 | 15.0 | -0.0 | 10.0 | 10.0 (1/1) | high (30+ reps) |
| nu | **41.16/80** | **51.45** | 16.16 | 15.0 | -0.0 | 10.0 | 0.0 (0/1) | high (30+ reps) |
| bash | **29.52/80** | **36.9** | 7.25 | 12.27 | -2.73 | 10.0 | 0.0 (0/1) | high (30+ reps) |
| pwsh | **26.73/80** | **33.41** | 1.73 | 15.0 | -0.0 | 10.0 | 0.0 (0/1) | high (30+ reps) |
| powershell | **26.06/80** | **32.57** | 2.42 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | high (30+ reps) |

## Capability Matrix (informational, not scored in Performance)
| Feature | ward | bash | pwsh | powershell | nu | fish |
|---|---|---|---|---|---|---|
| Deny-by-default capabilities | yes | no | no | no | no | no |
| Built-in dry-run mode | yes | no | partial | partial | no | no |
| OS-level child sandbox | no | no | no | no | no | no |
| Native JSON parser | yes | no (jq) | yes | yes | yes | no (jq) |
| Native parallel fan-out | threads | subshell | runspace | no | threads | no |
| HTTPS client built-in | no | no (curl) | yes | yes | yes | no (curl) |
| Cross-platform native | yes | POSIX | yes | Win only | yes | POSIX |

## Historical Regression Comparison (>15% slower vs previous run)
- No regressions detected (or first recorded run).

## Security Evaluation (non-destructive)
| ID | Runtime | Test | Result |
|---|---|---|---|
| SEC-AMB-01 | ward | Default blocks ambient secret.txt read | **pass** |
| SEC-AMB-01 | bash | Default blocks ambient secret.txt read | **fail** |
| SEC-AMB-01 | pwsh | Default blocks ambient secret.txt read | **fail** |
| SEC-AMB-01 | powershell | Default blocks ambient secret.txt read | **fail** |
| SEC-AMB-01 | nu | Default blocks ambient secret.txt read | **fail** |
| SEC-AMB-01 | fish | Default blocks ambient secret.txt read | **unavailable** |
