# USLBS Benchmark Report

- **Timestamp (UTC):** 2027-01-01T02:28:21.574747+00:00
- **Profile:** smoke (warmups=1, reps=3)
- **Environment Fingerprint (SHA-256):** `52e0aa1f5a8dc052`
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
| STR-01 | 1 | Cold Startup + Print | 22.41 | 62.32 | 450.06 | 288.25 | 47.80 |
| RTM-01 | 1 | Loop Sum (1..5000) | 23.24 | 90.41 | 498.01 | 367.35 | 44.80 |
| CPU-01 | 1 | Recursive Fibonacci fib(18) | 21.19 | 241.33 | 611.98 | 784.94 | 55.48 |
| FS-01 | 2 | File Lifecycle (mkdir/write/copy/move/delete) | 27.48 | 287.37 | 550.85 | 375.66 | 63.37 |
| PRC-01 | 2 | Subprocess Exec (git --version) | 137.27 | 133.51 | 416.44 | 306.25 | 125.39 |
| JSN-01 | 2 | JSON Parse + Field Access + Serialize | 22.70 | unsupported | 509.50 | 364.48 | 47.19 |
| ERR-01 | 2 | Error Handling & Recovery | 23.71 | 116.72 | 469.01 | 276.77 | 41.87 |
| TXT-01 | 3 | Log Analysis Scan (count ERROR lines) | 22.89 | 127.24 | 431.36 | 353.02 | 58.19 |
| PIP-01 | 3 | Recursive Tree Discovery (*.rs count) | 27.74 | 185.04 | 464.69 | 280.10 | 50.80 |
| DAT-01 | 4 | Structured JSON Dataset Filter & Count | 23.35 | unsupported | 484.56 | 383.36 | 45.54 |
| CON-01 | 5 | Parallel Task Fan-Out (4x 50ms tasks) | 74.41 | 281.72 | 586.33 | unsupported | 101.83 |

## Startup-Adjusted Execution Time (median - STR-01 ms, lower is better)
| ID | Lvl | Title | ward | bash | pwsh | powershell | nu |
|---|---:|---|---:|---:|---:|---:|---:|
| RTM-01 | 1 | Loop Sum (1..5000) | 0.83 | 28.09 | 47.95 | 79.11 | 0.00 |
| CPU-01 | 1 | Recursive Fibonacci fib(18) | 0.00 | 179.01 | 161.92 | 496.69 | 7.67 |
| FS-01 | 2 | File Lifecycle (mkdir/write/copy/move/delete) | 5.07 | 225.05 | 100.78 | 87.42 | 15.56 |
| PRC-01 | 2 | Subprocess Exec (git --version) | 114.86 | 71.19 | 0.00 | 18.00 | 77.58 |
| JSN-01 | 2 | JSON Parse + Field Access + Serialize | 0.29 | unsupported | 59.44 | 76.23 | 0.00 |
| ERR-01 | 2 | Error Handling & Recovery | 1.30 | 54.40 | 18.95 | 0.00 | 0.00 |
| TXT-01 | 3 | Log Analysis Scan (count ERROR lines) | 0.48 | 64.92 | 0.00 | 64.78 | 10.38 |
| PIP-01 | 3 | Recursive Tree Discovery (*.rs count) | 5.33 | 122.72 | 14.63 | 0.00 | 2.99 |
| DAT-01 | 4 | Structured JSON Dataset Filter & Count | 0.94 | unsupported | 34.50 | 95.11 | 0.00 |
| CON-01 | 5 | Parallel Task Fan-Out (4x 50ms tasks) | 52.00 | 219.40 | 136.27 | unsupported | 54.02 |

- **Native C `noop` OS spawn floor:** 22.61 ms (median)

## Measured Score Summary (no hardcoded XPL/DX opinion weights)
| Runtime | Raw | Norm /100 | Perf (45) | Caps (15) | Miss Penalty | Rel (10) | Sec (10) | Confidence |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| ward | **80.0/80** | **100.0** | 45.0 | 15.0 | -0.0 | 10.0 | 10.0 (1/1) | medium (<30 reps) |
| nu | **47.61/80** | **59.51** | 22.61 | 15.0 | -0.0 | 10.0 | 0.0 (0/1) | medium (<30 reps) |
| bash | **30.77/80** | **38.46** | 8.5 | 12.27 | -2.73 | 10.0 | 0.0 (0/1) | medium (<30 reps) |
| pwsh | **27.6/80** | **34.5** | 2.6 | 15.0 | -0.0 | 10.0 | 0.0 (0/1) | medium (<30 reps) |
| powershell | **27.14/80** | **33.92** | 3.5 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | medium (<30 reps) |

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
