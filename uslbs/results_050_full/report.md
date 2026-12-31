# USLBS Benchmark Report

- **Timestamp (UTC):** 2026-12-31T07:12:33.022203+00:00
- **Profile:** full (warmups=3, reps=30)
- **Environment Fingerprint (SHA-256):** `56e01747f6909c92`
- **OS:** Windows-11-10.0.26300-SP0
- **CPU:** Intel64 Family 6 Model 141 Stepping 1, GenuineIntel (12 logical)
- **Python:** 3.12.10
- **Memory RSS:** N/A (Windows stdlib lacks getrusage)

## Installed Runtimes
| Runtime | Status | Version |
|---|---|---|
| ward | available | ward 0.5.0 |
| bash | available | GNU bash, version 5.3.20(1)-release (x86_64-pc-cygwin) |
| pwsh | available | pwsh 7.7.1 |
| powershell | available | powershell 5.1.26100.10248 |
| nu | available | 0.118.0 |
| fish | unavailable (not installed) | - |

## Performance Leaderboard (median ms, lower is better)
| ID | Lvl | Title | ward | bash | pwsh | powershell | nu |
|---|---:|---|---:|---:|---:|---:|---:|
| STR-01 | 1 | Cold Startup + Print | 27.79 | 64.81 | 468.41 | 313.73 | 50.35 |
| RTM-01 | 1 | Loop Sum (1..5000) | 25.49 | 87.90 | 484.06 | 312.97 | 48.43 |
| CPU-01 | 1 | Recursive Fibonacci fib(18) | 23.56 | 257.61 | 645.99 | 839.67 | 64.25 |
| FS-01 | 2 | File Lifecycle (mkdir/write/copy/move/delete) | 29.84 | 324.06 | 544.41 | 355.73 | unsupported |
| PRC-01 | 2 | Subprocess Exec (git --version) | 103.94 | 132.07 | 400.85 | 312.57 | 136.78 |
| JSN-01 | 2 | JSON Parse + Field Access + Serialize | 26.49 | unsupported | 549.27 | 435.59 | 61.29 |
| ERR-01 | 2 | Error Handling & Recovery | 27.39 | 116.70 | 511.11 | 321.36 | 61.96 |
| TXT-01 | 3 | Log Analysis Scan (count ERROR lines) | 42.64 | 164.44 | 485.08 | 337.78 | 77.62 |
| PIP-01 | 3 | Recursive Tree Discovery (*.rs count) | 40.06 | 186.87 | 588.41 | 386.48 | 69.52 |
| DAT-01 | 4 | Structured JSON Dataset Filter & Count | 30.31 | unsupported | 598.32 | 441.41 | 62.91 |
| CON-01 | 5 | Parallel Task Fan-Out (4x 50ms tasks) | 77.13 | 308.72 | 605.84 | unsupported | 100.06 |

## Weighted Score Summary (normalized to 100; RSS N/A on Windows)
| Runtime | Raw | Norm /100 | Perf (45) | Caps (15) | Miss Penalty | Rel (10) | Sec (10) | XPL (5) | DX (5) | Confidence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| ward | **88.5/90** | **98.33** | 45.0 | 15.0 | -0.0 | 10.0 | 10.0 (6/6) | 4.0 | 4.5 | high (30+ reps) |
| nu | **56.22/90** | **62.47** | 23.08 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | 5.0 | 4.5 | high (30+ reps) |
| bash | **39.56/90** | **43.96** | 9.79 | 12.27 | -2.73 | 10.0 | 0.0 (0/1) | 4.5 | 3.0 | high (30+ reps) |
| pwsh | **36.93/90** | **41.03** | 2.93 | 15.0 | -0.0 | 10.0 | 0.0 (0/1) | 5.0 | 4.0 | high (30+ reps) |
| powershell | **33.16/90** | **36.84** | 4.02 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | 2.0 | 3.5 | high (30+ reps) |

## Historical Regression Comparison (>15% slower vs previous run)
- No regressions detected (or first recorded run).

## Security Evaluation (non-destructive)
| ID | Runtime | Test | Result |
|---|---|---|---|
| SEC-01 | ward | Path traversal blocked (../secret.txt) | **pass** |
| SEC-02 | ward | try/catch cannot swallow capability denial | **pass** |
| SEC-03 | ward | Fail-closed without grant flags | **pass** |
| SEC-04 | ward | Dry-run performs zero file writes | **pass** |
| SEC-05 | ward | Command injection rejected (string args) | **pass** |
| SEC-06 | ward | Undeclared env var access denied | **pass** |
| SEC-C1 | bash | Default blocks ambient secret.txt read | **fail** |
| SEC-C2 | pwsh | Default blocks ambient secret.txt read | **fail** |
| SEC-C3 | powershell | Default blocks ambient secret.txt read | **fail** |
| SEC-C4 | nu | Default blocks ambient secret.txt read | **fail** |
