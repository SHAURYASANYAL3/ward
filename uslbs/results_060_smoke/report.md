# USLBS Benchmark Report

- **Timestamp (UTC):** 2027-01-01T02:25:20.900143+00:00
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
| STR-01 | 1 | Cold Startup + Print | 21.95 | 57.13 | 408.86 | 284.45 | 48.48 |
| RTM-01 | 1 | Loop Sum (1..5000) | 22.49 | 86.33 | 445.50 | 303.83 | 43.97 |
| CPU-01 | 1 | Recursive Fibonacci fib(18) | 21.43 | 240.03 | 505.54 | 706.13 | 57.02 |
| FS-01 | 2 | File Lifecycle (mkdir/write/copy/move/delete) | 26.22 | 283.58 | 466.35 | 306.82 | unsupported |
| PRC-01 | 2 | Subprocess Exec (git --version) | 89.48 | 115.15 | 363.12 | 265.76 | 113.97 |
| JSN-01 | 2 | JSON Parse + Field Access + Serialize | 20.59 | unsupported | 433.55 | 338.37 | 42.12 |
| ERR-01 | 2 | Error Handling & Recovery | 21.09 | 97.38 | 432.57 | 265.96 | 43.79 |
| TXT-01 | 3 | Log Analysis Scan (count ERROR lines) | 21.58 | 131.10 | 413.11 | 261.75 | 46.06 |
| PIP-01 | 3 | Recursive Tree Discovery (*.rs count) | 22.77 | 154.32 | 417.38 | 249.70 | 48.67 |
| DAT-01 | 4 | Structured JSON Dataset Filter & Count | 21.69 | unsupported | 444.13 | 331.44 | 42.70 |
| CON-01 | 5 | Parallel Task Fan-Out (4x 50ms tasks) | 70.34 | 231.47 | 519.61 | unsupported | 93.43 |

## Weighted Score Summary (normalized to 100; RSS N/A on Windows)
| Runtime | Raw | Norm /100 | Perf (45) | Caps (15) | Miss Penalty | Rel (10) | Sec (10) | XPL (5) | DX (5) | Confidence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| ward | **88.5/90** | **98.33** | 45.0 | 15.0 | -0.0 | 10.0 | 10.0 (6/6) | 4.0 | 4.5 | medium (<30 reps) |
| nu | **54.76/90** | **60.84** | 21.62 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | 5.0 | 4.5 | medium (<30 reps) |
| bash | **38.2/90** | **42.44** | 8.43 | 12.27 | -2.73 | 10.0 | 0.0 (0/1) | 4.5 | 3.0 | medium (<30 reps) |
| pwsh | **36.66/90** | **40.73** | 2.66 | 15.0 | -0.0 | 10.0 | 0.0 (0/1) | 5.0 | 4.0 | medium (<30 reps) |
| powershell | **32.75/90** | **36.39** | 3.61 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | 2.0 | 3.5 | medium (<30 reps) |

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
