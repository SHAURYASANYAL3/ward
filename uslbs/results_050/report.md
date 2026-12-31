# USLBS Benchmark Report

- **Timestamp (UTC):** 2026-12-31T06:57:39.629066+00:00
- **Profile:** smoke (warmups=1, reps=3)
- **Environment Fingerprint (SHA-256):** `7ebe3b7870afdc25`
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
| STR-01 | 1 | Cold Startup + Print | 45.87 | 130.55 | 990.31 | 680.76 | 64.00 |
| RTM-01 | 1 | Loop Sum (1..5000) | 27.97 | 113.59 | 580.08 | 440.15 | 63.35 |
| CPU-01 | 1 | Recursive Fibonacci fib(18) | 29.98 | 314.18 | 1417.74 | 1348.57 | 88.84 |
| FS-01 | 2 | File Lifecycle (mkdir/write/copy/move/delete) | 39.52 | 395.98 | 1275.22 | 1038.51 | unsupported |
| PRC-01 | 2 | Subprocess Exec (git --version) | 235.87 | 290.51 | 1111.47 | 601.73 | 168.60 |
| JSN-01 | 2 | JSON Parse + Field Access + Serialize | 26.94 | unsupported | 574.50 | 478.89 | 55.65 |
| ERR-01 | 2 | Error Handling & Recovery | 23.38 | 129.76 | 500.50 | 398.26 | 50.24 |
| TXT-01 | 3 | Log Analysis Scan (count ERROR lines) | 26.91 | 155.11 | 471.10 | 317.63 | 55.33 |
| PIP-01 | 3 | Recursive Tree Discovery (*.rs count) | 27.22 | 184.72 | 480.97 | 305.30 | 51.24 |
| DAT-01 | 4 | Structured JSON Dataset Filter & Count | 27.76 | unsupported | 507.60 | 377.98 | 47.60 |
| CON-01 | 5 | Parallel Task Fan-Out (4x 50ms tasks) | 73.12 | 246.65 | 554.04 | unsupported | 98.24 |

## Weighted Score Summary (normalized to 100; RSS N/A on Windows)
| Runtime | Raw | Norm /100 | Perf (45) | Caps (15) | Miss Penalty | Rel (10) | Sec (10) | XPL (5) | DX (5) | Confidence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| ward | **88.5/90** | **98.33** | 45.0 | 15.0 | -0.0 | 10.0 | 10.0 (6/6) | 4.0 | 4.5 | medium (<30 reps) |
| nu | **58.77/90** | **65.3** | 25.63 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | 5.0 | 4.5 | medium (<30 reps) |
| bash | **38.01/90** | **42.23** | 8.24 | 12.27 | -2.73 | 10.0 | 0.0 (0/1) | 4.5 | 3.0 | medium (<30 reps) |
| pwsh | **36.3/90** | **40.33** | 2.3 | 15.0 | -0.0 | 10.0 | 0.0 (0/1) | 5.0 | 4.0 | medium (<30 reps) |
| powershell | **32.34/90** | **35.93** | 3.2 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | 2.0 | 3.5 | medium (<30 reps) |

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
