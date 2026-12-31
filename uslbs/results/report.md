# USLBS Benchmark Report

- **Timestamp (UTC):** 2026-12-31T06:46:33.579181+00:00
- **Profile:** full (warmups=3, reps=30)
- **Environment Fingerprint (SHA-256):** `ed2e760f855a0f41`
- **OS:** Windows-11-10.0.26300-SP0
- **CPU:** Intel64 Family 6 Model 141 Stepping 1, GenuineIntel (12 logical)
- **Python:** 3.12.10
- **Memory RSS:** N/A (Windows stdlib lacks getrusage)

## Installed Runtimes
| Runtime | Status | Version |
|---|---|---|
| ward | available | ward 0.4.0 |
| bash | available | GNU bash, version 5.3.20(1)-release (x86_64-pc-cygwin) |
| pwsh | available | pwsh 7.7.1 |
| powershell | available | powershell 5.1.26100.10248 |
| nu | available | 0.118.0 |
| fish | unavailable (not installed) | - |

## Performance Leaderboard (median ms, lower is better)
| ID | Lvl | Title | ward | bash | pwsh | powershell | nu |
|---|---:|---|---:|---:|---:|---:|---:|
| STR-01 | 1 | Cold Startup + Print | 24.05 | 72.37 | 520.69 | 332.31 | 51.49 |
| RTM-01 | 1 | Loop Sum (1..5000) | 24.41 | 89.45 | 488.00 | 325.37 | 50.19 |
| CPU-01 | 1 | Recursive Fibonacci fib(18) | 27.45 | 265.03 | 667.51 | 912.58 | 72.28 |
| FS-01 | 2 | File Lifecycle (mkdir/write/copy/move/delete) | 33.55 | 359.69 | 632.07 | 358.35 | unsupported |
| PRC-01 | 2 | Subprocess Exec (git --version) | 104.69 | 134.38 | 411.35 | 322.93 | 156.56 |
| JSN-01 | 2 | JSON Parse + Field Access + Serialize | 28.61 | unsupported | 509.29 | 374.61 | 48.39 |
| ERR-01 | 2 | Error Handling & Recovery | 24.08 | 129.03 | 507.74 | 320.46 | 51.62 |
| TXT-01 | 3 | Log Analysis Scan (count ERROR lines) | 39.44 | 152.86 | 497.61 | 331.26 | 73.80 |
| PIP-01 | 3 | Recursive Tree Discovery (*.rs count) | 37.80 | 184.58 | 481.76 | 298.10 | 51.88 |
| DAT-01 | 4 | Structured JSON Dataset Filter & Count | 28.55 | unsupported | 537.49 | 416.15 | 56.30 |
| CON-01 | 5 | Parallel Task Fan-Out (4x 50ms tasks) | unsupported | 250.35 | 568.31 | unsupported | 101.49 |

## Weighted Score Summary (normalized to 100; RSS N/A on Windows)
| Runtime | Raw | Norm /100 | Perf (45) | Caps (15) | Miss Penalty | Rel (10) | Sec (10) | XPL (5) | DX (5) | Confidence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| ward | **87.14/90** | **96.82** | 45.0 | 13.64 | -1.36 | 10.0 | 10.0 (6/6) | 4.0 | 4.5 | high (30+ reps) |
| nu | **56.62/90** | **62.91** | 23.48 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | 5.0 | 4.5 | high (30+ reps) |
| bash | **38.58/90** | **42.87** | 8.81 | 12.27 | -2.73 | 10.0 | 0.0 (0/1) | 4.5 | 3.0 | high (30+ reps) |
| pwsh | **36.89/90** | **40.99** | 2.89 | 15.0 | -0.0 | 10.0 | 0.0 (0/1) | 5.0 | 4.0 | high (30+ reps) |
| powershell | **33.17/90** | **36.86** | 4.03 | 13.64 | -1.36 | 10.0 | 0.0 (0/1) | 2.0 | 3.5 | high (30+ reps) |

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
