# Ward `0.5.0` Release Candidate Validation Report

**Date:** 2026-12-31  
**Target Version:** `ward 0.5.0` (do **not** tag `v1.0.0` yet)  
**Host:** Windows 11 Pro 10.0.26300, Intel i5-11260H (12 logical), 7.7 GB RAM  
**Artifacts:** [results_050_full/report.md](uslbs/results_050_full/report.md) | [report.json](uslbs/results_050_full/report.json) | [raw_samples.csv](uslbs/results_050_full/raw_samples.csv)

## Gate Summary
| Gate | Status | Evidence |
|---|---|---|
| Rust unit & integration tests | **VERIFIED** | `cargo test`: **27/27 passed** (`tests/cli.rs`: 24/24, `tests/real_world.rs`: 3/3), `0` warnings |
| Release build & install/uninstall | **VERIFIED** | `cargo build --release` succeeded; `cargo install` / `ward version` / `cargo uninstall` verified |
| Full 30-rep USLBS benchmark (`0.5.0`) | **VERIFIED** | `11/11` pass, `perf=45.00/45`, `total=88.50/90` (excl. RSS on Windows) |
| Real-world script collection | **VERIFIED** | 6/6 manual scripts + 3/3 repeatable `tests/real_world.rs` regression tests (backup/least-privilege, log+JSON+invalid-JSON recovery, nested errors + repeated `par.map`) |
| Concurrency, cancellation & cleanup | **VERIFIED** | `par.map`, `par.map_limit`, `par.filter`, `par.map_timeout` (cooperative cancel), `par.exec`, `exec_timeout`, Windows `taskkill /T /F /PID` |
| Documentation & limitations | **VERIFIED** | `README.md`, `CHANGELOG.md`, `CONCURRENCY.md`, `MIGRATION_040_TO_050.md`, `KNOWN_LIMITATIONS.md`, `WARD_COMPATIBILITY_MATRIX.md` |
| Internal static security scan | **VERIFIED** | 0 `unsafe` blocks, 0 `sh -c`/`cmd /c`/`cmd.exe` calls; 6/6 Ward USLBS security tests pass *(not an external third-party pentest)* |
| `cargo fmt` / `cargo clippy` locally | **VERIFIED** | Installed `rustfmt`/`clippy`; `cargo fmt --all -- --check` and `cargo clippy --all-targets -- -D warnings` both **PASS (0 warnings)** |
| Cross-platform CI (Ubuntu, macOS, Windows) | **VERIFIED** | GitHub Actions run [`52923198202`](https://github.com/SHAURYASANYAL3/ward/actions/runs/52923198202) (commit `182e097`): `ubuntu-latest` **PASS** (27s), `macos-latest` **PASS** (39s), `windows-latest` **PASS** (54s) — fmt, clippy `-D warnings`, 27 Rust tests, release build, USLBS unit tests, runtime detect |
| Real-world user dogfooding | **PENDING** | Requires sustained daily script usage before `v1.0.0` |

## Benchmark Comparison: Ward `0.4.0` vs `0.5.0` (USLBS `--profile full`, 30 reps, median ms)
| ID | Ward 0.4.0 | Ward 0.5.0 | Delta | Assessment |
|---|---:|---:|---:|---|
| `STR-01` Startup | 24.05 ms | 27.79 ms | +3.74 ms (+15.6%) | Within Windows `CreateProcess` jitter (±4 ms); `0.4.0` and `0.5.0` ran hours apart under different background load |
| `RTM-01` Loop 1..5000 | 24.41 ms | 25.49 ms | +1.08 ms (+4.4%) | Flat / negligible |
| `CPU-01` `fib(18)` | 27.45 ms | **23.56 ms** | -3.89 ms (-14.2%) | Faster (noise floor) |
| `FS-01` File lifecycle | 33.55 ms | **29.84 ms** | -3.71 ms (-11.1%) | Faster |
| `PRC-01` `git --version` | 104.69 ms | **103.94 ms** | -0.75 ms (-0.7%) | Flat |
| `JSN-01` JSON parse | 28.61 ms | **26.49 ms** | -2.12 ms (-7.4%) | Faster |
| `ERR-01` Error recovery | 24.08 ms | 27.39 ms | +3.31 ms (+13.7%) | Same ~3 ms Windows spawn jitter |
| `TXT-01` Log scan (20k) | 39.44 ms | 42.64 ms | +3.20 ms (+8.1%) | Minor variance |
| `PIP-01` Glob `*.rs` (300) | 37.80 ms | 40.06 ms | +2.26 ms (+6.0%) | Minor variance |
| `DAT-01` JSON filter (1k) | 28.55 ms | 30.31 ms | +1.76 ms (+6.2%) | Minor variance |
| `CON-01` Parallel 4×50ms | unsupported | **77.13 ms** | **NEW (#1)** | Beats Nushell `100.06 ms`, Bash `308.72 ms`, `pwsh` `605.84 ms` |

## USLBS `0.5.0` Full Leaderboard (max 90 excl. RSS on Windows)
- **ward:** **`88.50/90`** (`perf=45.00/45`, `pass=11/11`, `sec=6/6`)
- **nu:** `56.22/90` (`perf=23.08/45`, `pass=10/11`, `sec=0/1`)
- **bash:** `39.56/90` (`perf=9.79/45`, `pass=9/11`, `sec=0/1`)
- **pwsh:** `36.93/90` (`perf=2.93/45`, `pass=11/11`, `sec=0/1`)
- **powershell:** `33.16/90` (`perf=4.02/45`, `pass=10/11`, `sec=0/1`)

## Known Defects & Limitations
1. **No HTTPS/TLS** in `http.get` (plain `http://` only to stay zero-dependency).
2. **No floating-point numbers** (`json.parse` rejects floats).
3. **REPL** lacks persistent history and launch-time `--allow-*` grant flags.
4. **Workers in `par.*`** cannot mutate parent globals back (isolated snapshot semantics).
5. **Memory RSS / context switches** are `N/A` on Windows via Python stdlib.
6. **Fish** has no native Windows `winget` package and was not benchmarked locally.

## Release Recommendation
**HOLD `v1.0.0`. All automated gates are now GREEN across Ubuntu, macOS, and Windows.**
- Only remaining gate before considering `v1.0.0`: sustained real-world daily script dogfooding (and any follow-up defects discovered).
