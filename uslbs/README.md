# USLBS — Ultimate Shell Language Benchmark Suite

Independent, reproducible, zero-dependency (Python 3 stdlib) benchmark framework evaluating **Ward** against **GNU Bash**, **Microsoft PowerShell (`pwsh` / Windows PowerShell 5.1)**, **Nushell**, and **Fish**.

## Structure

- `SPEC.md` — 16 modules, 5 difficulty levels, 100-point weighted scoring rubric, and honesty rules.
- `adapters.py` — Runtime detection, version probing, and configurable command adapters (supports `ward`, `bash`, `pwsh`, `powershell`, `nu`, `fish`).
- `datasets.py` — Deterministic input dataset generator (logs, JSON records, directory trees) created in isolated temp directories.
- `benchmarks.py` — Declarative benchmark catalog with unique IDs, per-language equivalents, output validators, and non-destructive security tests.
- `stats.py` — Median, mean, sample stdev, p95, 95% confidence interval, performance ratios, and weighted scoring.
- `report.py` — Emits `report.json`, `report.csv`, `report.md`, and self-contained `report.html` (with inline SVG bar charts).
- `runner.py` — Automated runner handling environment detection, warmups, repeated measurements, timeouts, crashes, validation, and report generation.
- `tests/test_uslbs.py` — Automated tests for the benchmark framework itself.

## Usage

```bash
# Detect installed runtimes and host specs
python uslbs/runner.py detect

# List all registered benchmark IDs and levels
python uslbs/runner.py list

# Run a quick smoke pass (fewer reps) or full microbenchmark pass (30 reps)
python uslbs/runner.py run --profile smoke --out uslbs/results
python uslbs/runner.py run --profile full --out uslbs/results

# Filter by level or module ID prefix
python uslbs/runner.py run --levels 1,2 --reps 10 --out uslbs/results
```

## Reproducibility & Troubleshooting

- All datasets and file-mutation tests run inside a fresh temporary directory per run and are cleaned up afterward.
- Never silently skips failures: timeouts, non-zero exits, validation mismatches, and missing runtimes are recorded explicitly in `report.json`.
- If `bash` points to an unconfigured WSL stub on Windows, `adapters.py` automatically falls back to Git Bash (`C:\Program Files\Git\bin\bash.exe`) when present; otherwise `bash` is marked `unavailable`.
- Windows `CreateProcess` adds ~20 ms to every spawned binary; compare `ward` against `pwsh`/`powershell`/`bash` on identical spawn rules, and inspect raw data in `report.json`.
- Peak RSS and CPU time are collected via `resource.getrusage` on POSIX when available and reported as `null` when unavailable on Windows stdlib without external dependencies.
