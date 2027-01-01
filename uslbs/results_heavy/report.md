# Ward Heavy Benchmark Report

- **OS:** Windows-11-10.0.26300-SP0 (AMD64)
- **Ward:** `ward 0.7.0`
- **Blood:** `unavailable`
- **C compiler:** `gcc`
- **Iterations:** warmups=3, reps=30

| ID | Workload | ward_run | ward_build | c_native | blood_run | blood_bin |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| CPU-02 | Recursive Fibonacci fib(38) | skipped | 62.91 ms (p95 77.59) | 62.56 ms (p95 76.12) | unavailable | unavailable |
| RTM-02 | Loop Sum 1..10,000,000 | 104.84 ms (p95 141.66) | 10.48 ms (p95 13.87) | 11.41 ms (p95 15.61) | unavailable | unavailable |
| FS-02 | Large File I/O (8 MiB read + SHA-256 + write + read) | 96.28 ms (p95 130.27) | 70.70 ms (p95 89.90) | n/a | unavailable | unavailable |
| JSN-02 | JSON parse/filter/serialize (100k records) | 341.16 ms (p95 385.20) | n/a | n/a | unavailable | unavailable |
| CON-02 | Parallel Fan-Out (8 tasks x 25 ms) | 39.70 ms (p95 42.31) | n/a | n/a | unavailable | unavailable |

## Notes
- `ward_run` is the bytecode VM; `ward_build` is the AOT-compiled native binary (`ward build`).
- `c_native` is an equivalent C program compiled with `-O3` as a native-code reference.
- `blood_run`/`blood_bin` are only run when a `blood` toolchain is available.
- Raw per-repetition samples are in `raw_samples.csv`; full stats are in `report.json`.
- CPU-02 (`fib(38)`) is intentionally not run under the bytecode VM (step budget / runtime);
  it is evaluated through `ward build` AOT against native and Blood binaries.
