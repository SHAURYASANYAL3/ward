# Ward 0.5.0 Concurrency Guide

Ward `0.5.0` runs parallel tasks on **bounded OS threads** (`std::thread::scope`) sharing immutable `Arc`-free scoped references to the compiled bytecode and read-only `Effects` capability gate. Every worker has its own stack, call frames, and globals snapshot — zero data races by construction.

## Default Limits
- Default workers: `min(available_parallelism, 8)`.
- Hard cap for `par.map_limit`: `[1, 64]`.
- Empty input lists spawn zero threads.

## Verified Examples

### Parallel map & deterministic ordering
```ward
fn square(x) { return x * x }
let out = par.map([1, 2, 3, 4], "square")
print(out.join(",")) // 1,4,9,16
```

### Bounded workers & filter
```ward
fn is_even(x) { return (x / 2) * 2 == x }
let sq = par.map_limit([1, 2, 3, 4], "square", 2)
let ev = par.filter([1, 2, 3, 4, 5, 6], "is_even")
```

### Timeout & cooperative cancellation
```ward
fn slow(x) {
  time.sleep(5000)
  return x
}
par.map_timeout([1, 2, 3, 4], "slow", 120)
```

### Concurrent subprocess execution (still capability-locked)
```ward
allow exec("git")
let rs = par.exec([
  ["git", "--version"],
  ["git", "--version"],
  ["git", "--version"],
])
print(rs.len(), rs[0].ok)
```

## Security & Error Guarantees
- Capability checks run identically inside every worker thread.
- `cap` and `limit` errors from workers remain **uncatchable** by `try / catch`.
- Normal worker failures cancel sibling tasks, wait for all threads to join, and report `task <index> failed: <message>`.
- On `exec` / `exec_timeout` expiration on Windows, the full child process tree is terminated via `taskkill /T /F /PID`.

## Known Limits
- Workers receive a snapshot of globals (they do not mutate top-level globals back in the parent).
- External child processes cannot be interrupted mid-syscall except via timeout termination.
