# Ward 0.7.2 Concurrency Guide

Ward runs parallel tasks on **bounded OS threads** (`std::thread::scope`) sharing immutable `Arc`-free scoped references to the compiled bytecode and read-only `Effects` capability gate. Every worker has its own stack, call frames, and globals snapshot - zero data races by construction.

## Default Limits
- Default workers: `min(available_parallelism, 8)`.
- Hard cap for `par.map_limit`: `[1, 64]`.
- Global cap on concurrently active `par.*` worker threads (`MAX_PAR_ACTIVE_WORKERS = 64`).
- Empty input lists spawn zero threads.
- `--max-steps` (default 5,000,000) and `--max-wall-ms` (default 60,000) define one shared absolute step counter and wall-clock deadline for the whole evaluation, including every `par.*` worker (workers cannot reset or multiply the budget).
- Nested `par.*` calls (a `par.*` invocation from inside a worker or callback) are rejected immediately with `[limit]`.
- Callback re-entry is capped at 16 (`MAX_CALLBACK_REENTRY_DEPTH`); value nesting is capped at 128.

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
- `cap`, `limit`, `exit(code)`, and `assert`/`assert_eq`/`assert_ne` failures (`[assert]`) remain **uncatchable** by `try / catch`, including when raised inside `par.*` workers or callbacks.
- Normal worker failures cancel sibling tasks, wait for all threads to join, and report `task <index> failed: <message>`.
- On `exec` / `exec_timeout` expiration on Windows, the full child process tree is terminated via `taskkill /T /F /PID`. On Unix, children run in their own process group and the process group is killed on timeout/cancellation; output pipes are drained by bounded reader threads.
- `par.filter` and `.filter` require strict `bool` predicates; non-bool results raise `[type]`.

## Known Limits
- Workers receive a snapshot of globals (they do not mutate top-level globals back in the parent).
- External child processes cannot be interrupted mid-syscall except via timeout termination.
- Parallelism is OS-thread based (no async runtime); external child process stdout/stderr is still capped at 4 MB per stream by default (`--max-exec-output-mb`).
