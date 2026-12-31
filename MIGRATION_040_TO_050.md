# Migration Guide: Ward `0.4.0` -> `0.5.0`

## Breaking Changes
**None.** All valid Ward `0.4.0` scripts, `allow` capability headers, CLI flags, and exit codes remain backward compatible.

## New APIs in `0.5.0`
- `par.map(list, fn_name)` — bounded parallel map preserving deterministic order.
- `par.map_limit(list, fn_name, max_workers)` — explicit worker limit clamped to `[1, 64]`.
- `par.map_timeout(list, fn_name, timeout_ms)` — timeout with cooperative `AtomicBool` cancellation (including cancellable `time.sleep`).
- `par.filter(list, fn_name)` — deterministic parallel predicate filter.
- `par.exec(cmds_list)` — concurrent subprocess execution (`[[bin, arg1, ...], ...]`) through the single `Effects` gate.
- `exec_timeout(bin, args, timeout_ms)` — per-call timeout override for `exec`.

## Behavioral Changes
- On Windows, `exec` / `exec_timeout` expiration now terminates the entire child process tree via `taskkill /T /F /PID` instead of only the direct parent process.
- `ward version` reports `ward 0.5.0`.

## Known Limitations
- Worker threads inside `par.*` receive a snapshot of globals; mutations inside workers do not write back to parent globals.
- `http.get` remains plain `http://` only (`https://` returns an explicit error).
- `json.parse` rejects floating-point numbers (Ward currently only has `int`).
- The interactive REPL is line-based without persistent history or `--allow-*` launch flags.

## Install, Upgrade & Rollback
```bash
# Install or upgrade from source
cargo install --path . --force

# Verify installed version
ward version

# Rollback to an earlier git tag/commit if needed
git checkout <previous-commit>
cargo install --path . --force

# Uninstall
cargo uninstall ward
```
