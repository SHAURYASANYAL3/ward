"""USLBS automated benchmark runner CLI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Allow running directly as `python uslbs/runner.py`.
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import adapters
import benchmarks
import datasets
import report
import stats


PROFILES = {
    "smoke": {"warmups": 1, "reps": 3, "log_lines": 2000, "tree_files": 50, "json_records": 200},
    "standard": {"warmups": 2, "reps": 10, "log_lines": 5000, "tree_files": 100, "json_records": 500},
    "full": {"warmups": 3, "reps": 30, "log_lines": 20000, "tree_files": 300, "json_records": 1000},
}


def detect_environment() -> dict[str, Any]:
    if os.name == "nt":
        mem_note = "N/A (Windows stdlib lacks getrusage)"
    else:
        mem_note = "POSIX getrusage(RUSAGE_CHILDREN) peak RSS"
    return {
        "os": platform.platform(),
        "system": platform.system(),
        "cpu": platform.processor() or platform.machine(),
        "logical_cpus": os.cpu_count() or 1,
        "python": platform.python_version(),
        "memory_rss_mb": None,
        "memory_note": mem_note,
    }


def measure_native_noop_ms(root: Path, warmups: int, reps: int) -> float | None:
    """Compile and time a minimal C noop binary to measure the host OS spawn floor."""
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        return None
    src = root / "noop.c"
    exe = root / ("noop.exe" if os.name == "nt" else "noop")
    src.write_text('#include <stdio.h>\nint main(void){puts("ok");return 0;}\n', encoding="utf-8")
    try:
        comp = subprocess.run([cc, "-O2", str(src), "-o", str(exe)], capture_output=True, timeout=15)
        if comp.returncode != 0 or not exe.exists():
            return None
        for _ in range(max(1, warmups)):
            run_once([str(exe)], root, 5.0)
        samples = []
        for _ in range(max(1, reps)):
            rc, ms, _out, _err, timed_out = run_once([str(exe)], root, 5.0)
            if not timed_out and rc == 0:
                samples.append(ms)
        if not samples:
            return None
        return stats.compute_stats(samples)["median_ms"]
    except Exception:
        return None


def measure_peak_rss_mb() -> float | None:
    if os.name == "nt":
        return None
    try:
        import resource
        ru = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        # macOS reports bytes; Linux reports kilobytes.
        mb = (ru / (1024.0 * 1024.0)) if sys.platform == "darwin" else (ru / 1024.0)
        return round(mb, 2)
    except Exception:
        return None


def compute_fingerprint(
    env_info: dict[str, Any],
    runtimes: dict[str, Any],
    profile_name: str,
    reps: int,
    bench_ids: list[str],
) -> str:
    payload = {
        "os": env_info["os"],
        "cpu": env_info["cpu"],
        "logical_cpus": env_info["logical_cpus"],
        "python": env_info["python"],
        "profile": profile_name,
        "reps": reps,
        "runtimes": {k: v.version for k, v in sorted(runtimes.items())},
        "bench_ids": sorted(bench_ids),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def run_once(cmd: list[str], cwd: Path, timeout_s: float) -> tuple[int | None, float, str, str, bool]:
    # Fairness: every timed invocation gets a fresh, empty WARD_CACHE_DIR so
    # Ward never reuses warm compiled bytecode across warmups or reps, and
    # results are not polluted by the host user's cache. Other runtimes
    # ignore this variable.
    with tempfile.TemporaryDirectory(prefix="ward_cold_cache_") as cold_cache:
        env = os.environ.copy()
        env["WARD_CACHE_DIR"] = cold_cache
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            out, err = proc.communicate(timeout=timeout_s)
            ms = (time.perf_counter() - t0) * 1000.0
            return proc.returncode, ms, out, err, False
        except subprocess.TimeoutExpired:
            ms = (time.perf_counter() - t0) * 1000.0
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    capture_output=True,
                )
            else:
                proc.kill()
            try:
                proc.communicate(timeout=2)
            except Exception:
                pass
            return None, ms, "", "", True


def execute_suite(
    profile_name: str,
    out_dir: Path,
    ward_bin: str | None = None,
    levels: set[int] | None = None,
    id_prefix: str | None = None,
    reps_override: int | None = None,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    prof = PROFILES[profile_name]
    warmups = prof["warmups"]
    reps = reps_override if reps_override is not None else prof["reps"]

    env_info = detect_environment()
    runtimes = adapters.detect_runtimes(ward_bin=ward_bin)
    available_langs = [name for name, info in runtimes.items() if info.available]

    all_benches = benchmarks.build_benchmarks()
    selected = [
        b for b in all_benches
        if (levels is None or b.level in levels)
        and (id_prefix is None or b.id.startswith(id_prefix))
    ]

    results: list[dict[str, Any]] = []
    sec_results: list[dict[str, Any]] = []
    native_baseline_ms: float | None = None

    with tempfile.TemporaryDirectory(prefix="uslbs_") as tmp:
        root = Path(tmp)
        native_baseline_ms = measure_native_noop_ms(root, warmups, reps)
        if native_baseline_ms is not None:
            print(f"  [NOOP]   native-c    -> {native_baseline_ms:.2f} ms (OS spawn floor)", flush=True)
        data = datasets.generate_datasets(
            root,
            log_lines=prof["log_lines"],
            tree_files=prof["tree_files"],
            json_records=prof["json_records"],
        )
        scripts_dir = root / "scripts"
        scripts_dir.mkdir()

        for bench in selected:
            for lang in available_langs:
                fn = bench.scripts.get(lang)
                if fn is None:
                    results.append({
                        "benchmark_id": bench.id,
                        "module": bench.module,
                        "level": bench.level,
                        "title": bench.title,
                        "lang": lang,
                        "status": "unsupported",
                        "samples_ms": [],
                        "stats": stats.compute_stats([]),
                        "note": bench.note,
                    })
                    continue

                ext = adapters.file_ext_for(lang)
                script_path = scripts_dir / f"{bench.id}_{lang}{ext}"
                script_path.write_text(fn(data), encoding="utf-8", newline="\n")
                cmd = runtimes[lang].build_cmd(str(script_path), root)  # type: ignore[misc]

                # Warmups
                failed_status = None
                fail_note = ""
                for _ in range(warmups):
                    rc, _ms, out, err, timed_out = run_once(cmd, root, timeout_s)
                    if timed_out:
                        failed_status = "timeout"
                        fail_note = f"timed out after {timeout_s}s"
                        break
                    if rc != 0:
                        failed_status = "error"
                        fail_note = (err or out).strip()[:200]
                        break
                    if not bench.validate(out):
                        failed_status = "validation_failed"
                        fail_note = f"unexpected output: {out.strip()[:120]}"
                        break

                samples: list[float] = []
                if failed_status is None:
                    for _ in range(reps):
                        rc, ms, out, err, timed_out = run_once(cmd, root, timeout_s)
                        if timed_out:
                            failed_status = "timeout"
                            fail_note = f"timed out after {timeout_s}s"
                            break
                        if rc != 0:
                            failed_status = "error"
                            fail_note = (err or out).strip()[:200]
                            break
                        if not bench.validate(out):
                            failed_status = "validation_failed"
                            fail_note = f"unexpected output: {out.strip()[:120]}"
                            break
                        samples.append(round(ms, 3))

                results.append({
                    "benchmark_id": bench.id,
                    "module": bench.module,
                    "level": bench.level,
                    "title": bench.title,
                    "lang": lang,
                    "status": "ok" if failed_status is None else failed_status,
                    "samples_ms": samples,
                    "stats": stats.compute_stats(samples),
                    "note": fail_note or bench.note,
                })
                st_str = (
                    f"{results[-1]['stats']['median_ms']:.2f} ms"
                    if failed_status is None
                    else failed_status
                )
                print(f"  [{bench.id}] {lang:<11} -> {st_str}", flush=True)

        # Non-destructive security evaluation (Ward)
        for st in benchmarks.build_security_tests():
            info = runtimes.get(st.lang)
            if not info or not info.available or not info.executable:
                sec_results.append({"id": st.id, "lang": st.lang, "title": st.title, "status": "unavailable"})
                continue
            sp = scripts_dir / f"{st.id}_{st.lang}{adapters.file_ext_for(st.lang)}"
            sp.write_text(st.script_fn(data), encoding="utf-8", newline="\n")
            if st.lang == "ward":
                cmd = [info.executable, "run", *st.extra_args, str(sp)]
            else:
                cmd = info.build_cmd(str(sp), root)  # type: ignore[misc]
            rc, _ms, out, err, timed_out = run_once(cmd, root, timeout_s)
            ok = (not timed_out) and rc is not None and st.expect_pass(rc, out, err, data)
            sec_results.append({
                "id": st.id,
                "lang": st.lang,
                "title": st.title,
                "status": "pass" if ok else "fail",
                "returncode": rc,
            })

    peak_rss_mb = measure_peak_rss_mb()
    if peak_rss_mb is not None:
        env_info["memory_rss_mb"] = peak_rss_mb
    scoring = stats.score_results(results, available_langs, sec_results, memory_measured=False)
    fingerprint = compute_fingerprint(env_info, runtimes, profile_name, reps, [b.id for b in selected])

    # Load previous history snapshot for regression detection
    hist_dir = out_dir / "history"
    hist_dir.mkdir(parents=True, exist_ok=True)
    prev_files = sorted(hist_dir.glob("*.json"))
    prev_payload = None
    if prev_files:
        try:
            prev_payload = json.loads(prev_files[-1].read_text(encoding="utf-8"))
        except Exception:
            prev_payload = None
    regressions = stats.compare_history(prev_payload, results)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    payload = {
        "schema_version": "2.0",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment_fingerprint": fingerprint,
        "profile": profile_name,
        "warmups": warmups,
        "reps": reps,
        "environment": env_info,
        "runtimes": {
            k: {"executable": v.executable, "version": v.version, "available": v.available, "note": v.note}
            for k, v in runtimes.items()
        },
        "results": results,
        "security_results": sec_results,
        "capability_matrix": benchmarks.CAPABILITY_MATRIX,
        "native_baseline_ms": native_baseline_ms,
        "scoring": scoring,
        "regressions": regressions,
    }
    snap_path = hist_dir / f"{stamp}_{profile_name}.json"
    snap_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    written = report.write_reports(payload, out_dir)
    written["history_snapshot"] = snap_path
    payload["report_files"] = {k: str(v) for k, v in written.items()}
    return payload


def main() -> int:
    ap = argparse.ArgumentParser(description="USLBS — Ultimate Shell Language Benchmark Suite")
    sub = ap.add_subparsers(dest="command", required=True)

    p_det = sub.add_parser("detect", help="Detect host specs and installed shell runtimes")
    p_det.add_argument("--ward-bin", default=None)

    sub.add_parser("list", help="List all benchmark IDs")

    p_run = sub.add_parser("run", help="Run benchmark suite and emit reports")
    p_run.add_argument("--profile", choices=list(PROFILES.keys()), default="smoke")
    p_run.add_argument("--out", default=str(HERE / "results"))
    p_run.add_argument("--ward-bin", default=None)
    p_run.add_argument("--levels", default=None, help="Comma-separated levels e.g. 1,2,3")
    p_run.add_argument("--prefix", default=None, help="Filter benchmark ID prefix e.g. STR-")
    p_run.add_argument("--reps", type=int, default=None)
    p_run.add_argument("--timeout", type=float, default=30.0)

    args = ap.parse_args()
    if args.command == "detect":
        env_info = detect_environment()
        print(f"OS: {env_info['os']} | CPU: {env_info['cpu']} ({env_info['logical_cpus']} logical)")
        for name, info in adapters.detect_runtimes(args.ward_bin).items():
            status = f"OK ({info.version})" if info.available else f"MISSING ({info.note})"
            print(f"  {name:<11}: {status}")
        return 0

    if args.command == "list":
        for b in benchmarks.build_benchmarks():
            print(f"{b.id:<8} L{b.level}  [{b.module}]  {b.title}")
        return 0

    levels = {int(x) for x in args.levels.split(",")} if args.levels else None
    payload = execute_suite(
        profile_name=args.profile,
        out_dir=Path(args.out),
        ward_bin=args.ward_bin,
        levels=levels,
        id_prefix=args.prefix,
        reps_override=args.reps,
        timeout_s=args.timeout,
    )
    print(f"Wrote reports to: {args.out}")
    for row in payload["scoring"]["overall_leaderboard"]:
        print(
            f"  {row['lang']:<11} total={row['total_score']:5.2f}/{row['max_possible']:.0f}  "
            f"perf={row['performance_score']:5.2f}/45  pass={row['capability_pass']}/{row['total_benchmarks']}"
        )
    sec_pass = sum(1 for s in payload["security_results"] if s["status"] == "pass")
    print(f"  security   : {sec_pass}/{len(payload['security_results'])} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
