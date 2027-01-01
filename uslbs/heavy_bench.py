#!/usr/bin/env python3
"""Heavy USLBS benchmark suite (past the OS spawn floor).

Covers CPU-bound (fib(38), 10M-row loop), large file I/O, 100k-record JSON
parsing, and parallel fan-out.  Measures Ward (`ward run` + `ward build` AOT),
native C (`gcc -O3`) reference, Python reference, and Blood when installed.

Usage:
    python uslbs/heavy_bench.py [--ward-bin PATH] [--blood-bin PATH]
                                [--out DIR] [--reps N] [--warmups N]
                                [--only CPU-02,RTM-02]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import pathlib
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

WARMUPS = 3
REPS = 30
BIG_FILE_BYTES = 8 * 1024 * 1024
JSON_RECORDS = 100_000
PAR_TASKS = 8
PAR_SLEEP_MS = 25

# ---------------------------------------------------------------- workloads


def make_big_text() -> str:
    line = "ward-heavy-benchmark-line-0123456789abcdefghijklmnopqrstuvwxyz\n"
    n = BIG_FILE_BYTES // len(line) + 1
    return (line * n)[:BIG_FILE_BYTES]


def make_records() -> tuple[str, int, int]:
    records = [
        {"id": i, "v": i % 97, "group": i % 5, "name": f"item_{i}"}
        for i in range(JSON_RECORDS)
    ]
    count = 0
    total = 0
    for r in records:
        if r["v"] >= 40:
            count += 1
            total += r["v"]
    return json.dumps(records, separators=(",", ":")), count, total


def ward_scripts(work: pathlib.Path, big_sha: str) -> dict[str, dict]:
    big_in = (work / "big_input.txt").as_posix()
    big_out = (work / "big_output.txt").as_posix()
    rec_file = (work / "records.json").as_posix()

    def q(path: str) -> str:
        return path.replace("\\", "/")

    return {
        "CPU-02": {
            "title": "Recursive Fibonacci fib(38)",
            "source": (
                "fn fib(n) {\n  if n <= 1 { return n }\n"
                "  return fib(n - 1) + fib(n - 2)\n}\nprint(fib(38))\n"
            ),
            "run_flags": ["--max-steps", "2000000000"],
            "expect": "39088169",
            "run_engine": "skip",  # ~100s in bytecode; measured via AOT + C/Blood
            "aot": True,
            "c_proxy": (
                "#include <inttypes.h>\n#include <stdint.h>\n#include <stdio.h>\n"
                "static int64_t fib(int64_t n){ if(n<=1) return n; "
                "return fib(n-1)+fib(n-2); }\n"
                "int main(void){ printf(\"%\" PRId64 \"\\n\", fib(38)); return 0; }\n"
            ),
            "blood": (
                "namespace {ns}\n\npub fn fib(n: u64) -> u64 {{\n"
                "    if n <= 1 {{ return n }}\n"
                "    fib(n - 1) + fib(n - 2)\n}}\n\n"
                "pub fn main() needs {{ std.sys.Stdio }} fails {{ std.sys.IoError }} {{\n"
                "    let r = fib(38)\n"
                "    std.sys.Stdio.write_out(\"$r\\n\")?\n}}\n"
            ),
        },
        "RTM-02": {
            "title": "Loop Sum 1..10,000,000",
            "source": (
                "let mut i = 0\nlet mut s = 0\nwhile i < 10000000 {\n"
                "  i = i + 1\n  s = s + i\n}\nprint(s)\n"
            ),
            "run_flags": ["--max-steps", "200000000"],
            "expect": "50000005000000",
            "run_engine": "ward",
            "aot": True,
            "c_proxy": (
                "#include <inttypes.h>\n#include <stdint.h>\n#include <stdio.h>\n"
                "int main(void){ int64_t i=0,s=0; while(i<10000000){ i=i+1; s=s+i; } "
                "printf(\"%\" PRId64 \"\\n\", s); return 0; }\n"
            ),
            "blood": (
                "namespace {ns}\n\n"
                "pub fn main() needs {{ std.sys.Stdio }} fails {{ std.sys.IoError }} {{\n"
                "    let i: u64 = 0\n    let s: u64 = 0\n"
                "    while i < 10000000 {{\n        i = i + 1\n        s = s + i\n    }}\n"
                "    std.sys.Stdio.write_out(\"$s\\n\")?\n}}\n"
            ),
        },
        "FS-02": {
            "title": "Large File I/O (8 MiB read + SHA-256 + write + read)",
            "source": (
                f'allow fs.read("{q(work.as_posix())}")\n'
                f'allow fs.write("{q(work.as_posix())}")\n'
                f'let data = fs.read("{q(big_in)}")\n'
                f'let h = crypto.sha256(data)\n'
                f'fs.write("{q(big_out)}", data)\n'
                f'let back = fs.read("{q(big_out)}")\n'
                'print(len(back), h)\n'
            ),
            "run_flags": ["--allow-fs-read", work.as_posix(), "--allow-fs-write", work.as_posix()],
            "expect": f"{BIG_FILE_BYTES} {big_sha}",
            "run_engine": "ward",
            "aot": True,
            "blood": (
                "namespace {ns}\n\n"
                "pub fn main() needs {{ std.sys.Stdio, std.sys.Fs }} fails {{ std.sys.IoError }} {{\n"
                f'    let data = std.sys.Fs.read_text("{q(big_in)}")?\n'
                f'    std.sys.write_text("{q(big_out)}", data)?\n'
                "    std.sys.Stdio.write_out(\"ok\\n\")?\n}}\n"
            ),
            "blood_expect": "ok",
        },
        "JSN-02": {
            "title": "JSON parse/filter/serialize (100k records)",
            "source": (
                f'allow fs.read("{q(work.as_posix())}")\n'
                f'let raw = fs.read("{q(rec_file)}")\n'
                'let doc = json.parse(raw)\n'
                "let mut count = 0\nlet mut total = 0\n"
                "for r in doc {\n"
                "  if r.v >= 40 {\n"
                "    count = count + 1\n"
                "    total = total + r.v\n"
                "  }\n"
                "}\n"
                'print(json.stringify([count, total]))\n'
            ),
            "run_flags": ["--allow-fs-read", work.as_posix()],
            "expect": None,  # filled by caller with computed Python expectation
            "run_engine": "ward",
            "aot": False,
        },
        "CON-02": {
            "title": f"Parallel Fan-Out ({PAR_TASKS} tasks x {PAR_SLEEP_MS} ms)",
            "source": (
                "fn work(i) {\n"
                f"  time.sleep({PAR_SLEEP_MS})\n"
                "  return i\n"
                "}\n"
                f"let ids = range({PAR_TASKS})\n"
                'let res = par.map(ids, "work")\n'
                "let mut s = 0\nfor v in res {\n  s = s + v\n}\nprint(s)\n"
            ),
            "run_flags": [],
            "expect": str(sum(range(PAR_TASKS))),
            "run_engine": "ward",
            "aot": False,
            "blood": None,
        },
    }


# ---------------------------------------------------------------- harness


def stats(samples: list[float]) -> dict[str, float]:
    xs = sorted(samples)
    p95 = xs[min(len(xs) - 1, math.ceil(0.95 * len(xs)) - 1)]
    return {
        "median_ms": round(statistics.median(xs), 3),
        "mean_ms": round(statistics.fmean(xs), 3),
        "min_ms": round(xs[0], 3),
        "p95_ms": round(p95, 3),
        "max_ms": round(xs[-1], 3),
    }


def run_cold(
    cmd: list[str], cwd: pathlib.Path, timeout: float
) -> tuple[subprocess.CompletedProcess, float] | tuple[None, None]:
    """Run one invocation with a fresh empty WARD_CACHE_DIR (cold cache)."""
    with tempfile.TemporaryDirectory(prefix="ward_bench_cache_") as cache_dir:
        env = os.environ.copy()
        env["WARD_CACHE_DIR"] = cache_dir
        t0 = time.perf_counter()
        try:
            p = subprocess.run(
                cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env
            )
        except subprocess.TimeoutExpired:
            return None, None
        return p, (time.perf_counter() - t0) * 1000.0


def run_case(
    engine: str,
    cmd: list[str],
    cwd: pathlib.Path,
    validate,
    warmups: int,
    reps: int,
    timeout: float,
) -> dict:
    for _ in range(warmups):
        p, _ms = run_cold(cmd, cwd, timeout)
        if p is None:
            return {"engine": engine, "status": "timeout", "samples": []}
        if p.returncode != 0 or not validate(p.stdout):
            return {
                "engine": engine,
                "status": "error",
                "detail": (p.stderr or p.stdout).strip()[:300],
                "samples": [],
            }
    samples: list[float] = []
    for _ in range(reps):
        p, ms = run_cold(cmd, cwd, timeout)
        if p is None:
            return {"engine": engine, "status": "timeout", "samples": []}
        if p.returncode != 0 or not validate(p.stdout):
            return {
                "engine": engine,
                "status": "error",
                "detail": (p.stderr or p.stdout).strip()[:300],
                "samples": [],
            }
        samples.append(round(ms, 3))
    return {"engine": engine, "status": "ok", "samples": samples, **stats(samples)}


def find_c_compiler() -> str | None:
    for cand in ("cc", "gcc", "clang"):
        if shutil.which(cand):
            return cand
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    default_ward = "target/release/ward.exe" if sys.platform == "win32" else "target/release/ward"
    if not pathlib.Path(default_ward).exists():
        default_ward = shutil.which("ward") or default_ward
    ap.add_argument("--ward-bin", default=default_ward)
    ap.add_argument("--blood-bin", default=shutil.which("blood") or "")
    ap.add_argument("--out", default="uslbs/results_heavy")
    ap.add_argument("--reps", type=int, default=REPS)
    ap.add_argument("--warmups", type=int, default=WARMUPS)
    ap.add_argument("--only", default="")
    ap.add_argument("--timeout", type=float, default=300.0)
    args = ap.parse_args()

    ward_bin = str(pathlib.Path(args.ward_bin).resolve())
    if not pathlib.Path(ward_bin).exists():
        print(f"ward binary not found: {ward_bin}", file=sys.stderr)
        return 2
    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    cc = find_c_compiler()
    blood = pathlib.Path(args.blood_bin) if args.blood_bin else None
    if blood is not None and not blood.exists():
        blood = None
    if blood is None:
        wb = shutil.which("blood")
        if wb:
            blood = pathlib.Path(wb)

    ward_ver = subprocess.run(
        [ward_bin, "version"], capture_output=True, text=True, timeout=10
    ).stdout.strip()
    blood_ver = "unavailable"
    if blood is not None:
        vp = subprocess.run(
            [str(blood), "--version"], capture_output=True, text=True, timeout=10
        )
        blood_ver = (vp.stdout or vp.stderr).strip().splitlines()[0] if (vp.stdout or vp.stderr).strip() else "unknown"

    only = {x.strip() for x in args.only.split(",") if x.strip()}

    with tempfile.TemporaryDirectory(prefix="ward_heavy_") as tmp:
        work = pathlib.Path(tmp)
        big_bytes = make_big_text().encode("utf-8")
        (work / "big_input.txt").write_bytes(big_bytes)
        big_sha = hashlib.sha256(big_bytes).hexdigest()
        records_json, rec_count, rec_total = make_records()
        (work / "records.json").write_text(records_json, encoding="utf-8")
        expected_json = f"[{rec_count},{rec_total}]"

        benches = ward_scripts(work, big_sha)
        benches["JSN-02"]["expect"] = expected_json

        results: dict[str, dict] = {}
        raw_rows: list[list] = []
        for bid, spec in benches.items():
            if only and bid not in only:
                continue
            print(f"[heavy] {bid}: {spec['title']}", flush=True)
            expect = spec["expect"]
            engines: dict[str, dict] = {}

            def validate_out(stdout: str, want: str = expect) -> bool:
                return stdout.strip() == want

            wf = work / f"{bid}.ward"
            wf.write_text(spec["source"], encoding="utf-8")

            if spec.get("run_engine") == "ward":
                engines["ward_run"] = run_case(
                    "ward_run",
                    [ward_bin, "run", *spec.get("run_flags", []), str(wf)],
                    work,
                    validate_out,
                    args.warmups,
                    args.reps,
                    args.timeout,
                )
            else:
                engines["ward_run"] = {
                    "engine": "ward_run",
                    "status": "skipped",
                    "detail": "too slow for bytecode; measured with ward build AOT",
                    "samples": [],
                }

            if spec.get("aot"):
                exe = work / (f"{bid}_ward.exe" if sys.platform == "win32" else f"{bid}_ward")
                bp = subprocess.run(
                    [ward_bin, "build", "-o", str(exe), str(wf)],
                    cwd=work,
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                if bp.returncode == 0 and exe.exists():
                    engines["ward_build"] = run_case(
                        "ward_build", [str(exe)], work, validate_out, args.warmups, args.reps, args.timeout
                    )
                else:
                    engines["ward_build"] = {
                        "engine": "ward_build",
                        "status": "error",
                        "detail": (bp.stderr or bp.stdout).strip()[:300],
                        "samples": [],
                    }
            else:
                engines["ward_build"] = {
                    "engine": "ward_build",
                    "status": "n/a",
                    "detail": "feature not yet supported by ward build",
                    "samples": [],
                }

            if cc and spec.get("c_proxy"):
                c_file = work / f"{bid}_proxy.c"
                c_exe = work / (f"{bid}_proxy.exe" if sys.platform == "win32" else f"{bid}_proxy")
                c_file.write_text(spec["c_proxy"], encoding="utf-8")
                cp = subprocess.run(
                    [cc, "-O3", "-o", str(c_exe), str(c_file)],
                    cwd=work,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if cp.returncode == 0 and c_exe.exists():
                    engines["c_native"] = run_case(
                        "c_native", [str(c_exe)], work, validate_out, args.warmups, args.reps, args.timeout
                    )
                else:
                    engines["c_native"] = {
                        "engine": "c_native",
                        "status": "error",
                        "detail": (cp.stderr or cp.stdout).strip()[:300],
                        "samples": [],
                    }

            if blood is not None and spec.get("blood"):
                bsrc = spec["blood"]
                bwant = spec.get("blood_expect", expect)
                proj = work / f"blood_{bid.lower().replace('-', '_')}"
                subprocess.run(
                    [str(blood), "new", str(proj)], cwd=work, capture_output=True, timeout=60
                )
                main_bd = proj / "src" / "main.blood"
                if not main_bd.exists():
                    found = list((proj / "src").glob("*.blood")) if (proj / "src").is_dir() else []
                    main_bd = found[0] if found else proj / "main.blood"
                    main_bd.parent.mkdir(parents=True, exist_ok=True)
                main_bd.write_text(bsrc.format(ns=proj.name), encoding="utf-8")

                def bvalidate(stdout: str, want: str = bwant) -> bool:
                    return stdout.strip() == want

                engines["blood_run"] = run_case(
                    "blood_run",
                    [str(blood), "run"],
                    proj,
                    bvalidate,
                    args.warmups,
                    args.reps,
                    args.timeout,
                )
                build_p = subprocess.run(
                    [str(blood), "build"],
                    cwd=proj,
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                if build_p.returncode == 0:
                    cands = [
                        p
                        for p in proj.rglob("*")
                        if p.is_file()
                        and os.access(p, os.X_OK)
                        and p.suffix not in (".blood", ".toml", ".md", ".sh", ".json", ".txt")
                        and p.stat().st_size > 1024
                    ]
                    cands.sort(key=lambda p: p.stat().st_mtime, reverse=True)
                    if cands:
                        engines["blood_bin"] = run_case(
                            "blood_bin",
                            [str(cands[0])],
                            work,
                            bvalidate,
                            args.warmups,
                            args.reps,
                            args.timeout,
                        )
                    else:
                        engines["blood_bin"] = {
                            "engine": "blood_bin",
                            "status": "error",
                            "detail": "built Blood binary not found",
                            "samples": [],
                        }
                else:
                    engines["blood_bin"] = {
                        "engine": "blood_bin",
                        "status": "error",
                        "detail": (build_p.stderr or build_p.stdout).strip()[:300],
                        "samples": [],
                    }
            else:
                engines["blood_run"] = {
                    "engine": "blood_run",
                    "status": "unavailable" if blood is None else "n/a",
                    "samples": [],
                }
                engines["blood_bin"] = {
                    "engine": "blood_bin",
                    "status": "unavailable" if blood is None else "n/a",
                    "samples": [],
                }

            results[bid] = {"title": spec["title"], "expect": expect, "engines": engines}
            for eng, r in engines.items():
                for idx, sample in enumerate(r.get("samples", [])):
                    raw_rows.append([bid, eng, idx + 1, sample])

    (out_dir / "report.json").write_text(
        json.dumps(
            {
                "os": platform.platform(),
                "machine": platform.machine(),
                "ward": ward_ver,
                "blood": blood_ver,
                "warmups": args.warmups,
                "reps": args.reps,
                "results": results,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    with (out_dir / "raw_samples.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["benchmark", "engine", "sample", "ms"])
        w.writerows(raw_rows)

    col_engines = ["ward_run", "ward_build", "c_native", "blood_run", "blood_bin"]

    def fmt_cell(r: dict) -> str:
        if r.get("status") == "ok":
            return f"{r['median_ms']:.2f} ms (p95 {r['p95_ms']:.2f})"
        return r.get("status", "n/a")

    md = [
        "# Ward Heavy Benchmark Report",
        "",
        f"- **OS:** {platform.platform()} ({platform.machine()})",
        f"- **Ward:** `{ward_ver}`",
        f"- **Blood:** `{blood_ver}`",
        f"- **C compiler:** `{cc or 'unavailable'}`",
        f"- **Iterations:** warmups={args.warmups}, reps={args.reps}",
        "",
        "| ID | Workload | " + " | ".join(col_engines) + " |",
        "| --- | --- | " + " | ".join(["---:"] * len(col_engines)) + " |",
    ]
    for bid, res in results.items():
        cells = [fmt_cell(res["engines"].get(e, {"status": "n/a"})) for e in col_engines]
        md.append(f"| {bid} | {res['title']} | " + " | ".join(cells) + " |")
    md += [
        "",
        "## Notes",
        "- `ward_run` is the bytecode VM; `ward_build` is the AOT-compiled native binary (`ward build`).",
        "- `c_native` is an equivalent C program compiled with `-O3` as a native-code reference.",
        "- `blood_run`/`blood_bin` are only run when a `blood` toolchain is available.",
        "- Raw per-repetition samples are in `raw_samples.csv`; full stats are in `report.json`.",
        "- CPU-02 (`fib(38)`) is intentionally not run under the bytecode VM (step budget / runtime);",
        "  it is evaluated through `ward build` AOT against native and Blood binaries.",
    ]
    (out_dir / "report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
