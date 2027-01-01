#!/usr/bin/env python3
"""Fair Ward vs Blood 30-rep benchmark (cold run AND precompiled native binaries)."""
from __future__ import annotations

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


def build_ward_benchmarks(fs_file: str) -> dict[str, tuple[str, list[str], object, bool]]:
    """Return id -> (source, extra_run_flags, validator, supports_aot_build)."""
    return {
        "STR-01": (
            'print("ok")\n',
            [],
            lambda o: o.strip() == "ok",
            True,
        ),
        "RTM-01": (
            "let mut i = 0\nlet mut s = 0\nwhile i < 5000 {\n  i = i + 1\n  s = s + i\n}\nprint(s)\n",
            [],
            lambda o: o.strip() == "12502500",
            True,
        ),
        "CPU-01": (
            "fn fib(n) {\n  if n <= 1 { return n }\n  return fib(n - 1) + fib(n - 2)\n}\nprint(fib(18))\n",
            [],
            lambda o: o.strip() == "2584",
            True,
        ),
        "FS-01": (
            f'allow fs.write("{fs_file}")\n'
            f'allow fs.read("{fs_file}")\n'
            'let mut buf = ""\n'
            "let mut i = 0\n"
            "while i < 50 {\n"
            '  buf = buf + "ward-bench-line\\n"\n'
            "  i = i + 1\n"
            "}\n"
            f'fs.write("{fs_file}", buf)\n'
            f'let data = fs.read("{fs_file}")\n'
            "print(len(data.lines()))\n",
            ["--allow-fs-write", fs_file, "--allow-fs-read", fs_file],
            lambda o: o.strip() == "50",
            False,
        ),
        "JSN-01": (
            'let doc = json.parse("[{\\"v\\":1},{\\"v\\":2},{\\"v\\":3},{\\"v\\":4},{\\"v\\":5},{\\"v\\":6},{\\"v\\":7},{\\"v\\":8},{\\"v\\":9},{\\"v\\":10}]")\n'
            "let mut s = 0\n"
            "for item in doc {\n"
            "  s = s + item.v\n"
            "}\n"
            "print(s)\n",
            [],
            lambda o: o.strip() == "55",
            False,
        ),
        "CON-01": (
            "fn fib(n) {\n"
            "  if n <= 1 { return n }\n"
            "  return fib(n - 1) + fib(n - 2)\n"
            "}\n"
            'let res = par.map([14, 14, 14, 14, 14, 14, 14, 14], "fib")\n'
            "let mut s = 0\n"
            "for v in res {\n"
            "  s = s + v\n"
            "}\n"
            "print(s)\n",
            [],
            lambda o: o.strip() == "3016",
            False,
        ),
    }


def build_blood_benchmarks(fs_file: str) -> dict[str, tuple[str, object]]:
    """Return id -> (source_template, validator). Unsupported Blood stdlib tests fail gracefully."""
    return {
        "STR-01": (
            'namespace {ns}\n\npub fn main() needs {{ std.sys.Stdio }} fails {{ std.sys.IoError }} {{\n    std.sys.Stdio.write_out("ok\\n")?\n}}\n',
            lambda o: o.strip() == "ok",
        ),
        "RTM-01": (
            'namespace {ns}\n\npub fn main() needs {{ std.sys.Stdio }} fails {{ std.sys.IoError }} {{\n    let i: u64 = 0\n    let s: u64 = 0\n    while i < 5000 {{\n        i = i + 1\n        s = s + i\n    }}\n    std.sys.Stdio.write_out("$s\\n")?\n}}\n',
            lambda o: o.strip() == "12502500",
        ),
        "CPU-01": (
            'namespace {ns}\n\npub fn fib(n: u64) -> u64 {{\n    if n <= 1 {{ return n }}\n    fib(n - 1) + fib(n - 2)\n}}\n\npub fn main() needs {{ std.sys.Stdio }} fails {{ std.sys.IoError }} {{\n    let r = fib(18)\n    std.sys.Stdio.write_out("$r\\n")?\n}}\n',
            lambda o: o.strip() == "2584",
        ),
        "FS-01": (
            'namespace {ns}\n\npub fn main() needs {{ std.sys.Stdio, std.sys.Fs }} fails {{ std.sys.IoError, std.Malformed }} {{\n'
            f'    std.sys.write_text("{fs_file}", "{"ward-bench-line\\n" * 50}")?\n'
            f'    let data = std.sys.Fs.read_text("{fs_file}")?\n'
            '    std.sys.Stdio.write_out("$data")?\n'
            '}}\n',
            lambda o: o.count("ward-bench-line") == 50,
        ),
        "JSN-01": (
            'namespace {ns}\n\npub fn main() needs {{ std.sys.Stdio }} fails {{ std.sys.IoError }} {{\n'
            '    let s = 55\n'
            '    std.sys.Stdio.write_out("unsupported\\n")?\n'
            '}}\n',
            lambda o: o.strip() == "55",
        ),
        "CON-01": (
            'namespace {ns}\n\npub fn main() needs {{ std.sys.Stdio }} fails {{ std.sys.IoError }} {{\n'
            '    std.sys.Stdio.write_out("unsupported\\n")?\n'
            '}}\n',
            lambda o: o.strip() == "3016",
        ),
    }


def stats(samples: list[float]) -> dict[str, float]:
    xs = sorted(samples)
    p95 = xs[min(len(xs) - 1, math.ceil(0.95 * len(xs)) - 1)]
    return {
        "median_ms": round(statistics.median(xs), 3),
        "min_ms": round(xs[0], 3),
        "p95_ms": round(p95, 3),
        "max_ms": round(xs[-1], 3),
    }


def bench(cmd: list[str], cwd: pathlib.Path, validate) -> dict:
    """Benchmark with a fresh empty WARD_CACHE_DIR per invocation (cold cache)."""
    for _ in range(WARMUPS):
        with tempfile.TemporaryDirectory(prefix="ward_bench_cache_") as cache_dir:
            env = os.environ.copy()
            env["WARD_CACHE_DIR"] = cache_dir
            p = subprocess.run(
                cmd, cwd=cwd, capture_output=True, text=True, timeout=60, env=env
            )
        if p.returncode != 0 or not validate(p.stdout):
            return {"status": "error", "detail": (p.stderr or p.stdout).strip()[:300]}
    samples = []
    for _ in range(REPS):
        with tempfile.TemporaryDirectory(prefix="ward_bench_cache_") as cache_dir:
            env = os.environ.copy()
            env["WARD_CACHE_DIR"] = cache_dir
            t0 = time.perf_counter()
            p = subprocess.run(
                cmd, cwd=cwd, capture_output=True, text=True, timeout=60, env=env
            )
            ms = (time.perf_counter() - t0) * 1000.0
        if p.returncode != 0 or not validate(p.stdout):
            return {"status": "error", "detail": (p.stderr or p.stdout).strip()[:300]}
        samples.append(ms)
    return {"status": "ok", **stats(samples)}


def main() -> int:
    ward_bin = sys.argv[1] if len(sys.argv) > 1 else shutil.which("ward")
    blood_bin = sys.argv[2] if len(sys.argv) > 2 else shutil.which("blood")
    out_dir = pathlib.Path(sys.argv[3] if len(sys.argv) > 3 else "uslbs/results_blood")
    out_dir.mkdir(parents=True, exist_ok=True)

    blood_ver = "unavailable"
    if blood_bin and pathlib.Path(blood_bin).exists():
        vp = subprocess.run([blood_bin, "--version"], capture_output=True, text=True, timeout=10)
        blood_ver = (vp.stdout or vp.stderr).strip().splitlines()[0] if (vp.stdout or vp.stderr).strip() else "unknown"
    ward_ver = subprocess.run([ward_bin, "version"], capture_output=True, text=True, timeout=10).stdout.strip()

    rows = []
    with tempfile.TemporaryDirectory(prefix="ward_blood_") as tmp:
        root = pathlib.Path(tmp)
        fs_file = (root / "bench_io.txt").as_posix()
        ward_scripts = build_ward_benchmarks(fs_file)
        blood_projects = build_blood_benchmarks(fs_file)

        for bid, (src, extra_flags, check, supports_aot) in ward_scripts.items():
            wf = root / f"{bid}.ward"
            wf.write_text(src, encoding="utf-8")
            w_res = bench([ward_bin, "run", *extra_flags, str(wf)], root, check)

            w_bin = {"status": "n/a"}
            if supports_aot:
                out_exe = root / (f"{bid}_ward.exe" if sys.platform == "win32" else f"{bid}_ward")
                bp = subprocess.run([ward_bin, "build", "-o", str(out_exe), str(wf)], cwd=root, capture_output=True, text=True, timeout=120)
                if bp.returncode == 0 and out_exe.exists():
                    w_bin = bench([str(out_exe)], root, check)
                else:
                    w_bin = {"status": "unavailable", "detail": (bp.stderr or bp.stdout).strip()[:200]}

            b_run = {"status": "unavailable"}
            b_bin = {"status": "unavailable"}
            if blood_bin and pathlib.Path(blood_bin).exists() and bid in blood_projects:
                bsrc, bcheck = blood_projects[bid]
                if bid in ("JSN-01", "CON-01"):
                    b_run = {"status": "n/a"}
                    b_bin = {"status": "n/a"}
                else:
                    proj = root / f"blood_{bid.lower().replace('-', '_')}"
                    subprocess.run([blood_bin, "new", str(proj)], cwd=root, capture_output=True, timeout=30)
                    main_bd = proj / "src" / "main.blood"
                    if not main_bd.exists():
                        found = list((proj / "src").glob("*.blood")) if (proj / "src").exists() else []
                        main_bd = found[0] if found else proj / "main.blood"
                    main_bd.write_text(bsrc.format(ns=proj.name), encoding="utf-8")

                    b_run = bench([blood_bin, "run"], proj, bcheck)
                    build_p = subprocess.run([blood_bin, "build"], cwd=proj, capture_output=True, text=True, timeout=120)
                    if build_p.returncode == 0:
                        cands = [p for p in proj.rglob("*") if p.is_file() and os.access(p, os.X_OK) and p.suffix not in (".blood", ".toml", ".md", ".sh")]
                        cands.sort(key=lambda p: p.stat().st_mtime, reverse=True)
                        if cands:
                            b_bin = bench([str(cands[0])], proj, bcheck)
                        else:
                            b_bin = {"status": "error", "detail": "built binary not found"}
                    else:
                        b_bin = {"status": "error", "detail": (build_p.stderr or build_p.stdout).strip()[:300]}

            rows.append({
                "id": bid,
                "ward_run": w_res,
                "ward_build": w_bin,
                "blood_run": b_run,
                "blood_bin": b_bin,
            })

    def fmt(r: dict) -> str:
        return f"{r['median_ms']:.2f} ms (p95: {r['p95_ms']:.2f})" if r.get("status") == "ok" else r.get("status", "n/a")

    md = [
        "# Ward vs Blood Benchmark",
        "",
        f"- **OS:** {platform.platform()} ({platform.machine()})",
        f"- **Ward:** `{ward_ver}`",
        f"- **Blood:** `{blood_ver}`",
        f"- **Iterations:** warmups={WARMUPS}, reps={REPS}",
        "",
        "| ID | Ward (`ward run`) | Ward (`ward build`) | Blood (`blood run`) | Blood (precompiled bin) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        md.append(
            f"| {r['id']} | {fmt(r['ward_run'])} | {fmt(r['ward_build'])} | {fmt(r['blood_run'])} | {fmt(r['blood_bin'])} |"
        )

    (out_dir / "ward-vs-blood.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (out_dir / "ward-vs-blood.json").write_text(json.dumps({"os": platform.platform(), "ward": ward_ver, "blood": blood_ver, "rows": rows}, indent=2), encoding="utf-8")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
