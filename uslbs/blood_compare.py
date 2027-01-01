#!/usr/bin/env python3
"""Fair Ward vs Blood 30-rep benchmark (cold run AND precompiled Blood binary)."""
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

WARD_SCRIPTS = {
    "STR-01": ('print("ok")\n', lambda o: o.strip() == "ok"),
    "RTM-01": (
        "let mut i = 0\nlet mut s = 0\nwhile i < 5000 {\n  i = i + 1\n  s = s + i\n}\nprint(s)\n",
        lambda o: o.strip() == "12502500",
    ),
    "CPU-01": (
        "fn fib(n) {\n  if n <= 1 { return n }\n  return fib(n - 1) + fib(n - 2)\n}\nprint(fib(18))\n",
        lambda o: o.strip() == "2584",
    ),
}

BLOOD_PROJECTS = {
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
    for _ in range(WARMUPS):
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60)
        if p.returncode != 0 or not validate(p.stdout):
            return {"status": "error", "detail": (p.stderr or p.stdout).strip()[:300]}
    samples = []
    for _ in range(REPS):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60)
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
        for bid, (src, check) in WARD_SCRIPTS.items():
            wf = root / f"{bid}.ward"
            wf.write_text(src, encoding="utf-8")
            w_res = bench([ward_bin, "run", str(wf)], root, check)

            b_run = {"status": "unavailable"}
            b_bin = {"status": "unavailable"}
            if blood_bin and pathlib.Path(blood_bin).exists():
                bsrc, bcheck = BLOOD_PROJECTS[bid]
                proj = root / f"blood_{bid.lower().replace('-', '_')}"
                subprocess.run([blood_bin, "new", str(proj)], cwd=root, capture_output=True, timeout=30)
                main_bd = proj / "src" / "main.blood"
                if not main_bd.exists():
                    # Fall back to any created .blood file inside src/
                    found = list((proj / "src").glob("*.blood")) if (proj / "src").exists() else []
                    main_bd = found[0] if found else proj / "main.blood"
                main_bd.write_text(bsrc.format(ns=proj.name), encoding="utf-8")

                b_run = bench([blood_bin, "run"], proj, bcheck)
                # Build precompiled binary if supported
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

            rows.append({"id": bid, "ward_run": w_res, "blood_run": b_run, "blood_bin": b_bin})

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
        "| ID | Ward (`ward run`) | Blood (`blood run`) | Blood (precompiled bin) |",
        "| --- | ---: | ---: | ---: |",
    ]
    for r in rows:
        md.append(f"| {r['id']} | {fmt(r['ward_run'])} | {fmt(r['blood_run'])} | {fmt(r['blood_bin'])} |")

    (out_dir / "ward-vs-blood.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (out_dir / "ward-vs-blood.json").write_text(json.dumps({"os": platform.platform(), "ward": ward_ver, "blood": blood_ver, "rows": rows}, indent=2), encoding="utf-8")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
