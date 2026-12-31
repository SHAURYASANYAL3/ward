"""Statistical analysis and weighted scoring for USLBS."""
from __future__ import annotations

import math
from typing import Any


def compute_stats(samples_ms: list[float]) -> dict[str, Any]:
    if not samples_ms:
        return {
            "count": 0,
            "min_ms": None,
            "max_ms": None,
            "median_ms": None,
            "mean_ms": None,
            "stdev_ms": None,
            "p95_ms": None,
            "ci95_ms": None,
        }
    xs = sorted(samples_ms)
    n = len(xs)
    mean = sum(xs) / n
    if n > 1:
        var = sum((x - mean) ** 2 for x in xs) / (n - 1)
        stdev = math.sqrt(var)
        # 1.96 normal approximation (or 2.09 for small samples n < 30).
        z = 1.96 if n >= 30 else 2.093
        ci95 = z * (stdev / math.sqrt(n))
    else:
        stdev = 0.0
        ci95 = 0.0

    mid = n // 2
    median = xs[mid] if n % 2 == 1 else (xs[mid - 1] + xs[mid]) / 2.0
    p95_idx = min(n - 1, math.ceil(0.95 * n) - 1)

    return {
        "count": n,
        "min_ms": round(xs[0], 3),
        "max_ms": round(xs[-1], 3),
        "median_ms": round(median, 3),
        "mean_ms": round(mean, 3),
        "stdev_ms": round(stdev, 3),
        "p95_ms": round(xs[p95_idx], 3),
        "ci95_ms": round(ci95, 3),
    }


WEIGHTS = {
    "execution": 15.0,
    "startup": 10.0,
    "memory": 10.0,
    "pipeline": 10.0,
    "data": 10.0,
    "capabilities": 15.0,
    "reliability": 10.0,
    "security": 10.0,
    "cross_platform": 5.0,
    "dx": 5.0,
}

# Transparent, documented static scores (not runtime measurements).
STATIC_CROSS_PLATFORM = {
    "ward": 4.0,       # Windows + Linux via Rust std; macOS buildable but untested here.
    "bash": 4.5,       # Native Linux/macOS; needs Git Bash/WSL on Windows.
    "pwsh": 5.0,       # Official Windows/Linux/macOS support.
    "powershell": 2.0, # Windows only (5.1).
    "nu": 5.0,         # Official Windows/Linux/macOS support.
    "fish": 3.5,       # Native Linux/macOS; limited on Windows.
}

STATIC_DX = {
    "ward": 4.5,       # --dry-run, caps, check, eval, REPL, machine-readable errors.
    "bash": 3.0,       # Ubiquitous, weak errors/quoting.
    "pwsh": 4.0,       # Rich objects, verbose cmdlets.
    "powershell": 3.5, # Legacy 5.1 on Windows.
    "nu": 4.5,         # Structured tables, great errors.
    "fish": 4.0,       # Great interactive UX.
}


def _ratio_score(lang_medians: dict[str, float], weight: float) -> dict[str, float]:
    if not lang_medians:
        return {}
    best = min(lang_medians.values())
    if best <= 0:
        return {k: weight for k in lang_medians}
    return {k: round(weight * (best / v), 2) for k, v in lang_medians.items()}


def _geomean(values: list[float]) -> float:
    pos = [v for v in values if v > 0]
    if not pos:
        return 0.0
    return math.exp(sum(math.log(v) for v in pos) / len(pos))


def compare_history(
    previous: dict[str, Any] | None,
    current_results: list[dict[str, Any]],
    threshold_pct: float = 15.0,
) -> list[dict[str, Any]]:
    if not previous:
        return []
    prev_map: dict[tuple[str, str], float] = {}
    for r in previous.get("results", []):
        med = r.get("stats", {}).get("median_ms")
        if r.get("status") == "ok" and med is not None and med > 0:
            prev_map[(r["benchmark_id"], r["lang"])] = med

    regressions = []
    for r in current_results:
        med = r.get("stats", {}).get("median_ms")
        key = (r["benchmark_id"], r["lang"])
        if r.get("status") == "ok" and med is not None and key in prev_map:
            old = prev_map[key]
            delta_pct = ((med - old) / old) * 100.0
            if delta_pct > threshold_pct:
                regressions.append({
                    "benchmark_id": r["benchmark_id"],
                    "lang": r["lang"],
                    "prev_ms": round(old, 2),
                    "curr_ms": round(med, 2),
                    "delta_pct": round(delta_pct, 1),
                })
    return regressions


def score_results(
    results: list[dict[str, Any]],
    available_langs: list[str],
    security_results: list[dict[str, Any]],
    memory_measured: bool = False,
) -> dict[str, Any]:
    by_id: dict[str, dict[str, dict[str, Any]]] = {}
    for r in results:
        by_id.setdefault(r["benchmark_id"], {})[r["lang"]] = r

    perf_ids = [b for b in by_id if b.startswith(("RTM-", "CPU-", "PRC-", "FS-"))]
    startup_ids = [b for b in by_id if b.startswith("STR-")]
    pipe_ids = [b for b in by_id if b.startswith(("PIP-", "TXT-"))]
    data_ids = [b for b in by_id if b.startswith(("DAT-", "JSN-"))]
    err_ids = [b for b in by_id if b.startswith("ERR-")]

    def group_geomean(ids: list[str]) -> dict[str, float]:
        out: dict[str, float] = {}
        for lang in available_langs:
            vals = [
                by_id[bid][lang]["stats"]["median_ms"]
                for bid in ids
                if lang in by_id[bid]
                and by_id[bid][lang]["status"] == "ok"
                and by_id[bid][lang]["stats"]["median_ms"] is not None
            ]
            if vals:
                out[lang] = _geomean(vals)
        return out

    exec_scores = _ratio_score(group_geomean(perf_ids), WEIGHTS["execution"])
    startup_scores = _ratio_score(group_geomean(startup_ids), WEIGHTS["startup"])
    pipe_scores = _ratio_score(group_geomean(pipe_ids), WEIGHTS["pipeline"])
    data_scores = _ratio_score(group_geomean(data_ids), WEIGHTS["data"])

    total_benches = max(1, len(by_id))
    max_possible = 100.0 if memory_measured else 90.0
    sec_by_lang: dict[str, list[dict[str, Any]]] = {}
    for s in security_results:
        sec_by_lang.setdefault(s["lang"], []).append(s)

    leaderboard = []
    for lang in available_langs:
        lang_runs = [r for r in results if r["lang"] == lang]
        passed = sum(1 for r in lang_runs if r["status"] == "ok")
        supported = sum(1 for r in lang_runs if r["status"] != "unsupported")
        missing_count = total_benches - supported
        err_runs = [by_id[bid][lang] for bid in err_ids if lang in by_id[bid]]
        err_pass = sum(1 for r in err_runs if r["status"] == "ok")
        sec_runs = sec_by_lang.get(lang, [])
        sec_pass = sum(1 for r in sec_runs if r["status"] == "pass")

        cap_score = round(WEIGHTS["capabilities"] * (supported / total_benches), 2)
        missing_penalty = round(WEIGHTS["capabilities"] - cap_score, 2)
        rel_score = round(
            WEIGHTS["reliability"] * (err_pass / len(err_runs) if err_runs else 0.0), 2
        )
        sec_score = round(
            WEIGHTS["security"] * (sec_pass / len(sec_runs) if sec_runs else 0.0), 2
        )
        mem_score = 0.0
        xpl_score = STATIC_CROSS_PLATFORM.get(lang, 2.0)
        dx_score = STATIC_DX.get(lang, 2.0)

        cats = {
            "execution": exec_scores.get(lang, 0.0),
            "startup": startup_scores.get(lang, 0.0),
            "memory": mem_score,
            "pipeline": pipe_scores.get(lang, 0.0),
            "data": data_scores.get(lang, 0.0),
            "capabilities": cap_score,
            "reliability": rel_score,
            "security": sec_score,
            "cross_platform": xpl_score,
            "dx": dx_score,
        }
        total = round(sum(cats.values()), 2)
        normalized_100 = round((total / max_possible) * 100.0, 2)
        perf_total = round(
            cats["execution"] + cats["startup"] + cats["pipeline"] + cats["data"], 2
        )
        leaderboard.append(
            {
                "lang": lang,
                "total_score": total,
                "max_possible": max_possible,
                "normalized_100": normalized_100,
                "missing_features": missing_count,
                "missing_feature_penalty": missing_penalty,
                "performance_score": perf_total,
                "capability_pass": passed,
                "total_benchmarks": total_benches,
                "security_pass": f"{sec_pass}/{len(sec_runs)}",
                "confidence": "high (30+ reps)" if any(r["stats"]["count"] >= 30 for r in lang_runs) else "medium (<30 reps)",
                "categories": cats,
            }
        )

    leaderboard.sort(key=lambda x: x["total_score"], reverse=True)
    perf_board = sorted(leaderboard, key=lambda x: x["performance_score"], reverse=True)
    return {
        "weights": WEIGHTS,
        "max_possible": max_possible,
        "memory_measured": memory_measured,
        "overall_leaderboard": leaderboard,
        "performance_leaderboard": [
            {"lang": x["lang"], "performance_score": x["performance_score"]}
            for x in perf_board
        ],
    }
