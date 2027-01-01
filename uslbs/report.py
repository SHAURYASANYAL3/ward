"""Report generation (JSON, CSV, Markdown, self-contained HTML with SVG charts)."""
from __future__ import annotations

import csv
import html
import json
from pathlib import Path
from typing import Any


def write_reports(payload: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}

    # 1. JSON (full traceable raw data + metadata + stats + scores)
    jpath = out_dir / "report.json"
    jpath.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    paths["json"] = jpath

    # 2. CSV (flat per-benchmark, per-runtime rows)
    cpath = out_dir / "report.csv"
    with cpath.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow([
            "benchmark_id", "module", "level", "lang", "status",
            "count", "min_ms", "median_ms", "mean_ms", "stdev_ms", "p95_ms", "ci95_ms", "note",
        ])
        for r in payload["results"]:
            st = r["stats"]
            w.writerow([
                r["benchmark_id"], r["module"], r["level"], r["lang"], r["status"],
                st["count"], st["min_ms"], st["median_ms"], st["mean_ms"],
                st["stdev_ms"], st["p95_ms"], st["ci95_ms"], r.get("note", ""),
            ])
    paths["csv"] = cpath

    # 2b. Raw per-sample CSV for independent statistical auditing
    rpath = out_dir / "raw_samples.csv"
    with rpath.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["benchmark_id", "lang", "run_index", "duration_ms"])
        for r in payload["results"]:
            for idx, val in enumerate(r.get("samples_ms", [])):
                w.writerow([r["benchmark_id"], r["lang"], idx + 1, val])
    paths["raw_csv"] = rpath

    # 3. Markdown
    mpath = out_dir / "report.md"
    mpath.write_text(_render_markdown(payload), encoding="utf-8")
    paths["md"] = mpath

    # 4. Self-contained HTML dashboard with inline SVG bar chart
    hpath = out_dir / "report.html"
    hpath.write_text(_render_html(payload), encoding="utf-8")
    paths["html"] = hpath

    return paths


def _render_markdown(payload: dict[str, Any]) -> str:
    env = payload["environment"]
    rss_mb = env.get("memory_rss_mb")
    rss_text = (
        f"{rss_mb} MB ({env.get('memory_note', 'N/A')})"
        if rss_mb is not None
        else env.get("memory_note", "N/A")
    )
    lines = [
        "# USLBS Benchmark Report",
        "",
        f"- **Timestamp (UTC):** {payload['timestamp_utc']}",
        f"- **Profile:** {payload['profile']} (warmups={payload['warmups']}, reps={payload['reps']})",
        f"- **Environment Fingerprint (SHA-256):** `{payload.get('environment_fingerprint', 'n/a')}`",
        f"- **OS:** {env['os']}",
        f"- **CPU:** {env['cpu']} ({env['logical_cpus']} logical)",
        f"- **Python:** {env['python']}",
        f"- **Memory RSS:** {rss_text}",
        "",
        "## Installed Runtimes",
        "| Runtime | Status | Version |",
        "|---|---|---|",
    ]
    for name, info in payload["runtimes"].items():
        status = "available" if info["available"] else f"unavailable ({info.get('note','')})"
        lines.append(f"| {name} | {status} | {info.get('version') or '-'} |")

    lines.extend(["", "## Performance Leaderboard (median ms, lower is better)"])
    langs = [k for k, v in payload["runtimes"].items() if v["available"]]
    header = "| ID | Lvl | Title | " + " | ".join(langs) + " |"
    sep = "|---|---:|---|" + "|".join("---:" for _ in langs) + "|"
    lines.extend([header, sep])

    by_id: dict[str, dict[str, dict[str, Any]]] = {}
    meta: dict[str, dict[str, Any]] = {}
    for r in payload["results"]:
        by_id.setdefault(r["benchmark_id"], {})[r["lang"]] = r
        meta[r["benchmark_id"]] = r

    for bid in meta:
        row = [bid, str(meta[bid]["level"]), meta[bid]["title"]]
        for lang in langs:
            r = by_id[bid].get(lang)
            if not r:
                row.append("-")
            elif r["status"] == "ok":
                row.append(f"{r['stats']['median_ms']:.2f}")
            else:
                row.append(r["status"])
        lines.append("| " + " | ".join(row) + " |")

    lines.extend(["", "## Startup-Adjusted Execution Time (median - STR-01 ms, lower is better)"])
    lines.append("| ID | Lvl | Title | " + " | ".join(langs) + " |")
    lines.append("|---|---:|---|" + "|".join("---:" for _ in langs) + "|")
    for bid in meta:
        if bid == "STR-01":
            continue
        row = [bid, str(meta[bid]["level"]), meta[bid]["title"]]
        for lang in langs:
            r = by_id[bid].get(lang)
            if not r:
                row.append("-")
            elif r["status"] == "ok" and r.get("startup_adjusted_ms") is not None:
                row.append(f"{r['startup_adjusted_ms']:.2f}")
            else:
                row.append(r["status"])
        lines.append("| " + " | ".join(row) + " |")

    if payload.get("native_baseline_ms") is not None:
        lines.extend([
            "",
            f"- **Native C `noop` OS spawn floor:** {payload['native_baseline_ms']:.2f} ms (median)",
        ])

    lines.extend(["", "## Measured Score Summary (no hardcoded XPL/DX opinion weights)"])
    lines.append("| Runtime | Raw | Norm /100 | Perf (45) | Caps (15) | Miss Penalty | Rel (10) | Sec (10) | Confidence |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")
    for row in payload["scoring"]["overall_leaderboard"]:
        c = row["categories"]
        lines.append(
            f"| {row['lang']} | **{row['total_score']}/{row['max_possible']:.0f}** | **{row['normalized_100']}** | "
            f"{row['performance_score']} | {c['capabilities']} | -{row['missing_feature_penalty']} | "
            f"{c['reliability']} | {c['security']} ({row['security_pass']}) | {row['confidence']} |"
        )

    cap_matrix = payload.get("capability_matrix", [])
    if cap_matrix:
        lines.extend(["", "## Capability Matrix (informational, not scored in Performance)"])
        m_langs = ["ward", "bash", "pwsh", "powershell", "nu", "fish"]
        lines.append("| Feature | " + " | ".join(m_langs) + " |")
        lines.append("|---|" + "|".join("---" for _ in m_langs) + "|")
        for item in cap_matrix:
            lines.append("| " + item["feature"] + " | " + " | ".join(item.get(l, "-") for l in m_langs) + " |")

    regs = payload.get("regressions", [])
    lines.extend(["", "## Historical Regression Comparison (>15% slower vs previous run)"])
    if not regs:
        lines.append("- No regressions detected (or first recorded run).")
    else:
        for rg in regs:
            lines.append(f"- `{rg['benchmark_id']}` ({rg['lang']}): {rg['prev_ms']} ms -> {rg['curr_ms']} ms (+{rg['delta_pct']}%)")

    lines.extend(["", "## Security Evaluation (non-destructive)"])
    lines.append("| ID | Runtime | Test | Result |")
    lines.append("|---|---|---|---|")
    for s in payload["security_results"]:
        lines.append(f"| {s['id']} | {s['lang']} | {s['title']} | **{s['status']}** |")

    return "\n".join(lines) + "\n"


def _render_html(payload: dict[str, Any]) -> str:
    env = payload["environment"]
    langs = [k for k, v in payload["runtimes"].items() if v["available"]]
    by_id: dict[str, dict[str, dict[str, Any]]] = {}
    meta: dict[str, dict[str, Any]] = {}
    for r in payload["results"]:
        by_id.setdefault(r["benchmark_id"], {})[r["lang"]] = r
        meta[r["benchmark_id"]] = r

    # Inline SVG bar chart for overall scores
    board = payload["scoring"]["overall_leaderboard"]
    max_p = float(payload.get("scoring", {}).get("max_possible", 80.0)) or 80.0
    bar_rows = []
    for i, item in enumerate(board):
        y = 16 + i * 34
        width = max(4, int((item["total_score"] / max_p) * 380))
        color = "#2563eb" if item["lang"] == "ward" else "#64748b"
        bar_rows.append(
            f'<text x="8" y="{y + 15}" font-size="13" fill="#e2e8f0">{html.escape(item["lang"])}</text>'
            f'<rect x="110" y="{y}" width="{width}" height="22" rx="4" fill="{color}"/>'
            f'<text x="{118 + width}" y="{y + 15}" font-size="12" fill="#cbd5e1">{item["total_score"]} / {int(max_p)}</text>'
        )
    svg_h = max(60, 28 + len(board) * 34)
    svg = f'<svg width="580" height="{svg_h}" viewBox="0 0 580 {svg_h}" role="img" aria-label="USLBS Score Chart">{"".join(bar_rows)}</svg>'

    table_rows = []
    for bid in meta:
        cells = [
            f"<td><code>{html.escape(bid)}</code></td>",
            f"<td>L{meta[bid]['level']}</td>",
            f"<td>{html.escape(meta[bid]['title'])}</td>",
        ]
        for lang in langs:
            r = by_id[bid].get(lang)
            if not r:
                cells.append("<td>-</td>")
            elif r["status"] == "ok":
                cells.append(f"<td>{r['stats']['median_ms']:.2f} ms</td>")
            else:
                cells.append(f"<td class='muted'>{html.escape(r['status'])}</td>")
        table_rows.append("<tr>" + "".join(cells) + "</tr>")

    sec_rows = "".join(
        f"<tr><td><code>{html.escape(s['id'])}</code></td><td>{html.escape(s['lang'])}</td>"
        f"<td>{html.escape(s['title'])}</td><td class='{html.escape(s['status'])}'>{html.escape(s['status'])}</td></tr>"
        for s in payload["security_results"]
    )

    th_langs = "".join(f"<th>{html.escape(l)}</th>" for l in langs)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>USLBS Report</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:2rem;line-height:1.45}}
table{{border-collapse:collapse;width:100%;margin:1rem 0 2rem;background:#1e293b;border-radius:8px;overflow:hidden}}
th,td{{padding:.55rem .75rem;border-bottom:1px solid #334155;text-align:left;font-size:.9rem}}
th{{background:#334155;color:#f8fafc}}
.muted{{color:#94a3b8;font-style:italic}}.pass{{color:#4ade80;font-weight:600}}.fail{{color:#f87171;font-weight:600}}
code{{background:#0f172a;padding:.1rem .3rem;border-radius:4px}}
</style></head><body>
<h1>USLBS Benchmark Dashboard</h1>
<p>OS: {html.escape(env['os'])} &middot; CPU: {html.escape(env['cpu'])} ({env['logical_cpus']} logical) &middot; Profile: {html.escape(payload['profile'])}</p>
<h2>Weighted Overall Score (excl. RSS on Windows)</h2>
{svg}
<h2>Benchmark Medians (lower is better)</h2>
<table><thead><tr><th>ID</th><th>Level</th><th>Title</th>{th_langs}</tr></thead><tbody>{"".join(table_rows)}</tbody></table>
<h2>Security Evaluation</h2>
<table><thead><tr><th>ID</th><th>Runtime</th><th>Test</th><th>Status</th></tr></thead><tbody>{sec_rows}</tbody></table>
</body></html>
"""
