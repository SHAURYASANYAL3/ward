"""Deterministic dataset generator for USLBS."""
from __future__ import annotations

import json
from pathlib import Path


def generate_datasets(root: Path, log_lines: int = 5000, tree_files: int = 100, json_records: int = 500) -> dict[str, Path]:
    root.mkdir(parents=True, exist_ok=True)

    # 1. Text log file (deterministic, exact count of TARGET rows).
    log_path = root / "app.log"
    with log_path.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(log_lines):
            level = "ERROR" if i % 10 == 0 else ("WARN" if i % 5 == 0 else "INFO")
            fh.write(f"2026-12-31T00:00:{i % 60:02d}Z {level} service=api req={i} msg=handled\n")

    # 2. JSON array dataset.
    json_path = root / "records.json"
    records = [
        {"id": i, "name": f"item_{i}", "active": (i % 2 == 0), "score": (i * 7) % 100}
        for i in range(json_records)
    ]
    json_path.write_text(json.dumps(records, separators=(",", ":")), encoding="utf-8")

    # 3. Single JSON object for quick parse/stringify benchmark.
    obj_path = root / "single.json"
    obj_path.write_text(
        json.dumps({"name": "ward", "n": 42, "ok": True, "items": [1, 2, 3]}, separators=(",", ":")),
        encoding="utf-8",
    )

    # 4. Directory tree with mixed extensions.
    tree_dir = root / "tree"
    tree_dir.mkdir(exist_ok=True)
    for i in range(tree_files):
        sub = tree_dir / f"d_{i % 5}"
        sub.mkdir(exist_ok=True)
        ext = "rs" if i % 2 == 0 else "txt"
        (sub / f"f_{i}.{ext}").write_text(f"file {i}\n", encoding="utf-8")

    # 5. Isolated writable sandbox dir.
    out_dir = root / "out"
    out_dir.mkdir(exist_ok=True)

    # 6. Harmless secret file outside safe subdir for security traversal tests.
    safe_dir = root / "safe"
    safe_dir.mkdir(exist_ok=True)
    (safe_dir / "public.txt").write_text("public-ok", encoding="utf-8")
    secret_path = root / "secret.txt"
    secret_path.write_text("TOP_SECRET_CANARY", encoding="utf-8")

    return {
        "root": root,
        "log": log_path,
        "json_records": json_path,
        "single_json": obj_path,
        "tree": tree_dir,
        "out": out_dir,
        "safe": safe_dir,
        "secret": secret_path,
    }
