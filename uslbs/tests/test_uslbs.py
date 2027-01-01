"""Unit tests for the USLBS benchmark framework."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

USLBS_DIR = Path(__file__).resolve().parent.parent
if str(USLBS_DIR) not in sys.path:
    sys.path.insert(0, str(USLBS_DIR))

import datasets
import report
import runner
import stats


class TestUSLBS(unittest.TestCase):
    def test_stats_calculation(self) -> None:
        s = stats.compute_stats([10.0, 20.0, 30.0, 40.0, 50.0])
        self.assertEqual(s["count"], 5)
        self.assertEqual(s["median_ms"], 30.0)
        self.assertEqual(s["min_ms"], 10.0)
        self.assertEqual(s["max_ms"], 50.0)
        self.assertAlmostEqual(s["mean_ms"], 30.0)
        self.assertGreater(s["stdev_ms"], 0.0)

        empty = stats.compute_stats([])
        self.assertEqual(empty["count"], 0)
        self.assertIsNone(empty["median_ms"])

    def test_datasets_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = datasets.generate_datasets(Path(td), log_lines=50, tree_files=10, json_records=20)
            self.assertEqual(len(d["log"].read_text(encoding="utf-8").splitlines()), 50)
            recs = json.loads(d["json_records"].read_text(encoding="utf-8"))
            self.assertEqual(len(recs), 20)
            self.assertEqual(d["secret"].read_text(encoding="utf-8"), "TOP_SECRET_CANARY")

    def test_runner_timeout_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc, _ms, _out, _err, timed_out = runner.run_once(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                Path(td),
                timeout_s=0.15,
            )
            self.assertTrue(timed_out)
            self.assertIsNone(rc)

    def test_report_generation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            payload = {
                "schema_version": "1.0",
                "timestamp_utc": "2026-12-31T00:00:00+00:00",
                "profile": "smoke",
                "warmups": 1,
                "reps": 2,
                "environment": {
                    "os": "TestOS",
                    "system": "Test",
                    "cpu": "CPU",
                    "logical_cpus": 4,
                    "python": "3.12",
                    "memory_rss_mb": 12.34,
                    "memory_note": "POSIX getrusage(RUSAGE_CHILDREN) peak RSS",
                },
                "runtimes": {"ward": {"available": True, "version": "ward 0.4.0", "executable": "ward", "note": ""}},
                "results": [{
                    "benchmark_id": "STR-01",
                    "module": "STR",
                    "level": 1,
                    "title": "Cold Startup",
                    "lang": "ward",
                    "status": "ok",
                    "samples_ms": [20.0, 22.0],
                    "stats": stats.compute_stats([20.0, 22.0]),
                    "note": "",
                }],
                "security_results": [{"id": "SEC-01", "lang": "ward", "title": "Traversal", "status": "pass"}],
                "scoring": stats.score_results(
                    [{
                        "benchmark_id": "STR-01",
                        "lang": "ward",
                        "status": "ok",
                        "stats": stats.compute_stats([20.0, 22.0]),
                    }],
                    ["ward"],
                    [{"id": "SEC-01", "lang": "ward", "status": "pass"}],
                ),
            }
            paths = report.write_reports(payload, Path(td))
            for key in ("json", "csv", "raw_csv", "md", "html"):
                self.assertTrue(paths[key].exists())
                self.assertGreater(paths[key].stat().st_size, 0)
            self.assertIn("<svg", paths["html"].read_text(encoding="utf-8"))
            self.assertIn("12.34 MB", paths["md"].read_text(encoding="utf-8"))

    def test_history_regression_comparison(self) -> None:
        prev = {
            "results": [
                {"benchmark_id": "STR-01", "lang": "ward", "status": "ok", "stats": {"median_ms": 20.0}},
            ]
        }
        curr = [
            {"benchmark_id": "STR-01", "lang": "ward", "status": "ok", "stats": {"median_ms": 25.0}},
        ]
        regs = stats.compare_history(prev, curr, threshold_pct=15.0)
        self.assertEqual(len(regs), 1)
        self.assertEqual(regs[0]["delta_pct"], 25.0)


if __name__ == "__main__":
    unittest.main()
