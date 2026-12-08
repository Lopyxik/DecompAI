"""Cache hits must avoid Ghidra, preserve coverage and remain version scoped."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import psycopg

from decompai import ghidra
from decompai.database import ghidra_cache


def export(digest="a" * 64, rva=None):
    result = dict(sample_sha256=digest, export_complete=True, process_completed=True,
                  status="completed", reason="Готово", limits=[], elapsed_seconds=18,
                  functions=[dict(name="entry", rva=4096, calls=[])])
    if rva is not None:
        result["requested_rva"] = rva
        result["functions"] = [dict(name="function", rva=rva, assembly=[dict(rva=rva, asm="RET")], decompiled="return;")]
    return result


def report():
    return dict(sha256="a" * 64, pe=dict(architecture="x86"), stages={}, warnings=[], limits=[])


class CacheTests(unittest.TestCase):
    def test_completed_and_bounded_partial_exports_only(self):
        value = export()
        self.assertTrue(ghidra_cache.valid(value, "a" * 64, None))
        value.update(status="partial", limits=["Часть вызовов не разрешена статически"])
        self.assertTrue(ghidra_cache.valid(value, "a" * 64, None))
        for fields in [dict(status="timeout"), dict(process_completed=False), dict(export_complete=False),
                       dict(sample_sha256="b" * 64), dict(error="Failed"), dict(functions=[{}])]:
            with self.subTest(fields=fields):
                self.assertFalse(ghidra_cache.valid(dict(value, **fields), "a" * 64, None))
        code = export(rva=4096)
        self.assertTrue(ghidra_cache.valid(code, "a" * 64, 4096))
        self.assertFalse(ghidra_cache.valid(code, "a" * 64, 8192))
        self.assertFalse(ghidra_cache.valid(dict(code, status="partial"), "a" * 64, 4096))

    def test_hit_skips_launcher_and_preserves_partial_coverage(self):
        cached = export()
        cached.update(status="partial", limits=["Неразрешённые вызовы"], reason="Частичный разбор")
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(ghidra, "availability", return_value=dict(available=True, version="test")), \
             patch.object(ghidra, "configuration", return_value=(Path(tmp), "")), \
             patch.object(ghidra_cache, "load", return_value=(cached, "hit")), \
             patch.object(ghidra, "supervise") as runner:
            r = report()
            ghidra.analyze(Path(tmp) / "sample.bin", r, Path(tmp), requested=True)
            runner.assert_not_called()
            self.assertEqual(r["ghidra"]["functions"], cached["functions"])
            self.assertEqual(r["ghidra"]["cache"]["status"], "hit")
            self.assertEqual(r["ghidra"]["cache"]["original_elapsed_seconds"], 18)
            self.assertEqual(r["stages"]["ghidra"], "partial")
            self.assertTrue(r["warnings"])
            self.assertEqual(r["limits"], ["Ghidra: Неразрешённые вызовы"])

    def test_database_failure_runs_fresh_analysis(self):
        def run(command, directory, env, log):
            (directory / "ghidra.json").write_text(json.dumps(export()))
            return "completed", ""
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(ghidra, "availability", return_value=dict(available=True, version="test")), \
             patch.object(ghidra, "configuration", return_value=(Path(tmp), "")), \
             patch.object(ghidra_cache, "connect", side_effect=psycopg.OperationalError), \
             patch.object(ghidra_cache, "configuration", return_value={}), \
             patch.object(ghidra, "supervise", side_effect=run) as runner:
            r = report()
            ghidra.analyze(Path(tmp) / "sample.bin", r, Path(tmp), requested=True)
            runner.assert_called_once()
            self.assertEqual(r["ghidra"]["status"], "completed")
            self.assertEqual(r["ghidra"]["cache"]["status"], "unavailable")
            self.assertTrue(r["warnings"])

    def test_engine_and_script_changes_invalidate_key(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ghidra, "SCRIPTS", Path(tmp)):
            script = Path(tmp) / "Export.java"
            script.write_text("version one")
            first = ghidra.analyzer_key("12.2")
            self.assertNotEqual(first, ghidra.analyzer_key("12.3"))
            script.write_text("version two")
            self.assertNotEqual(first, ghidra.analyzer_key("12.2"))
