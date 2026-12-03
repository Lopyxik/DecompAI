import base64
import hashlib
import importlib.util
import json
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from decompai.sandbox.backend import SandboxError, SandboxOptions
from decompai.sandbox.emulator import check_environment, run_sandbox
from decompai.sandbox.normalize import build_trace, normalize_report
from decompai.sandbox.report import read_sandbox_report
from decompai.sandbox.worker import extract_dropped
from decompai.correlation.trace import read_trace

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
HASH = "a" * 64


def api_event(name, **extra):
    event = {
        "event": "api",
        "api_name": name,
        "args": [{"name": "arg", "type": "int", "display": "0x1", "value": 1}],
        "return_value": "0x1",
        "pos": {"pid": 10, "tid": 11, "pc": "0x401000"},
    }
    event.update(extra)
    return event


def report_with(*events, runtime=2.0, api_calls=None):
    return {
        "report_version": "7.1.0",
        "arch": "x86",
        "file_type": "exe",
        "image_base": 4194304,
        "emulation_total_runtime": runtime,
        "runs": [{
            "api_call_count": len(events) if api_calls is None else api_calls,
            "events": list(events),
        }],
    }


def normalize(report, options=None, **extra):
    values = dict(
        sha256=HASH, filename="sample.exe", size=123, run_id="run",
        created_at="2026-12-02T12:00:00Z", backend_version="2.1.0",
        status="completed", wall_time=1.0,
    )
    values.update(extra)
    return normalize_report(report, options or SandboxOptions(), **values)


class EnvironmentTests(unittest.TestCase):
    def test_check_environment_has_required_shape(self):
        info = check_environment()
        self.assertIsInstance(info["ready"], bool)
        self.assertIn("version", info["python"])
        self.assertIn("installed", info["speakeasy"])
        self.assertIn("mechanisms", info["isolation"])
        self.assertIn("memory_mb", info["limits"])

    def test_missing_sample_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SandboxError):
                run_sandbox(Path(tmp) / "missing.exe", tmp)


class NormalizeTests(unittest.TestCase):
    def test_file_process_registry_and_network_events(self):
        report = report_with(
            api_event("kernel32.CreateFileW"),
            {"event": "file_create", "path": "C:\\Temp\\a.txt",
             "open_flags": ["CREATE_ALWAYS"], "pos": {"pid": 10, "tid": 11, "pc": "0x401010"}},
            {"event": "process_create", "path": "C:\\Windows\\notepad.exe",
             "command_line": "notepad.exe", "pos": {"pid": 10, "tid": 11}},
            {"event": "reg_write_value", "path": "HKCU\\Software\\X", "value_name": "v",
             "pos": {"pid": 10, "tid": 11}},
            {"event": "net_dns", "query": "example.com", "response": "203.0.113.10",
             "pos": {"pid": 10, "tid": 11}},
        )
        sandbox, events = normalize(report)
        self.assertEqual(sandbox["status"], "completed")
        self.assertEqual(sandbox["counts"]["api"], 1)
        self.assertEqual(sandbox["counts"]["file"], 1)
        self.assertEqual(sandbox["counts"]["process"], 1)
        self.assertEqual(sandbox["counts"]["registry"], 1)
        self.assertEqual(sandbox["counts"]["network"], 1)
        self.assertFalse(sandbox["anti_analysis"]["suspected"])
        self.assertEqual([event["type"] for event in events],
                         ["api", "file", "process", "registry", "network"])
        self.assertEqual(events[0]["subject"], "kernel32.CreateFileW")
        self.assertEqual(events[1]["details"]["open_flags"], ["CREATE_ALWAYS"])
        trace = build_trace(HASH, events, "run")
        self.assertEqual({item["kind"] for item in trace["events"]},
                         {"file_change", "process_create", "registry_change", "network_connection"})

    def test_no_system_interaction_is_reported_as_possible_evasion(self):
        report = report_with(api_event("kernel32.ExitProcess"), runtime=0.05, api_calls=1)
        sandbox, _ = normalize(report)
        anti = sandbox["anti_analysis"]
        self.assertTrue(anti["suspected"])
        self.assertEqual(anti["confidence"], "low")
        self.assertIn("no_system_interaction", {item["code"] for item in anti["reasons"]})
        self.assertTrue(anti["caveats"])

    def test_unsupported_api_is_a_caveat_not_a_high_confidence_verdict(self):
        report = report_with(
            {"event": "file_create", "path": "C:\\Temp\\a.txt", "pos": {"pid": 1, "tid": 2}},
        )
        report["errors"] = [{"type": "unsupported_api", "message": "Unsupported API"}]
        sandbox, _ = normalize(report)
        anti = sandbox["anti_analysis"]
        self.assertFalse(anti["suspected"])
        self.assertEqual(anti["confidence"], "none")
        self.assertIn("unsupported_api", {item["code"] for item in anti["reasons"]})
        self.assertTrue(any("ограничениям эмулятора" in item for item in anti["caveats"]))

    def test_event_limit_and_trace_limit(self):
        report = report_with(*[api_event("kernel32.CreateFileW") for _ in range(5)])
        sandbox, events = normalize(report, SandboxOptions(events=2))
        self.assertTrue(sandbox["events_truncated"])
        self.assertEqual(len(events), 2)
        trace = build_trace(HASH, events, "run")
        self.assertLessEqual(len(trace["events"]), 128)

    def test_trace_is_accepted_by_static_analyzer(self):
        report = report_with(
            {"event": "file_create", "path": "C:\\Temp\\a.txt",
             "open_flags": ["CREATE_ALWAYS"], "pos": {"pid": 1, "tid": 2, "pc": "0x401010"}},
        )
        _, events = normalize(report)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace.json"
            path.write_text(json.dumps(build_trace(HASH, events, "run")), encoding="utf-8")
            trace = read_trace(path)
        self.assertEqual(trace["sample_sha256"], HASH)
        self.assertEqual(trace["events"][0]["kind"], "file_change")
        self.assertEqual(trace["events"][0]["instruction_va"], 0x401010)


class DroppedFileTests(unittest.TestCase):
    def artifact(self, payload):
        digest = hashlib.sha256(payload).hexdigest()
        report = {
            "data": {
                digest: {
                    "compression": "zlib",
                    "encoding": "base64",
                    "size": len(payload),
                    "data": base64.b64encode(zlib.compress(payload)).decode("ascii"),
                }
            },
            "runs": [{
                "dropped_files": [{
                    "path": "..\\..\\evil.exe",
                    "size": len(payload),
                    "sha256": digest,
                    "data_ref": digest,
                }]
            }],
        }
        return report

    def test_dropped_file_is_stored_under_a_safe_name(self):
        payload = b"MZ" + b"\x00" * 30
        report = self.artifact(payload)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "dropped"
            manifest = extract_dropped(report, directory, SandboxOptions())
            self.assertTrue(manifest[0]["stored"])
            self.assertEqual(manifest[0]["stored_name"], "drop-0001.bin")
            self.assertEqual((directory / "drop-0001.bin").read_bytes(), payload)
            self.assertTrue((directory / "manifest.json").is_file())

    def test_dropped_file_with_bad_hash_is_not_stored(self):
        payload = b"MZ" + b"\x00" * 30
        report = self.artifact(payload)
        report["runs"][0]["dropped_files"][0]["sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "dropped"
            manifest = extract_dropped(report, directory, SandboxOptions())
            self.assertFalse(manifest[0]["stored"])
            self.assertIn("SHA-256", manifest[0]["reason"])
            self.assertFalse((directory / "drop-0001.bin").exists())


class IntegrationTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("speakeasy"), "Speakeasy не установлен")
    def test_benign_sample_runs_and_writes_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_sandbox(EXAMPLES / "empty.exe", tmp,
                                 SandboxOptions(timeout=30, memory_mb=512))
            directory = Path(result.directory)
            self.assertEqual(result.report["status"], "completed")
            self.assertGreaterEqual(result.report["event_count"], 1)
            self.assertTrue((directory / "sandbox.json").is_file())
            self.assertTrue((directory / "events.jsonl").is_file())
            self.assertTrue((directory / "summary.txt").is_file())
            self.assertTrue((directory / "trace.json").is_file())
            self.assertEqual(read_sandbox_report(directory)["run_id"], result.run_id)
