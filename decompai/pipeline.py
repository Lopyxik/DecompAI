"""Shared analysis pipeline for the CLI and the local web interface."""
import json
import sys
import tempfile
import uuid
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from . import __version__, call_graph, database, ghidra, heuristics
from .classifier import classify, decide
from .correlation.trace import read_trace
from .dynamic_analysis import sandbox_status
from .reporting import safe, save
from .static_analysis import context_checks
from .static_analysis.supervisor import parse_in_worker, snapshot


def dependency_versions():
    """Report installed versions; a source checkout has no distribution metadata."""
    versions = {}
    for name in ("decompai", "pefile", "yara-python", "capstone"):
        try:
            versions[name] = version(name)
        except PackageNotFoundError:
            versions[name] = __version__ if name == "decompai" else "unknown"
    return versions


def analyze(path, out, static_only=False, trace_path=None, *, display_name=None, deep=False):
    run_id = uuid.uuid4().hex
    report = dict(schema_version=1, run_id=run_id, filename=display_name or path.name,
                  sha256=None, size=None, pe={}, warnings=[], limits=[],
                  input_status="unread", input_reason="", evidence=[], findings=[], stages={},
                  versions=dependency_versions())
    with tempfile.TemporaryDirectory(prefix="decompai-") as tmp:
        directory = Path(tmp)
        sample = directory / "sample.bin"
        try:
            report["sha256"], report["size"] = snapshot(path, sample)
            trace = None
            if trace_path is not None:
                try:
                    candidate = read_trace(trace_path)
                    if candidate["sample_sha256"] != report["sha256"]:
                        raise ValueError("SHA-256 образца в манифесте относится к другому файлу.")
                    trace = candidate
                except (ValueError, OSError) as exc:
                    report["trace_error"] = str(exc)
            database.prepare(report, directory)
            parsed = parse_in_worker(sample, report["sha256"], directory, trace)
            parsed["warnings"] = report["warnings"] + parsed["warnings"]
            parsed["stages"] = dict(report["stages"], **parsed["stages"])
            report.update(parsed)
        except (OSError, ValueError, RuntimeError) as exc:
            checkpoint = directory / "headers.json"
            if checkpoint.is_file():
                report["input_status"] = "supported"
                report["pe"] = json.loads(checkpoint.read_text(encoding="utf-8"))
                report["warnings"].append(str(exc))
                report["stages"]["headers"] = "completed"
            report["input_reason"] = str(exc)
            print("Статический анализ: " + safe(exc), file=sys.stderr)
            report["stages"]["static"] = "failed"
        ghidra.analyze(sample, report, directory, requested=deep)
        call_graph.annotate(report, version=heuristics.VERSION)
    stages = report["stages"]
    if "static" not in stages:
        if report["input_status"] == "supported":
            stages["static"] = "partial" if "partial" in stages.values() or "failed" in stages.values() else "completed"
        else:
            stages["static"] = stages.get("headers", "failed")
    database.apply_hash_match(report)
    if report["sha256"]:
        database.match_certificates(report)
    context_checks.inspect(report)
    classify(report)
    report["heuristic"] = heuristics.score(report)
    report["verdict"], report["route"], report["reason"] = decide(report)
    report["sandbox"] = sandbox_status(report["route"], static_only)
    database.save_analysis(report)
    return report, save(report, out)
