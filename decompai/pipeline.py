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


def _run_emulation(sample, out, report):
    """Run the opt-in Speakeasy sandbox and return its bounded summary."""
    if (report.get("input_status") != "supported"
            or report.get("pe", {}).get("architecture") not in ("x86", "AMD64")):
        return dict(status="skipped", requested=True,
                    reason="Песочница поддерживает только нативные PE x86/x64.")
    from .sandbox.backend import SandboxError, SandboxOptions
    from .sandbox.emulator import run_sandbox
    try:
        result = run_sandbox(sample, out, SandboxOptions())
    except (SandboxError, ValueError, OSError) as exc:
        message = safe(exc)
        return dict(status="failed", requested=True,
                    reason="Песочница не запустилась: " + message,
                    errors=[{"type": "sandbox_failure", "message": message}])
    except Exception as exc:  # Optional emulator must not hide the static report.
        message = safe("%s: %s" % (type(exc).__name__, exc))
        return dict(status="failed", requested=True,
                    reason="Песочница не запустилась: " + message,
                    errors=[{"type": "sandbox_failure", "message": message}])
    sandbox = dict(result.report)
    sandbox["requested"] = True
    if sandbox.get("status") == "completed":
        sandbox["reason"] = "Песочница Speakeasy завершила эмуляцию."
    else:
        errors = [item for item in sandbox.get("errors") or [] if isinstance(item, dict)]
        detail = errors[0].get("message") if errors else ""
        sandbox["reason"] = ("Песочница завершилась со статусом "
                             + safe(sandbox.get("status") or "unknown")
                             + ("." if not detail else ": " + safe(detail)))
    return sandbox


def analyze(path, out, static_only=False, trace_path=None, *, display_name=None, deep=False,
            sandbox=False):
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
        if sandbox:
            report["sandbox"] = _run_emulation(sample, out, report)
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
    if not sandbox:
        report["sandbox"] = sandbox_status(report["route"], static_only)
    elif not isinstance(report.get("sandbox"), dict):
        report["sandbox"] = dict(status="failed", requested=True,
                                 reason="Песочница не запускалась из-за ошибки статического этапа.")
    report["stages"]["sandbox"] = report["sandbox"].get("status", "skipped")
    database.save_analysis(report)
    return report, save(report, out)
