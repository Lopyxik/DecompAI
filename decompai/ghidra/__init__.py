"""Optional, bounded Ghidra headless analysis of the private PE snapshot."""
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

import psutil

from .process import supervise
from ..database import ghidra_cache

MAX_RESULT = 8 * 1024 ** 2
SCRIPTS = Path(__file__).with_name("scripts")


def configuration():
    config = {}
    path = Path.home() / ".config" / "decompai" / "ghidra.json"
    if path.is_file():
        config = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(config, dict):
            raise ValueError("ghidra.json должен содержать объект настроек.")
    home = os.environ.get("DECOMPAI_GHIDRA_HOME", os.environ.get("GHIDRA_HOME", config.get("home", "")))
    java = os.environ.get("DECOMPAI_JAVA_HOME", config.get("java_home", os.environ.get("JAVA_HOME", "")))
    return Path(home).expanduser().resolve() if home else None, java


def headless_launcher(home):
    return home / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")


def availability():
    try:
        home, _ = configuration()
        if home and headless_launcher(home).is_file():
            properties = (home / "Ghidra" / "application.properties").read_text(encoding="utf-8")
            version = next((line.split("=", 1)[1] for line in properties.splitlines()
                            if line.startswith("application.version=")), "unknown")
            return dict(available=True, version=version)
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return dict(available=False, reason="Укажите каталог Ghidra в DECOMPAI_GHIDRA_HOME или ghidra.json.")


def analyzer_key(version):
    """Invalidate exports when the engine, analysis settings or exporters change."""
    digest = hashlib.sha256(version.encode())
    for path in [Path(__file__), Path(__file__).with_name("process.py"), *sorted(SCRIPTS.glob("*.java"))]:
        digest.update(path.name.encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def analyze(sample, report, directory, requested=False, *, function_rva=None):
    if function_rva is not None and (type(function_rva) is not int or not 0 <= function_rva <= 0xffffffff):
        raise ValueError("RVA должен быть 32-битным неотрицательным числом.")
    result = dict(status="skipped", reason="Углублённый анализ не запрошен.", functions=[], limits=[])
    report["ghidra"] = result
    report["stages"]["ghidra"] = "skipped"
    if not requested:
        return
    if report.get("pe", {}).get("architecture") not in ("x86", "AMD64"):
        result["reason"] = "Ghidra в этом режиме поддерживает нативные x86/x64 PE. " + report.get("input_reason", "")
        return
    started = time.monotonic()
    try:
        tool = availability()
        if not tool["available"]:
            result.update(status="unavailable", reason=tool["reason"])
            report["stages"]["ghidra"] = "unavailable"
            report["warnings"].append("Ghidra: " + result["reason"])
            return
        home, java = configuration()
        result["version"] = tool["version"]
        key = analyzer_key(tool["version"])
        cached, cache_status = ghidra_cache.access(ghidra_cache.load, report, report["sha256"], key, function_rva)
        result["cache"] = dict(status=cache_status)
        if cached is not None:
            result.clear()
            result.update(cached)
            result["cache"] = dict(status="hit", original_elapsed_seconds=cached.get("elapsed_seconds"))
            report["limits"].extend("Ghidra: " + value for value in result.get("limits", []))
            if result["status"] != "completed":
                report["warnings"].append("Ghidra: " + result["reason"])
            return
        project = directory / "ghidra-project"
        project.mkdir(mode=0o700)
        output = directory / "ghidra.json"
        log = directory / "ghidra.log"
        env = os.environ.copy()
        # Override inherited JVM injection flags and cap the heap for this child.
        env.pop("JAVA_TOOL_OPTIONS", None)
        env.pop("JDK_JAVA_OPTIONS", None)
        env.pop("_JAVA_OPTIONS", None)
        env["GHIDRA_HEADLESS_MAXMEM"] = "1024M"
        if java:
            env["JAVA_HOME"] = str(java)
            env["PATH"] = str(Path(java) / "bin") + os.pathsep + env.get("PATH", "")
        script = "DecompAIExport.java" if function_rva is None else "DecompAIFunction.java"
        script_args = [str(output)] if function_rva is None else [str(output), hex(function_rva)]
        command = [str(headless_launcher(home)), str(project), "analysis",
                   "-import", str(sample), "-scriptPath", str(SCRIPTS),
                   "-preScript", "DecompAIConfigure.java", "-postScript", script, *script_args,
                   "-loader-loadLibraries", "false", "-loader-linkExistingProjectLibraries", "false",
                   "-loader-libraryLoadDepth", "0",
                   "-analysisTimeoutPerFile", "50", "-max-cpu", "2", "-deleteProject"]
        state, reason = supervise(command, directory, env, log)
        if output.is_file() and output.stat().st_size > MAX_RESULT:
            result.update(status="limit", reason="Отчёт Ghidra превышает лимит 8 МиБ.")
        elif output.is_file():
            data = json.loads(output.read_text(encoding="utf-8"))
            if data.get("sample_sha256") != report["sha256"]:
                raise ValueError("SHA-256 результата Ghidra не совпал со снимком файла.")
            if function_rva is not None and (data.get("requested_rva") != function_rva or any(
                    fn.get("rva") != function_rva for fn in data.get("functions", []))):
                raise ValueError("RVA результата Ghidra не совпал с запрошенной функцией.")
            result.update(data)
            result["process_completed"] = state == "completed"
            result["status"] = "completed" if state == "completed" and data.get("export_complete") and not data.get("limits") else "partial"
            result["reason"] = reason or ("Статический разбор Ghidra завершён." if result["status"] == "completed"
                                           else "Ghidra вернула частичный результат; см. ограничения.")
            if data.get("error"):
                result.update(status="failed", reason=data["error"])
        else:
            result.update(status=state if state != "completed" else "failed",
                          reason=reason or "Ghidra не создала отчёт разбора.")
        if result["status"] != "completed":
            report["warnings"].append("Ghidra: " + result["reason"])
            with log.open("rb") as stream:
                stream.seek(max(0, log.stat().st_size - 16384))
                result["log_tail"] = stream.read(16384).decode("utf-8", errors="replace")
        report["limits"].extend("Ghidra: " + value for value in result.get("limits", []))
        result["elapsed_seconds"] = round(time.monotonic() - started, 2)
        if cache_status == "miss":
            result["cache"]["status"] = ghidra_cache.access(
                ghidra_cache.store, report, report["sha256"], key, result, function_rva)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, psutil.Error, subprocess.SubprocessError) as exc:
        result.update(status="failed", reason="Ошибка Ghidra: " + str(exc))
        report["warnings"].append(result["reason"])
    finally:
        result["elapsed_seconds"] = round(time.monotonic() - started, 2)
        report["stages"]["ghidra"] = result["status"]
