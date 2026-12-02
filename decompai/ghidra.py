"""Optional, bounded Ghidra headless analysis of the private PE snapshot."""
import json
import os
import signal
import subprocess
import time
from pathlib import Path

import psutil

SECONDS = 120
MAX_RSS = 2 * 1024 ** 3
MAX_LOG = 1024 ** 2
MAX_RESULT = 8 * 1024 ** 2
SCRIPTS = Path(__file__).with_name("ghidra_scripts")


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


def stop_process(child):
    """Stop the entire dedicated session, including native decompiler children."""
    try:
        descendants = psutil.Process(child.pid).children(recursive=True)
    except psutil.Error:
        descendants = []
    if os.name == "posix":
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    for proc in descendants:
        try:
            proc.kill()
        except psutil.Error:
            pass
    if child.poll() is None:
        child.kill()
    child.wait(timeout=5)


def supervise(command, directory, env, log, timeout=SECONDS):
    if os.name == "nt" and Path(command[0]).suffix.lower() == ".bat":
        # cmd.exe must preserve spaces and metacharacters in installation paths.
        # Expand each argument once, inside quotes, with delayed expansion off.
        env = env.copy()
        args = []
        for i, value in enumerate(command):
            key = f"DECOMPAI_GHIDRA_ARG_{i}"
            env[key] = value
            args.append(f'"%{key}%"')
        cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
        command = f'"{cmd}" /d /v:off /s /c "' + " ".join(args) + '"'
    start = time.monotonic()
    with log.open("wb") as stream, subprocess.Popen(
        command, cwd=directory, env=env, stdin=subprocess.DEVNULL, stdout=stream,
        stderr=subprocess.STDOUT, start_new_session=(os.name == "posix"),
    ) as child:
        try:
            try:
                parent = psutil.Process(child.pid)
            except psutil.NoSuchProcess:
                parent = None
            while parent is not None and child.poll() is None:
                if time.monotonic() - start > timeout:
                    return "timeout", "Достигнут лимит времени Ghidra (" + str(timeout) + " с)."
                if log.stat().st_size > MAX_LOG:
                    return "limit", "Превышен лимит журнала Ghidra (1 МиБ)."
                try:
                    rss = 0
                    for proc in [parent] + parent.children(recursive=True):
                        try:
                            rss += proc.memory_info().rss
                        except psutil.NoSuchProcess:
                            pass
                    if rss > MAX_RSS:
                        return "limit", "Превышен лимит памяти Ghidra и дочерних процессов (2 ГиБ)."
                except psutil.NoSuchProcess:
                    pass
                time.sleep(0.1)
            return ("completed", "") if child.wait() == 0 else ("failed", "Ghidra завершилась с ошибкой.")
        finally:
            stop_process(child)


def analyze(sample, report, directory, requested=False):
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
        command = [str(headless_launcher(home)), str(project), "analysis",
                   "-import", str(sample), "-scriptPath", str(SCRIPTS),
                   "-preScript", "DecompAIConfigure.java", "-postScript", "DecompAIExport.java", str(output),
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
            result.update(data)
            result["status"] = "completed" if state == "completed" and data.get("export_complete") and not data.get("limits") else "partial"
            result["reason"] = reason or ("Статический разбор Ghidra завершён." if result["status"] == "completed"
                                           else "Ghidra вернула частичный результат; см. ограничения.")
        else:
            result.update(status=state if state != "completed" else "failed",
                          reason=reason or "Ghidra не создала отчёт разбора.")
        if result["status"] != "completed":
            report["warnings"].append("Ghidra: " + result["reason"])
            with log.open("rb") as stream:
                stream.seek(max(0, log.stat().st_size - 16384))
                result["log_tail"] = stream.read(16384).decode("utf-8", errors="replace")
        report["limits"].extend("Ghidra: " + value for value in result.get("limits", []))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, psutil.Error, subprocess.SubprocessError) as exc:
        result.update(status="failed", reason="Ошибка Ghidra: " + str(exc))
        report["warnings"].append(result["reason"])
    finally:
        result["elapsed_seconds"] = round(time.monotonic() - started, 2)
        report["stages"]["ghidra"] = result["status"]
