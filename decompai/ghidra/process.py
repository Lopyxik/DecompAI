"""Run Ghidra headless within its time, memory and log budgets."""
import os
import signal
import subprocess
import time
from pathlib import Path

import psutil

SECONDS = 120
MAX_RSS = 2 * 1024 ** 3
MAX_LOG = 1024 ** 2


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
