"""Create the private snapshot and supervise the isolated static worker."""
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psutil


MAX_BYTES = 32 * 1024 * 1024
MAX_RSS = 480 * 1024 * 1024
WORKER_SECONDS = 15


def snapshot(source, target):
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(os.open(source, flags), "rb") as reader:
        st = os.fstat(reader.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("На входе ожидается обычный файл.")
        if st.st_size > MAX_BYTES:
            raise ValueError("Файл превышает лимит 32 МиБ.")
        digest = hashlib.sha256()
        size = 0
        with target.open("xb") as writer:
            while True:
                block = reader.read(256 * 1024)
                if not block:
                    break
                size += len(block)
                if size > MAX_BYTES:
                    raise ValueError("Во время чтения превышен лимит 32 МиБ.")
                digest.update(block)
                writer.write(block)
    return digest.hexdigest(), size


def parse_in_worker(sample, digest, directory, trace=None):
    result = directory / "parsed.json"
    # Load the same project as the parent, including when launched from a checkout.
    # Isolated mode keeps the temporary working directory off the import path.
    package_root = Path(__file__).resolve().parents[2]
    bootstrap = ("import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); "
                 "runpy.run_module('decompai.static_analysis.worker',run_name='__main__',alter_sys=True)")
    command = [sys.executable, "-I", "-c", bootstrap, str(package_root),
               str(sample), digest, str(result)]
    if trace is not None:
        trace_file = directory / "trace.json"
        trace_file.write_text(json.dumps(trace), encoding="utf-8")
        command.append(str(trace_file))
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
            command, cwd=directory, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=errors) as child:
        try:
            try:
                proc = psutil.Process(child.pid)
            except psutil.NoSuchProcess:
                proc = None
            deadline = time.monotonic() + WORKER_SECONDS
            while proc is not None and child.poll() is None:
                try:
                    if proc.memory_info().rss > MAX_RSS:
                        raise RuntimeError("Превышен лимит памяти процесса анализа.")
                except psutil.NoSuchProcess:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("Истекло время статического анализа.")
                time.sleep(0.025)
            code = child.wait()
            if code != 0 or not result.is_file():
                if code < 0 and os.name == "posix":
                    cause = f"сигнал {signal.strsignal(-code) or -code} ({-code})"
                elif code:
                    cause = f"код выхода {code}"
                else:
                    cause = "процесс не создал parsed.json"
                errors.seek(max(0, errors.seek(0, os.SEEK_END) - 4096))
                detail = errors.read(4096).decode("utf-8", "replace").strip()
                raise RuntimeError(f"Сбой статического анализа ({cause})." +
                                   ("\n" + detail if detail else ""))
            return json.loads(result.read_text(encoding="utf-8"))
        finally:
            if child.poll() is None:
                child.kill()
