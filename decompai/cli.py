"""Command-line entry point and supervision of the read-only PE parser."""
import argparse
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import psutil

from .classifier import classify, decide
from .trace import read_trace
from . import __version__, database, ghidra, heuristics, context_checks

MAX_BYTES = 32 * 1024 * 1024
MAX_RSS = 480 * 1024 * 1024
WORKER_SECONDS = 15


def dependency_versions():
    """Report installed versions; a source checkout has no distribution metadata."""
    versions = {}
    for name in ("decompai", "pefile", "yara-python", "capstone"):
        try:
            versions[name] = version(name)
        except PackageNotFoundError:
            versions[name] = __version__ if name == "decompai" else "unknown"
    return versions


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
    package_root = Path(__file__).resolve().parent.parent
    bootstrap = ("import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); "
                 "runpy.run_module('decompai.worker',run_name='__main__',alter_sys=True)")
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


def safe(value):
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


def asm_lines(ev):
    lines = []
    for site in ev.get("asm_sites", ()):
        lines.append("    " + safe(site["explanation"]))
        lines.append("      Секция    RVA         Смещение    Байты                                          ASM")
        for row in site["lines"]:
            mark = ">" if row["rva"] == site["rva"] else " "
            lines.append(f"    {mark} {safe(row['section']):8}  0x{row['rva']:08x}  0x{row['offset']:08x}"
                         f"  {safe(row['bytes']):45}  {safe(row['asm'])}")
    if ev.get("asm_reason"):
        lines.append("    " + safe(ev["asm_reason"]))
    elif "asm_sites" not in ev:  # Reports created before contextual disassembly.
        if "asm" in ev:
            lines.append(f"    {safe(ev['bytes'])}   {safe(ev['asm'])}")
        elif ev["type"] == "event":
            lines.append("    Адрес инструкции для события не установлен.")
    return lines


def describe(report):
    lines = ["DecompAI | статический анализ", "Файл: " + safe(report["filename"]),
             "SHA-256: " + (report["sha256"] or "не вычислен"),
             "Результат: " + report["verdict"],
             "Решение: " + report["route"] + " — " + safe(report["reason"]),
             "Покрытие: " + safe(report["input_reason"]),
             "Песочница: " + report["sandbox"]["reason"], ""]
    for cl in report["classes"]:
        lines.append(f"Гипотеза: {cl['name']} | уверенность: {cl['confidence']} | "
                     f"{cl['basis']} | {', '.join(cl['finding_ids'])}")
    if not report["classes"]:
        lines.append("Тип угрозы не установлен.")
    for family in report.get("families", []):
        lines.append(f"Семейство: {safe(family['name'])} | уверенность: {family['confidence']} | "
                     + ", ".join(family["finding_ids"]))
    db = report.get("database", {})
    if db:
        lines.append("База индикаторов: " + db.get("status", "disabled")
                     + " | сохранение: " + db.get("storage", "skipped"))
        registration = db.get("hash_registration")
        if registration:
            lines.append("Регистрация SHA-256: " + registration["status"]
                         + " | порог: " + str(registration["threshold"])
                         + " | источник: " + registration.get("source", "—"))
    for cert in report.get("certificates", []):
        lines.extend(["Сертификат: " + safe(cert["subject"]),
                      "Издатель: " + safe(cert["issuer"]), "Отпечаток SHA-256: " + cert["sha256"]])
    if report.get("certificates") and not report.get("signature_check"):
        lines.append("Криптографическая проверка подписи файла не выполнялась.")
    if report.get("properties"):
        lines.extend(["", "Статические свойства содержимого",
                      json.dumps(report["properties"], ensure_ascii=False, indent=2)])
    if report.get("signature_check"):
        lines.extend(["Проверка подписи", json.dumps(report["signature_check"], ensure_ascii=False, indent=2)])
    for field, title in (("heuristic", "Эвристический рейтинг"), ("ghidra", "Углублённый анализ Ghidra")):
        if field in report:
            lines.extend(["", title, json.dumps(report[field], ensure_ascii=False, indent=2)])
    coverage = report["pe"].get("disassembly")
    if coverage is not None:
        lines.append(f"Декодировано инструкций: {coverage['instruction_count']}. "
                     "Упаковка и вычисляемые адреса могут ограничивать статическое покрытие.")
    if "trace_error" in report:
        lines.append("Запись событий пропущена: " + safe(report["trace_error"]))
    evidence = {e["id"]: e for e in report["evidence"]}
    for finding in report["findings"]:
        lines.extend(["", f"{finding['id']}  {safe(finding['rule'])}  {safe(finding['description'])}"])
        labels = [f"{cl['name']} ({cl['confidence']})" for cl in report["classes"]
                  if finding["id"] in cl["finding_ids"]]
        lines.append("Класс по находке: " + (", ".join(labels) or "не установлен")
                     + ". Сила доказательств: " + finding["strength"] + ".")
        if finding.get("source"):
            lines.append("Источник: " + safe(finding["source"]))
        if finding["rule"] in ("IMPORT_OpenProcess", "IMPORT_ReadProcessMemory", "IMPORT_WriteProcessMemory"):
            lines.append("Целевой процесс, фактически запрошенные права и результат операции по статике не установлены.")
        for ref in finding["evidence_ids"]:
            ev = evidence[ref]
            coords = []
            for key in ("rva", "offset"):
                if ev.get(key) is not None:
                    coords.append(f"{key}=0x{ev[key]:x}")
            if ev.get("length") is not None:
                coords.append(f"длина={ev['length']}")
            if ev.get("section"):
                coords.append("секция=" + safe(ev["section"]))
            if ev.get("record_id"):
                coords.append("событие=" + safe(ev["record_id"]))
            lines.append(f"  {ref}  {safe(ev['fact'])}  {' '.join(coords)}".rstrip())
            if ev["type"] == "event":
                for key, label in (("subject", "Объект"), ("requested_access", "Запрошенный доступ"),
                                   ("result", "Результат по журналу"), ("mode", "Режим записи")):
                    lines.append("    " + label + ": " + safe(ev.get(key, "не указан")))
            lines.extend(asm_lines(ev))
    for warning in report["warnings"] + report["limits"] + report["pe"].get("parser_warnings", []):
        lines.append("Примечание: " + safe(warning))
    return "\n".join(lines) + "\n"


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
        heuristics.add_code_findings(report)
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
    if report["route"] == "needs_sandbox":
        skip = "Выбран --static-only." if static_only else "Ожидается подключение песочницы."
    else:
        skip = "Запуск не требуется по решению статического этапа."
    report["sandbox"] = dict(status="skipped", reason=skip)
    database.save_analysis(report)
    out.mkdir(parents=True, exist_ok=True)
    destination = out / run_id
    with tempfile.TemporaryDirectory(dir=out, prefix=".pending-") as scratch:
        staging = Path(scratch) / "report"
        staging.mkdir(mode=0o700)
        (staging / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                            encoding="utf-8", errors="backslashreplace")
        (staging / "findings.txt").write_text(describe(report), encoding="utf-8")
        staging.rename(destination)
    return report, destination


def main():
    parser = argparse.ArgumentParser(description="DecompAI — статический анализ Windows x86/x64 EXE")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("analyze", help="Проанализировать EXE и записать отчёты")
    scan.add_argument("file", type=Path)
    scan.add_argument("--out", type=Path, default=Path("out"))
    scan.add_argument("--static-only", action="store_true")
    scan.add_argument("--deep", action="store_true", help="Дополнить статику разбором Ghidra без запуска EXE")
    scan.add_argument("--trace", type=Path, help="Сопоставить адреса из нормализованной записи JSON с EXE")
    sandbox = commands.add_parser("sandbox", help="Изолированно эмулировать образец (без нативного запуска)")
    sandbox_commands = sandbox.add_subparsers(dest="sandbox_command", required=True)
    sandbox_check = sandbox_commands.add_parser("check", help="Проверить готовность песочницы")
    sandbox_check.add_argument("--json", action="store_true", help="Вывести результат в JSON")
    sandbox_run = sandbox_commands.add_parser("run", help="Запустить образец в эмуляторе")
    sandbox_run.add_argument("file", type=Path)
    sandbox_run.add_argument("--out", type=Path, default=Path("out"))
    sandbox_run.add_argument("--timeout", type=float, default=30.0,
                             help="Лимит эмуляции в секундах (по умолчанию 30)")
    sandbox_run.add_argument("--memory-mb", type=int, default=512,
                             help="Лимит RSS worker-процесса в МиБ (по умолчанию 512)")
    sandbox_run.add_argument("--api-calls", type=int, default=5000,
                             help="Лимит API-вызовов (по умолчанию 5000)")
    sandbox_run.add_argument("--events", type=int, default=5000,
                             help="Лимит событий в отчёте (по умолчанию 5000)")
    sandbox_run.add_argument("--deep", action="store_true",
                             help="Собирать память, покрытие и динамический код (медленнее)")
    sandbox_run.add_argument("--children", action="store_true",
                             help="Также эмулировать созданные процессы")
    sandbox_run.add_argument("--exports", action="store_true",
                             help="Также эмулировать экспорты PE")
    sandbox_run.add_argument("--no-dropped", action="store_true",
                             help="Не сохранять упавшие файлы")
    sandbox_show = sandbox_commands.add_parser("show", help="Показать сохранённый отчёт песочницы")
    sandbox_show.add_argument("run", type=Path, help="Каталог запуска или sandbox.json")
    sandbox_show.add_argument("--json", action="store_true", help="Вывести sandbox.json целиком")
    ui = commands.add_parser("ui", help="Открыть локальный интерфейс в браузере")
    ui.add_argument("--port", type=int, choices=range(0, 65536), metavar="PORT", default=8765)
    ui.add_argument("--out", type=Path, default=Path("out"))
    ui.add_argument("--no-browser", action="store_true", help="Только запустить локальный сервер")
    database.add_commands(commands)
    args = parser.parse_args()
    if args.command == "db":
        from .feeds import UpdateError
        try:
            print(json.dumps(database.command(args), ensure_ascii=False, indent=2))
        except UpdateError as exc:
            parser.exit(2, "Обновление баз не выполнено: " + safe(exc) + "\n")
        except (database.psycopg.Error, OSError, ValueError, KeyError) as exc:
            parser.exit(2, "Операция с базой завершилась ошибкой (" + type(exc).__name__ + ").\n")
        return 0
    if args.command == "sandbox":
        from .sandbox.cli import sandbox_command
        return sandbox_command(args)
    if args.command == "ui":
        from .ui import serve
        try:
            serve(args.port, args.out, not args.no_browser)
        except OSError as exc:
            parser.exit(2, "Не удалось запустить интерфейс: " + safe(exc) + "\n")
        return 0
    try:
        report, directory = analyze(args.file, args.out, args.static_only, args.trace, deep=args.deep)
    except OSError as exc:
        parser.exit(2, "Не удалось записать отчёт: " + safe(exc) + "\n")
    print(report["verdict"], "—", safe(report["reason"]))
    print(safe(directory / "report.json"))
    print(safe(directory / "findings.txt"))
    if "trace_error" in report:
        print("Запись событий пропущена: " + safe(report["trace_error"]), file=sys.stderr)
        return 2
    if report["stages"]["static"] == "failed":
        return 2
    return 0 if report["input_status"] == "supported" or report["route"] == "static_complete" else 2
