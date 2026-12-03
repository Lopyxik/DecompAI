"""Command-line entry point for DecompAI."""
import argparse
import json
import sys
from pathlib import Path

import psycopg

from . import database
from .pipeline import analyze
from .reporting import describe, safe
from .static_analysis.supervisor import MAX_BYTES


def main():
    parser = argparse.ArgumentParser(description="DecompAI — статический анализ Windows x86/x64 EXE")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("analyze", help="Проанализировать EXE и записать отчёты")
    scan.add_argument("file", type=Path)
    scan.add_argument("--out", type=Path, default=Path("out"))
    scan.add_argument("--static-only", action="store_true")
    scan.add_argument("--deep", action="store_true", help="Дополнить статику разбором Ghidra без запуска EXE")
    scan.add_argument("--trace", type=Path, help="Сопоставить адреса из нормализованной записи JSON с EXE")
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
        except (psycopg.Error, OSError, ValueError, KeyError) as exc:
            parser.exit(2, "Операция с базой завершилась ошибкой (" + type(exc).__name__ + ").\n")
        return 0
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
