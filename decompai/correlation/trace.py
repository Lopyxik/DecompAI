"""Read optional, pre-attributed instruction addresses for the static report."""
import json
import os
import re
import stat

from ..classifier import BEHAVIORS, add_evidence, add_finding

MAX_TRACE_BYTES = 256 * 1024
MAX_EVENTS = 128


def read_trace(path):
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("На входе ожидается обычный файл JSON.")
        raw = stream.read(MAX_TRACE_BYTES + 1)
    if len(raw) > MAX_TRACE_BYTES:
        raise ValueError("Файл событий превышает 256 КиБ.")
    try:
        trace = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("Ожидается JSON в UTF-8.") from exc
    if not isinstance(trace, dict) or not valid_hash(trace.get("sample_sha256")):
        raise ValueError("В манифесте требуется sample_sha256 из 64 шестнадцатеричных знаков.")
    events = trace.get("events")
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise ValueError(f"Ожидается список events длиной до {MAX_EVENTS}.")
    return dict(sample_sha256=trace["sample_sha256"].lower(), events=[parse_event(ev) for ev in events])


def valid_hash(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[a-fA-F0-9]{64}", value))


def parse_event(ev):
    if not isinstance(ev, dict):
        raise ValueError("Запись в events должна быть объектом.")
    result = {}
    for field in ("source", "record_id", "kind", "subject", "requested_access", "result", "mode"):
        value = ev.get(field)
        if value is None and field not in ("source", "record_id", "kind"):
            continue
        if not isinstance(value, str) or not 0 < len(value) <= 256:
            raise ValueError(f"Поле события {field} должно содержать от 1 до 256 символов.")
        if "\0" in value or re.search(r"[\ud800-\udfff]", value):
            raise ValueError(f"Недопустимый символ в поле события {field}.")
        result[field] = value
    for field in ("instruction_va", "module_base"):
        value = ev.get(field)
        if value is None:
            continue
        if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,16}", value):
            value = int(value, 16)
        if type(value) is not int or not 0 <= value < 2**64:
            raise ValueError(f"Поле {field} должно содержать 64-битный адрес.")
        result[field] = value
    module = ev.get("module_sha256")
    if module is not None:
        if not valid_hash(module):
            raise ValueError("Некорректный module_sha256.")
        result["module_sha256"] = module.lower()
    return result


def attach_trace(report, trace):
    """Attach sample-bound observations and their optional instruction coordinates."""
    if report["sha256"] != trace["sample_sha256"]:
        raise ValueError("Манифест событий относится к другому EXE (SHA-256).")
    for ev in trace["events"]:
        details = {k: v for k, v in ev.items() if k not in ("source", "kind")}
        fact = BEHAVIORS.get(ev["kind"], ev["kind"])
        ref = add_evidence(report, ev["source"], fact, type="event", behavior=ev["kind"], **details)
        add_finding(report, "TRACE_EVENT", "observation", "Данные из приложенной записи.",
                    [ref], source=ev["source"], scope="observations")
