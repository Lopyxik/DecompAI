"""Versioned, additive triage score. Points are not a probability of malware."""
import re

from .classifier import add_evidence, add_finding

VERSION = "3"
# Normalized Windows sensor records supplied via --trace, scoped to sample_sha256.
TRACE_WEIGHTS = {
    "fileless_executable_module": (45, "Исполняемый модуль без файла"),
    "system_name_outside_windows": (45, "Системное имя вне каталога Windows"),
    "office_spawned_shell": (40, "Word или Excel запустил оболочку"),
    "encoded_powershell_launch": (35, "Запуск PowerShell с закодированной командой"),
    "running_image_deleted": (30, "Файл работающего процесса удалён"),
    "image_in_temp": (20, "Неподписанная программа во временной папке"),
    "image_in_autostart": (15, "Неподписанная программа в автозагрузке"),
}
# Each bucket contributes once per file, regardless of rule/certificate/function count.
WEIGHTS = {
    "disguise": 35, "system_lookalike": 30, "encoded_command": 35, "system_tool": 15,
    "malwarebazaar": 100, "damaged": 50, "verified": -20,
    "wx": 10, "entry": 10, "packed_code": 10, "yara": 30,
    "certificate": 15, "injection": 30, "memory_loader": 20,
    "crypto_files": 15, "anti_debug": 5,
}
WEIGHTS.update({key: value[0] for key, value in TRACE_WEIGHTS.items()})
LABELS = {
    **{key: value[1] for key, value in TRACE_WEIGHTS.items()},
    "system_lookalike": "Имя похоже на системное",
    "malwarebazaar": "Точное совпадение SHA-256 в локальной базе MalwareBazaar",
    "damaged": "Дайджест подписи не совпадает с вычисленным",
    "verified": "Цифровая подпись проверена",
    "disguise": "Маскировка расширения файла",
    "encoded_command": "Закодированная команда PowerShell в строках",
    "system_tool": "Подозрительная команда системного инструмента в строках",
    "wx": "Секция одновременно доступна для записи и исполнения",
    "entry": "Необычное расположение точки входа",
    "packed_code": "Высокая энтропия исполняемой секции",
    "yara": "Совпадения специализированных YARA-правил",
    "certificate": "Сертификат из блок-листа CSCB",
    "injection": "Вызовы API удалённой памяти и запуска потока в одной функции",
    "memory_loader": "Выделение памяти, изменение защиты и разрешение API в одной функции",
    "crypto_files": "Файловые операции и шифрование в одной функции",
    "anti_debug": "Вызов API проверки отладчика",
}
# All groups must occur in the same function. This does not establish argument
# values, execution order, reachability, or malicious intent.
CALL_GROUPS = {
    "injection": ({"WriteProcessMemory", "NtWriteVirtualMemory"},
                  {"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread"}),
    "memory_loader": ({"VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory"},
                      {"VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"},
                      {"GetProcAddress", "LdrGetProcedureAddress"}),
    "crypto_files": ({"CryptEncrypt", "BCryptEncrypt"}, {"WriteFile", "NtWriteFile"},
                     {"FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW"}),
    "anti_debug": ({"IsDebuggerPresent", "CheckRemoteDebuggerPresent"},),
}
STAGES = {
    "context": "Имя и команды в содержимом",
    "properties": "Свойства содержимого", "headers": "Заголовки PE",
    "imports": "Импорты", "strings": "Строки", "disassembly": "ASM", "ghidra": "Ghidra",
}


def api_name(value):
    return re.sub(r"@\d+$", "", value.rsplit("!", 1)[-1]).lstrip("_")


def add_code_findings(report):
    """Consume only statically resolved external call sites exported by Ghidra."""
    deep = report.get("ghidra", {})
    if deep.get("status") not in ("completed", "partial"):
        return
    grouped = {key: [] for key in CALL_GROUPS}
    for function in deep.get("functions", []):
        calls = [c for c in function.get("calls", []) if c.get("external") and (
            c.get("library", "").lower() in ("kernel32.dll", "kernelbase.dll", "ntdll.dll", "advapi32.dll", "bcrypt.dll")
            or c.get("library", "").lower().startswith("api-ms-win-"))]
        names = {api_name(c["name"]) for c in calls}
        for key, groups in CALL_GROUPS.items():
            if all(names & group for group in groups):
                selected = [c for c in calls if api_name(c["name"]) in set.union(*groups)]
                grouped[key].append((function, selected))
    for key, matches in grouped.items():
        if not matches:
            continue
        refs = []
        for function, calls in matches[:8]:
            for call in calls[:12]:
                refs.append(add_evidence(report, "ghidra", function["name"] + ": вызов " + call["name"],
                    type="instruction", rva=call["rva"], function_rva=function["rva"],
                    asm_reason="Статически разрешённая ссылка Ghidra. Выполнение и аргументы не подтверждены."))
        add_finding(report, "GHIDRA_" + key.upper(), "heuristic", LABELS[key]
                    + ". Возможны легитимные применения; выполнение не наблюдалось.", refs,
                    source="Ghidra / DecompAI heuristics v" + VERSION, heuristic_bucket=key,
                    matched_functions=len(matches), scope="static-code")


def score(report):
    buckets = {}

    def credit(key, finding_ids=(), facts=(), weight=None):
        item = buckets.setdefault(key, dict(key=key, label=LABELS[key], points=WEIGHTS[key],
                                            finding_ids=[], facts=[]))
        if weight is not None:
            item["points"] = max(item["points"], weight)
        item["finding_ids"] = list(dict.fromkeys(item["finding_ids"] + list(finding_ids)))
        item["facts"] = list(dict.fromkeys(item["facts"] + list(facts)))[:16]

    evidence = {e["id"]: e for e in report.get("evidence", [])}
    signature = report.get("signature_check", {})
    if signature.get("status") == "verified":
        credit("verified", facts=[signature.get("reason", "Authenticode")])
    elif signature.get("digest_mismatch"):
        credit("damaged", facts=["osslsigncode: calculated message digest mismatch"])
    for finding in report.get("findings", []):
        kind, rule = finding["kind"], finding["rule"]
        if kind == "known_sample" and rule == "DATABASE_SHA256" and report.get("database", {}).get("hash_source") == "MalwareBazaar":
            credit("malwarebazaar", [finding["id"]])
        if kind == "observation" and rule == "TRACE_EVENT":
            for ref in finding["evidence_ids"]:
                event = evidence[ref]
                key = event.get("behavior")
                if event.get("type") != "event" or key not in TRACE_WEIGHTS:
                    continue
                if key in ("image_in_temp", "image_in_autostart") and signature.get("status") != "unsigned":
                    continue
                credit(key, [finding["id"]], [event["source"] + " · " + event["record_id"]])
            continue
        if kind in ("information", "test", "known_sample", "behavior"):
            continue
        refs = [evidence[e] for e in finding.get("evidence_ids", []) if e in evidence]
        # Source evidence matters; a third-party rule named PE_WX_SECTION or
        # GHIDRA_INJECTION must not impersonate a local detector.
        if finding.get("context_bucket") in ("disguise", "system_lookalike", "encoded_command", "system_tool") and any(e["source"] == "static.context" for e in refs):
            credit(finding["context_bucket"], [finding["id"]])
        elif rule == "PE_WX_SECTION" and any(e["source"] == "pe.section" for e in refs):
            credit("wx", [finding["id"]])
        elif rule == "PE_ENTRY_LOCATION" and any(e["source"] == "pe.entry" for e in refs):
            credit("entry", [finding["id"]])
        elif any(e["source"] == "certificate_blocklist" for e in refs):
            credit("certificate", [finding["id"]])
        elif finding.get("heuristic_bucket") in CALL_GROUPS and any(e["source"] == "ghidra" for e in refs):
            credit(finding["heuristic_bucket"], [finding["id"]])
        elif (kind == "family_hint" or finding.get("rule_file")) and any(e["source"] == "yara" for e in refs):
            value = finding.get("metadata", {}).get("score", finding.get("score"))
            weight = int(value) if re.fullmatch(r"[+-]?[0-9]{1,9}", str(value)) else 30
            weight = max(30, min(100, weight))
            credit("yara", [finding["id"]], [f"{rule}: {weight}"], weight=weight)
    pe = (report.get("properties") or {}).get("pe") or {}
    for section in pe.get("sections", []):
        if "X" in section["rights"] and section["raw_size"] >= 4096 and section["entropy"] >= 7.2:
            credit("packed_code", facts=[f"{section['name']} · RVA 0x{section['rva']:x} · энтропия {section['entropy']}"])
    stages = report.get("stages", {})
    checks = dict(STAGES)
    if report.get("database", {}).get("status") != "disabled":
        checks.update(external_yara="Внешние YARA", certificate_lookup="Блок-лист сертификатов")
    completed = sum(stages.get(key) == "completed" for key in checks)
    gaps = [label for key, label in checks.items() if stages.get(key) != "completed"]
    constraints = list(dict.fromkeys(report.get("warnings", []) + report.get("limits", [])))
    if report.get("input_status") != "supported":
        constraints.insert(0, report.get("input_reason") or "Неподдерживаемый тип кода.")
    positive = any(item["points"] > 0 for item in buckets.values())
    available = positive or (report.get("input_status") == "supported" and stages.get("static") != "failed")
    if "encoded_powershell_launch" in buckets:
        buckets.pop("encoded_command", None)
    raw = sum(item["points"] for item in buckets.values())
    points = max(0, min(100, raw)) if available else None
    level = "unavailable" if points is None else (
        "very_high" if points >= 70 else "high" if points >= 40 else "elevated" if points >= 20 else "low")
    return dict(version=VERSION, score=points, max_score=100, raw_score=raw, level=level,
        contributions=list(buckets.values()), coverage=dict(
            completed=completed, total=len(checks), gaps=gaps,
            status="limited" if gaps or constraints else "completed", constraints=constraints[:30]),
        note="Баллы подозрительных признаков, не вероятность заражения. Низкий балл не подтверждает безопасность. "
             "Повторения в одной группе не суммируются; для YARA берётся наибольший вес.")
