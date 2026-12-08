"""Local explanations of common rule identifiers, without changing classification.

Descriptions explain signature intent, not observed execution. Unknown third-party
rules retain their author's wording and receive an explicit generic explanation.
"""
from pathlib import Path

PROPERTIES = {
    "IsPE32": "Файл имеет формат PE32, обычно используемый 32-битными программами Windows.",
    "IsPE64": "Файл имеет формат PE32+, обычно используемый 64-битными программами Windows.",
    "IsWindowsGUI": "В заголовке PE указана графическая подсистема Windows.",
    "IsConsole": "В заголовке PE указана консольная подсистема Windows.",
    "HasDebugData": "В PE присутствуют отладочные данные. Они могут помочь определить инструменты сборки.",
    "HasRichSignature": "Найдена структура Rich, связанная с инструментами сборки Microsoft. Это не цифровая подпись.",
    "HasOverlay": "После секций PE есть дополнительные данные (оверлей). Так могут храниться ресурсы, архивы или подпись.",
    "HasDigitalSignature": "Найдены данные цифровой подписи. Это правило не проверяет её подлинность, доверие или срок действия.",
    "IsPacked": "Энтропийное правило указывает на возможное сжатие или шифрование данных. Упаковка и вредоносность этим не доказаны.",
}
CAPABILITIES = {
    "win_hook": "Найдены признаки работы с перехватчиками Windows (hooks), используемыми для обработки событий и ввода.",
    "escalate_priv": "Найдены признаки работы с привилегиями процесса. Успешное повышение прав не подтверждено.",
    "screenshot": "Найдены признаки возможности захвата изображения экрана.",
    "win_token": "Найдены признаки работы с токенами доступа Windows, содержащими сведения о пользователе и правах.",
    "win_files_operation": "Найдены признаки работы с файлами настроек Windows (private profile / INI).",
    "keylogger": "Найдены признаки возможности отслеживания клавиатурного ввода. Факт записи нажатий не установлен.",
}
INFORMATION_NOTE = " Само по себе это информационный признак, а не доказательство вредоносности."
STATIC_NOTE = " Совпадение статической сигнатуры не подтверждает выполнение этих действий."


def describe_rule(rule, metadata, rule_file):
    """Return a Russian explanation; never infer a malware family from a name."""
    filename = Path(rule_file).name
    localized = metadata.get("description_ru")
    if isinstance(localized, str) and localized.strip():
        return localized.strip()
    if filename == "packer_compiler_signatures.yar" and rule in PROPERTIES:
        return PROPERTIES[rule] + INFORMATION_NOTE
    if filename in {"capabilities.yar", "antidebug_antivm.yar"} and rule in CAPABILITIES:
        return CAPABILITIES[rule] + STATIC_NOTE
    if filename in {"peid.yar", "packer.yar", "packer_compiler_signatures.yar"}:
        label = " ".join(rule.split("_"))
        return (f"Совпала сигнатура инструмента сборки, упаковщика или защиты «{label}». "
                "Название и версия — предположение по сигнатуре; возможны совпадения с другими инструментами."
                + INFORMATION_NOTE)
    if filename == "crypto_signatures.yar":
        return ("Найдены константы или шаблоны, характерные для криптографических алгоритмов. "
                "Это не подтверждает шифрование пользовательских файлов." + INFORMATION_NOTE)
    if filename == "antidebug_antivm.yar":
        return "Совпало правило поиска признаков обнаружения отладчика или виртуальной среды." + STATIC_NOTE
    if filename == "capabilities.yar":
        return ("Совпало правило поиска программных возможностей по строкам или шаблонам кода. "
                "Точное назначение уточняйте по описанию автора и совпавшим байтам." + STATIC_NOTE)
    if rule == "SIGNATURE_BASE_SUSP_Xored_MSDOS_Stub_Message":
        return ("Найден шаблон сообщения DOS-заглушки PE, закодированный операцией XOR. "
                "Он может указывать на скрытый или встроенный PE-файл; назначение требует проверки.")
    original = metadata.get("description")
    if isinstance(original, str) and any("а" <= c.lower() <= "я" or c.lower() == "ё" for c in original):
        return original.strip()
    return ("Выполнено условие внешнего YARA-правила: обнаружены заданные автором строки, "
            "байтовые шаблоны или свойства файла. Специального русского пояснения для этого правила пока нет. "
            "Сверьте описание автора и доказательства совпадения; одно срабатывание не устанавливает поведение программы.")
