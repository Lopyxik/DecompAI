"""Transactional indicator updates. Downloads intelligence only, never samples."""
import argparse
import hashlib
import http.client
import io
import json
import os
import re
import stat
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import yara
from psycopg.types.json import Jsonb

from . import database

CONFIG = Path.home() / ".config/decompai/feeds.json"
API = "https://mb-api.abuse.ch/api/v1/"
RELEASE = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
ASSET = "yara-forge-rules-full.zip"
SOURCES = ("yara", "hashes", "certificates")
MAX_DOWNLOAD = 128 * 1024 * 1024
MAX_EXPANDED = 256 * 1024 * 1024
LOCK_ID = 0x4445434F4D504149


class UpdateError(ValueError):
    """An actionable error without credentials or server response bodies."""


class SafeRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https" or req.has_header("Auth-key"):
            raise UpdateError("Перенаправление авторизованного запроса запрещено.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def configuration(path=None):
    path = Path(path or os.environ.get("DECOMPAI_FEEDS_CONFIG") or CONFIG).expanduser()
    try:
        config = json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
    except (OSError, ValueError):
        raise UpdateError("Не удалось прочитать JSON конфигурации источников.") from None
    if not isinstance(config, dict):
        raise UpdateError("Конфигурация источников должна быть JSON-объектом.")
    key = os.environ.get("DECOMPAI_BAZAAR_API_KEY", config.get("malwarebazaar_api_key", ""))
    if not isinstance(key, str) or any(c.isspace() for c in key):
        raise UpdateError("Некорректный malwarebazaar_api_key.")
    return key


def download(url, *, key=None, fields=None, limit=MAX_DOWNLOAD):
    headers = {"User-Agent": "DecompAI-indicator-updater/0.1"}
    if key:
        if url != API:
            raise UpdateError("Auth-Key разрешён только для MalwareBazaar API.")
        headers["Auth-Key"] = key
    payload = urlencode(fields).encode("ascii") if fields is not None else None
    request = Request(url, data=payload, headers=headers)
    opener = build_opener(SafeRedirect())
    for attempt in range(3):
        try:
            deadline = time.monotonic() + 180
            with opener.open(request, timeout=20) as response:
                chunks, size = [], 0
                while True:
                    block = response.read(64 * 1024)
                    if not block:
                        break
                    size += len(block)
                    if size > limit or time.monotonic() > deadline:
                        raise UpdateError("Источник превысил лимит размера или времени загрузки.")
                    chunks.append(block)
                return b"".join(chunks)
        except HTTPError as exc:
            status = exc.code
            exc.close()
            if status not in (429, 500, 502, 503, 504) or attempt == 2:
                hint = " Проверьте API-ключ." if status in (401, 403) and key else ""
                raise UpdateError(f"{urlsplit(url).hostname}: HTTP {status}.{hint}") from None
        except (URLError, OSError, http.client.HTTPException):
            if attempt == 2:
                raise UpdateError(f"{urlsplit(url).hostname}: соединение не удалось после 3 попыток.") from None
        time.sleep(2 ** attempt)


def decode_json(data):
    try:
        return json.loads(data)
    except (ValueError, UnicodeError):
        raise UpdateError("Источник вернул некорректный JSON.") from None


def bazaar(key, query, **fields):
    reply = decode_json(download(API, key=key, fields=dict(query=query, **fields),
                                 limit=32 * 1024 * 1024))
    if not isinstance(reply, dict):
        raise UpdateError("Неожиданный формат ответа MalwareBazaar.")
    status = reply.get("query_status")
    if status == "no_results" and query == "recent_detections":
        return []
    if status != "ok":
        # Never echo arbitrary remote content (including credentials).
        allowed = {"no_api_key", "user_blacklisted", "illegal_hours", "http_post_expected"}
        detail = status if isinstance(status, str) and status in allowed else "ошибка API"
        raise UpdateError("MalwareBazaar: " + detail + ". Проверьте ключ и параметры запроса.")
    records = reply.get("data")
    if not isinstance(records, list) or not all(isinstance(row, dict) for row in records):
        raise UpdateError("MalwareBazaar: ожидается список data.")
    return records


def extract_rules(blob, root):
    """Extract a bounded source archive without traversal, links or collisions."""
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            entries = archive.infolist()
            if len(entries) > 20000 or sum(item.file_size for item in entries) > MAX_EXPANDED:
                raise UpdateError("Архив YARA превышает лимит распаковки.")
            seen = set()
            for item in entries:
                # ZipInfo.filename is already normalized on Windows. Validate
                # what the archive actually supplied before building a path.
                name = item.orig_filename
                if name != item.filename or "\\" in name:
                    raise UpdateError("Небезопасный путь в архиве YARA.")
                path = PurePosixPath(name)
                # Windows normalizes trailing dots/spaces and treats names like
                # CON and NUL as devices even inside otherwise ordinary paths.
                invalid_component = any(part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved()
                                        for part in path.parts)
                if (invalid_component or path.is_absolute() or ".." in path.parts
                        or ":" in name or stat.S_ISLNK(item.external_attr >> 16)):
                    raise UpdateError("Небезопасный путь в архиве YARA.")
                target = root.joinpath(*path.parts)
                if item.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if target in seen:
                    raise UpdateError("Повторяющийся путь в архиве YARA.")
                seen.add(target)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as source, target.open("xb") as output:
                    output.write(source.read())
    except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError):
        raise UpdateError("Не удалось распаковать архив YARA.") from None
    if not any(p.suffix.lower() in (".yar", ".yara") for p in root.rglob("*")):
        raise UpdateError("Архив не содержит исходников YARA.")


def import_detections(conn, records):
    for row in records:
        digest = row.get("sha256_hash")
        if not isinstance(digest, str) or not database.HEX256.fullmatch(digest.lower()):
            raise UpdateError("MalwareBazaar: некорректный SHA-256.")
        family = row.get("signature")
        if family is not None and not isinstance(family, str):
            raise UpdateError("MalwareBazaar: некорректное семейство.")
        metadata = {k: row[k] for k in ("signature", "tags", "first_seen", "last_seen",
                    "file_name", "file_type", "file_size", "imphash", "tlsh") if k in row}
        metadata["url"] = "https://bazaar.abuse.ch/sample/" + digest.lower() + "/"
        conn.execute("""
            INSERT INTO known_hashes(sha256,source,metadata) VALUES(%s,%s,%s)
            ON CONFLICT(sha256) DO UPDATE SET source=excluded.source,
              metadata=excluded.metadata, imported_at=now()
            WHERE known_hashes.source IN (%s,%s)
        """, (digest.lower(), database.SOURCE, Jsonb(metadata),
              database.SOURCE, database.HEURISTIC_SOURCE))
    return dict(records=len(records))


def import_blocklist(conn, records):
    if not records:
        raise UpdateError("Получен пустой CSCB; действующий блок-лист сохранён.")
    # This is a complete snapshot: remove delisted entries from this source only.
    conn.execute("DELETE FROM certificate_blocklist WHERE source=%s", (database.SOURCE + " CSCB",))
    count = 0
    for row in records:
        algorithm = row.get("thumbprint_algorithm", "")
        digest = row.get("thumbprint", "")
        if not isinstance(algorithm, str) or not isinstance(digest, str):
            raise UpdateError("MalwareBazaar: некорректный отпечаток сертификата.")
        algorithm, digest = algorithm.upper().replace("-", ""), digest.lower()
        length = {"SHA256": 64, "SHA1": 40}.get(algorithm)
        if not length or not re.fullmatch("[0-9a-f]{" + str(length) + "}", digest):
            raise UpdateError("MalwareBazaar: некорректный отпечаток сертификата.")
        fields = [row.get(k) for k in ("serial_number", "subject_cn", "issuer_cn", "cscb_reason")]
        if not all(isinstance(value, str) for value in fields):
            raise UpdateError("MalwareBazaar: неполная запись CSCB.")
        listed = row.get("cscb_listed", True)
        if not isinstance(listed, bool):
            raise UpdateError("MalwareBazaar: некорректный статус CSCB.")
        if not listed:
            continue
        conn.execute("""
            INSERT INTO certificate_blocklist VALUES(%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT(algorithm,thumbprint) DO UPDATE SET
              serial_number=excluded.serial_number, subject_cn=excluded.subject_cn,
              issuer_cn=excluded.issuer_cn, reason=excluded.reason,
              source=excluded.source, metadata=excluded.metadata
        """, (algorithm, digest, *fields, database.SOURCE + " CSCB", Jsonb(row)))
        count += 1
    if not count:
        raise UpdateError("CSCB не содержит активных записей; действующая база сохранена.")
    return dict(records=count)


def fetch_yara(root):
    release = decode_json(download(RELEASE, limit=4 * 1024 * 1024))
    if not isinstance(release, dict) or not isinstance(release.get("assets"), list):
        raise UpdateError("Неожиданный ответ GitHub Releases.")
    asset = next((a for a in release["assets"] if isinstance(a, dict) and a.get("name") == ASSET), None)
    if not asset or not isinstance(release.get("tag_name"), str):
        raise UpdateError("В latest-релизе отсутствует full-архив YARA Forge.")
    url = asset.get("browser_download_url", "")
    if not isinstance(url, str) or not url.startswith("https://github.com/YARAHQ/yara-forge/releases/download/"):
        raise UpdateError("Неожиданный URL архива YARA Forge.")
    blob = download(url)
    digest = hashlib.sha256(blob).hexdigest()
    expected = asset.get("digest")
    if expected and expected != "sha256:" + digest:
        raise UpdateError("Контрольная сумма архива YARA Forge не совпала.")
    extract_rules(blob, root)
    return dict(release=release["tag_name"], sha256=digest, url=url)


def rebuild_yara(conn, downloaded, details, manifest):
    """Compile the new Forge release together with the stored local collection."""
    # The original updater tagged the bundle and stored only Forge sources.
    old_feed = set(manifest.get("feed_paths", ()))
    if "feed_sha256" in manifest and "feed_paths" not in manifest:
        old_feed.update(manifest["namespaces"].values())

    root = downloaded.parent.resolve() / "combined"
    root.mkdir()
    # Reserve a separate directory for the release, even if a local import
    # already uses the same relative paths as files inside the zip.
    assets = [p for p in downloaded.rglob("*") if p.is_file()]
    forge_hashes = {hashlib.sha256(p.read_text(encoding="utf-8-sig").encode()).hexdigest()
                    for p in assets if p.suffix.lower() in (".yar", ".yara")}
    existing = conn.execute("SELECT path,sha256,source_text,error FROM yara_sources").fetchall()
    for row in existing:
        if row["path"] in old_feed:
            continue
        target = (root / row["path"]).resolve()
        if not target.is_relative_to(root) or target == root:
            raise UpdateError("Недопустимый путь локального правила в PostgreSQL.")
        # An initial manual import often contains the very same Forge full
        # file. Keep a single copy when adopting it into the managed feed.
        if target.name == "yara-rules-full.yar" and row["sha256"] in forge_hashes:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(row["source_text"], encoding="utf-8")

    prefix = "yara-forge"
    while (root / prefix).exists():
        prefix += "_"
    downloaded.rename(root / prefix)
    feed_paths = [(Path(prefix) / p.relative_to(downloaded)).as_posix() for p in assets]
    conn.execute("DELETE FROM yara_sources")
    try:
        summary = database.import_rules(conn, root)
    except (yara.Error, ValueError, OSError):
        raise UpdateError("Не удалось собрать набор YARA; прежний набор сохранён.") from None
    known_errors = {r["path"] for r in existing if r["error"] and r["path"] not in old_feed}
    if set(summary["errors"]) - known_errors:
        raise UpdateError("Появились новые ошибки компиляции YARA; прежний набор сохранён.")
    conn.execute("UPDATE yara_bundle SET manifest=manifest || %s WHERE id=1",
                 (Jsonb(dict(feed_sha256=details["sha256"], feed_release=details["release"],
                             feed_paths=feed_paths)),))
    details.update(summary, status="updated")


def update(config, only=None, config_path=None, hours=168, force=False):
    selected = tuple(dict.fromkeys(only or SOURCES))
    if not set(selected).issubset(SOURCES) or not 1 <= hours <= 168:
        raise UpdateError("Укажите источники yara/hashes/certificates и --hours от 1 до 168.")
    key = configuration(config_path)
    if any(s in selected for s in ("hashes", "certificates")) and not key:
        raise UpdateError("Задайте malwarebazaar_api_key в feeds.json или DECOMPAI_BAZAAR_API_KEY.")
    result = {}
    with database.connect(config, importing=True) as conn:
        conn.autocommit = True
        # Session lock survives the short schema migration and releases on close.
        if not conn.execute("SELECT pg_try_advisory_lock(%s) AS locked", (LOCK_ID,)).fetchone()["locked"]:
            raise UpdateError("Уже выполняется другое обновление баз.")
        conn.execute(database.SCHEMA)
        with conn.transaction(), tempfile.TemporaryDirectory(prefix="decompai-feeds-") as temp:
            root = Path(temp)
            for source in selected:
                previous = conn.execute("SELECT updated_at,details FROM indicator_updates WHERE source=%s",
                                        (source,)).fetchone()
                started = datetime.now(timezone.utc)
                if source == "yara":
                    downloaded = root / "release"
                    downloaded.mkdir()
                    details = fetch_yara(downloaded)
                    conn.execute("SELECT pg_advisory_xact_lock(817205)")
                    current = conn.execute("SELECT manifest,version FROM yara_bundle WHERE id=1").fetchone()
                    if not force and previous and previous["details"].get("sha256") == details["sha256"]:
                        # Manual imports can replace the bundle after a feed update.
                        unchanged = (current and current["version"] == yara.__version__
                                     and current["manifest"].get("feed_sha256") == details["sha256"])
                    else:
                        unchanged = False
                    if unchanged:
                        details["status"] = "unchanged"
                    else:
                        rebuild_yara(conn, downloaded, details, current["manifest"] if current else {})
                elif source == "hashes":
                    details = import_detections(conn, bazaar(key, "recent_detections", hours=hours))
                    details.update(status="updated", hours=hours)
                    if previous and (started - previous["updated_at"]).total_seconds() > hours * 3600:
                        details["warning"] = "Перерыв превышает окно API; пропущенный период требует полного импорта SHA-256."
                    elif not previous:
                        details["warning"] = "Импортировано только окно recent_detections; для полной истории нужен full_sha256.txt."
                else:
                    details = import_blocklist(conn, bazaar(key, "get_cscb"))
                    details["status"] = "updated"
                conn.execute("""
                    INSERT INTO indicator_updates(source,updated_at,details) VALUES(%s,%s,%s)
                    ON CONFLICT(source) DO UPDATE SET updated_at=excluded.updated_at, details=excluded.details
                """, (source, started, Jsonb(details)))
                result[source] = details
    return dict(status="completed", sources=result)


def hours(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("ожидается целое число часов") from exc
    if not 1 <= number <= 168:
        raise argparse.ArgumentTypeError("окно должно быть от 1 до 168 часов")
    return number


def add_command(subparsers):
    parser = subparsers.add_parser("update", help="Обновить YARA Forge full и базы MalwareBazaar")
    parser.add_argument("--only", nargs="+", choices=SOURCES, help="Обновить только выбранные источники")
    parser.add_argument("--config", type=Path, help="JSON с malwarebazaar_api_key (по умолчанию ~/.config/decompai/feeds.json)")
    parser.add_argument("--hours", type=hours, metavar="1..168", default=168,
                        help="Окно recent_detections, по умолчанию 168 часов")
    parser.add_argument("--force", action="store_true", help="Перекомпилировать даже неизменившийся архив YARA")
