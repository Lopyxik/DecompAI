"""Download and validate YARA Forge and MalwareBazaar feeds."""
import hashlib
import http.client
import io
import json
import os
import stat
import time
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ..errors import UpdateError

CONFIG = Path.home() / ".config/decompai/feeds.json"
API = "https://mb-api.abuse.ch/api/v1/"
RELEASE = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
ASSET = "yara-forge-rules-full.zip"
MAX_DOWNLOAD = 128 * 1024 * 1024
MAX_EXPANDED = 256 * 1024 * 1024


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
