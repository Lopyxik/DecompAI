"""PostgreSQL indicator imports and analysis history. Samples are never executed."""
import csv
import hashlib
import io
import json
import os
import re
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
import yara

CONFIG = Path.home() / ".config/decompai/database.json"
HEX256 = re.compile(r"[0-9a-f]{64}")
SOURCE = "MalwareBazaar"
HEURISTIC_SOURCE = "DecompAI heuristics"
HASH_REGISTRATION_THRESHOLD = 100
SCHEMA = """
CREATE TABLE IF NOT EXISTS known_hashes (
 sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
 source text NOT NULL, imported_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE known_hashes ADD COLUMN IF NOT EXISTS metadata jsonb NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS indicator_updates (
 source text PRIMARY KEY, updated_at timestamptz NOT NULL DEFAULT now(),
 details jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS certificate_blocklist (
 algorithm text NOT NULL, thumbprint text NOT NULL, serial_number text NOT NULL,
 subject_cn text NOT NULL, issuer_cn text NOT NULL, reason text NOT NULL,
 source text NOT NULL, metadata jsonb NOT NULL,
 PRIMARY KEY (algorithm, thumbprint)
);
CREATE INDEX IF NOT EXISTS certificate_reason_idx ON certificate_blocklist(reason);
CREATE TABLE IF NOT EXISTS yara_sources (
 path text PRIMARY KEY, sha256 text NOT NULL, source_text text NOT NULL,
 error text, dependencies jsonb NOT NULL, imported_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS yara_bundle (
 id integer PRIMARY KEY CHECK (id = 1), compiled bytea NOT NULL,
 manifest jsonb NOT NULL, version text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS samples (
 sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
 size bigint, first_seen timestamptz NOT NULL DEFAULT now(),
 last_seen timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS analysis_runs (
 run_id text PRIMARY KEY, sha256 text NOT NULL REFERENCES samples(sha256),
 report jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS analysis_sha256_idx ON analysis_runs(sha256);
CREATE TABLE IF NOT EXISTS family_observations (
 sha256 text NOT NULL REFERENCES samples(sha256), family text NOT NULL,
 rule text NOT NULL, source text NOT NULL, confidence text NOT NULL,
 PRIMARY KEY (sha256, family, rule, source)
);
CREATE INDEX IF NOT EXISTS family_lookup_idx ON family_observations(family);
"""


def configuration():
    path = os.environ.get("DECOMPAI_DB_CONFIG")
    if path == "":
        return None
    file = Path(path) if path else CONFIG
    try:
        config = json.loads(file.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ValueError("Не удалось прочитать конфигурацию PostgreSQL.") from exc
    if not isinstance(config, dict):
        raise ValueError("Конфигурация PostgreSQL должна быть JSON-объектом.")
    return config


def connect(config=None, importing=False):
    params = dict(config if config is not None else configuration() or {})
    params.update(connect_timeout=3, row_factory=dict_row,
                  options="-c statement_timeout=" + ("0" if importing else "10000"))
    return psycopg.connect(**params)


def initialize(config):
    with connect(config, importing=True) as conn:
        conn.execute(SCHEMA)


def data_lines(path):
    with path.open(encoding="utf-8-sig", newline="") as reader:
        for line in reader:
            if line.strip() and not line.lstrip().startswith("#"):
                yield line


def import_hashes(conn, path):
    conn.execute("CREATE TEMP TABLE hash_import (sha256 text) ON COMMIT DROP")
    count = 0
    with conn.cursor().copy("COPY hash_import FROM STDIN") as copy:
        for line in data_lines(path):
            digest = line.strip().lower()
            if not HEX256.fullmatch(digest):
                raise ValueError(f"Некорректный SHA-256 в записи {count + 1}.")
            copy.write_row((digest,))
            count += 1
    inserted = conn.execute("""
        INSERT INTO known_hashes (sha256, source)
        SELECT DISTINCT sha256, %s FROM hash_import
        ON CONFLICT (sha256) DO UPDATE SET source=excluded.source, imported_at=now()
        WHERE known_hashes.source=%s
    """, (SOURCE, HEURISTIC_SOURCE)).rowcount
    return dict(records=count, inserted=inserted)


def import_certificates(conn, path):
    count = 0
    for row in csv.DictReader(data_lines(path)):
        algorithm = row["thumbprint_algorithm"].upper().replace("-", "")
        digest = row["thumbprint"].strip().lower()
        length = {"SHA256": 64, "SHA1": 40}.get(algorithm)
        if length is None or not re.fullmatch("[0-9a-f]{" + str(length) + "}", digest):
            raise ValueError(f"Некорректный отпечаток сертификата в записи {count + 1}.")
        conn.execute("""
            INSERT INTO certificate_blocklist VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (algorithm, thumbprint) DO UPDATE SET
              serial_number=excluded.serial_number, subject_cn=excluded.subject_cn,
              issuer_cn=excluded.issuer_cn, reason=excluded.reason,
              source=excluded.source, metadata=excluded.metadata
        """, (algorithm, digest, row["serial_number"], row["subject_cn"], row["issuer_cn"],
              row["Reason"], SOURCE + " CSCB", Jsonb(row)))
        count += 1
    return dict(records=count)


def import_rules(conn, root):
    root = root.resolve()
    paths = sorted(p for p in root.rglob("*") if p.suffix.lower() in (".yar", ".yara"))
    sources, manifest, errors = {}, {}, {}
    # Includes are resolved inside the supplied collection and kept in PostgreSQL.
    included = {}
    namespace_paths = {}
    def include(name, filename, namespace):
        parent = Path(filename).parent if filename else namespace_paths.get(namespace, root / "rules.yar").parent
        path = (parent / name).resolve()
        if not path.is_relative_to(root):
            raise ValueError("YARA include выходит за каталог правил.")
        text = path.read_text(encoding="utf-8-sig")
        included[path.relative_to(root).as_posix()] = text
        return text

    for index, path in enumerate(paths):
        relative = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8-sig")
        effective = text
        dependencies = []
        namespace = "db_" + str(index)
        namespace_paths[namespace] = path
        kwargs = dict(include_callback=include)
        try:
            try:
                yara.compile(sources={namespace: effective}, **kwargs)
            except yara.SyntaxError as exc:
                common = root / "000_common_rules.yar"
                if 'undefined identifier "is__elf"' not in str(exc) or not common.is_file():
                    raise
                dependencies.append("000_common_rules.yar")
                effective = common.read_text(encoding="utf-8-sig") + "\n" + text
                yara.compile(sources={namespace: effective}, **kwargs)
            sources[namespace] = effective
            manifest[namespace] = relative
            error = None
        except (yara.Error, ValueError, OSError) as exc:
            error = str(exc)
            errors[relative] = error
        conn.execute("""
            INSERT INTO yara_sources (path,sha256,source_text,error,dependencies)
            VALUES (%s,%s,%s,%s,%s) ON CONFLICT(path) DO UPDATE SET
            sha256=excluded.sha256, source_text=excluded.source_text,
            error=excluded.error, dependencies=excluded.dependencies, imported_at=now()
        """, (relative, hashlib.sha256(text.encode()).hexdigest(), text, error, Jsonb(dependencies)))
    for name, text in included.items():
        conn.execute("""
            INSERT INTO yara_sources(path,sha256,source_text,error,dependencies)
            VALUES (%s,%s,%s,NULL,'[]') ON CONFLICT(path) DO NOTHING
        """, (name, hashlib.sha256(text.encode()).hexdigest(), text))
    if not sources:
        raise ValueError("Нет правил, пригодных для компиляции.")
    compiled = yara.compile(sources=sources, include_callback=include)
    stream = io.BytesIO()
    compiled.save(file=stream)
    metadata = dict(files=len(paths), active_files=len(sources), errors=errors, namespaces=manifest)
    conn.execute("""
        INSERT INTO yara_bundle VALUES (1,%s,%s,%s,now())
        ON CONFLICT(id) DO UPDATE SET compiled=excluded.compiled, manifest=excluded.manifest,
        version=excluded.version, updated_at=now()
    """, (stream.getvalue(), Jsonb(metadata), yara.__version__))
    return dict(files=len(paths), active_files=len(sources), errors=errors,
                compiled_bytes=len(stream.getvalue()))


def import_data(config, hashes=None, certificates=None, rules=None):
    summary = {}
    with connect(config, importing=True) as conn:
        # Serialize concurrent imports. Readers see the previous complete version.
        conn.execute("SELECT pg_advisory_xact_lock(817205)")
        if hashes:
            summary["hashes"] = import_hashes(conn, hashes)
        if certificates:
            summary["certificates"] = import_certificates(conn, certificates)
        if rules:
            conn.execute("DELETE FROM yara_sources")
            summary["rules"] = import_rules(conn, rules)
    return summary


def prepare(report, directory):
    """Copy a consistent ruleset and hash result into one analysis snapshot."""
    report["database"] = dict(status="disabled")
    try:
        if configuration() is None:
            return
        with connect() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            hit = conn.execute("SELECT source, to_jsonb(known_hashes)->'metadata' AS metadata FROM known_hashes WHERE sha256=%s",
                               (report["sha256"],)).fetchone()
            bundle = conn.execute("SELECT compiled,manifest,version FROM yara_bundle WHERE id=1").fetchone()
        report["database"] = dict(status="completed", hash_match=bool(hit), storage="pending")
        report["stages"]["database_hash"] = "completed"
        report["database"]["hash_source"] = hit["source"] if hit else None
        if hit and hit.get("metadata"):
            report["database"]["known_sample"] = hit["metadata"]
        if bundle:
            if bundle["version"] != yara.__version__:
                raise ValueError("Версия YARA изменилась. Повторите импорт правил.")
            (directory / "external.yarc").write_bytes(bundle["compiled"])
            (directory / "external.json").write_text(json.dumps(bundle["manifest"]), encoding="utf-8")
            report["database"]["rules"] = {k: v for k, v in bundle["manifest"].items() if k != "namespaces"}
        else:
            raise ValueError("В PostgreSQL отсутствует набор YARA. Выполните импорт.")
    except (psycopg.Error, OSError, ValueError, TypeError) as exc:
        report["database"].update(status="failed")
        report["stages"]["database_hash"] = "partial" if report["database"].get("hash_match") else "failed"
        report["warnings"].append("База индикаторов недоступна или неполна (" + type(exc).__name__ + ").")



def apply_hash_match(report):
    source = report.get("database", {}).get("hash_source")
    if not source:
        return
    from .classifier import add_evidence, add_finding
    local = source == HEURISTIC_SOURCE
    metadata = report.get("database", {}).get("known_sample", {})
    family = metadata.get("signature") if not local else None
    ref = add_evidence(report, "postgresql", report["sha256"], type="file",
                       asm_reason="Точное совпадение SHA-256 с базой индикаторов.",
                       indicator_source=source)
    add_finding(report, "DATABASE_HEURISTIC_SHA256" if local else "DATABASE_SHA256",
                "heuristic" if local else "known_sample",
                ("SHA-256 ранее зарегистрирован по высокому рейтингу DecompAI. "
                 "Это результат локальной эвристики, требующий проверки." if local else
                 "SHA-256 присутствует в базе вредоносных образцов " + source + "."),
                [ref], source=source, scope="whole-file",
                **({"family": family} if family else {}))


def match_certificates(report):
    if report.get("database", {}).get("status") == "disabled":
        return
    from .classifier import add_evidence, add_finding
    try:
        with connect() as conn:
            for certificate in report.get("certificates", []):
                for algorithm, key in (("SHA256", "sha256"), ("SHA1", "sha1")):
                    row = conn.execute("""
                        SELECT * FROM certificate_blocklist WHERE algorithm=%s AND thumbprint=%s
                    """, (algorithm, certificate[key])).fetchone()
                    if not row:
                        continue
                    ref = add_evidence(report, "certificate_blocklist",
                                       "Сертификат из PKCS#7 совпал с CSCB по " + algorithm,
                                       type="file", certificate=certificate, indicator=row,
                                       asm_reason="Совпадение сертификата относится к контейнеру подписи.")
                    add_finding(report, "CSCB_" + certificate[key], "heuristic",
                                "В файле найден сертификат из блок-листа. Причина в источнике: "
                                + row["reason"] + ". Подлинность подписи файла требует отдельной проверки.",
                                [ref], source=row["source"], scope="certificate")
        report["stages"]["certificate_lookup"] = report["stages"].get("certificates", "skipped")
    except (psycopg.Error, OSError, ValueError, TypeError):
        report["stages"]["certificate_lookup"] = "failed"
        report["warnings"].append("Проверка сертификатов по PostgreSQL не завершилась.")


def register_heuristic_hash(conn, report):
    """Register high-scoring hashes without replacing imported provenance."""
    rating = report.get("heuristic") or {}
    raw_score = rating.get("raw_score", rating.get("score"))
    eligible = (rating.get("score") is not None
                and isinstance(raw_score, (int, float))
                and raw_score >= HASH_REGISTRATION_THRESHOLD)
    result = dict(status="below_threshold", threshold=HASH_REGISTRATION_THRESHOLD)
    if eligible:
        inserted = conn.execute("""
            INSERT INTO known_hashes(sha256,source) VALUES(%s,%s)
            ON CONFLICT(sha256) DO NOTHING
        """, (report["sha256"], HEURISTIC_SOURCE)).rowcount
        result["status"] = "added" if inserted else "present"
        result["source"] = conn.execute("SELECT source FROM known_hashes WHERE sha256=%s",
                                        (report["sha256"],)).fetchone()["source"]
    return result


def save_analysis(report):
    try:
        if configuration() is None or not report["sha256"]:
            return
    except (OSError, ValueError, TypeError):
        report.setdefault("database", {})["storage"] = "failed"
        report.setdefault("warnings", []).append("Не удалось прочитать конфигурацию PostgreSQL.")
        return
    try:
        state = report.setdefault("database", {})
        with connect() as conn:
            conn.execute("""
                INSERT INTO samples(sha256,size) VALUES(%s,%s)
                ON CONFLICT(sha256) DO UPDATE SET last_seen=now(), size=excluded.size
            """, (report["sha256"], report["size"]))
            state["hash_registration"] = register_heuristic_hash(conn, report)
            # Only a committed transaction may claim that the report was saved.
            snapshot = dict(report)
            snapshot["database"] = dict(state, storage="saved")
            conn.execute("""
                INSERT INTO analysis_runs(run_id,sha256,report) VALUES(%s,%s,%s)
                ON CONFLICT(run_id) DO NOTHING
            """, (report["run_id"], report["sha256"], Jsonb(snapshot)))
            for finding in report["findings"]:
                family = finding.get("family")
                if family:
                    conn.execute("""
                        INSERT INTO family_observations VALUES(%s,%s,%s,%s,%s)
                        ON CONFLICT DO NOTHING
                    """, (report["sha256"], str(family), finding["rule"],
                          finding["source"], finding["strength"]))
    except (psycopg.Error, OSError, ValueError, TypeError):
        report["database"]["storage"] = "failed"
        report["database"]["hash_registration"] = dict(status="failed",
                                                       threshold=HASH_REGISTRATION_THRESHOLD)
        report["warnings"].append("Не удалось сохранить результат анализа в PostgreSQL.")
    else:
        report["database"]["storage"] = "saved"


def add_commands(commands):
    parser = commands.add_parser("db", help="Настроить PostgreSQL и импортировать индикаторы")
    sub = parser.add_subparsers(dest="db_command", required=True)
    init = sub.add_parser("init", help="Создать базу и сохранить локальное подключение")
    init.add_argument("--host", default="127.0.0.1")
    init.add_argument("--port", type=int, default=5432)
    init.add_argument("--user", default="postgres")
    init.add_argument("--name", default="decompai")
    imp = sub.add_parser("import", help="Потоковый импорт данных")
    imp.add_argument("--hashes", type=Path)
    imp.add_argument("--certificates", type=Path)
    imp.add_argument("--rules", type=Path)
    sub.add_parser("status", help="Количество записей и ошибки компиляции")
    from . import feeds
    feeds.add_command(sub)


def setup(config):
    from psycopg import sql
    admin = dict(config, dbname="postgres")
    with connect(admin, importing=True) as conn:
        conn.autocommit = True
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname=%s", (config["dbname"],)).fetchone():
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(config["dbname"])))
    initialize(config)
    config_file = Path(os.environ.get("DECOMPAI_DB_CONFIG") or CONFIG)
    config_file.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive temporary file and atomic rename keep credentials private.
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", dir=config_file.parent, delete=False) as handle:
        json.dump(config, handle)
        temporary = Path(handle.name)
    temporary.replace(config_file)
    return config_file


def command(args):
    if args.db_command == "init":
        import getpass
        config_file = setup(dict(host=args.host, port=args.port, user=args.user, dbname=args.name,
                   password=getpass.getpass("Пароль PostgreSQL: ")))
        return {"database": args.name, "config": str(config_file)}
    config = configuration()
    if config is None:
        raise ValueError("Сначала выполните decompai db init.")
    if args.db_command == "update":
        from . import feeds
        return feeds.update(config, args.only, args.config, args.hours, args.force)
    if args.db_command == "import":
        if not any((args.hashes, args.certificates, args.rules)):
            raise ValueError("Укажите --hashes, --certificates или --rules.")
        return import_data(config, args.hashes, args.certificates, args.rules)
    with connect(config) as conn:
        counts = {}
        for name in ("known_hashes", "certificate_blocklist", "yara_sources", "samples", "analysis_runs", "family_observations"):
            from psycopg import sql
            counts[name] = conn.execute(sql.SQL("SELECT count(*) AS n FROM {}").format(sql.Identifier(name))).fetchone()["n"]
        counts["rule_errors"] = conn.execute("SELECT path,error FROM yara_sources WHERE error IS NOT NULL").fetchall()
        if conn.execute("SELECT to_regclass('indicator_updates') AS name").fetchone()["name"]:
            counts["updates"] = conn.execute(
                "SELECT source,updated_at::text,details FROM indicator_updates ORDER BY source").fetchall()
    return counts
