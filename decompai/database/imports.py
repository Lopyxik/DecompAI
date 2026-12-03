"""Import indicator files and compile the local YARA collection."""
import csv
import hashlib
import io
import re
from pathlib import Path

import yara
from psycopg.types.json import Jsonb

from .connection import HEX256, SOURCE, HEURISTIC_SOURCE, connect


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
