"""Persistent, versioned Ghidra exports; sample bytes are never stored here."""
import json

import psycopg
from psycopg.types.json import Jsonb

from .connection import configuration, connect

SCHEMA = """
CREATE TABLE IF NOT EXISTS ghidra_cache (
 sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
 analyzer_key text NOT NULL,
 function_rva bigint NOT NULL CHECK (function_rva BETWEEN -1 AND 4294967295),
 result jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (sha256, analyzer_key, function_rva)
);
"""
MAX_RESULT = 8 * 1024 ** 2


def valid(result, digest, rva):
    if not isinstance(result, dict) or result.get("sample_sha256") != digest:
        return False
    if not result.get("export_complete") or not result.get("process_completed") or result.get("error"):
        return False
    functions = result.get("functions")
    if not isinstance(functions, list) or not all(isinstance(fn, dict) and
            type(fn.get("rva")) is int and isinstance(fn.get("name"), str) for fn in functions):
        return False
    if rva is None:
        return result.get("status") in ("completed", "partial") and all(
            isinstance(fn.get("calls"), list) for fn in functions)
    return (result.get("status") == "completed" and result.get("requested_rva") == rva
            and len(functions) == 1 and functions[0]["rva"] == rva)


def load(digest, key, rva=None):
    if configuration() is None:
        return None, "disabled"
    with connect() as conn:
        # Also migrates already configured installations on first use.
        conn.execute(SCHEMA)
        row = conn.execute("""SELECT result FROM ghidra_cache
            WHERE sha256=%s AND analyzer_key=%s AND function_rva=%s
            AND pg_column_size(result) <= %s""", (digest, key, -1 if rva is None else rva, MAX_RESULT)).fetchone()
    if row and valid(row["result"], digest, rva):
        return row["result"], "hit"
    return None, "miss"


def store(digest, key, result, rva=None):
    if configuration() is None:
        return "disabled"
    if not valid(result, digest, rva):
        return "not_saved"
    payload = {k: v for k, v in result.items() if k not in ("cache", "log_tail", "function_details", "call_graph")}
    if len(json.dumps(payload, ensure_ascii=False).encode()) > MAX_RESULT:
        return "not_saved"
    with connect() as conn:
        conn.execute(SCHEMA)
        conn.execute("""INSERT INTO ghidra_cache(sha256,analyzer_key,function_rva,result)
            VALUES(%s,%s,%s,%s) ON CONFLICT(sha256,analyzer_key,function_rva)
            DO UPDATE SET result=excluded.result, created_at=now()""",
            (digest, key, -1 if rva is None else rva, Jsonb(payload)))
    return "saved"


def access(operation, report, *args):
    """An optional cache must never prevent fresh analysis or hide its result."""
    try:
        return operation(*args)
    except (psycopg.Error, OSError, ValueError, TypeError):
        report["warnings"].append("Кэш Ghidra в PostgreSQL недоступен; результат анализа не потерян.")
        return (None, "unavailable") if operation is load else "unavailable"
