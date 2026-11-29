"""Postgres backend adapter (PRODUCTION_HARDENING Stage B).

Lets the Postgres path accept the SAME queries the rest of the code writes for SQLite
(`?` positional and `:name` named placeholders, plus `datetime('now')`), so no query is
rewritten by hand. SQLite remains the default and is unaffected by this module.

STATUS: built, NOT yet verified against a live Postgres - Stage B item 8 (a full end-to-end
parity run on Postgres) must pass before any target is switched to it. Needs `psycopg`
(v3) installed and a reachable DATABASE_URL.
"""

from __future__ import annotations

import re

# SQLite DDL -> Postgres DDL. schema.sql is "largely portable"; these are the deltas.
_DDL_SUBS = [
    (re.compile(r"INTEGER PRIMARY KEY AUTOINCREMENT", re.I), "BIGSERIAL PRIMARY KEY"),
    (re.compile(r"datetime\('now'\)", re.I), "now()"),
]


def pg_schema(sqlite_schema: str) -> str:
    """Translate the SQLite schema to Postgres DDL. The RAISE(FAIL) immutability
    triggers are SQLite-only; on Postgres the same guarantee comes from REVOKE
    UPDATE,DELETE on audit_log (emitted here)."""
    # drop SQLite-only trigger blocks (CREATE TRIGGER ... BEGIN ... END;)
    out = re.sub(r"CREATE TRIGGER.*?END;", "", sqlite_schema, flags=re.I | re.S)
    for pat, repl in _DDL_SUBS:
        out = pat.sub(repl, out)
    out += ("\n-- append-only audit_log on Postgres: enforce via privileges\n"
            "REVOKE UPDATE, DELETE ON audit_log FROM PUBLIC;\n")
    return out


def _translate(sql: str) -> str:
    sql = re.sub(r"datetime\('now'\)", "now()", sql, flags=re.I)
    sql = re.sub(r":(\w+)", r"%(\1)s", sql)   # :name -> %(name)s
    sql = sql.replace("?", "%s")              # ? -> %s
    return sql


class _Cursor:
    def __init__(self, cur):
        self._cur = cur
    def execute(self, sql, params=()):
        self._cur.execute(_translate(sql), params)
        return self
    def fetchone(self):
        return self._cur.fetchone()
    def fetchall(self):
        return self._cur.fetchall()
    @property
    def description(self):
        return self._cur.description
    @property
    def lastrowid(self):
        return getattr(self._cur, "lastrowid", None)


class PgConnection:
    """Minimal DB-API-ish shim so existing code (conn.execute / conn.commit /
    conn.executescript / cur.fetchone) works unchanged on Postgres."""
    def __init__(self, raw):
        self._raw = raw
    def execute(self, sql, params=()):
        cur = self._raw.cursor()
        return _Cursor(cur).execute(sql, params)
    def executescript(self, script: str):
        with self._raw.cursor() as cur:
            cur.execute(script)
        self._raw.commit()
    def commit(self):
        self._raw.commit()
    def close(self):
        self._raw.close()


def connect_postgres(url: str, sqlite_schema: str) -> PgConnection:
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError(
            "DATABASE_URL points at Postgres but psycopg is not installed. "
            "`pip install psycopg[binary]`, then run `python -m scripts.migrate` once.") from exc
    raw = psycopg.connect(url)
    conn = PgConnection(raw)
    exists = conn.execute("SELECT to_regclass('public.findings')").fetchone()[0]
    if not exists:
        conn.executescript(pg_schema(sqlite_schema))
    return conn
