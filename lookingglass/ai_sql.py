"""The AI analyst's own database login: what its ``sql_query`` tool runs as.

The model writes the SQL itself, and what it reads (log lines, host names, user agents: text an outsider chooses)
can talk it into writing something else than the user asked. A list of forbidden words alone does not hold
(``query_to_xml('sel' || 'ect ...')`` builds the query where no word list sees it), so the queries run over a separate
connection, logged in as a database role that can only read, and only the tables without credentials: PostgreSQL
itself then refuses the rest, however the query is written.

The role (``lg_ai_<hash of the database name>``) is made here, with a password that exists only in memory and is set
again at every start. That needs a database user that may create roles (the one of the bundled PostgreSQL may). If
it may not, or the role cannot log in (pg_hba.conf), the tool is off: a word list alone does not keep the password
hashes safe, so there is no fallback to the normal connection. Setup & status says so, and it is tried again later.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
import time
from typing import Any

import asyncpg

from . import db

log = logging.getLogger(__name__)

# never readable by the model: accounts and MFA, the session key, stored settings and API keys, the real names
# behind the privacy mode pseudonyms
DENIED = {"users", "webauthn_credentials", "kv", "app_settings", "unraid_servers", "ai_api_connections", "ai_models", "ai_pseudonyms"}
# columns left out of a table the model may read otherwise: mail addresses (last_error: the mail server's answer names them)
HIDDEN_COLUMNS = {"notification_rules": {"recipients", "last_error"}}
TIMEOUT = "30s"
RETRY = 60.0  # seconds before the login is tried again after it failed

_lock = asyncio.Lock()
_conn: asyncpg.Connection | None = None
_owner: Any = None  # the pool the role was prepared with (a new pool = another database: prepare again)
STATE: dict[str, Any] = {"mode": "unknown", "detail": ""}  # restricted | unavailable | unknown; for Setup & status
_failed_at = 0.0  # time.monotonic() of the last failed login


class Unavailable(RuntimeError):
    """The read-only login cannot be had: no query runs."""


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


async def _prepare() -> asyncpg.Connection:
    """Create / update the read-only role and log in as it."""
    pool = db.pool()
    password = secrets.token_urlsafe(32)
    async with pool.acquire() as conn:
        database, schema = await conn.fetchrow("SELECT current_database(), current_schema()")
        role = "lg_ai_" + hashlib.sha256(database.encode()).hexdigest()[:10]
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock(424243)")
            if not await conn.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role):
                await conn.execute(f"CREATE ROLE {_q(role)}")
            # the password is a literal made here (letters, digits, - and _ only)
            await conn.execute(f"ALTER ROLE {_q(role)} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION "
                               f"NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD '{password}'")
            await conn.execute(f"ALTER ROLE {_q(role)} SET default_transaction_read_only = on")
            await conn.execute(f"ALTER ROLE {_q(role)} SET statement_timeout = '{TIMEOUT}'")
            await conn.execute(f"GRANT CONNECT ON DATABASE {_q(database)} TO {_q(role)}")
            await conn.execute(f"GRANT USAGE ON SCHEMA {_q(schema)} TO {_q(role)}")
            await conn.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA {_q(schema)} FROM {_q(role)}")
            await conn.execute(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA {_q(schema)} FROM {_q(role)}")
            tables = [r["tablename"] for r in await conn.fetch(
                # not the daily partitions of events: the role reads them through the parent
                "SELECT c.relname AS tablename FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') AND NOT c.relispartition", schema)]
            allowed = [t for t in tables if t not in DENIED and t not in HIDDEN_COLUMNS]
            if allowed:
                await conn.execute(f"GRANT SELECT ON {', '.join(_q(schema) + '.' + _q(t) for t in allowed)} TO {_q(role)}")
            for table in HIDDEN_COLUMNS.keys() & set(tables):
                cols = [r["column_name"] for r in await conn.fetch(
                    "SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 "
                    "ORDER BY ordinal_position", schema, table) if r["column_name"] not in HIDDEN_COLUMNS[table]]
                await conn.execute(f"GRANT SELECT ({', '.join(_q(c) for c in cols)}) ON {_q(schema)}.{_q(table)} TO {_q(role)}")
    dsn, kwargs = db.connect_args()
    ro = await asyncpg.connect(dsn, **{**kwargs, "user": role, "password": password}, timeout=15, command_timeout=60,
                               server_settings=db.SERVER_SETTINGS)
    await db.init_conn(ro)
    return ro


async def _connection() -> asyncpg.Connection:
    """The role's connection; Unavailable when it cannot be had."""
    global _conn, _owner, _failed_at
    pool = db.pool()
    if _conn is not None and not _conn.is_closed() and _owner is pool:
        return _conn
    if _owner is pool and STATE["mode"] == "unavailable" and time.monotonic() - _failed_at < RETRY:
        raise Unavailable(STATE["detail"])  # tried a moment ago: not again for every question
    if _conn is not None and not _conn.is_closed():
        await _conn.close()
    _conn, _owner = None, pool
    try:
        _conn = await _prepare()
        STATE.update(mode="restricted", detail="")
    except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError, asyncio.TimeoutError, ValueError) as exc:
        _failed_at = time.monotonic()
        STATE.update(mode="unavailable", detail=f"{type(exc).__name__}: {exc}"[:300])
        log.warning("AI analyst: no separate read-only database login (%s) - its SQL queries are off until there is one. "
                    "If this stays, give the Looking Glass database user the CREATEROLE right.", exc)
        raise Unavailable(STATE["detail"]) from exc
    return _conn


async def fetch(query: str) -> list[asyncpg.Record]:
    """Run one read-only query as the restricted role - never on the normal connection (Unavailable without the role)."""
    async with _lock:  # one connection: one query at a time
        conn = await _connection()
        try:
            async with conn.transaction(readonly=True):
                return await conn.fetch(query)
        except (asyncpg.PostgresConnectionError, asyncpg.InterfaceError, OSError):
            # the database restarted (or another replica set a new password): once more with a new login
            await close()
            conn = await _connection()
            async with conn.transaction(readonly=True):
                return await conn.fetch(query)


async def close() -> None:
    global _conn, _owner
    conn, _conn, _owner = _conn, None, None
    if conn is not None and not conn.is_closed():
        try:
            await conn.close(timeout=5)
        except Exception:  # noqa: BLE001
            conn.terminate()
