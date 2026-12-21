"""The AI analyst's own database login: what its ``sql_query`` tool runs as.

The model writes the SQL itself, and what it reads (log lines, host names, user agents: text an outsider chooses)
can talk it into writing something else than the user asked. A list of forbidden words alone does not hold
(``query_to_xml('sel' || 'ect ...')`` builds the query where no word list sees it), so the queries run over a separate
connection, logged in as a database role that can only read, and only the tables without credentials: PostgreSQL
itself then refuses the rest, however the query is written.

The role (``lg_ai_<hash of the database name>``) is made here, with a password that exists only in memory and is set
again at every start. That needs a database user that may create roles (the one of the bundled PostgreSQL may). If
it may not, or the role cannot log in (pg_hba.conf), the queries run as before - checked by the word list only -
and Setup & status says so.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
from typing import Any

import asyncpg

from . import db

log = logging.getLogger(__name__)

# never readable by the model: accounts and MFA, the session key, stored settings and API keys, the real names
# behind the privacy mode pseudonyms
DENIED = {"users", "webauthn_credentials", "kv", "app_settings", "unraid_servers", "ai_api_connections", "ai_models", "ai_pseudonyms"}
TIMEOUT = "30s"

_lock = asyncio.Lock()
_conn: asyncpg.Connection | None = None
_owner: Any = None  # the pool the role was prepared with (a new pool = another database: prepare again)
STATE: dict[str, Any] = {"mode": "unknown", "detail": ""}  # restricted | fallback | unknown; for Setup & status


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
            allowed = [t for t in tables if t not in DENIED]
            if allowed:
                await conn.execute(f"GRANT SELECT ON {', '.join(_q(schema) + '.' + _q(t) for t in allowed)} TO {_q(role)}")
    dsn, kwargs = db.connect_args()
    ro = await asyncpg.connect(dsn, **{**kwargs, "user": role, "password": password}, timeout=15, command_timeout=60,
                               server_settings=db.SERVER_SETTINGS)
    await db.init_conn(ro)
    return ro


async def _connection() -> asyncpg.Connection | None:
    """The role's connection, or None when it cannot be had (the caller then falls back)."""
    global _conn, _owner
    pool = db.pool()
    if _conn is not None and not _conn.is_closed() and _owner is pool:
        return _conn
    if _owner is pool and STATE["mode"] == "fallback" and _conn is None:
        return None  # tried with this database already: not again for every question
    if _conn is not None and not _conn.is_closed():
        await _conn.close()
    _conn, _owner = None, pool
    try:
        _conn = await _prepare()
        STATE.update(mode="restricted", detail="")
    except (asyncpg.PostgresError, OSError, asyncio.TimeoutError, ValueError) as exc:
        STATE.update(mode="fallback", detail=f"{type(exc).__name__}: {exc}"[:300])
        log.warning("AI analyst: no separate read-only database login (%s) - its SQL queries are only checked by "
                    "the word list. Give the Looking Glass database user the CREATEROLE right to change that.", exc)
    return _conn


async def fetch(query: str) -> list[asyncpg.Record]:
    """Run one read-only query as the restricted role (or, without it, read-only on the normal connection)."""
    async with _lock:  # one connection: one query at a time
        conn = await _connection()
        if conn is not None:
            try:
                async with conn.transaction(readonly=True):
                    return await conn.fetch(query)
            except (asyncpg.PostgresConnectionError, asyncpg.InterfaceError, OSError):
                # the database restarted (or another replica set a new password): once more with a new login
                await close()
                conn = await _connection()
                if conn is not None:
                    async with conn.transaction(readonly=True):
                        return await conn.fetch(query)
    async with db.pool().acquire() as conn:
        async with conn.transaction(readonly=True):
            await conn.execute(f"SET LOCAL statement_timeout = '{TIMEOUT}'")
            return await conn.fetch(query)


async def close() -> None:
    global _conn, _owner
    conn, _conn, _owner = _conn, None, None
    if conn is not None and not conn.is_closed():
        try:
            await conn.close(timeout=5)
        except Exception:  # noqa: BLE001
            conn.terminate()
