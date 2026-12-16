"""The events table in daily partitions.

``events`` is a table partitioned by day (UTC) on ``ts``: one table per day (``events_p20261216``), made a few days
ahead. Why:

* **Retention is a DROP TABLE.** Deleting a day of events used to be a DELETE of millions of rows: slow, a lot of
  write-ahead log, and it left dead rows behind for vacuum. Now the day's table is dropped: instant, and the disk space
  goes back to the operating system at once.
* **Time ranges read less.** A query for the last hour or day only touches the partitions of those days, and their
  indexes are small enough to stay in memory.

An existing, unpartitioned table is converted at the first start (``_convert``): it is renamed to ``events_legacy`` and
becomes the first partition, holding everything up to the conversion. No row is copied. Its rows keep being deleted
in batches when they pass the retention, and the table is dropped once it is empty.

``events_default`` catches every event whose time has no partition: an API record from before the oldest partition, or
a time stamp far in the future. Rows are moved out of it when the partition of their day is made.

Indexes: every index is defined on the parent (``ON ONLY``) and a new partition gets a copy by itself. A partition
that misses one (the legacy table after a conversion, or an index added in a newer version) has it built in the
background, CONCURRENTLY, and attached (``build_indexes``).

Event ids stay unique over all partitions (one sequence), but PostgreSQL cannot enforce a unique ``uid`` over
partitions: the dedupe keys live in ``event_uids`` (db.insert_events_dedup).
"""
from __future__ import annotations

import asyncio
import logging
from datetime import date, datetime, timedelta, timezone
from typing import Any

import asyncpg

log = logging.getLogger(__name__)

PARENT = "events"
LEGACY = "events_legacy"
DEFAULT = "events_default"
AHEAD_DAYS = 3  # partitions made this many days ahead: a few missed hourly runs never leave today without one
LOCK_TIMEOUT = "5s"  # creating / dropping a partition never holds up the ingest longer than this; it is tried again
LONG = 6 * 3600  # seconds a conversion / index build may take

# indexes every partition has. name -> definition ("ON events ..."). The ones that are slow to build on a large
# table (the legacy partition) are in db.BACKGROUND_INDEXES - same mechanism, see all_indexes()
INDEXES = {
    "events_ts_idx": "ON events USING BRIN (ts)",
    "events_id_idx": "ON events (id)",  # the detections read new events by id
    "events_src_ip_idx": "ON events (src_ip, ts DESC)",
    "events_dst_ip_idx": "ON events (dst_ip, ts DESC)",
    "events_action_ts_idx": "ON events (action, ts DESC)",
    "events_domain_idx": "ON events (domain) WHERE domain IS NOT NULL",
}
# the legacy partition has its primary key on id: no second index on it
SKIP = {(LEGACY, "events_id_idx")}


def all_indexes() -> dict[str, str]:
    from . import db
    return {**INDEXES, **db.BACKGROUND_INDEXES}


def day_name(day: date) -> str:
    return f"events_p{day:%Y%m%d}"


def _midnight(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc)


def _range(day: date) -> str:
    return f"FOR VALUES FROM ('{day:%Y-%m-%d} 00:00:00+00') TO ('{day + timedelta(days=1):%Y-%m-%d} 00:00:00+00')"


def _today() -> date:
    return datetime.now(timezone.utc).date()


async def is_partitioned(conn) -> bool:
    return await conn.fetchval("SELECT relkind = 'p' FROM pg_class WHERE oid = to_regclass($1)", PARENT) is True


async def listing(conn) -> list[dict[str, Any]]:
    """The partitions: name, lower / upper bound (None = open, or the default partition), approximate rows, bytes."""
    rows = await conn.fetch(
        "SELECT c.relname AS name, pg_get_expr(c.relpartbound, c.oid) = 'DEFAULT' AS is_default, "
        "(regexp_match(pg_get_expr(c.relpartbound, c.oid), 'FROM \\(''([^'']+)''\\)'))[1]::timestamptz AS lower, "
        "(regexp_match(pg_get_expr(c.relpartbound, c.oid), 'TO \\(''([^'']+)''\\)'))[1]::timestamptz AS upper, "
        "greatest(c.reltuples, 0)::bigint AS approx_rows, pg_total_relation_size(c.oid) AS bytes "
        "FROM pg_inherits h JOIN pg_class c ON c.oid = h.inhrelid WHERE h.inhparent = to_regclass($1) "
        "ORDER BY upper NULLS LAST, c.relname", PARENT)
    return [dict(r) for r in rows]


async def has_legacy(conn) -> bool:
    return await conn.fetchval("SELECT to_regclass($1) IS NOT NULL", LEGACY)


# ------------------------------------------------------------------ set-up ---
async def setup(conn) -> bool:
    """At the start, after schema.sql (the caller holds the schema lock): convert an unpartitioned events table, make
    the parent indexes and the partitions of the coming days. Returns whether the legacy partition exists."""
    if not await is_partitioned(conn):
        await _convert(conn)
    await ensure_indexes(conn)
    await ensure_partitions(conn)
    # the id sequence belongs to the parent: dropping the legacy partition must not take it along
    await conn.execute("ALTER SEQUENCE IF EXISTS events_id_seq OWNED BY events.id")
    return await has_legacy(conn)


async def _convert(conn) -> None:
    """events (a plain table) -> events_legacy, the first partition of a new partitioned events. One transaction: it
    happens completely or not at all. No row is copied; PostgreSQL reads the table once to check that every row fits
    the partition (a few minutes on a very large table)."""
    tomorrow = _midnight(_today() + timedelta(days=1))
    log.warning("converting the events table to daily partitions (once). The existing events stay where they are; "
                "checking them can take a few minutes on a large database - do not stop Looking Glass meanwhile")
    started = asyncio.get_running_loop().time()
    async with conn.transaction():
        await conn.execute(f"LOCK TABLE {PARENT} IN ACCESS EXCLUSIVE MODE", timeout=LONG)
        # time stamps in the future (a wrong time zone): the receive time, as housekeeping does every hour
        await conn.execute(f"UPDATE {PARENT} SET ts = received_at WHERE ts >= $1 AND received_at < $1", tomorrow,
                           timeout=LONG)
        last = await conn.fetchval(f"SELECT max(ts) FROM {PARENT} WHERE ts >= $1", tomorrow, timeout=LONG)
        bound = tomorrow if last is None else _midnight(last.astimezone(timezone.utc).date() + timedelta(days=1))
        seq = await conn.fetchval("SELECT pg_get_serial_sequence($1, 'id')", PARENT)
        names = [r["indexname"] for r in await conn.fetch(
            "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema() AND tablename = $1", PARENT)]
        await conn.execute(f"ALTER TABLE {PARENT} RENAME TO {LEGACY}")
        for name in names:
            if name.startswith(PARENT + "_"):
                await conn.execute(f'ALTER INDEX "{name}" RENAME TO "{LEGACY}{name[len(PARENT):]}"')
        await conn.execute(f"CREATE TABLE {PARENT} (LIKE {LEGACY} INCLUDING DEFAULTS) PARTITION BY RANGE (ts)")
        if seq:
            await conn.execute(f"ALTER SEQUENCE {seq} OWNED BY {PARENT}.id")
        await conn.execute(f"ALTER TABLE {PARENT} ATTACH PARTITION {LEGACY} FOR VALUES FROM (MINVALUE) "
                           f"TO ('{bound:%Y-%m-%d} 00:00:00+00')", timeout=LONG)
    log.warning("events table converted to daily partitions in %.0f s", asyncio.get_running_loop().time() - started)


def _on(definition: str, table: str, only: bool = False) -> str:
    return definition.replace(f"ON {PARENT} ", f"ON {'ONLY ' if only else ''}{table} ", 1)


def _child(partition: str, index: str) -> str:
    return partition + index[len(PARENT):]


async def _attached(conn, index: str) -> set[str]:
    """The partitions that have their part of the parent index ``index``."""
    rows = await conn.fetch(
        "SELECT t.relname FROM pg_inherits h JOIN pg_index i ON i.indexrelid = h.inhrelid "
        "JOIN pg_class t ON t.oid = i.indrelid WHERE h.inhparent = to_regclass($1)", index)
    return {r["relname"] for r in rows}


async def ensure_indexes(conn, only: str | None = None, build: bool = False) -> list[tuple[str, str]]:
    """Make the parent indexes (instant: ON ONLY) and attach the partition indexes that are already there under their
    expected name (the legacy table's own ones). ``build``: also build what a partition misses, right here - only for
    a small partition inside a transaction. Returns the (partition, index) pairs that are still missing."""
    missing: list[tuple[str, str]] = []
    partitions = [only] if only else [p["name"] for p in await listing(conn)]
    for name, definition in all_indexes().items():
        if not await conn.fetchval("SELECT to_regclass($1) IS NOT NULL", name):
            await conn.execute(f"CREATE INDEX {name} {_on(definition, PARENT, only=True)}")
        have = await _attached(conn, name)
        for part in partitions:
            if part in have or (part, name) in SKIP:
                continue
            child = _child(part, name)
            valid = await conn.fetchval("SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)", child)
            if not valid:
                if not build:
                    missing.append((part, name))
                    continue
                await conn.execute(f"DROP INDEX IF EXISTS {child}")
                await conn.execute(f"CREATE INDEX {child} {_on(definition, part)}", timeout=LONG)
            try:
                async with conn.transaction():
                    await conn.execute(f"ALTER INDEX {name} ATTACH PARTITION {child}")
            except asyncpg.PostgresError as exc:  # an index of that name with another definition: build a new one
                log.warning("index %s does not fit %s (%s): it is built again in the background", child, name, exc)
                await conn.execute(f"ALTER INDEX {child} RENAME TO {child}_old")
                missing.append((part, name))
    return missing


async def build_indexes(conn) -> None:
    """Background (db.build_background_indexes): build the indexes partitions miss, CONCURRENTLY - events keep being
    written meanwhile - and attach them. An index an interruption left unfinished (invalid) is built again."""
    from . import db
    for part, name in await ensure_indexes(conn):
        definition, child = all_indexes()[name], _child(part, name)
        await conn.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {child}", timeout=3600)
        log.info("building index %s for the dashboards (once; may take a few minutes on a large database)", child)
        started = asyncio.get_running_loop().time()
        await conn.execute(f"CREATE INDEX CONCURRENTLY {child} {_on(definition, part)}", timeout=LONG)
        await conn.execute(f"ALTER INDEX {name} ATTACH PARTITION {child}")
        await conn.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {child}_old", timeout=3600)
        log.info("index %s built in %.0f s", child, asyncio.get_running_loop().time() - started)
    # indexes a newer one makes unnecessary (only the legacy partition can still have them)
    for name, old in db.REPLACED_INDEXES.items():
        await conn.execute(f"DROP INDEX IF EXISTS {old}")  # one on the parent goes with its parts
        for part in await _attached(conn, name):
            await conn.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {_child(part, old)}", timeout=3600)


# -------------------------------------------------------------- partitions ---
async def _tune(conn, table: str) -> None:
    """Vacuum an (append-only) partition after every ~1 % new rows instead of 20 %: the dashboards read the blocked
    traffic from an index alone (index-only scan) only for pages vacuum has marked all-visible. (PostgreSQL 13+)"""
    try:
        async with conn.transaction():
            await conn.execute(f"ALTER TABLE {table} SET (autovacuum_vacuum_insert_scale_factor = 0.01)")
    except asyncpg.PostgresError:
        pass


async def _create_day(conn, day: date) -> None:
    """Make the partition of ``day``. Events of that day waiting in the default partition move into it."""
    name, lo, hi = day_name(day), _midnight(day), _midnight(day + timedelta(days=1))
    async with conn.transaction():
        await conn.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
        await conn.execute(f"LOCK TABLE {DEFAULT} IN ACCESS EXCLUSIVE MODE")
        waiting = await conn.fetchval(f"SELECT count(*) FROM {DEFAULT} WHERE ts >= $1 AND ts < $2", lo, hi)
        if not waiting:
            await conn.execute(f"CREATE TABLE {name} PARTITION OF {PARENT} {_range(day)}")
        else:
            await conn.execute(f"CREATE TABLE {name} (LIKE {PARENT} INCLUDING DEFAULTS)")
            await conn.execute(f"INSERT INTO {name} SELECT * FROM {DEFAULT} WHERE ts >= $1 AND ts < $2", lo, hi)
            await conn.execute(f"DELETE FROM {DEFAULT} WHERE ts >= $1 AND ts < $2", lo, hi)
            await conn.execute(f"ALTER TABLE {PARENT} ATTACH PARTITION {name} {_range(day)}")
            await ensure_indexes(conn, only=name, build=True)
            log.info("partition %s: %d events moved in from %s", name, waiting, DEFAULT)
        await _tune(conn, name)


async def ensure_partitions(conn, today: date | None = None) -> list[str]:
    """The default partition and the ones of yesterday .. AHEAD_DAYS days ahead. Returns the names it made."""
    today = today or _today()
    parts = await listing(conn)
    names = {p["name"] for p in parts}
    made: list[str] = []
    if DEFAULT not in names:
        await conn.execute(f"CREATE TABLE IF NOT EXISTS {DEFAULT} PARTITION OF {PARENT} DEFAULT")
        await _tune(conn, DEFAULT)
        made.append(DEFAULT)
    # nothing before the end of what the existing partitions cover (the legacy partition reaches up to its conversion)
    taken = [(p["lower"], p["upper"]) for p in parts if p["upper"]]
    for offset in range(-1, AHEAD_DAYS + 1):
        day = today + timedelta(days=offset)
        lo, hi = _midnight(day), _midnight(day + timedelta(days=1))
        if day_name(day) in names or any((a is None or a < hi) and lo < b for a, b in taken):
            continue
        try:
            await _create_day(conn, day)
            made.append(day_name(day))
        except asyncpg.LockNotAvailableError:
            log.info("partition %s not made yet: the events table is busy (tried again within the hour)", day_name(day))
        except asyncpg.DuplicateTableError:  # another instance was first
            pass
    return made


async def _drop(conn, name: str) -> bool:
    """Drop a partition without holding up the ingest: a few short tries; a long dashboard query can be in the way."""
    for _ in range(6):
        try:
            async with conn.transaction():
                await conn.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
                await conn.execute(f"DROP TABLE IF EXISTS {name}")
            return True
        except (asyncpg.LockNotAvailableError, asyncpg.DeadlockDetectedError):
            await asyncio.sleep(10)
    log.info("partition %s not dropped yet: the events table is busy (tried again within the hour)", name)
    return False


async def prune(retention_days: int, batch: int = 50000) -> dict[str, Any]:
    """Retention (housekeeping, hourly): drop the partitions that lie completely before the retention, delete the old
    rows of the legacy and default partitions in batches, and the dedupe keys of events that are gone. A day is
    dropped as a whole, so events live between ``retention_days`` and one day longer."""
    from . import db
    out: dict[str, Any] = {"dropped": [], "deleted": 0}
    async with db.pool().acquire() as conn:
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        for p in await listing(conn):
            if p["upper"] and p["upper"] <= cutoff and await _drop(conn, p["name"]):
                out["dropped"].append(p["name"])
        for table in (LEGACY, DEFAULT):
            if table in out["dropped"] or not await conn.fetchval("SELECT to_regclass($1) IS NOT NULL", table):
                continue
            while True:
                status = await conn.execute(
                    f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} WHERE ts < now() - make_interval(days => $1) "
                    f"LIMIT {int(batch)})", retention_days)
                n = int(status.split()[-1])
                out["deleted"] += n
                if n < batch:
                    break
                await asyncio.sleep(0.5)
        if LEGACY not in out["dropped"] and await has_legacy(conn) \
                and not await conn.fetchval(f"SELECT EXISTS (SELECT 1 FROM {LEGACY})") and await _drop(conn, LEGACY):
            out["dropped"].append(LEGACY)
        if LEGACY in out["dropped"]:
            log.info("the events from before the conversion to partitions are past the retention: %s dropped", LEGACY)
        db.set_legacy(await has_legacy(conn))
        while True:
            status = await conn.execute(
                "DELETE FROM event_uids WHERE uid IN (SELECT uid FROM event_uids WHERE ts < now() - make_interval(days => $1) "
                f"LIMIT {int(batch)})", retention_days + 1)
            if int(status.split()[-1]) < batch:
                break
            await asyncio.sleep(0.5)
    if out["dropped"]:
        log.info("retention: dropped %s", ", ".join(out["dropped"]))
    return out


async def maintain(retention_days: int) -> dict[str, Any]:
    """Hourly: the partitions of the coming days, then the retention."""
    from . import db
    async with db.pool().acquire() as conn:
        made = await ensure_partitions(conn)
    return {"made": made, **await prune(retention_days)}


# ------------------------------------------------------------------- sizes ---
# every table in $1 with its partitions: bytes and approximate rows (a partitioned parent itself holds nothing)
SIZE_SQL = ("SELECT coalesce(sum(pg_total_relation_size(c.oid)), 0)::bigint AS bytes, "
            "coalesce(sum(greatest(c.reltuples, 0)), 0)::bigint AS approx "
            "FROM unnest($1::text[]) t JOIN pg_class c ON c.oid = t::regclass "
            "OR c.oid IN (SELECT inhrelid FROM pg_inherits WHERE inhparent = t::regclass)")
