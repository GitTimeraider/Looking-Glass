"""The events table in daily partitions: conversion of an older table, routing, dedupe keys, retention.

Runs only when TEST_DATABASE_URL is set; every test works in a schema of its own.
"""
import asyncio
import os
from datetime import datetime, timedelta, timezone

import asyncpg
import pytest

from lookingglass import backup, db, partitions

DSN = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")

# the events table as schema.sql made it before the partitions
OLD_TABLE = """
CREATE TABLE events (
    id BIGSERIAL PRIMARY KEY, ts TIMESTAMPTZ NOT NULL, received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    source TEXT NOT NULL, host TEXT, program TEXT, severity SMALLINT NOT NULL DEFAULT 6, action TEXT, src_ip INET,
    src_port INTEGER, dst_ip INET, dst_port INTEGER, proto TEXT, interface TEXT, direction TEXT, username TEXT,
    domain TEXT, src_country TEXT, dst_country TEXT, message TEXT, data JSONB, uid TEXT);
CREATE INDEX events_ts_idx ON events USING BRIN (ts);
CREATE INDEX events_src_ip_idx ON events (src_ip, ts DESC);
CREATE INDEX events_dst_ip_idx ON events (dst_ip, ts DESC);
CREATE INDEX events_action_ts_idx ON events (action, ts DESC);
CREATE INDEX events_domain_idx ON events (domain) WHERE domain IS NOT NULL;
CREATE UNIQUE INDEX events_uid_idx ON events (uid) WHERE uid IS NOT NULL;
CREATE INDEX events_source_ts_idx ON events (source, ts DESC);
"""

NOW = datetime.now(timezone.utc)


def ev(ts=None, **kw):
    return {"ts": ts or NOW, "source": "firewall", "severity": 6, **kw}


def in_schema(name, body, before=None):
    """Run ``body(pool)`` connected to a new, empty schema ``name`` (``before(conn)`` fills it first)."""
    async def main():
        admin = await asyncpg.connect(DSN)
        await admin.execute(f"DROP SCHEMA IF EXISTS {name} CASCADE")
        await admin.execute(f"CREATE SCHEMA {name}")
        old = dict(db.SERVER_SETTINGS)
        db.SERVER_SETTINGS["search_path"] = name
        try:
            if before:
                await admin.execute(f"SET search_path = {name}")
                await before(admin)
            await db.connect(DSN, retry=False)
            try:
                await body(db.pool())
            finally:
                await db.close()
        finally:
            db.SERVER_SETTINGS.clear()
            db.SERVER_SETTINGS.update(old)
            db.set_legacy(False)
            await admin.execute(f"DROP SCHEMA IF EXISTS {name} CASCADE")
            await admin.close()
    asyncio.run(main())


async def where(pool):
    return {r["message"]: r["t"] for r in await pool.fetch("SELECT message, tableoid::regclass::text t FROM events")}


def test_new_database_gets_daily_partitions():
    async def body(pool):
        today = NOW.date()
        names = {p["name"] for p in await partitions.listing(pool)}
        assert names == {partitions.DEFAULT} | {partitions.day_name(today + timedelta(days=d)) for d in range(-1, 4)}
        assert not await partitions.has_legacy(pool) and db._legacy is False
        await db.copy_events([ev(message="now"), ev(NOW + timedelta(days=1), message="tomorrow"),
                              ev(NOW - timedelta(days=9), message="old"), ev(NOW + timedelta(days=30), message="far")])
        got = await where(pool)
        assert got["now"].endswith(partitions.day_name(today))
        assert got["tomorrow"].endswith(partitions.day_name(today + timedelta(days=1)))
        assert got["old"].endswith(partitions.DEFAULT) and got["far"].endswith(partitions.DEFAULT)
        # every partition has every index, and ids are unique over the partitions
        async with pool.acquire() as conn:
            assert await partitions.ensure_indexes(conn) == []
        for name in partitions.all_indexes():
            assert await pool.fetchval("SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)", name), name
        assert await pool.fetchval("SELECT count(DISTINCT id) FROM events") == 4
        # a second start changes nothing
        async with pool.acquire() as conn:
            assert await partitions.setup(conn) is False
            assert await partitions.ensure_partitions(conn) == []
    in_schema("lg_part_new", body)


def test_uid_stays_unique_over_partitions():
    async def body(pool):
        assert await db.insert_events_dedup([ev(uid="a", message="first", src_ip="192.0.2.1", dst_port=443,
                                                data={"k": [1, 2]})]) == 1
        # the same record pulled again, with another time (another partition): still one
        assert await db.insert_events_dedup([ev(NOW + timedelta(days=1), uid="a", message="again"),
                                             ev(uid="b", message="other")]) == 1
        rows = await pool.fetch("SELECT message, host(src_ip) ip, dst_port, data FROM events ORDER BY id")
        assert [r["message"] for r in rows] == ["first", "other"]
        assert rows[0]["ip"] == "192.0.2.1" and rows[0]["dst_port"] == 443 and rows[0]["data"] == {"k": [1, 2]}
    in_schema("lg_part_uid", body)


def test_older_table_is_converted_without_copying():
    async def before(conn):
        await conn.execute(OLD_TABLE)
        await conn.execute(
            "INSERT INTO events (ts, source, message, uid) SELECT now() - make_interval(mins => i), 'firewall', 'old ' || i, "
            "CASE WHEN i % 2 = 0 THEN 'u' || i END FROM generate_series(1, 500) i")
        # a time stamp in the future (wrong time zone): gets its receive time, like the hourly repair
        await conn.execute("INSERT INTO events (ts, source, message) VALUES (now() + interval '9 days', 'firewall', 'future')")

    async def body(pool):
        parts = {p["name"]: p for p in await partitions.listing(pool)}
        today = NOW.date()
        legacy = parts[partitions.LEGACY]
        assert legacy["lower"] is None and legacy["upper"] == partitions._midnight(today + timedelta(days=1))
        assert partitions.day_name(today) not in parts and partitions.day_name(today + timedelta(days=1)) in parts
        assert await pool.fetchval("SELECT count(*) FROM events") == 501
        assert await pool.fetchval("SELECT count(*) FROM ONLY events_legacy") == 501
        assert await pool.fetchval("SELECT ts <= now() FROM events WHERE message = 'future'")
        # its indexes were taken over, not built again
        idx = {r["indexname"] for r in await pool.fetch("SELECT indexname FROM pg_indexes WHERE tablename = 'events_legacy' AND schemaname = current_schema()")}
        assert idx == {"events_legacy_pkey", "events_legacy_ts_idx", "events_legacy_src_ip_idx", "events_legacy_dst_ip_idx",
                       "events_legacy_action_ts_idx", "events_legacy_domain_idx", "events_legacy_uid_idx",
                       "events_legacy_source_ts_idx"}
        # ids go on after the old ones, also once the legacy table is gone (the sequence belongs to the parent)
        top = await pool.fetchval("SELECT max(id) FROM events")
        await db.copy_events([ev(NOW + timedelta(days=1), message="new")])
        assert await pool.fetchval("SELECT id FROM events WHERE message = 'new'") > top
        assert (await where(pool))["new"].endswith(partitions.day_name(today + timedelta(days=1)))
        # dedupe keys of the old table still count
        assert db._legacy is True
        assert await db.insert_events_dedup([ev(uid="u2", message="dup"), ev(uid="u1", message="fresh")]) == 1
        assert await db.insert_events_dedup([ev(uid="u1", message="dup")]) == 0
        # the missing indexes are built in the background and the replaced one goes
        await db.build_background_indexes()
        async with pool.acquire() as conn:
            assert await partitions.ensure_indexes(conn) == []
        assert await pool.fetchval("SELECT to_regclass('events_legacy_source_ts_idx')") is None
        assert await pool.fetchval("SELECT to_regclass('events_legacy_source_ts_cover_idx')") is not None
        # retention: old rows of the legacy table go in batches; empty = dropped, and inserts keep working
        await pool.execute("UPDATE events_legacy SET ts = ts - interval '40 days' WHERE message <> 'fresh'")
        out = await partitions.prune(30, batch=200)
        assert out["deleted"] == 501 and out["dropped"] == []
        await pool.execute("DELETE FROM events_legacy")
        db.set_legacy(True)
        out = await partitions.prune(30)
        assert out["dropped"] == [partitions.LEGACY] and db._legacy is False
        await db.copy_events([ev(NOW + timedelta(days=1), message="after")])
        db.set_legacy(True)  # another instance dropped it: this one notices at its next insert
        assert await db.insert_events_dedup([ev(NOW + timedelta(days=1), uid="z", message="z")]) == 1
        assert db._legacy is False
    in_schema("lg_part_old", body, before)


def test_waiting_events_move_into_their_new_partition():
    async def body(pool):
        day = NOW.date() + timedelta(days=10)
        await db.copy_events([ev(partitions._midnight(day) + timedelta(hours=3), message="ahead", domain="example.org"),
                              ev(partitions._midnight(day) + timedelta(days=5), message="later")])
        assert set((await where(pool)).values()) == {partitions.DEFAULT}
        async with pool.acquire() as conn:
            made = await partitions.ensure_partitions(conn, today=day)
            assert partitions.day_name(day) in made
            assert await partitions.ensure_indexes(conn) == []
        got = await where(pool)
        assert got["ahead"].endswith(partitions.day_name(day)) and got["later"].endswith(partitions.DEFAULT)
        assert await pool.fetchval("SELECT count(*) FROM events") == 2
    in_schema("lg_part_move", body)


def test_retention_drops_whole_days():
    async def body(pool):
        today = NOW.date()
        async with pool.acquire() as conn:
            await partitions.ensure_partitions(conn, today=today - timedelta(days=40))
        old = partitions._midnight(today - timedelta(days=40)) + timedelta(hours=1)
        await db.copy_events([ev(old, message="gone"), ev(message="kept"),
                              ev(NOW - timedelta(days=60), message="default gone"),
                              ev(NOW - timedelta(days=10), message="default kept")])
        await db.insert_events_dedup([ev(old, uid="old", message="gone too"), ev(uid="new", message="kept too")])
        before = {p["name"] for p in await partitions.listing(pool)}
        out = await partitions.maintain(30)
        after = {p["name"] for p in await partitions.listing(pool)}
        assert set(out["dropped"]) == before - after == {
            partitions.day_name(today - timedelta(days=d)) for d in range(37, 42)}
        assert out["deleted"] == 1
        assert sorted((await where(pool))) == ["default kept", "kept", "kept too"]
        assert [r["uid"] for r in await pool.fetch("SELECT uid FROM event_uids")] == ["new"]
        # sizes count the partitions: the parent itself holds nothing
        size = await pool.fetchrow(partitions.SIZE_SQL, ["events"])
        assert size["bytes"] > 0 and await pool.fetchval("SELECT pg_total_relation_size('events')") == 0
        assert size["bytes"] == sum(p["bytes"] for p in await partitions.listing(pool))
        # an ordinary table counts as itself
        plain = await pool.fetchrow(partitions.SIZE_SQL, ["event_uids", "alerts"])
        assert plain["bytes"] == await pool.fetchval(
            "SELECT pg_total_relation_size('event_uids') + pg_total_relation_size('alerts')") > 0
    in_schema("lg_part_keep", body)


def test_backup_reads_events_through_the_parent(tmp_path, monkeypatch):
    async def body(pool):
        async with pool.acquire() as conn:
            found = await backup.tables(conn)
        assert "events" in found and "event_uids" in found
        assert not [t for t in found if t.startswith("events_")]
        async with pool.acquire() as conn:
            await db.copy_events([ev(message="a"), ev(NOW + timedelta(days=1), message="b")])
            path = tmp_path / "events.csv"
            await conn.copy_from_query("SELECT message FROM events ORDER BY id", output=str(path), format="csv")
        assert path.read_text().split() == ["a", "b"]
    in_schema("lg_part_backup", body)
