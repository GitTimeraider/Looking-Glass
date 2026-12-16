import asyncio
import os
from datetime import datetime, timedelta, timezone

import pytest

from lookingglass import db
from lookingglass.config import Settings
from lookingglass.detections import DetectionEngine

DSN = os.environ.get("TEST_DATABASE_URL")
SRC, DOMAIN = "192.168.3.3", "beacon.example.net"


async def lookups(times: list[datetime]) -> None:
    # every check-in is an A + an AAAA lookup, a second apart (as Unbound logs them)
    rows = [(t + timedelta(seconds=s), SRC, DOMAIN) for t in times for s in (0, 1)]
    await db.pool().executemany(
        "INSERT INTO events (ts, source, src_ip, domain) VALUES ($1, 'unbound', $2::inet, $3)", rows)


def rhythm(end: datetime, beats: int, every: int = 120) -> list[datetime]:
    return [end - timedelta(seconds=every * i) for i in range(beats)][::-1]


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_beaconing_found_while_it_runs_despite_an_irregular_start():
    """A program that starts up (irregular lookups) and then checks in every 2 minutes: alerted after ~an hour of
    rhythm, not only once the start-up has aged out of the 6-hour window (which came hours after it began)."""
    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE events, event_uids, alerts, devices")
            now = datetime.now(timezone.utc)
            beats = rhythm(now - timedelta(seconds=30), 34)  # ~66 minutes of 2-minute check-ins
            start = beats[0] - timedelta(minutes=20)
            startup = [start + timedelta(seconds=s) for s in (0, 14, 47, 200, 230, 410, 600, 640, 900, 1050)]
            await lookups(startup + beats)
            eng = DetectionEngine(Settings(internal_networks="192.168.0.0/16"))
            await eng.beaconing()
            row = await pool.fetchrow("SELECT title, description, data FROM alerts WHERE rule = 'beaconing'")
            assert row is not None, "the rhythm was not found"
            assert "every 2 min" in row["title"], row["title"]
            # the activity span includes the start-up
            assert row["data"]["events_from"].startswith(start.strftime("%Y-%m-%dT%H:%M:%S"))
        finally:
            await db.close()
    asyncio.run(main())


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_stopped_beaconing_does_not_keep_moving_last_seen():
    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE events, event_uids, alerts, devices")
            now = datetime.now(timezone.utc)
            await lookups(rhythm(now - timedelta(hours=2), 40))  # stopped 2 hours ago
            eng = DetectionEngine(Settings(internal_networks="192.168.0.0/16"))
            await eng.beaconing()  # not alerted before (Looking Glass was down): raised now
            first = await pool.fetchval("SELECT last_seen FROM alerts WHERE rule = 'beaconing'")
            assert first is not None
            eng._ran.clear()
            await eng.beaconing()  # already alerted and still stopped: left alone
            assert await pool.fetchval("SELECT last_seen FROM alerts WHERE rule = 'beaconing'") == first
            # a device that really checks in irregularly is still not beaconing
            await pool.execute("TRUNCATE events, event_uids, alerts")
            t, times = now - timedelta(hours=3), []
            for i in range(60):
                t += timedelta(seconds=60 + (i * 37) % 180)
                times.append(t)
            await lookups(times)
            eng._ran.clear()
            await eng.beaconing()
            assert await pool.fetchval("SELECT count(*) FROM alerts") == 0
        finally:
            await db.close()
    asyncio.run(main())
