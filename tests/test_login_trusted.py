"""Settings › Data & detection: no login alert for OPNsense / Unraid logins from a trusted device (each its own switch)."""
import asyncio
import os
from datetime import datetime, timezone

import pytest

from lookingglass import db
from lookingglass.config import Settings
from lookingglass.detections import DetectionEngine, login_system
from lookingglass.parsers.common import event

from test_behavior_intel import reset

DSN = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
TRUSTED, OTHER, OUTSIDE = "192.168.1.10", "192.168.1.20", "198.51.100.7"


def test_login_system():
    tower = {"tower", "tower.lan"}
    assert login_system("auth", "Tower", tower) == "unraid"
    assert login_system("auth", "OPNsense.localdomain", tower) == "opnsense"
    assert login_system("auth", None, tower) == "opnsense"
    assert login_system("vpn", "Tower", tower) is None and login_system("unifi", None, tower) is None


def logins():
    now = datetime.now(timezone.utc)
    ev = []
    for host, prog in (("OPNsense", "audit"), ("Tower", "webGUI")):
        for ip in (TRUSTED, OTHER, OUTSIDE):
            ev.append(event(now, "auth", host=host, program=prog, severity=5, action="login_success", src_ip=ip,
                            username="root", message=f"login from {ip}"))
    return ev


def run(settings):
    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await reset(pool)
            await pool.execute("DELETE FROM unraid_servers")
            await pool.execute("INSERT INTO unraid_servers (name, url, api_key) VALUES ('Tower', 'http://tower.lan', 'x')")
            await pool.execute("INSERT INTO devices (mac, ip, trusted) VALUES ('aa:bb:cc:dd:ee:01', $1, true), "
                               "('aa:bb:cc:dd:ee:02', $2, false)", TRUSTED, OTHER)
            await db.copy_events(logins())
            await DetectionEngine(settings).external_admin_login()
            rows = await pool.fetch("SELECT title FROM alerts WHERE rule = 'admin_login'")
            await reset(pool)
            await pool.execute("DELETE FROM unraid_servers")
            return {("Tower" if "Tower" in r["title"] else "OPNsense", r["title"].rsplit(" from ", 1)[1]) for r in rows}
        finally:
            await db.close()
    return asyncio.run(main())


@needs_db
def test_trusted_login_switches():
    every = {(h, ip) for h in ("OPNsense", "Tower") for ip in (TRUSTED, OTHER, OUTSIDE)}
    assert run(Settings()) == every
    assert run(Settings(login_quiet_trusted_opnsense=True)) == every - {("OPNsense", TRUSTED)}
    assert run(Settings(login_quiet_trusted_unraid=True)) == every - {("Tower", TRUSTED)}
    assert run(Settings(login_quiet_trusted_opnsense=True, login_quiet_trusted_unraid=True)) == \
        every - {("OPNsense", TRUSTED), ("Tower", TRUSTED)}
