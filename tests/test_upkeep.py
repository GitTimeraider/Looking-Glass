"""Certificates, IP reputation, capacity forecast, SMART trends, security score, checklists, own backups."""
import asyncio
import os
import ssl
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from lookingglass import (app_config, autobackup, backup, capacity, certs, checklists, crypto, db, feature_config, incidents, reputation,
                          score, smart)
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
NOW = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
TABLES = ("alerts, alert_comments, incidents, incident_notes, incident_steps, checklists, cert_status, ip_reputation, capacity_daily, "
          "smart_daily, score_history, metrics, unraid_servers, backup_runs, devices, events")


def run(body):
    async def main():
        await db.connect(DSN)
        try:
            await db.pool().execute(f"TRUNCATE {TABLES}")
            await db.pool().execute("DELETE FROM kv")
            await db.pool().execute("DELETE FROM snapshots")
            await body(db.pool())
        finally:
            await db.pool().execute(f"TRUNCATE {TABLES}")
            await db.pool().execute("DELETE FROM kv")
            await db.pool().execute("DELETE FROM snapshots")
            await db.close()
    asyncio.run(main())


# ------------------------------------------------------------ certificates ---
def make_cert(path: Path, days: int, life: int = 90, org: str = "Test CA"):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org), x509.NameAttribute(NameOID.COMMON_NAME, "R1")])
    c = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now + timedelta(days=days - life))
         .not_valid_after(now + timedelta(days=days)).add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
         .sign(key, hashes.SHA256()))
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) +
                     c.public_bytes(serialization.Encoding.PEM))
    return path


async def serve(pem: Path, port: int = 0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)

    async def hello(reader, writer):
        writer.close()
    srv = await asyncio.start_server(hello, "127.0.0.1", port, ssl=ctx)
    return srv, srv.sockets[0].getsockname()[1]


def test_cert_host_lines():
    assert feature_config.cert_host("Cloud.Example.com") == {"host": "cloud.example.com", "port": 443, "address": None}
    assert feature_config.cert_host("a.example:993 @192.168.1.5") == {"host": "a.example", "port": 993, "address": "192.168.1.5"}
    assert feature_config.cert_host("[2001:db8::1]:8443")["host"] == "2001:db8::1"
    for bad in ("https://x.example", "*.example.com", "x:99999", "a b", ""):
        with pytest.raises(ValueError):
            feature_config.cert_host(bad)


def _cert(left, life=90, **kw):
    return {"fingerprint": "a", "issuer_org": "Let's Encrypt", "issuer": "R1", "trusted": True, "trust_error": None, "self_signed": False,
            "not_after": NOW + timedelta(days=left), "not_before": NOW + timedelta(days=left - life), **kw}


def test_cert_rating_and_changes():
    s = Settings()
    assert [certs.rate(s, _cert(d), NOW)[0] for d in (30, 20, 5, -1)] == ["ok", "soon", "urgent", "expired"]
    assert certs.rate(s, _cert(4, life=6), NOW)[0] == "ok"  # a six day certificate is not "about to expire" all its life
    new = lambda **kw: _cert(89, fingerprint="b", **kw)  # noqa: E731
    assert certs.change(_cert(29), new(), NOW) is None  # an ordinary renewal
    assert certs.change(_cert(80), _cert(80), NOW) is None
    assert certs.change(_cert(29), new(issuer_org="Other"), NOW)[0] == "medium"
    assert certs.change(_cert(29), new(trusted=False, trust_error="self-signed"), NOW)[0] == "high"
    assert certs.change(_cert(80), new(), NOW)[0] == "low"
    assert certs.unchecked(_cert(1, trusted=False, trust_error="unable to get local issuer certificate"))
    assert not certs.unchecked(_cert(-1, trusted=False, trust_error="certificate has expired"))


@needs_db
def test_certificates_end_to_end(tmp_path):
    async def body(pool):
        srv, port = await serve(make_cert(tmp_path / "a.pem", 5))
        s = Settings(cert_hosts=f"localhost:{port} @127.0.0.1", public_url="", cert_integrations=False)
        out = await certs.run_once(s)
        assert out == {"checked": 1, "failed": 0, "expiring": 1, "changed": 0}
        row = (await certs.listing(s))[0]
        assert row["state"] == "urgent" and row["issuer_org"] == "Test CA" and row["sans"] == ["localhost"] and not row["trusted"]
        assert await pool.fetchval("SELECT status FROM alerts WHERE rule = 'cert_expiry'") == "open"
        srv.close()
        # renewed by somebody else: the expiry alert closes, the new issuer is reported
        srv, _ = await serve(make_cert(tmp_path / "b.pem", 80, org="Strange CA"), port)
        assert (await certs.run_once(s))["changed"] == 1
        assert await pool.fetchval("SELECT status FROM alerts WHERE rule = 'cert_expiry'") == "closed"
        a = await pool.fetchrow("SELECT * FROM alerts WHERE rule = 'cert_changed'")
        assert a["severity"] == "medium" and "Strange CA" in a["description"]
        srv.close()
        for n in range(3):
            assert not await pool.fetchval("SELECT count(*) FROM alerts WHERE rule = 'cert_unreachable'"), n
            await certs.run_once(s)
        assert await pool.fetchval("SELECT status FROM alerts WHERE rule = 'cert_unreachable'") == "open"
        assert (await certs.listing(s))[0]["issuer_org"] == "Strange CA"  # the last known one stays
        s.cert_hosts = ""
        await certs.run_once(s)
        assert await pool.fetchval("SELECT count(*) FROM cert_status") == 0
        assert await pool.fetchval("SELECT status FROM alerts WHERE rule = 'cert_unreachable'") == "closed"
    run(body)


@needs_db
def test_certificate_settings_survive_a_restart():
    """An older version had a check of the same name, whose leftovers the schema removes: once, not at every start."""
    async def body(pool):
        async def start():
            await db.close()
            await db.connect(DSN)

        async def left():
            return (await db.pool().fetchval("SELECT count(*) FROM app_settings WHERE key = 'cert_hosts'"),
                    await db.pool().fetchval("SELECT count(*) FROM alerts WHERE rule = 'cert_expiry'"))

        async def fill():
            await db.pool().execute("INSERT INTO app_settings (key, value) VALUES ('cert_hosts', '\"x.example\"') ON CONFLICT DO NOTHING")
            await db.pool().execute("INSERT INTO alerts (rule, severity, title, fingerprint) VALUES ('cert_expiry', 'low', 't', 'f')")
        await fill()
        await start()  # the first start of this version: the old check's leftovers go
        assert await left() == (0, 0)
        await fill()
        await start()
        assert await left() == (1, 1)
        await db.pool().execute("DELETE FROM app_settings WHERE key = 'cert_hosts'")
    run(body)


# ----------------------------------------------------------- IP reputation ---
def test_reputation_reads_answers():
    a = reputation.read_abuseipdb({"abuseConfidenceScore": 100, "totalReports": 12, "numDistinctUsers": 4, "isp": "X", "isTor": False})
    assert a["verdict"] == "malicious" and "12 reports by 4" in a["text"] and a["data"]["isp"] == "X"
    assert reputation.read_abuseipdb({"abuseConfidenceScore": 90, "isWhitelisted": True})["verdict"] == "benign"
    assert reputation.read_abuseipdb({})["verdict"] == "unknown"
    assert reputation.read_greynoise(200, {"noise": True, "classification": "malicious", "name": "unknown"})["verdict"] == "malicious"
    assert reputation.read_greynoise(200, {"riot": True, "name": "Google"})["verdict"] == "benign"
    assert reputation.read_greynoise(404, {"message": "x"})["verdict"] == "unknown"


@needs_db
def test_reputation_cache_limits_and_never_your_own():
    async def body(pool):
        asked = []

        def answer(req):
            asked.append(str(req.url))
            if "greynoise" in req.url.host:
                return httpx.Response(429, headers={"Retry-After": "3600"})
            assert req.headers["key"] == "k"
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 80, "totalReports": 3, "numDistinctUsers": 2}})
        s = Settings(abuseipdb_key="k", greynoise_enabled=True, internal_networks="8.8.4.0/24", rep_max_day=2)
        await pool.execute("INSERT INTO devices (mac, ip, hostname) VALUES ('if:wan', '9.9.9.9', 'OPNsense')")
        async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as c:
            for own in ("192.168.1.1", "10.0.0.1", "127.0.0.1", "8.8.4.4", "fd00::1", "nonsense", "9.9.9.9"):
                with pytest.raises(reputation.ReputationError):
                    await reputation.lookup(own, s, client=c)
            assert not asked
            r = await reputation.lookup("1.1.1.1", s, client=c)
            assert [x["verdict"] for x in r["results"]] == ["malicious"] and "too many" in r["problems"][0]
            r = await reputation.lookup("1.1.1.1", s, client=c)  # cached; GreyNoise is paused
            assert len(asked) == 2 and "used up" in r["problems"][0]
            await reputation.lookup("1.0.0.1", s, client=c)
            r = await reputation.lookup("8.8.8.8", s, client=c)
            assert len(asked) == 3 and any("daily limit" in p for p in r["problems"])
        got = await reputation.remotes([{"src_ip": "9.9.9.9", "dst_ip": "1.1.1.1"}, {"src_ip": "192.168.1.2", "dst_ip": None}], s)
        assert got == ["1.1.1.1", None]
        with pytest.raises(reputation.ReputationError):
            await reputation.lookup("1.1.1.1", Settings())  # off by default
    run(body)


# ---------------------------------------------------------------- capacity ---
def test_forecast():
    f = capacity.forecast
    line = [(d, 50 + d * 1.0) for d in range(20)]
    r = f(line, 69, 100)
    assert r["status"] == "growing" and r["eta_days"] == pytest.approx(31)
    assert f([*line[:10], (10, 95.0), *line[11:]], 69, 100)["eta_days"] == pytest.approx(31, abs=2)  # one odd day
    assert f(line[:4], 53, 100)["status"] == "learning"
    assert f([(d, 50 + d % 2 * 0.3) for d in range(20)], 50, 100)["status"] == "stable"
    assert f([(d, 80 - d) for d in range(20)], 61, 100)["status"] == "shrinking"
    assert f(line, 100, 100)["status"] == "full"
    assert f(line, 69, None)["eta_days"] is None and f(line, 69, None)["status"] == "growing"
    # cleaned up 8 days ago: only what came after counts
    after = [(d, 40 + (d - 12) * 2.0) for d in range(12, 20)]
    assert f([(d, 80 + d * 0.1) for d in range(12)] + after, 54, 100)["per_day"] == pytest.approx(2)


def test_capacity_sizes():
    assert feature_config.capacity_limits("database = 50 GB\nB2 = 1,5 TiB") == {"database": 50 * 2 ** 30, "b2": 1.5 * 2 ** 40}
    assert feature_config.capacity_limits("a = 12 TB") == feature_config.capacity_limits("a = 12 TiB")
    for bad in ("database", "x = 5", "= 5 GB", "x = 0 GB"):
        with pytest.raises(ValueError):
            feature_config.capacity_limits(bad)


@needs_db
def test_capacity_alert_opens_and_closes():
    async def body(pool):
        await pool.execute("INSERT INTO metrics (ts, name, labels, value) SELECT now() - make_interval(days => d), 'disk_used_pct', '/', 90 - d * 0.5 "
                           "FROM generate_series(0, 20) d")
        await pool.execute("INSERT INTO metrics (ts, name, labels, value) SELECT now() - make_interval(days => d), 'disk_used_pct', '/tmp', 90 - d * 0.5 "
                           "FROM generate_series(0, 20) d")
        s = Settings(capacity_ignore="/tmp")
        await capacity.run_once(s)
        a = await pool.fetch("SELECT * FROM alerts WHERE rule = 'capacity_forecast'")
        assert len(a) == 1 and a[0]["title"].startswith("/ is full in about 20 day") and a[0]["severity"] == "medium"
        got = {i["name"]: i for i in await capacity.items(s)}
        assert got["Database"]["status"] == "learning" and got["/tmp"]["ignored"]
        await pool.execute("UPDATE capacity_daily SET used = 40 WHERE key = '/'")
        await pool.execute("UPDATE metrics SET value = 40 WHERE labels = '/'")
        await capacity.run_once(s)
        assert await pool.fetchval("SELECT status FROM alerts WHERE rule = 'capacity_forecast'") == "closed"
    run(body)


@needs_db
def test_unraid_array_as_a_whole_or_with_its_disks():
    async def body(pool):
        for kind, key, now in (("pools", "1:array", 60), ("pools", "1:cache", 50), ("disks", "1:disk1", 99), ("disks", "1:cache", 50)):
            await pool.execute("INSERT INTO capacity_daily SELECT $1, $2, (now() AT TIME ZONE 'UTC')::date - d, $3 - d * 0.5 "
                               "FROM generate_series(0, 20) d", kind, key, now)
        s = Settings(capacity_alert_kinds="pools")

        async def shown():
            return {(i["kind"], i["key"]) for i in await capacity.items(s) if i["kind"] in ("pools", "disks")}
        whole = {("pools", "1:array"), ("pools", "1:cache")}
        assert await shown() == whole
        assert {i["kind_label"] for i in await capacity.items(s)} == {"Unraid array", "Unraid pool"}
        await capacity.run_once(s)
        assert await pool.fetchval("SELECT count(*) FROM alerts") == 0
        s.capacity_kinds = "array, pools, disks"
        assert await shown() == whole | {("disks", "1:disk1")}  # a pool of one disk is not listed twice
        await capacity.run_once(s)
        assert await pool.fetchval("SELECT count(*) FROM alerts") == 0  # showing a type does not make it alert
        s.capacity_alert_kinds = "pools, disks"
        await capacity.run_once(s)
        assert await pool.fetchval("SELECT count(*) FROM alerts") == 1
        s.capacity_kinds = "array, disks"  # without its pool, a pool of one disk is listed as the disk
        assert await shown() == {("pools", "1:array"), ("disks", "1:disk1"), ("disks", "1:cache")}
        s.capacity_kinds = "pools"
        assert await shown() == {("pools", "1:cache")}
        await capacity.run_once(s)  # hiding a type leaves its alert alone
        assert await pool.fetchval("SELECT count(*) FROM alerts WHERE status <> 'closed'") == 1
    run(body)


@needs_db
def test_used_of_size_in_bytes():
    async def body(pool):
        sid = await pool.fetchval("INSERT INTO unraid_servers (name, url, api_key) VALUES ('Tower', 'http://t', 'x') RETURNING id")
        tb = 1e9  # the API reports kilobytes of 1000 bytes
        await db.set_snapshot(f"unraid:{sid}:storage", {"groups": [
            {"name": "array", "used": 6 * tb, "size": 12 * tb, "members": [{"name": "disk1", "fsUsed": str(2 * tb), "fsSize": str(4 * tb)},
                                                                          {"name": "parity", "fsUsed": None, "fsSize": None}]},
            {"name": "cache", "used": None, "size": None, "members": []}]})
        await db.set_snapshot(f"unraid:{sid}:shares", [{"name": "media", "used": 1 * tb, "free": 3 * tb}])
        for kind, key, now in (("pools", f"{sid}:array", 50), ("pools", f"{sid}:cache", 50), ("disks", f"{sid}:disk1", 50),
                               ("shares", f"{sid}:media", 25), ("opnsense", "/", 50), ("database", "", 5e9)):
            await pool.execute("INSERT INTO capacity_daily VALUES ($1, $2, (now() AT TIME ZONE 'UTC')::date, $3)", kind, key, now)
        s = Settings(capacity_kinds="opnsense, array, pools, disks, shares, database", capacity_limits="database = 12 TB")
        got = {i["name"]: (i["used_bytes"], i["total_bytes"]) for i in await capacity.items(s)}
        assert got["Tower: array"] == pytest.approx((6e12, 12e12)) and got["Tower: disk1"] == pytest.approx((2e12, 4e12))
        assert got["Tower: media"] == pytest.approx((1e12, 4e12)) and got["Database"] == (5e9, 12 * 2 ** 40)
        assert got["Tower: cache"] == got["/"] == (None, None)
    run(body)


@needs_db
def test_types_shown_in_the_forecast():
    async def body(pool):
        for kind, key in (("opnsense", "/"), ("pools", "1:array"), ("shares", "1:media"), ("database", "")):
            await pool.execute("INSERT INTO capacity_daily SELECT $1, $2, (now() AT TIME ZONE 'UTC')::date - d, 90 - d * 0.5 "
                               "FROM generate_series(0, 20) d", kind, key)
        s = Settings(capacity_alert_kinds="opnsense, shares")
        assert {i["kind"] for i in await capacity.items(s)} == {"opnsense", "pools", "shares", "database"}
        s.capacity_kinds = "opnsense, array"
        assert {i["kind"] for i in await capacity.items(s)} == {"opnsense", "pools"}
        await capacity.run_once(s)
        assert {r["fingerprint"] for r in await pool.fetch("SELECT fingerprint FROM alerts")} == \
            {"capacity:opnsense:/", "capacity:shares:1:media"}  # shares are hidden, but still alert
        s.capacity_kinds, s.capacity_alert_kinds = "database", "pools"
        await capacity.run_once(s)
        assert [r["fingerprint"] for r in await pool.fetch("SELECT fingerprint FROM alerts WHERE status <> 'closed'")] == \
            ["capacity:pools:1:array"]  # "pools" alerts about the array, hidden or not
        assert await pool.fetchval("SELECT count(*) FROM capacity_daily WHERE kind = 'shares'") == 21  # the history stays
    run(body)


@needs_db
def test_single_disks_stay_on_after_the_update():
    async def body(pool):
        keys = ["capacity_unraid_view", "capacity_kinds"]
        for old, disks in (("arrays and pools", False), ("arrays, pools and disks", True)):
            await pool.execute("DELETE FROM app_settings WHERE key = ANY($1)", keys)
            await pool.execute("INSERT INTO app_settings (key, value) VALUES ('capacity_unraid_view', $1)", old)
            s = Settings()
            await app_config.load(s)
            assert ("disks" in feature_config.lines(s.capacity_kinds)) is disks
        await app_config.save(s, {"capacity_kinds": ["pools"]})  # a later choice wins
        s = Settings()
        await app_config.load(s)
        assert s.capacity_kinds == "pools"
        await pool.execute("DELETE FROM app_settings WHERE key = ANY($1)", keys)
    run(body)


@needs_db
def test_every_backrest_repository_is_listed():
    """Backrest measures a repository only after a forget / prune: rarely or never measured ones are shown too."""
    async def body(pool):
        await db.set_snapshot("backrest:config", {"repos": [{"id": "Daily"}, {"id": "monthly"}, {"id": "new"}]})

        async def size(repo, days, gb):
            await pool.execute(
                "INSERT INTO backup_runs (source, ext_id, kind, repo, status, started, data) VALUES ('backrest', $1, 'stats', $2, 'success', "
                "now() - make_interval(days => $3), $4)", f"{repo}{days}", repo, days, {"stats": {"total_size": int(gb * 2 ** 30)}})
        for d in range(20):
            await size("Daily", d, 100 - d)
        for d in (100, 70, 40):
            await size("monthly", d, 200 - d)
        await size("removed", 1, 5)
        s = Settings(backrest_url="http://b:9898", capacity_limits="daily = 110 GB\nmonthly = 200 GB")
        await capacity.run_once(s)
        got = {i["name"]: i for i in await capacity.items(s) if i["kind"] == "repositories"}
        assert set(got) == {"Daily", "monthly", "new"}
        assert got["new"]["status"] == "unmeasured" and got["new"]["used"] is None
        assert got["Daily"]["eta_days"] == pytest.approx(10, abs=.1)
        m = got["monthly"]  # 160 GB 40 days ago, 1 GB a day: full today
        assert m["status"] == "growing" and m["used"] == 160 * 2 ** 30 and m["eta_days"] == pytest.approx(0, abs=.1)
        await pool.execute("DELETE FROM snapshots")
    run(body)


# ------------------------------------------------------------------- SMART ---
ATA = """smartctl 7.4 2023-08-01 r5530 [x86_64-linux-6.12.24-Unraid] (local build)
Copyright (C) 2002-23, Bruce Allen, Christian Franke, www.smartmontools.org

=== START OF READ SMART DATA SECTION ===
SMART Attributes Data Structure revision number: 16
Vendor Specific SMART Attributes with Thresholds:
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  1 Raw_Read_Error_Rate     0x000b   100   100   016    Pre-fail  Always       -       0
  5 Reallocated_Sector_Ct   0x0033   100   100   005    Pre-fail  Always       -       {realloc}
  9 Power_On_Hours          0x0012   096   096   000    Old_age   Always       -       31412 (24 98 0)
194 Temperature_Celsius     0x0002   200   200   000    Old_age   Always       -       34 (Min/Max 20/45)
197 Current_Pending_Sector  0x0022   100   100   000    Old_age   Always       -       0
199 UDMA_CRC_Error_Count    0x000a   200   200   000    Old_age   Always       -       2
"""
NVME = "SMART/Health Information (NVMe Log 0x02)\nPercentage Used:                    93%\nPower On Hours:                     8,766\nMedia and Data Integrity Errors:    0\n"


def test_smart_parsing():
    assert smart.parse(ATA.replace("{realloc}", "8")) == {"5": 8, "9": 31412, "197": 0, "199": 2}
    assert smart.parse(NVME) == {"media": 0, "wear": 93, "9": 8766}
    assert smart.parse("") == {}
    n = smart.parse_notification
    assert n("Unraid Disk 3 SMART health [5]", "Warning [TOWER] - reallocated sector ct is 8") == ("disk3", "5", 8)
    assert n("Unraid Parity disk SMART health [197]", "Warning [TOWER] - current pending sector is 16") == ("parity", "197", 16)
    assert n("Unraid Disk 3 SMART message [5]", "Notice [TOWER] - reallocated sector ct returned to normal value") is None
    assert n("Unraid Disk 3 temperature", "Alert [TOWER] - Disk 3 overheated (60 C)") is None and n(None, None) is None


def test_smart_trend():
    d = lambda n: date(2026, 6, 1) - timedelta(days=n)  # noqa: E731
    t = lambda rows: smart.trend(rows, 30, date(2026, 6, 1))  # noqa: E731
    assert t([(d(400), 8), (d(0), 8)])["state"] == "stable" and t([(d(3), 0)])["state"] == "clean"
    g = t([(d(60), 0), (d(40), 2), (d(5), 8), (d(0), 9)])
    assert g["state"] == "growing" and g["growth"] == 7 and g["first"] == 2 and g["grew"] == 2
    assert t([(d(90), 0), (d(60), 8), (d(0), 8)])["state"] == "stable"  # grew long ago
    assert t([(d(9), 5), (d(5), 0), (d(2), 3)])["growth"] == 3  # a counter that started again


@needs_db
def test_smart_from_folder_and_replaced_disk(tmp_path):
    async def body(pool):
        sid = await pool.fetchval("INSERT INTO unraid_servers (name, url, api_key) VALUES ('Tower', 'http://t', 'x') RETURNING id")
        groups = lambda serial: {"groups": [{"name": "array", "members": [{"name": "disk1", "id": serial, "numErrors": 0}]}]}  # noqa: E731
        await db.set_snapshot(f"unraid:{sid}:storage", groups("WD-1"))
        (tmp_path / "disk1").write_text(ATA.replace("{realloc}", "8"))
        (tmp_path / "cache").write_text(NVME)
        s = Settings(smart_dirs=str(tmp_path))
        await pool.execute("INSERT INTO smart_daily VALUES ($1, 'disk1', 'WD-1', '5', current_date - 9, 0, 'folder')", sid)
        out = await smart.run_once(s)
        assert out["servers"] == {"Tower": "folder"}
        a = {r["title"]: r for r in await pool.fetch("SELECT * FROM alerts WHERE status = 'open'")}
        assert set(a) == {"Tower: disk1: reallocated sectors went from 0 to 8", "Tower: cache is worn: 93% of its write endurance used"}
        d = await smart.disks(s)
        assert d[0]["disk"] == "disk1" and d[0]["state"] == "growing" and d[0]["attrs"]["199"]["state"] == "stable"
        # another disk in the slot: it starts clean and the alert closes
        await db.set_snapshot(f"unraid:{sid}:storage", groups("WD-2"))
        (tmp_path / "disk1").write_text(ATA.replace("{realloc}", "0").replace("       2\n", "       0\n"))
        await pool.execute("UPDATE smart_daily SET day = day - 1 WHERE serial = 'WD-1'")
        await smart.run_once(s)
        d = {x["disk"]: x for x in await smart.disks(s)}
        assert d["disk1"]["serial"] == "WD-2" and d["disk1"]["state"] == "clean"
        assert await pool.fetchval("SELECT status FROM alerts WHERE title LIKE '%reallocated%'") == "closed"
        s.smart_dirs = str(tmp_path / "gone")
        assert (await smart.run_once(s))["servers"]["Tower"].startswith("error")
    run(body)


# ------------------------------------------------------------------- score ---
def test_score_total():
    i = lambda k, top, pts: score.item(k, "self", k, top, pts, "")  # noqa: E731
    rows = [i("a", 10, 10), i("b", 10, -5), i("c", 5, None)]
    assert score.total(rows) == 50 and rows[1]["lost"] == 10 and rows[2]["lost"] == 0
    assert score.total(rows, {"b"}) == 100 and score.total([]) is None


@needs_db
def test_score_reacts_and_is_kept():
    async def body(pool):
        s = Settings(syslog_allowed_senders="192.168.1.1")
        before = await score.current(s)
        keys = [i["key"] for i in before["items"]]
        assert len(keys) == len(set(keys)) and "disks" not in keys and {i["group"] for i in before["items"]} <= set(score.GROUPS)
        await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint, created_at) VALUES ('x', 'critical', 't', 'f', now() - interval '2 days')")
        after = await score.current(s)
        assert after["score"] < before["score"]
        s.score_skip = "old_alerts"
        assert next(i for i in (await score.current(s))["items"] if i["key"] == "old_alerts")["skipped"]
        await score.run_once(s)
        await score.run_once(s)
        assert len(await score.history()) == 1
    run(body)


@needs_db
def test_score_with_every_integration():
    """Every query of the score runs: Unraid, UniFi, OPNsense, backups and certificates set up."""
    async def body(pool):
        await pool.execute("INSERT INTO unraid_servers (name, url, api_key) VALUES ('Tower', 'https://t', 'x')")
        await pool.execute("INSERT INTO devices (mac, ip, online) VALUES ('aa', '192.168.1.9', true)")
        await db.set_snapshot("firmware", {"status": "update"})
        await db.set_snapshot("unifi:devices", [{"name": "ap", "upgradable": True}, {"name": "sw"}])
        await pool.execute("INSERT INTO cert_status (target, not_before, not_after, trusted, self_signed) VALUES ('t:443', now() - interval '89 days', "
                           "now() + interval '1 day', true, false)")
        s = Settings(opnsense_url="https://o", opnsense_api_key="k", opnsense_api_secret="s", unifi_url="https://u", unifi_api_key="k",
                     vuln_enabled=True, backrest_url="https://b:1")
        got = {i["key"]: i for i in (await score.current(s))["items"]}
        assert got["firmware"]["points"] == 2 and got["unifi_updates"]["points"] == 2 and got["devices"]["points"] == 0
        assert got["certs"]["points"] == 4 and {"vulns", "drift", "disks", "backups", "capacity"} <= set(got)
    run(body)


# -------------------------------------------------------------- checklists ---
def test_default_checklists_are_valid():
    for name, rules, steps in checklists.DEFAULTS:
        assert checklists.clean({"name": name, "rules": rules, "steps": steps})["steps"] == steps
    for bad in ({"rules": ["*"], "steps": ["x"]}, {"name": "x", "steps": ["x"]}, {"name": "x", "rules": ["nope"], "steps": ["x"]},
                {"name": "x", "rules": ["*"], "steps": " \n "}):
        with pytest.raises(checklists.ChecklistError):
            checklists.clean(bad)


@needs_db
def test_checklist_in_an_incident():
    async def body(pool):
        await checklists.ensure_defaults()
        n = len(checklists.DEFAULTS)
        assert len(await checklists.listing()) == n
        aid = await pool.fetchval("INSERT INTO alerts (rule, severity, title, fingerprint) VALUES ('beaconing', 'high', 't', 'f') RETURNING id")
        other = await pool.fetchval("INSERT INTO alerts (rule, severity, title, fingerprint) VALUES ('upload_volume', 'high', 'u', 'g') RETURNING id")
        iid = await incidents.create("case", [aid], "me")
        names = lambda steps: {x["checklist"] for x in steps}  # noqa: E731
        steps = (await incidents.detail(iid))["steps"]
        assert names(steps) == {"Every incident", "Device that may be compromised"}
        await checklists.tick(iid, steps[0]["id"], True, "me")
        await checklists.tick(iid, steps[0]["id"], True, "me")  # twice: one line in the history
        await checklists.remove(iid, steps[1]["id"], "me")
        await incidents.add_alerts(iid, [other], "me")  # another kind of alert: its steps too, the removed one stays away
        d = await incidents.detail(iid)
        assert "Data leaving the network" in names(d["steps"]) and steps[1]["body"] not in {x["body"] for x in d["steps"]}
        assert d["steps"][0]["done_by"] == "me" and d["steps_done"] == 1
        assert [x["body"] for x in d["timeline"] if x["kind"] == "status"].count("Done: " + steps[0]["body"]) == 1
        assert await checklists.add(iid, "me", body="call Sam") == 1 and await checklists.add(iid, "me", body="call Sam") == 0
        cid = next(c["id"] for c in await checklists.listing() if c["name"] == "Every incident")
        assert await checklists.add(iid, "me", cid) == 1  # asked for by hand: the removed step is back
        await checklists.delete(cid)
        await checklists.ensure_defaults()
        assert len(await checklists.listing()) == n - 1  # deleted stays deleted
        await checklists.ensure_defaults(force=True)
        assert len(await checklists.listing()) == n
        await incidents.delete(iid)
        assert await pool.fetchval("SELECT count(*) FROM incident_steps") == 0
    run(body)


# ------------------------------------------------------------- own backups ---
@pytest.mark.parametrize("size", [0, 5, autobackup.CHUNK, autobackup.CHUNK * 2 + 7])
def test_encrypted_file(tmp_path, size):
    src, enc, out = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    src.write_bytes(os.urandom(size))
    autobackup.encrypt_file(src, enc, "correct horse battery")
    assert enc.stat().st_mode & 0o777 == 0o600 and autobackup.is_encrypted(enc) and not autobackup.is_encrypted(src)
    autobackup.decrypt_file(enc, out, "correct horse battery")
    assert out.read_bytes() == src.read_bytes()
    raw = enc.read_bytes()
    cut = [raw[:-1], raw[:-20], raw[:40] + bytes([raw[40] ^ 1]) + raw[41:], raw + b"x"]
    if size > autobackup.CHUNK:  # a whole chunk missing at the end
        cut.append(raw[:len(autobackup.MAGIC) + 23 + autobackup.CHUNK + 16])
    for bad in cut:
        enc.write_bytes(bad)
        with pytest.raises(ValueError):
            autobackup.decrypt_file(enc, tmp_path / "d", "correct horse battery")
        assert not (tmp_path / "d").exists()
    enc.write_bytes(raw)
    with pytest.raises(ValueError, match="passphrase"):
        autobackup.decrypt_file(enc, tmp_path / "d", "wrong")


def test_backup_schedule():
    tz = ZoneInfo("Europe/Amsterdam")
    s = Settings(backup_auto_hour=4, backup_auto_days=1)
    at = lambda d, h: datetime(2026, 6, d, h, 5, tzinfo=tz)  # noqa: E731
    due = lambda last, now: autobackup.due(s, last.timestamp() if last else 0, now)  # noqa: E731
    assert due(None, at(1, 1)) and not due(at(1, 4), at(1, 23)) and not due(at(1, 4), at(2, 3)) and due(at(1, 4), at(2, 4))
    assert due(at(1, 4), at(2, 9))  # missed at 4: later that day
    assert due(at(1, 15), at(2, 4))  # made by hand in the afternoon: the next night again
    s.backup_auto_days = 7
    assert not due(at(1, 4), at(7, 5)) and due(at(1, 4), at(8, 4))


@needs_db
def test_own_backup_round_trip(tmp_path, monkeypatch):
    from lookingglass import cli
    tmp, data = tmp_path / "tmp", tmp_path / "data"
    tmp.mkdir()
    data.mkdir()
    monkeypatch.setattr(backup, "tmp_root", lambda: tmp)
    crypto.init(str(data))
    s = Settings(data_dir=str(data), backup_auto=True, backup_auto_keep=2)

    async def body(pool):
        await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint) VALUES ('r', 'low', 'keep me', 'f')")
        st = await autobackup.run(s)  # no passphrase: refused, and an alert says so
        assert "passphrase" in st["error"] and not list(tmp.iterdir())
        assert await pool.fetchval("SELECT status FROM alerts WHERE rule = 'own_backup_failed'") == "open"
        s.backup_auto_passphrase = "correct horse battery"
        folder = data / "backups"
        folder.mkdir()
        for old in ("looking-glass-auto-config-20200101-040000.lgbackup", "looking-glass-auto-full-20200102-040000.lgbackup", "mine.tar.gz"):
            (folder / old).write_bytes(b"x")
        st = await autobackup.run(s)
        assert st["error"] is None and st["result"]["removed"] == ["looking-glass-auto-config-20200101-040000.lgbackup"]
        assert (folder / "mine.tar.gz").exists() and not list(tmp.iterdir()) and not list(folder.glob(".*"))
        assert await pool.fetchval("SELECT status FROM alerts WHERE rule = 'own_backup_failed'") == "closed"
        for bad in ("../lookingglass.key", "mine.tar.gz"):
            with pytest.raises(autobackup.BackupError):
                autobackup.path_of(s, bad)
        enc = folder / st["result"]["file"]
        assert b"keep me" not in enc.read_bytes()
        monkeypatch.setenv("LG_BACKUP_PASSPHRASE", "correct horse battery")
        assert cli.decrypt(str(enc), str(tmp_path / "plain.tar.gz")) == 0
        await pool.execute("DELETE FROM alerts")
        await backup.restore(str(tmp_path / "plain.tar.gz"), str(data), log_fn=lambda *_: None)
        assert await pool.fetchval("SELECT count(*) FROM alerts WHERE title = 'keep me'") == 1
        assert time.time() - st["last_ok"] < 60
    run(body)
