"""Container vulnerabilities, upload volume, drift and custom rules."""
import asyncio
import os
from datetime import datetime, timedelta, timezone

import pytest

from lookingglass import custom_rules, db, drift, exfil, vulns
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")

GRYPE = {"distro": {"name": "debian", "version": "12", "idLike": []}, "matches": [
    {"vulnerability": {"id": "CVE-2025-1", "namespace": "debian:distro:debian:12", "severity": "Critical", "dataSource": "https://x/1",
                       "cvss": [{"type": "Secondary", "version": "3.1", "metrics": {"baseScore": 5.0}}], "fix": {"versions": ["3.0.15"], "state": "fixed"}},
     "relatedVulnerabilities": [{"id": "CVE-2025-1", "cvss": [{"type": "Primary", "version": "3.1", "metrics": {"baseScore": 9.8}}],
                                 "epss": [{"epss": 0.452}], "knownExploited": [{"cve": "CVE-2025-1"}]}],
     "matchDetails": [{"type": "exact-indirect-match"}],
     "artifact": {"name": "libssl3", "version": "3.0.11", "type": "deb", "locations": [{"path": "/var/lib/dpkg/status"}],
                  "upstreams": [{"name": "openssl"}]}},
    {"vulnerability": {"id": "GHSA-x", "namespace": "github:language:python", "severity": "High", "fix": {"versions": [], "state": "not-fixed"}},
     "relatedVulnerabilities": [{"id": "CVE-2024-9"}], "matchDetails": [{"type": "cpe-match"}, {"type": "exact-direct-match"}],
     "artifact": {"name": "requests", "version": "2.28", "type": "python", "locations": [{"path": "/app/tests/venv/requests"}]}},
]}
IMAGE = {"names": ["docker.io/library/nextcloud", "nextcloud", "nc"], "running": True, "containers": [],
         "distro": {"id": "debian", "version": "12"}}


def test_grype_output_is_parsed():
    distro, found = vulns.parse(GRYPE)
    assert distro["id"] == "debian" and distro["version"] == "12"
    a = next(f for f in found if f["vuln_id"] == "CVE-2025-1")
    assert (a["severity"], a["cvss"], a["epss"], a["kev"], a["fix_state"], a["match_type"]) == \
        ("critical", 9.8, 45.2, True, "fixed", "exact-indirect")
    b = next(f for f in found if f["vuln_id"] == "GHSA-x")
    assert b["match_type"] == "exact-direct" and b["aliases"] == ["CVE-2024-9"] and b["cvss"] is None


def finding(**kw):
    base = {"vuln_id": "CVE-1", "aliases": [], "package": "openssl", "version": "1", "pkg_type": "deb", "severity": "high",
            "cvss": 8.0, "epss": 2.0, "kev": False, "fix_state": "fixed", "fix_versions": ["2"], "match_type": "exact-direct",
            "namespace": "debian:distro:debian:12", "locations": ["/var/lib/dpkg/status"], "upstreams": []}
    return {**base, **kw}


def test_what_counts_and_why_not():
    judge = vulns.Rules(Settings()).judge
    assert judge(finding(), IMAGE) is None
    # the operating system must match: another distribution, another release, or a guess by product name
    assert "not for this image" in judge(finding(namespace="ubuntu:distro:ubuntu:22.04"), IMAGE)
    assert "not for this image" in judge(finding(namespace="debian:distro:debian:11"), IMAGE)
    assert "not sure enough" in judge(finding(match_type="cpe", namespace="nvd:cpe"), IMAGE)
    assert "distribution is unknown" in judge(finding(), {**IMAGE, "distro": {"id": "", "version": ""}})
    assert judge(finding(pkg_type="python", namespace="github:language:python"), IMAGE) is None  # not an OS package
    # in use: only running containers by default
    assert "no running container" in judge(finding(), {**IMAGE, "running": False})
    assert vulns.Rules(Settings(vuln_in_use="all")).judge(finding(), {**IMAGE, "running": False}) is None
    # noise filters
    assert "kernel" in judge(finding(package="linux-libc-dev"), IMAGE)
    assert "kernel" in judge(finding(package="libc6", upstreams=["linux"]), IMAGE)
    assert "below high" in judge(finding(severity="medium"), IMAGE)
    assert "no fix" in judge(finding(fix_state="not-fixed"), IMAGE)
    assert "will not fix" in judge(finding(fix_state="wont-fix"), IMAGE)
    assert "file locations" in judge(finding(pkg_type="python", namespace="", locations=["/app/tests/x", "/usr/share/doc/y"]), IMAGE)
    # known exploited overrules the thresholds, not the ignore lists
    assert judge(finding(severity="low", fix_state="not-fixed", kev=True), IMAGE) is None
    # ... nor "will not be fixed" and "hide negligible": what those leave out stays out, known exploited or not
    assert "will not fix" in judge(finding(fix_state="wont-fix", kev=True), IMAGE)
    assert vulns.Rules(Settings(vuln_ignore_wontfix=False)).judge(finding(fix_state="wont-fix", kev=True), IMAGE) is None
    assert judge(finding(severity="negligible", fix_state="not-fixed", kev=True), IMAGE) is None  # the setting is off
    hide = vulns.Rules(Settings(vuln_hide_negligible=True, vuln_min_severity="negligible")).judge
    assert "hidden" in hide(finding(severity="negligible", kev=True), IMAGE)
    assert "hidden" in hide(finding(severity="negligible"), IMAGE)
    assert hide(finding(severity="low"), IMAGE) is None
    s = Settings(vuln_ignore_cves="CVE-1 nextcloud*\nCVE-7", vuln_ignore_packages="busybox*", vuln_min_epss="5", vuln_min_cvss="9",
                 vuln_kev_always=False)
    r = vulns.Rules(s)
    assert "ignore list" in r.judge(finding(kev=True), IMAGE)
    assert "ignore list" not in (r.judge(finding(), {**IMAGE, "names": ["jellyfin"]}) or "")
    assert "ignore list (package)" in r.judge(finding(vuln_id="CVE-2", package="busybox-static"), IMAGE)
    assert "CVSS 8 is below 9" in r.judge(finding(vuln_id="CVE-2"), IMAGE)
    assert "EPSS 2% is below 5%" in r.judge(finding(vuln_id="CVE-2", cvss=9.5), IMAGE)
    assert "Known Exploited" in vulns.Rules(Settings(vuln_kev_only=True)).judge(finding(), IMAGE)
    assert vulns.os_match("alpine:distro:alpine:3.20", {"id": "alpine", "version": "3.20.3"})
    assert not vulns.os_match("alpine:distro:alpine:3.2", {"id": "alpine", "version": "3.20.3"})


def test_alert_severity_follows_the_settings():
    r = vulns.Rules(Settings())
    assert r.alert_severity([finding(severity="critical")]) == "high"
    assert r.alert_severity([finding(severity="critical", kev=True)]) == "critical"
    assert r.alert_severity([finding(severity="medium")]) == "low"


def test_upload_volume_verdict():
    assert exfil.delta(100, 250) == 150 and exfil.delta(500, 40) == 40 and exfil.delta(None, 5) == 0
    now = datetime(2026, 1, 20, 12, tzinfo=timezone.utc)
    hourly = {now - timedelta(days=d, hours=h): 10 * exfil.MB for d in range(1, 15) for h in range(1, 5)}
    base, days = exfil.normal(hourly, now, 24, 28)
    assert days == 14 and base == 40 * exfil.MB
    kw = dict(factor=5, min_mb=100, abs_mb=0, hour_mb=0, min_days=7)
    assert exfil.verdict(300 * exfil.MB, 0, base, days, **kw) and not exfil.verdict(150 * exfil.MB, 0, base, days, **kw)
    assert not exfil.verdict(300 * exfil.MB, 0, base, 3, **kw)  # not learned long enough
    assert not exfil.verdict(90 * exfil.MB, 0, 1 * exfil.MB, days, **kw)  # under the minimum
    assert exfil.verdict(10, 0, None, 0, **{**kw, "abs_mb": 0, "hour_mb": 0}) == []
    assert exfil.verdict(6000 * exfil.MB, 0, None, 0, **{**kw, "abs_mb": 5000})


def test_container_changes():
    insp = {"Image": "sha256:a", "Config": {"Image": "nc:30", "User": "", "Env": ["TOKEN=secret", "TZ=UTC"]},
            "HostConfig": {"Privileged": False, "CapAdd": ["CAP_NET_ADMIN"], "NetworkMode": "bridge",
                           "PortBindings": {"443/tcp": [{"HostIp": "", "HostPort": "8443"}]}},
            "Mounts": [{"Source": "/mnt/user/appdata/nc", "Destination": "/config", "RW": True}]}
    old = drift.setup_of(insp)
    assert old["ports"] == ["0.0.0.0:8443->443/tcp"] and old["capabilities"] == ["NET_ADMIN"]
    assert "secret" not in repr(old)  # values are never kept
    s = Settings()
    assert drift.compare(old, old, s) == []
    insp2 = {**insp, "HostConfig": {**insp["HostConfig"], "Privileged": True, "NetworkMode": "host"},
             "Mounts": insp["Mounts"] + [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}]}
    ch = drift.compare(old, drift.setup_of(insp2), s)
    assert {c["what"] for c in ch} == {"privileged", "mounts", "network"} and drift.worst(ch) == "high"
    insp3 = {**insp, "Image": "sha256:b"}
    assert [c["severity"] for c in drift.compare(old, drift.setup_of(insp3), s)] == ["info"]
    assert drift.compare(old, drift.setup_of(insp3), Settings(drift_image="off")) == []
    assert drift.compare(old, drift.setup_of(insp2), Settings(drift_watch="ports")) == []
    assert Settings().drift_alerts is True and Settings().vuln_alert_mode == "per image"


def test_custom_rule_validation():
    r = custom_rules.clean({"name": " SSH ", "filter": {"source": "firewall", "dport": "22", "q": ""}, "threshold": "20",
                            "mitre": "T1110 Brute Force @ credential-access", "tags": "IoT"})
    assert r["name"] == "SSH" and r["filter"] == {"source": "firewall", "dport": "22"} and r["threshold"] == 20 and r["tags"] == "iot"
    assert custom_rules.title_of({**r, "title": "{count} from {key}"}, "1.2.3.4", 30) == "30 from 1.2.3.4"
    assert "source address 1.2.3.4" in custom_rules.title_of(r, "1.2.3.4", 30)
    for bad in ({"name": "", "filter": {"q": "x"}}, {"name": "x", "filter": {}}, {"name": "x", "filter": {"dport": "abc"}},
                {"name": "x", "filter": {"evil": "1"}}, {"name": "x", "filter": {"q": "x"}, "group_by": "nope"},
                {"name": "x", "filter": {"q": "x"}, "mitre": "nonsense"}, {"name": "x", "filter": {"q": "x"}, "threshold": 0}):
        with pytest.raises(ValueError):
            custom_rules.clean(bad)


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_custom_rule_and_vulnerability_alerts_in_the_database():
    from lookingglass import db

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE alerts, events, custom_rules, vuln_findings, image_packages, alert_filters, snoozes")
            for i in range(30):
                await pool.execute("INSERT INTO events (ts, source, action, src_ip, dst_ip, dst_port, message) VALUES "
                                   "(now(), 'firewall', 'block', $1::inet, '10.0.0.9', 22, 'x')", "192.168.1.50" if i < 25 else "192.168.1.60")
            rule = custom_rules.clean({"name": "SSH inside", "filter": {"source": "firewall", "dport": "22"}, "threshold": 20,
                                       "window_min": 10, "severity": "high", "mitre": "T1110 Brute Force @ credential-access"})
            rid = await pool.fetchval(
                "INSERT INTO custom_rules (name, enabled, description, filter, tags, group_by, count_of, threshold, window_min, "
                "severity, title, mitre, cooldown_min) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id", *rule.values())
            s = Settings()
            assert (await custom_rules.run_all(s))["hits"] == 1
            await custom_rules.run_all(s)  # the same cooldown period: the same alert
            rows = await pool.fetch("SELECT severity, host(src_ip) ip, data, count FROM alerts WHERE rule = 'custom_rule'")
            assert len(rows) == 1 and rows[0]["ip"] == "192.168.1.50" and rows[0]["severity"] == "high"
            assert rows[0]["data"]["custom_rule"] == rid and rows[0]["data"]["mitre"].startswith("T1110")
            p = await custom_rules.preview({**rule, "id": rid}, 24)
            assert [x["k"] for x in p["now"]] == ["192.168.1.50"] and len(p["top"]) == 2

            await pool.execute("INSERT INTO image_packages (key, image, repo, containers, status) VALUES ('k', 'nextcloud:30', "
                               "'docker.io/library/nextcloud', $1, 'ok')", [{"server": "Tower", "name": "nc", "state": "running"}])
            scanner = vulns.VulnScanner(s)
            distro, found = vulns.parse(GRYPE)
            await scanner.store("k", distro, found)
            out = await scanner.evaluate()
            assert out["counting"] == 1
            got = {r["vuln_id"]: r for r in await pool.fetch("SELECT vuln_id, counts, why_not FROM vuln_findings")}
            assert got["CVE-2025-1"]["counts"] and "file locations" in got["GHSA-x"]["why_not"]
            alert = await pool.fetchrow("SELECT severity, title, status FROM alerts WHERE rule = 'container_vuln'")
            assert alert["severity"] == "critical" and "nextcloud:30" in alert["title"]
            # the image was updated: nothing is found any more -> solved, alert closed
            await scanner.store("k", distro, [])
            await scanner.evaluate()
            assert await pool.fetchval("SELECT count(*) FROM vuln_findings WHERE fixed_at IS NULL") == 0
            assert await pool.fetchval("SELECT status FROM alerts WHERE rule = 'container_vuln'") == "closed"
        finally:
            await db.close()
    asyncio.run(main())


def test_vulnerability_of_another_operating_system_is_left_out():
    judge = vulns.Rules(Settings()).judge
    go = dict(pkg_type="go-module", namespace="github:language:go", package="stdlib", locations=["/usr/local/bin/x"])
    win = "On Windows, when the target of Root.Mkdir or Root.MkdirAll is a junction pointing to an empty location, the op"
    assert "only affects Windows" in judge(finding(**go, description=win), IMAGE)
    assert "only affects Windows" in judge(finding(**go, description=win, kev=True), IMAGE)
    assert vulns.Rules(Settings(vuln_skip_other_os=False)).judge(finding(**go, description=win), IMAGE) is None
    for text, system in (("The filepath package does not recognize paths. This only affects Windows.", "Windows"),
                         ("A flaw in the kqueue code. When running on macOS a file descriptor leaks.", "macOS"),
                         ("Windows-only: os.Readlink mishandles mount points.", "Windows"),
                         ("An issue specific to Android in the resolver.", "Android")):
        assert vulns.other_os(text) == system, text
    for text in ("Reading a crafted archive can panic.", None, "",
                 "On Windows and Linux, a crafted path escapes the root.",
                 "On Windows the check is skipped; other platforms are affected in a different way.",
                 "A client on Windows can send a request that crashes the server.",   # says where the attacker is
                 "Parsing a Windows path such as C:foo is wrong.",
                 "Affects hosts running on Windows Subsystem for Linux too."):
        assert vulns.other_os(text) is None, text


@pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")
def test_one_upload_is_one_alert():
    mac = "00:11:22:33:44:55"

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE alerts, devices, device_traffic")
            await pool.execute("INSERT INTO devices (mac, ip, hostname) VALUES ($1, '192.168.3.3', 'pc')", mac)
            watch = exfil.UploadWatch(Settings(exfil_abs_mb=5000, exfil_factor=0))

            async def add(hours_ago, mb):
                await pool.execute(
                    "INSERT INTO device_traffic (key, hour, up, down) VALUES ($1, date_trunc('hour', now()) - "
                    "make_interval(hours => $2), $3, 0) ON CONFLICT (key, hour) DO UPDATE SET up = device_traffic.up + "
                    "EXCLUDED.up", mac, hours_ago, mb * exfil.MB)

            async def alerts():
                return await pool.fetch("SELECT * FROM alerts WHERE rule = 'upload_volume' ORDER BY id")

            await add(20, 7000)
            await add(0, 2)
            assert await watch.evaluate() == 1
            a = (await alerts())[0]
            # it says when the upload was, not when the check ran
            to = datetime.fromisoformat(a["data"]["events_to"].replace("Z", "+00:00"))
            assert timedelta(hours=18) < datetime.now(timezone.utc) - to < timedelta(hours=21)
            # over: an open alert is not touched again, a closed one does not come back - not on the next day (another
            # fingerprint) and not because another alert about the device is open
            assert await watch.evaluate() == 0
            await pool.execute("UPDATE alerts SET status = 'closed', close_reason = 'resolved', fingerprint = 'yesterday'")
            await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint, src_ip) VALUES "
                               "('beaconing', 'low', 'b', 'other', '192.168.3.3')")
            await add(0, 100)
            assert await watch.evaluate() == 0
            assert [r["status"] for r in await alerts()] == ["closed"]
            # an alert of an older version did not store what it counted
            await pool.execute("UPDATE alerts SET data = data - 'counted' WHERE rule = 'upload_volume'")
            assert await watch.evaluate() == 0
            await pool.execute("UPDATE alerts SET data = data || $1::jsonb, last_seen = now() - interval '3 hours' "
                               "WHERE rule = 'upload_volume'", a["data"])
            # another big upload: a new alert about that one alone
            await add(0, 8000)
            assert await watch.evaluate() == 1
            old, new = await alerts()
            assert old["status"] == "closed" and new["status"] == "open" and new["data"]["upload_mb"] == 8100
            # still going on: the same alert grows
            await add(0, 1000)
            assert await watch.evaluate() == 1
            rows = await alerts()
            assert len(rows) == 2 and rows[1]["data"]["upload_mb"] == 9100
            await pool.execute("TRUNCATE alerts, devices, device_traffic")
        finally:
            await db.close()

    asyncio.run(main())
