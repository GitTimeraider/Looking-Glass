"""PDF reports, reports for a device / network / tag, monthly statistics with the year in review, and the
configuration export / import (pdf.py, report_layout.py, scoped_reports.py, stats.py, transfer.py)."""
import asyncio
import os
from datetime import date, datetime, timedelta, timezone
from email.message import EmailMessage

import pytest

from lookingglass import app_config, db, feature_config, notify, pdf, scoped_reports, stats, transfer
from lookingglass import report_layout as rl
from lookingglass.config import Settings

DSN = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="TEST_DATABASE_URL not set")

REPORT = {"id": 7, "title": "Weekly security report", "period_h": 168, "created_at": "2026-12-10T08:00:00+00:00",
          "ai_summary": "## Summary\n\nAll **fine**.\n\n- one\n- two `x`\n\n| a | b |\n|---|---|\n| 1 | 2 |",
          "data": {"categories": ["opnsense", "unifi", "unraid", "backups"], "totals": {"firewall": 1200, "unbound": 50},
                   "firewall_actions": [{"action": "block", "n": 900}], "alerts_by_severity": [{"severity": "high", "n": 2}],
                   "alerts": [{"severity": "high", "title": "Port scan", "count": 4, "status": "open"}] * 30,
                   "previous": {"totals": {"firewall": 1000, "unbound": 100}, "firewall_actions": {"block": 450}, "alerts_new": 4},
                   "alerts_new": 6, "failed": ["dns_blocked"],
                   "backups": [{"job": "a", "source": "backrest", "ok": 3, "failed": 1, "added": 123456789}]}}


# ------------------------------------------------------------- layout ---
def test_layout_of_a_standard_report():
    lay = rl.layout(REPORT["data"])
    kpis = {k["l"]: k for k in lay["kpis"]}
    assert kpis["Events"]["v"] == 1250 and kpis["Events"]["prev"] == 1100
    assert kpis["FW blocked"] == {"l": "FW blocked", "v": 900, "prev": 450}
    assert kpis["New alerts"]["v"] == 6 and kpis["New alerts"]["prev"] == 4
    assert kpis["Failed backups"]["v"] == 1
    titles = [s["title"] for s in lay["sections"]]
    assert titles[0] == "Alerts" and "Backups" in titles and "UniFi events" in titles
    assert next(s for s in lay["sections"] if s["title"] == "DNS blocked")["note"].startswith("Could not be counted")
    # only what the report covers; no "previous" = no comparison
    lay = rl.layout({"categories": ["backups"], "backups": []})
    assert [s["title"] for s in lay["sections"]] == ["Alerts", "Backups"]
    assert all(k["prev"] is None for k in lay["kpis"])
    # a "sections" report is passed through
    own = {"layout": "sections", "kpis": [{"l": "x", "v": 1}], "sections": [{"title": "t", "cols": [], "rows": []}]}
    assert rl.layout(own) == {"kpis": own["kpis"], "sections": own["sections"]}
    # the page keeps the same list of tables for the browser
    import pathlib
    page = (pathlib.Path(rl.__file__).parent / "web/templates/report_view.html").read_text()
    for key, _, title, _ in rl.STANDARD:
        assert f'["{key}",' in page and title in page, key


def test_cells_and_change():
    assert rl.cell(1234567) == "1,234,567" and rl.cell(12.34) == "12.3" and rl.cell(None) == ""
    assert rl.cell(1_500_000, "bytes") == "1.5 MB" and rl.cell(41.6, "pct") == "42%"
    assert rl.cell(["a", "b"]) == "a, b" and rl.cell(True) == "yes"
    assert rl.cell("2026-12-09T23:30:00+00:00", "time", "Europe/Amsterdam") == "2026-12-10 00:30"
    assert rl.change(150, 100) == "+50%" and rl.change(50, 100) == "-50%" and rl.change(100, 100) == "±0%"
    assert rl.change(5, 0) == "new" and rl.change(0, 0) == "" and rl.change(5, None) == ""


# ---------------------------------------------------------------- PDF ---
def test_pdf_render_and_settings():
    out = pdf.render(REPORT, Settings(pdf_footer="Confidential"))
    assert out[:5] == b"%PDF-" and len(out) > 3000
    # landscape Letter, fewer rows, no AI text, and a font path that does not exist (falls back to an installed one)
    small = pdf.render(REPORT, Settings(pdf_page="Letter", pdf_orientation="landscape", pdf_max_rows=3, pdf_include_ai=False,
                                        pdf_font_path="/nonexistent.ttf", pdf_skip_empty=False))
    assert small[:5] == b"%PDF-"
    assert pdf.filename(REPORT) == "looking-glass-weekly-security-report-7.pdf"
    assert pdf.render({"title": None, "data": None}, Settings())[:5] == b"%PDF-"   # an empty report still prints


def test_pdf_without_a_unicode_font(monkeypatch):
    monkeypatch.setattr(pdf, "FONT_CANDIDATES", ())
    assert pdf.find_font("") is None
    rep = {**REPORT, "title": "Rapport – café 日本"}
    assert pdf.render(rep, Settings())[:5] == b"%PDF-"   # Helvetica: what it cannot print becomes "?"


def test_markdown_for_print():
    lines = pdf.markdown_lines("# Head\n\nSome **bold** and `code` and [a link](http://x).\n\n- one\n2. two\n---\n| a | b |\n|--|--|\n| 1 | 2 |\n\n\n")
    assert lines == [("h", "Head"), ("", ""), ("p", "Some bold and code and a link."), ("", ""), ("b", "one"), ("b", "two"),
                     ("p", "a   b"), ("p", "1   2")]


def test_mail_attachment(monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def ehlo(self): pass
        def send_message(self, msg): sent.append(msg)
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    s = Settings(smtp_host="mail.test", smtp_from="lg@example.org", smtp_security="none")
    asyncio.run(notify.send(s, ["me@example.org"], "subj", "text", "<b>html</b>", attachments=[("r.pdf", b"%PDF-1.4", "application/pdf")]))
    msg: EmailMessage = sent[0]
    files = list(msg.iter_attachments())
    assert len(files) == 1 and files[0].get_filename() == "r.pdf" and files[0].get_content_type() == "application/pdf"
    assert files[0].get_payload(decode=True) == b"%PDF-1.4"
    asyncio.run(notify.send(s, ["me@example.org"], "subj", "text"))   # and still without
    assert not list(sent[1].iter_attachments())


# -------------------------------------------------------------- scopes ---
def test_scope_parsing():
    assert scoped_reports.clean_scope("device:AA-BB-CC-DD-EE-01") == {"kind": "device", "value": "aa:bb:cc:dd:ee:01"}
    assert scoped_reports.clean_scope({"kind": "Device", "value": " 192.168.1.5 "}) == {"kind": "device", "value": "192.168.1.5"}
    assert scoped_reports.clean_scope("tag:#IoT") == {"kind": "tag", "value": "iot"}
    assert scoped_reports.clean_scope("net:192.168.30.0/24")["value"] == "192.168.30.0/24"
    for bad in ("device:nonsense", "vlan:3", "tag:", None, 5):
        with pytest.raises(ValueError):
            scoped_reports.clean_scope(bad)
    rows = feature_config.parse_report_scopes("IoT weekly | 7 | tag:iot\nKids | 30 | net:192.168.30.0/24 | a@example.org, b@example.org")
    assert rows[0] == {"name": "IoT weekly", "days": 7, "kind": "tag", "value": "iot", "mail": []}
    assert rows[1]["mail"] == ["a@example.org", "b@example.org"]
    for bad in ("x | 7", "x | soon | tag:iot", "x | 7 | vlan:3", "x | 7 | tag:iot | nomail"):
        with pytest.raises(ValueError):
            feature_config.parse_report_scopes(bad)


@needs_db
def test_scoped_report_counts_only_its_devices():
    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE events, alerts, devices, reports, device_traffic")
            await pool.execute("DELETE FROM kv WHERE key LIKE 'scope_report:%'")
            await pool.execute(
                "INSERT INTO devices (mac, ip, hostname, tags, interface) VALUES ('aa:bb:cc:dd:ee:01', '192.168.30.5', 'cam-1', '{iot}', 'IoT'), "
                "('aa:bb:cc:dd:ee:02', '192.168.30.6', 'plug-1', '{iot}', 'IoT'), ('aa:bb:cc:dd:ee:03', '192.168.1.9', 'laptop', '{}', 'LAN')")
            now = datetime.now(timezone.utc) - timedelta(minutes=5)
            ev = "INSERT INTO events (ts, source, action, src_ip, dst_ip, dst_port, proto, domain, dst_country) VALUES ($1, $2, $3, $4, $5, $6, 'tcp', $7, $8)"
            for src, n in (("192.168.30.5", 3), ("192.168.30.6", 2), ("192.168.1.9", 7)):
                for _ in range(n):
                    await pool.execute(ev, now, "firewall", "block", src, "8.8.4.4", 443, None, "US")
            await pool.execute(ev, now, "unbound", "block", "192.168.30.5", None, None, "tracker.example", None)
            await pool.execute(ev, now, "unbound", "query", "192.168.1.9", None, None, "news.example", None)
            await pool.execute(ev, now, "firewall", "block", "203.0.113.7", "192.168.30.6", 23, None, None)
            await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint, src_ip) VALUES ('beaconing', 'high', 'cam beacons', 'a', '192.168.30.5'), "
                               "('beaconing', 'medium', 'laptop beacons', 'b', '192.168.1.9')")
            await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint, data) VALUES ('new_device', 'low', 'plug is new', 'c', $1)",
                               {"mac": "aa:bb:cc:dd:ee:02"})
            await pool.execute("INSERT INTO device_traffic (key, hour, up, down) VALUES ('aa:bb:cc:dd:ee:01', date_trunc('hour', now()), 5000, 100)")

            data = await scoped_reports.build({"kind": "tag", "value": "iot"}, 24)
            kpis = {k["l"]: k["v"] for k in data["kpis"]}
            assert kpis["Devices"] == 2 and kpis["Blocked going out"] == 5 and kpis["Blocked coming in"] == 1
            assert kpis["DNS queries"] == 1 and kpis["DNS blocked"] == 1 and kpis["Alerts"] == 2 and kpis["Uploaded"] == 5000
            assert {a["title"] for a in data["alerts"]} == {"cam beacons", "plug is new"}     # by address and by MAC
            sec = {s["title"]: s["rows"] for s in data["sections"]}
            assert sec["Blocked going out (firewall)"][0]["n"] == 5 and sec["Blocked going out (firewall)"][0]["devices"] == 2
            assert sec["DNS: blocked domains"][0]["domain"] == "tracker.example"
            assert {r["name"] for r in sec["Activity per device"]} == {"cam-1", "plug-1"}
            assert data["scope"]["label"] == "#iot" and data["layout"] == "sections"
            # the same devices by network, by interface name, one device by MAC and by address
            assert (await scoped_reports.build({"kind": "net", "value": "192.168.30.0/24"}, 24))["kpis"][4]["v"] == 5
            assert (await scoped_reports.build({"kind": "net", "value": "iot"}, 24))["kpis"][0]["v"] == 2
            one = await scoped_reports.build({"kind": "device", "value": "aa:bb:cc:dd:ee:03"}, 24)
            assert {k["l"]: k["v"] for k in one["kpis"]}["Blocked going out"] == 7 and one["scope"]["label"] == "laptop"
            assert (await scoped_reports.build({"kind": "device", "value": "192.168.1.9"}, 24))["scope"]["label"] == "laptop"
            # nothing matches: an empty report that says so, no error
            none = await scoped_reports.build({"kind": "tag", "value": "nope"}, 24)
            assert none["kpis"] == [] and "Nothing matches" in none["sections"][0]["note"]

            # stored, printable, and the scheduler writes it once per period
            rid = await scoped_reports.create({"kind": "tag", "value": "iot"}, 168)
            row = dict(await pool.fetchrow("SELECT * FROM reports WHERE id = $1", rid))
            assert row["kind"] == "scope" and row["scope"]["kind"] == "tag" and row["title"] == "Weekly report: tag #iot"
            assert pdf.render(row, Settings())[:5] == b"%PDF-"
            from lookingglass.reports import report_mail
            subject, text, _ = await report_mail(rid)
            assert "1 high" in subject and "Tag #iot" in text and "Firewall blocks: 6" in text
            s = Settings(report_scopes="IoT weekly | 7 | tag:iot\nBroken | 7 | device:aa:bb:cc:dd:ee:03")
            today = date(2026, 12, 10)
            assert len(await scoped_reports.run_scheduled(s, None, today)) == 2
            assert await scoped_reports.run_scheduled(s, None, today + timedelta(days=3)) == []       # not due yet
            assert len(await scoped_reports.run_scheduled(s, None, today + timedelta(days=7))) == 2
            assert await pool.fetchval("SELECT count(*) FROM reports WHERE title LIKE 'IoT weekly %'") == 2
        finally:
            await pool.execute("TRUNCATE events, alerts, devices, reports, device_traffic")
            await db.close()
    asyncio.run(main())


# ---------------------------------------------------------- statistics ---
def test_month_helpers_and_year_review():
    tz = stats.zone("Europe/Amsterdam")
    start, end = stats.month_bounds(date(2026, 12, 1), tz)
    assert start.isoformat() == "2026-12-01T00:00:00+01:00" and end.isoformat() == "2027-01-01T00:00:00+01:00"
    assert stats.prev_month(date(2026, 1, 1)) == date(2025, 12, 1) and stats.prev_month(date(2026, 3, 1)) == date(2026, 2, 1)
    assert stats.zone("No/Such") is timezone.utc
    rows = [{"month": f"2025-{m:02d}", "events": 1000 * m, "fw_block": 10, "alerts_new": 12 - m, "alerts_high": 1,
             "alerts": {"high": 1, "low": 2}, "top_rules": [["beaconing", 3], ["new_device", 1]],
             "top_countries": [["CN", 5]], "top_ports": [[23, 4]], "speed_down": 100.0 + m, "ai_cost": 0.5} for m in range(1, 13)]
    before = [{"month": "2024-12", "events": 39000, "fw_block": 60}]
    data = stats.year_data(2025, rows, before)
    kpis = {k["l"]: k for k in data["kpis"]}
    assert kpis["Events"]["v"] == 78000 and kpis["Events"]["prev"] == 39000
    assert kpis["Download (avg Mbit/s)"]["v"] == 106.5 and kpis["AI cost"]["v"] == 6.0
    sec = {s["title"]: s for s in data["sections"]}
    assert "Busiest month: December" in sec["The year in short"]["text"] and "Most alerts: January" in sec["The year in short"]["text"]
    assert sec["Detections that fired most"]["rows"][0] == {"rule": "beaconing", "n": 36}
    assert len(sec["Month by month"]["rows"]) == 12 and sec["Month by month"]["rows"][0]["month"] == "January"
    assert data["alerts_by_severity"] == [{"severity": "high", "n": 12}, {"severity": "low", "n": 24}]
    assert pdf.render({"title": "Year in review 2025", "period_h": 8760, "data": data}, Settings())[:5] == b"%PDF-"
    short = stats.year_data(2025, rows[:3])
    assert "3 of the 12 months" in short["sections"][0]["text"] and short["kpis"][0]["prev"] is None


@needs_db
def test_monthly_figures_and_comparison():
    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE event_rollup, alerts, devices, reports, stats_monthly, blocks, speedtest_results, ai_usage")
            tz = timezone.utc
            dims = "(bucket, source, action, proto, interface, direction, dst_port, src_country, severity, src_scope, n)"
            ins = f"INSERT INTO event_rollup {dims} VALUES ($1, $2, $3, 'tcp', 'wan', 'in', $4, $5, 6, 'public', $6)"
            nov, dec = datetime(2026, 11, 15, 12, tzinfo=tz), datetime(2026, 12, 5, 12, tzinfo=tz)
            await pool.execute(ins, nov, "firewall", "block", 23, "CN", 100)
            await pool.execute(ins, nov, "firewall", "pass", 443, "NL", 40)
            await pool.execute(ins, nov, "unbound", "block", 0, "", 7)
            await pool.execute(ins, dec, "firewall", "block", 23, "CN", 300)
            await pool.execute(ins, dec, "suricata", "alert", 80, "US", 2)
            await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint, created_at) VALUES ('beaconing', 'high', 'x', 'a', $1), "
                               "('beaconing', 'low', 'y', 'b', $1), ('new_device', 'info', 'z', 'c', $2)", nov, dec)
            await pool.execute("INSERT INTO devices (mac, first_seen) VALUES ('aa:bb:cc:dd:ee:09', $1)", nov)
            await pool.execute("INSERT INTO speedtest_results (ts, down_mbps, up_mbps) VALUES ($1, 90, 20), ($1, 110, 30)", nov)
            s = Settings(timezone="UTC", report_stats_keep_years=1)
            await pool.execute("INSERT INTO stats_monthly (month, key, value) VALUES ('2020-01-01', 'summary', '{}')")
            done = await stats.refresh(s, date(2026, 12, 10))
            assert date(2026, 12, 1) in done and date(2026, 11, 1) in done
            rows = await stats.months()
            assert [r["month"] for r in rows] == ["2026-11", "2026-12"]            # 2020 is past the keep setting
            n, d = rows
            assert n["events"] == 147 and n["fw_block"] == 100 and n["fw_pass"] == 40 and n["dns_blocked"] == 7
            assert n["alerts_new"] == 2 and n["alerts_high"] == 1 and n["alerts"]["low"] == 1 and n["new_devices"] == 1
            assert n["top_rules"] == [["beaconing", 2]] and n["top_countries"] == [["CN", 100]] and n["top_ports"] == [[23, 100]]
            assert n["speed_down"] == 100.0 and n["speed_up"] == 25.0
            assert d["events"] == 302 and d["ids_alerts"] == 2 and d["alerts_new"] == 1
            rid = await stats.create_year_review(2026)
            row = await pool.fetchrow("SELECT kind, title, scope, data FROM reports WHERE id = $1", rid)
            assert row["kind"] == "year" and row["title"] == "Year in review 2026" and row["scope"] == {"year": 2026}
            assert row["data"]["kpis"][0] == {"l": "Events", "v": 449, "prev": None}
            assert await stats.create_year_review(2019) is None

            # comparison with the period before: only when the hourly counts reach back that far
            await pool.execute("TRUNCATE event_rollup, alerts")
            now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
            await pool.execute(ins, now - timedelta(days=3), "firewall", "block", 23, "CN", 50)
            assert await stats.previous(168) is None
            await pool.execute(ins, now - timedelta(days=10), "firewall", "block", 23, "CN", 20)
            await pool.execute(ins, now - timedelta(days=14), "unbound", "query", 0, "", 5)
            await pool.execute("INSERT INTO alerts (rule, severity, title, fingerprint, created_at) VALUES ('r', 'low', 'old', 'o', $1), "
                               "('r', 'low', 'new', 'n', $2)", now - timedelta(days=9), now - timedelta(days=1))
            prev = await stats.previous(168)
            assert prev["totals"] == {"firewall": 20, "unbound": 5} and prev["firewall_actions"]["block"] == 20 and prev["alerts_new"] == 1
            data = {}
            await stats.add_comparison(data, 168, Settings())
            assert data["previous"]["totals"]["firewall"] == 20 and data["alerts_new"] == 1
            for off in (Settings(report_compare=False), ):
                data = {}
                await stats.add_comparison(data, 168, off)
                assert data == {}
            data = {}
            await stats.add_comparison(data, 24, Settings())      # a daily report is not compared
            assert data == {}
        finally:
            await pool.execute("TRUNCATE event_rollup, alerts, devices, reports, stats_monthly, speedtest_results")
            await db.close()
    asyncio.run(main())


# ------------------------------------------------------------ transfer ---
def test_transfer_file_checks():
    with pytest.raises(transfer.TransferError, match="not a Looking Glass"):
        transfer.check_file({"hello": 1})
    with pytest.raises(transfer.TransferError, match="newer"):
        transfer.check_file({"app": "looking-glass", "format": 99, "sections": {}})
    assert transfer.check_file({"app": "looking-glass", "format": 1, "sections": {"settings": {}}}) == {"settings": {}}
    assert "secrets" not in transfer.DEFAULT_EXPORT and set(transfer.TABLES) < set(transfer.SECTIONS)


@needs_db
def test_transfer_round_trip(tmp_path):
    from lookingglass import crypto
    crypto.init(str(tmp_path))

    async def main():
        await db.connect(DSN)
        try:
            pool = db.pool()
            await pool.execute("TRUNCATE app_settings, alert_filters, notification_rules, custom_rules, container_log_rules, devices")
            s = Settings()
            await app_config.load(s)
            await app_config.save(s, {"pdf_footer": "Confidential", "report_scopes": "IoT | 7 | tag:iot", "smtp_password": "hunter2",
                                      "pdf_max_rows": 40})
            await pool.execute("INSERT INTO alert_filters (name, rules, action) VALUES ('quiet scans', '{port_scan}', 'suppress')")
            await pool.execute("INSERT INTO notification_rules (name, recipients, min_severity) VALUES ('me', 'me@example.org', 'high')")
            await pool.execute("INSERT INTO custom_rules (name, filter, threshold) VALUES ('many blocks', $1, 50)", {"action": "block"})
            await pool.execute("INSERT INTO container_log_rules (name, containers, server_id) VALUES ('noisy', '{plex}', 42)")
            await pool.execute("INSERT INTO devices (mac, ip, hostname, name_source, name_rank, notes, tags, trusted) VALUES "
                               "('aa:bb:cc:dd:ee:01', '192.168.1.5', 'Living room TV', 'manual', 100, 'bought 2024', '{tv,iot}', true), "
                               "('aa:bb:cc:dd:ee:02', '192.168.1.6', 'dhcp-name', 'dhcp', 10, NULL, '{}', false)")

            doc = await transfer.export(s)
            sec = doc["sections"]
            assert doc["app"] == "looking-glass" and "secrets" not in sec and "smtp_password" not in sec["settings"]
            assert sec["settings"]["pdf_footer"] == "Confidential" and "hunter2" not in str(doc)
            assert [d["mac"] for d in sec["devices"]] == ["aa:bb:cc:dd:ee:01"] and sec["devices"][0]["name"] == "Living room TV"
            assert sec["custom_rules"][0]["filter"] == {"action": "block"} and "id" not in sec["alert_filters"][0]
            with_secrets = await transfer.export(s, ["secrets", "nonsense"])
            assert with_secrets["sections"] == {"secrets": {"smtp_password": "hunter2"}}

            # importing your own export changes nothing
            p = await transfer.plan(s, doc)
            assert p["errors"] == 0 and p["sections"]["settings"]["change"] == 0
            assert all(x["add"] == 0 and x["update"] == 0 for k, x in p["sections"].items()
                       if k not in ("settings", "container_log_rules"))   # that rule points at a server that is not there
            assert p["sections"]["alert_filters"]["same"] == 1 and p["not_in_file"] == ["secrets"]

            # a fresh installation: everything arrives, the secret only when it is in the file
            await pool.execute("TRUNCATE app_settings, alert_filters, notification_rules, custom_rules, container_log_rules, devices")
            fresh = Settings()
            app_config.STATE.defaults = {}
            await app_config.load(fresh)
            assert fresh.pdf_footer == "" and fresh.smtp_password == ""
            doc["sections"]["secrets"] = {"smtp_password": "hunter2"}
            doc["sections"]["settings"]["made_up_setting"] = 1
            doc["sections"]["settings"]["pdf_page"] = "A3"                       # not a choice: skipped, reported
            doc["sections"]["custom_rules"].append({"name": "broken", "filter": {}})
            p = await transfer.plan(fresh, doc)
            assert p["sections"]["settings"]["unknown"] == ["made_up_setting"] and p["errors"] == 2
            assert any("PDF: paper size" in e for e in p["sections"]["settings"]["errors"])
            assert {i["key"] for i in p["sections"]["settings"]["items"]} == {"pdf_footer", "report_scopes", "pdf_max_rows"}
            assert p["sections"]["secrets"]["items"][0]["new"] == "(set)" and "hunter2" not in str({k: v for k, v in p.items() if k != "_apply"})
            assert p["sections"]["devices"]["add"] == 1 and p["sections"]["custom_rules"]["add"] == 1
            assert await pool.fetchval("SELECT count(*) FROM custom_rules") == 0     # a preview writes nothing
            done = await transfer.apply(fresh, doc)
            assert done["written"] == {"settings": 4, "alert_filters": 1, "notification_rules": 1, "custom_rules": 1,
                                       "container_log_rules": 1, "devices": 1}
            assert fresh.pdf_footer == "Confidential" and fresh.smtp_password == "hunter2" and fresh.pdf_max_rows == 40
            stored = await pool.fetchval("SELECT value FROM app_settings WHERE key = 'smtp_password'")
            assert "hunter2" not in str(stored)                                    # encrypted at rest, as always
            dev = await pool.fetchrow("SELECT hostname, name_source, notes, tags, trusted FROM devices WHERE mac = 'aa:bb:cc:dd:ee:01'")
            assert tuple(dev) == ("Living room TV", "manual", "bought 2024", ["iot", "tv"], True) or dev["tags"] == ["tv", "iot"]
            assert await pool.fetchval("SELECT server_id FROM container_log_rules") is None   # that server does not exist here
            assert await pool.fetchval("SELECT threshold FROM custom_rules WHERE name = 'many blocks'") == 50

            # merge updates by name and keeps the rest; replace empties the lists in the file first
            await pool.execute("INSERT INTO custom_rules (name, filter) VALUES ('mine', $1)", {"action": "pass"})
            doc["sections"]["custom_rules"] = [{**doc["sections"]["custom_rules"][0], "threshold": 99}]
            only = await transfer.apply(fresh, doc, ["custom_rules"], "merge")
            assert only["written"] == {"custom_rules": 1} and list(only["sections"]) == ["custom_rules"]
            assert dict(await pool.fetch("SELECT name, threshold FROM custom_rules")) == {"many blocks": 99, "mine": 10}
            p = await transfer.plan(fresh, doc, ["custom_rules"], "replace")
            assert p["sections"]["custom_rules"]["remove"] == 2 and p["sections"]["custom_rules"]["add"] == 1
            await transfer.apply(fresh, doc, ["custom_rules"], "replace")
            assert [r["name"] for r in await pool.fetch("SELECT name FROM custom_rules")] == ["many blocks"]
            with pytest.raises(transfer.TransferError):
                await transfer.plan(fresh, doc, None, "overwrite")
        finally:
            await pool.execute("TRUNCATE app_settings, alert_filters, notification_rules, custom_rules, container_log_rules, devices")
            app_config.STATE.defaults = {}
            await db.close()
    asyncio.run(main())
