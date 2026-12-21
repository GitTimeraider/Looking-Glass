"""The AI analyst knows which Looking Glass settings really exist (and never sees secrets)."""
import asyncio
import json
import re
from pathlib import Path

from lookingglass import ai, app_config, db
from lookingglass.config import Settings


class _Pool:
    async def fetch(self, *_):
        return []


def _run(monkeypatch, **kw):
    monkeypatch.setattr(db, "pool", lambda: _Pool())
    s = Settings(ai_api_key="sk-real-key", smtp_password="hunter2", unifi_username="admin-rod",
                 ai_privacy_terms="secretproject", web_internet_alerts="through")
    return asyncio.run(ai.tool_looking_glass_settings(s, **kw)), s


def test_tabs_match_the_settings_page():
    html = Path("lookingglass/web/templates/settings.html").read_text()
    ui = {m.replace("&amp;", "&") for m in re.findall(r'<button data-t="[^"]+"[^>]*>([^<]+)</button>', html)}
    tabs = {t.split(" › ")[0] for g, t in ai.SETTINGS_TABS.items() if g not in ai.SETTINGS_ELSEWHERE}
    assert tabs <= ui, tabs - ui
    # the recurring mute windows are edited on the Alerts page (Filters tab), next to the alert filters
    # the default model is kept in step with Settings › AI analyst › Models (ai_models.py), not edited as fields
    assert set(ai.SETTINGS_ELSEWHERE) == {"mute", "ai_legacy"} and "Alert filters" not in ui
    page = Path("lookingglass/web/templates/alert_filters.html").read_text()
    assert 'id="mute-schedule"' in page and 'id="flt-q"' in page
    assert set(ai.SETTINGS_TABS) == set(app_config.GROUPS)


def test_overview_lists_every_setting_with_path_and_value(monkeypatch):
    out, _ = _run(monkeypatch)
    keys = {i["key"] for items in out["settings"].values() for i in items}
    assert keys == {f.key for f in app_config.FIELDS}
    web = next(i for i in out["settings"]["Settings › Data & detection"] if i["key"] == "web_internet_alerts")
    assert web["value"] == "through" and web["choices"] == ["through", "attacks", "all"]
    assert any(p["path"].startswith("Alerts › Filters") for p in out["other_pages"])
    assert "Alerts › Filters › Recurring mute windows" in out["settings"] and "Alerts › Filters › Recurring mute windows" in out["tabs"]
    assert out["alert_filters"] == [] and "not_configurable" in out


def test_secrets_and_private_values_are_hidden(monkeypatch):
    out, _ = _run(monkeypatch)
    text = json.dumps(out)
    for leaked in ("sk-real-key", "hunter2", "admin-rod", "secretproject"):
        assert leaked not in text


def test_search_returns_descriptions_or_says_it_does_not_exist(monkeypatch):
    out, _ = _run(monkeypatch, search="web scanners")
    items = [i for items in out["settings"].values() for i in items]
    assert any(i["key"] == "web_internet_alerts" and i["description"] for i in items)
    out, _ = _run(monkeypatch, search="exclude security.txt from scanner_probe")
    assert isinstance(out["settings"], str) and "does not exist" in out["settings"]


def test_analyst_is_told_to_use_it():
    assert "looking_glass_settings" in ai.TOOL_NAMES
    assert "Never invent a Looking Glass setting" in ai.SYSTEM_PROMPT


def test_setup_summary_names_what_is_set_up_and_what_lookingglass_log_is():
    s = Settings(swag_log_dir="/swag/log", swag_access_logs="nginx/lookingglass.log", swag_fail2ban_log="",
                 ai_notes="Looking Glass is only reachable over the VPN.")
    text = ai.setup_summary(s)
    assert "access: nginx/lookingglass.log" in text and "NOT Looking Glass's own traffic" in text
    not_set_up = text.split("NOT set up: ", 1)[1].split(" - ", 1)[0]
    assert "SWAG fail2ban" in not_set_up and "OPNsense API" in not_set_up and "SWAG logs" not in not_set_up
    assert "never report their missing data" in text
    assert "only reachable over the VPN" in text and "take them as fact" in text
    # no SWAG: nothing about its log files; no notes: no notes line
    plain = ai.setup_summary(Settings())
    assert "lookingglass.log" not in plain and "notes" not in plain
    # set up, yet nothing in 30 days: not running on the user's side, not a gap
    assert "no events at all in 30 days: fail2ban" in ai.setup_summary(Settings(swag_log_dir="/swag/log"), {"fail2ban"})


def test_system_prompt_carries_the_setup(monkeypatch):
    class Pool:
        async def fetch(self, sql, *args):
            if "NOT EXISTS" in sql:  # nothing from these in 30 days
                return [{"s": x} for x in args[0]]
            return [{"source": "nginx", "n": 5}]
    monkeypatch.setattr(db, "pool", lambda: Pool())
    # SWAG with its default fail2ban log, but fail2ban never wrote anything; OPNsense not set up (Suricata not counted)
    prompt = asyncio.run(ai.Analyst(Settings(swag_log_dir="/swag/log")).system_message(False))
    assert "{setup}" not in prompt and "Set up in Looking Glass: SWAG logs" in prompt
    assert "no events at all in 30 days: fail2ban -" in prompt and "suricata" not in prompt.split("30 days:")[1].split(" - ")[0]
    from lookingglass.app_config import BY_KEY, SettingsError, _coerce
    assert BY_KEY["ai_notes"].group == "ai"
    try:
        _coerce(BY_KEY["ai_notes"], "x" * 2001)
        raise AssertionError("too long notes accepted")
    except SettingsError:
        pass


def test_analyst_knows_suricata_sees_dns_before_the_nat_redirect():
    # a Suricata / LAN-side hit to 1.1.1.1:53 is the client's intended destination, not proof of a DNS bypass
    assert "BEFORE NAT port forwards" in ai.SYSTEM_PROMPT and "LEAVING towards the internet" in ai.SYSTEM_PROMPT
    assert "no proof of isolation" in ai.SYSTEM_PROMPT


def test_setup_summary_names_the_dns_redirect():
    rule = "rdr lan udp any → any:53 ⇒ 127.0.0.1:53 (Force DNS)"
    s = Settings(opnsense_url="https://fw", opnsense_api_key="k", opnsense_api_secret="s")
    text = ai.setup_summary(s, dns_redirects=[rule])
    assert rule in text and "answered by the user's own resolver" in text
    # privacy mode: the system prompt is not pseudonymized, so no rule details
    private = ai.setup_summary(s, dns_redirects=[rule], private=True)
    assert rule not in private and "1 rule(s)" in private
    assert "no OPNsense NAT port forward sends port 53" in ai.setup_summary(s, dns_redirects=[])
    # unknown (no snapshot) or OPNsense not set up: nothing said
    assert "DNS redirect" not in ai.setup_summary(s) and "DNS redirect" not in ai.setup_summary(Settings(), dns_redirects=[rule])


def test_system_prompt_reads_the_nat_rule_snapshot(monkeypatch):
    class Pool:
        async def fetch(self, sql, *args):
            return []

        async def fetchrow(self, sql, *args):
            assert args == ("nat_rules",)
            return {"data": [{"interface": "lan", "protocol": "TCP/UDP", "destination_port": "53",
                              "target": "127.0.0.1", "local-port": "53", "descr": "Force DNS"}]}
    monkeypatch.setattr(db, "pool", lambda: Pool())
    prompt = asyncio.run(ai.Analyst(Settings(opnsense_url="https://fw", opnsense_api_key="k", opnsense_api_secret="s")).system_message(False))
    assert "DNS redirect (OPNsense NAT port forwards" in prompt and "Force DNS" in prompt


def test_analyst_is_told_about_every_coordinated_and_risky_service_rule():
    from lookingglass import alert_filters
    rules = [r for group in ("Coordinated attacks", "Risky services") for r, _ in alert_filters.RULES[group]]
    assert rules and all(r in ai.SYSTEM_PROMPT for r in [*rules, "canary_user"]), \
        [r for r in [*rules, "canary_user"] if r not in ai.SYSTEM_PROMPT]


def test_analyst_knows_when_the_activity_happened(monkeypatch):
    # created_at / last_seen are detection runs; the span of the traffic is data.events_from / events_to
    assert "events_from" in ai.SCHEMA_DOC and "activity_from / activity_to" in ai.SYSTEM_PROMPT
    seen = []

    class Pool:
        async def fetch(self, sql, *args):
            seen.append(sql)
            if "FROM alerts" in sql:
                return [{"id": 1, "rule": "beaconing", "activity_from": "2026-12-06T01:00:00.000Z",
                         "activity_to": "2026-12-06T03:00:00.000Z"},
                        {"id": 2, "rule": "new_device", "activity_from": None, "activity_to": None}]
            return []
    monkeypatch.setattr(db, "pool", lambda: Pool())
    out = asyncio.run(ai.tool_list_alerts())
    assert "data->>'events_from' activity_from" in seen[0]
    assert out[0]["activity_to"] == "2026-12-06T03:00:00.000Z" and "activity_from" not in out[1]


def test_schema_names_the_tls_fingerprints_and_the_per_device_choices():
    assert all(k in ai.SCHEMA_DOC for k in ("ja3", "ja4", "sni", "risky_services", "coordination"))
    assert any("Devices page" in p["path"] and "Risky services" in p["what"] for p in ai.SETTINGS_PAGES)
    from lookingglass import behavior
    assert {"risky_services", "coordination"} <= set(behavior.LIMITS)


def test_setup_status_gives_the_checks_and_the_environment(monkeypatch):
    from lookingglass import setup_checks

    async def run(settings):
        return {"checks": [{"id": "proxy", "name": "Reverse proxy", "status": "action", "via": [], "summary": "not trusted",
                            "todo": ["Add  FORWARDED_ALLOW_IPS=172.18.0.5  to the environment"], "avoid": [], "count": None,
                            "last": None, "link": None}],
                "summary": {"action": 1}, "generated": 0}
    monkeypatch.setattr(setup_checks, "run", run)
    s = Settings(forwarded_allow_ips="172.18.0.0/16", secret_key="session-key", admin_password="hunter2",
                 database_url="postgresql://lg:dbpass@db/lg")
    out = json.loads(asyncio.run(ai.run_tool("setup_status", {}, s)))
    assert out["checks"] == [{"check": "Reverse proxy", "status": "action", "summary": "not trusted",
                              "todo": ["Add  FORWARDED_ALLOW_IPS=172.18.0.5  to the environment"]}]
    assert out["environment"]["values"]["FORWARDED_ALLOW_IPS"]["value"] == "172.18.0.0/16"
    text = json.dumps(out)
    assert all(leaked not in text for leaked in ("session-key", "hunter2", "dbpass"))
    assert "setup_status" in ai.TOOL_NAMES and "setup_status" in ai.SYSTEM_PROMPT
    assert any("FORWARDED_ALLOW_IPS" in n for n in ai.NOT_CONFIGURABLE)
