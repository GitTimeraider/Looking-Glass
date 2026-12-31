"""Security score (General › Security score): one number for how well things are set up and looked after, what costs
points, and how to win them back.

Every check gives 0..max points from data that is there already; nothing is contacted for it. A check about something
you do not have (no Unraid, no backup tool) or marked "does not apply" (``score_skip``) counts for nothing, up or down.
The score is points / possible points. It rates your setup and upkeep, not whether you are being attacked: blocked
attacks never cost a point. The last value of every day is kept (``score_history``).
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from . import db
from .config import Settings
from .feature_config import lines

GROUPS = {"alerts": "Alerts and incidents", "network": "Network", "systems": "Updates and systems", "backup": "Backups",
          "self": "Looking Glass itself"}


def item(key: str, group: str, title: str, top: int, points: float | None, why: str, fix: str = "", link: str = "") -> dict[str, Any]:
    pts = None if points is None else round(max(0.0, min(float(top), points)), 1)
    return {"key": key, "group": group, "title": title, "max": top, "points": pts, "lost": 0 if pts is None else round(top - pts, 1),
            "why": why, "fix": fix, "link": link}


def total(items: list[dict[str, Any]], skip: set[str] = frozenset()) -> int | None:  # type: ignore[assignment]
    use = [i for i in items if i["points"] is not None and i["key"] not in skip]
    top = sum(i["max"] for i in use)
    return round(sum(i["points"] for i in use) / top * 100) if top else None


def _n(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


async def items(s: Settings) -> list[dict[str, Any]]:
    pool = db.pool()
    out: list[dict[str, Any]] = []

    def add(*a: Any) -> None:
        out.append(item(*a))

    # ---- alerts: left lying, not raised
    a = await pool.fetchrow(
        "SELECT count(*) FILTER (WHERE severity = 'critical') crit, count(*) FILTER (WHERE severity = 'high') high FROM alerts "
        "WHERE status = 'open' AND created_at < now() - interval '24 hours'")
    add("old_alerts", "alerts", "Serious alerts are looked at", 15, 15 - 6 * a["crit"] - 3 * a["high"],
        f"{_n(a['crit'], 'critical alert')} and {_n(a['high'], 'high alert')} open for more than a day" if a["crit"] or a["high"]
        else "No critical or high alert has been open for more than a day",
        "Look at them, then acknowledge or close them", "/alerts")
    n = await pool.fetchval("SELECT count(*) FROM incidents WHERE status = 'open' AND updated_at < now() - interval '3 days'")
    add("old_incidents", "alerts", "Incidents are followed up", 5, 5 - 2 * n,
        f"{_n(n, 'incident')} open and untouched for 3 days" if n else "No incident is left lying", "Work through the checklist, or close it", "/incidents")
    n = await pool.fetchval("SELECT count(*) FROM notification_rules WHERE enabled")
    told = bool(n and s.smtp_enabled)
    add("notified", "alerts", "You are told about alerts", 8, 8 if told else 0,
        "Mail notifications are on" if told else "Nobody gets a mail when something happens",
        "Set up the mail server and at least one notification rule", "/settings#email")

    # ---- network
    if s.opnsense_enabled or await pool.fetchval("SELECT EXISTS (SELECT 1 FROM events WHERE source = 'firewall' AND ts > now() - interval '1 day')"):
        n = await pool.fetchval("SELECT count(DISTINCT fingerprint) FROM alerts WHERE rule = 'exposed_service' AND status <> 'closed' "
                                "AND last_seen > now() - interval '7 days'")
        add("exposed", "network", "No risky service is open to the internet", 12, 12 - 6 * n,
            f"{_n(n, 'risky service')} reached from the internet in the last 7 days" if n else "None was reached in the last 7 days",
            "Close the port forward or put the service behind the VPN", "/alerts?rule=exposed_service")
        n = await pool.fetchval("SELECT count(*) FROM alerts WHERE rule IN ('log_silence', 'source_silence') AND status <> 'closed'")
        add("logs", "network", "All log sources report", 6, 6 - 3 * n,
            f"{_n(n, 'log source')} went quiet" if n else "No source went quiet", "Setup & status says what to change", "/setup")
    n, unknown = await pool.fetchrow("SELECT count(*), count(*) FILTER (WHERE NOT trusted AND first_seen > now() - interval '30 days' "
                                     "AND coalesce(notes, '') = '' AND coalesce(name_source, '') <> 'manual') FROM devices WHERE online")
    if n:
        add("devices", "network", "You know your devices", 5, 5 * (1 - unknown / n),
            f"{unknown} of {n} online devices are new this month and not named, noted or trusted" if unknown else "Every device online is known",
            "Name them or mark them trusted; quarantine what is not yours", "/devices")

    # ---- updates and systems
    fw = await db.get_snapshot("firmware") if s.opnsense_enabled else None
    if isinstance(fw, dict) and fw.get("status"):
        old = fw["status"] in ("update", "upgrade")
        add("firmware", "systems", "OPNsense is up to date", 8, 2 if old else 8, "Updates are waiting" if old else "No updates waiting",
            "OPNsense web UI › System › Firmware › Updates", "/system")
    if s.unifi_enabled and (devs := [d for d in await db.get_snapshot("unifi:devices") or [] if isinstance(d, dict)]):
        n = sum(1 for d in devs if d.get("upgradable"))
        add("unifi_updates", "systems", "UniFi devices are up to date", 4, 4 * (1 - n / len(devs)),
            f"{n} of {len(devs)} have an update waiting" if n else "No updates waiting", "UniFi Network › UniFi Devices › Update", "/unifi")
    if await pool.fetchval("SELECT count(*) FROM unraid_servers WHERE enabled"):
        if s.vuln_enabled:
            v = await pool.fetchrow("SELECT count(DISTINCT vuln_id) FILTER (WHERE kev) kev, count(DISTINCT vuln_id) FILTER (WHERE severity = 'critical') crit "
                                    "FROM vuln_findings WHERE counts AND fixed_at IS NULL")
            add("vulns", "systems", "Containers have no serious vulnerabilities", 10, 10 - 4 * v["kev"] - 1.5 * v["crit"],
                f"{_n(v['kev'], 'actively exploited vulnerability', 'actively exploited vulnerabilities')} and "
                f"{_n(v['crit'], 'critical one')} count after your settings" if v["kev"] or v["crit"] else "None that count",
                "Update those containers", "/consec#vulns")
        else:
            add("vulns", "systems", "Containers have no serious vulnerabilities", 10, 4, "Not checked", "Switch the check on", "/settings#vulns")
        n = await pool.fetchval("SELECT count(*) FROM container_baseline WHERE jsonb_typeof(changes) = 'array' AND jsonb_array_length(changes) > 0")
        add("drift", "systems", "Container changes are reviewed", 4, 4 - n, f"{_n(n, 'container')} changed and not accepted yet" if n else
            "Nothing waits for you", "Accept the change, or undo it", "/consec#changes") if s.drift_enabled else None
        n = await pool.fetchval("SELECT count(DISTINCT fingerprint) FROM alerts WHERE status <> 'closed' AND last_seen > now() - interval '7 days' AND rule IN "
                                "('unraid_disk', 'unraid_disk_errors', 'unraid_smart', 'unraid_array', 'unraid_zfs', 'unraid_parity', 'smart_growth')")
        add("disks", "systems", "Disks are healthy", 8, 8 - 4 * n, f"{_n(n, 'disk problem')} open" if n else "No disk problem open",
            "Replace the disk or its cable", "/capacity#smart")
    n = await pool.fetchval("SELECT count(DISTINCT fingerprint) FROM alerts WHERE rule IN ('capacity_forecast', 'resource') AND status <> 'closed' "
                            "AND last_seen > now() - interval '1 day'")
    add("capacity", "systems", "Nothing is about to fill up", 5, 5 - 2.5 * n, f"{_n(n, 'warning')} about space or resources" if n else
        "Nothing fills up soon", "Free some space or add capacity", "/capacity") if s.capacity_enabled else None
    if s.cert_enabled:
        from . import certs
        rows = [r for r in await certs.listing(s) if r["not_after"]]
        if rows:
            bad = [r for r in rows if r["state"] != "ok" and not certs.unchecked(r)]
            gone = sum(r["state"] == "expired" for r in bad)
            add("certs", "systems", "Certificates are valid", 6, 6 - 4 * gone - 2 * (len(bad) - gone),
                f"{len(bad)} of {len(rows)} expired or about to" if bad else f"{_n(len(rows), 'certificate')}, none about to expire",
                "Renew them, or repair the automatic renewal", "/certs")

    # ---- backups
    if s.backups_enabled:
        n = await pool.fetchval("SELECT count(DISTINCT fingerprint) FROM alerts WHERE rule IN ('backup_failed', 'backup_overdue', 'backup_repo_problem', "
                                "'backup_source_unreachable') AND status <> 'closed'")
        add("backups", "backup", "Backups succeed", 12, 12 - 5 * n, f"{_n(n, 'backup problem')} open" if n else "No backup failed or is overdue",
            "Open the failed job and repair it", "/backups")
    from . import autobackup
    st = await db.kv_get("autobackup:status", {}) or {}
    age = (time.time() - st["last_ok"]) / 86400 if st.get("last_ok") else None
    if not s.backup_auto:
        pts, why = 0, "No scheduled backup of Looking Glass"
    elif autobackup.problem(s) or age is None:
        pts, why = 1, "Switched on, but none was made yet"
    else:
        ok = age <= s.backup_auto_days + 1.5
        pts, why = (6 if ok else 2), "The last good backup is " + ("less than a day old" if age < 1 else f"{_n(int(age), 'day')} old")
    add("own_backup", "backup", "Looking Glass backs itself up", 6, pts, why, "Switch on the scheduled, encrypted backup", "/settings#ownbackup")

    # ---- Looking Glass itself
    n = await pool.fetchval("SELECT count(*) FROM webauthn_credentials")
    add("passkey", "self", "You log in with a passkey", 2, 2 if n else 1, "A passkey is set up" if n else
        "Password and authenticator app: good, but a passkey cannot be phished", "Add a passkey (needs https)", "/account")
    add("https", "self", "Looking Glass is used over https", 4, 4 if s.cookie_secure or str(s.public_url).startswith("https://") else 0,
        "It is" if s.cookie_secure or str(s.public_url).startswith("https://") else "PUBLIC_URL is not an https address: "
        "passwords and session cookies may cross your network readable", "Put it behind a reverse proxy with TLS and set PUBLIC_URL", "/setup")
    add("senders", "self", "Only your devices may send logs", 4, 4 if s.syslog_allowed_senders else 0,
        "The list of syslog senders is set" if s.syslog_allowed_senders else "Anyone on the network can send false log lines",
        "Settings › Ingestion & network › Syslog allowed senders", "/settings#ingest") if s.syslog_enabled else None
    return out


async def current(s: Settings) -> dict[str, Any]:
    skip = set(lines(s.score_skip))
    got = await items(s)
    for i in got:
        i["skipped"] = i["key"] in skip
    got.sort(key=lambda i: (i["skipped"], -i["lost"], -i["max"]))
    groups = []
    for key, label in GROUPS.items():
        mine = [i for i in got if i["group"] == key]
        if mine:
            groups.append({"key": key, "label": label, "score": total(mine, skip)})
    return {"score": total(got, skip), "items": got, "groups": groups, "at": datetime.now(timezone.utc).isoformat()}


async def run_once(s: Settings) -> dict[str, Any]:
    now = await current(s)
    if now["score"] is None:
        return {}
    await db.pool().execute(
        "INSERT INTO score_history (day, score, parts) VALUES (current_date, $1, $2) "
        "ON CONFLICT (day) DO UPDATE SET score = $1, parts = $2", now["score"],
        {i["key"]: {"title": i["title"], "points": i["points"], "max": i["max"]} for i in now["items"] if not i["skipped"]})
    await db.pool().execute("DELETE FROM score_history WHERE day < current_date - 1100")
    return {"score": now["score"]}


async def history(days: int = 365) -> list[dict[str, Any]]:
    return db.records(await db.pool().fetch("SELECT day, score FROM score_history WHERE day > current_date - $1::int ORDER BY day", days))
