"""Custom rules: your own detections, built in the web UI (Detection & response › Custom rules) without writing code.

A rule is an Event search (the same fields and syntax as the Event search page - event_filter.build) plus a count:
"more than N matching events (or N different ports / destinations / users …) within M minutes, per source address
(or per destination, user, domain, host, country - or in total)". When that happens an alert of rule ``custom_rule``
is raised with your title, severity and optional ATT&CK technique. Alert filters, notification rules, snoozes and the
AI analyst treat it like any other alert.
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any

from . import alert_filters as af
from . import db, event_filter, mitre
from .config import Settings

log = logging.getLogger(__name__)

GROUPS = {"src_ip": ("host(src_ip)", "source address"), "dst_ip": ("host(dst_ip)", "destination address"),
          "username": ("username", "user"), "domain": ("domain", "domain"), "host": ("host", "host"),
          "src_country": ("src_country", "source country"), "dst_port": ("dst_port::text", "destination port"),
          "none": ("''", "in total")}
COUNTS = {"events": ("count(*)", "events"), "dst_port": ("count(DISTINCT dst_port)", "different destination ports"),
          "dst_ip": ("count(DISTINCT dst_ip)", "different destination addresses"),
          "src_ip": ("count(DISTINCT src_ip)", "different source addresses"),
          "username": ("count(DISTINCT username)", "different users"), "domain": ("count(DISTINCT domain)", "different domains"),
          "dst_country": ("count(DISTINCT dst_country)", "different destination countries"),
          "host": ("count(DISTINCT host)", "different hosts")}
SEVERITIES = ("info", "low", "medium", "high", "critical")
# Event search fields a rule may use (time comes from the rule's window)
FILTER_KEYS = ("source", "ip", "src", "dst", "sport", "dport", "action", "q", "min_severity", "program", "host", "domain",
               "user", "proto", "iface", "direction", "country", "src_scope", "status", "tag")


def clean(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate a rule from the UI. Raises ValueError with what is wrong."""
    name = str(payload.get("name") or "").strip()
    if not name:
        raise ValueError("Give the rule a name.")
    raw = payload.get("filter") or {}
    if not isinstance(raw, dict):
        raise ValueError("filter must be an object")
    flt = {}
    for k, v in raw.items():
        if v in (None, ""):
            continue
        if k not in FILTER_KEYS and not re.fullmatch(r"d_[A-Za-z0-9_.]{1,60}", k):
            raise ValueError(f"'{k}' is not an Event search field")
        flt[k] = str(v).strip()
    if not flt:
        raise ValueError("Add at least one condition - a rule without one would count every event.")
    event_filter.build({**flt, "hours": 1})  # raises ValueError with the field's own message
    group = payload.get("group_by") or "src_ip"
    count_of = payload.get("count_of") or "events"
    if group not in GROUPS:
        raise ValueError(f"group by: one of {', '.join(GROUPS)}")
    if count_of not in COUNTS:
        raise ValueError(f"count: one of {', '.join(COUNTS)}")
    sev = payload.get("severity") or "medium"
    if sev not in SEVERITIES:
        raise ValueError("severity: info, low, medium, high or critical")

    def num(key: str, default: int, lo: int, hi: int) -> int:
        try:
            n = int(payload.get(key) if payload.get(key) not in (None, "") else default)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{key}: a whole number") from exc
        if not lo <= n <= hi:
            raise ValueError(f"{key}: between {lo} and {hi}")
        return n
    tech = str(payload.get("mitre") or "").strip()
    if tech:
        mitre.parse_technique(tech)
    return {"name": name[:120], "enabled": bool(payload.get("enabled", True)),
            "description": str(payload.get("description") or "").strip()[:2000], "filter": flt,
            "tags": ", ".join(af.clean_tags(payload.get("tags"))), "group_by": group, "count_of": count_of,
            "threshold": num("threshold", 10, 1, 10_000_000), "window_min": num("window_min", 10, 1, 10080),
            "severity": sev, "title": str(payload.get("title") or "").strip()[:200], "mitre": tech[:120],
            "cooldown_min": num("cooldown_min", 60, 1, 10080)}


async def _query(rule: dict[str, Any], minutes: float, limit: int, having: bool = True) -> list[dict[str, Any]]:
    where, args = event_filter.build({**(rule["filter"] or {}), "hours": minutes / 60})
    tags = af.clean_tags(rule.get("tags"))
    if tags:
        args.append(tags)
        where.append(f"src_ip IN (SELECT unnest(coalesce(ips, '{{}}'::inet[]) || ip) FROM devices WHERE tags && ${len(args)}::text[])")
    gexpr, _ = GROUPS[rule["group_by"]]
    cexpr, _ = COUNTS[rule["count_of"]]
    args += [rule["threshold"], limit]
    hv = f"HAVING {cexpr} >= ${len(args) - 1}" if having else f"HAVING ${len(args) - 1}::int IS NOT NULL"
    rows = await db.pool().fetch(
        f"SELECT {gexpr} k, {cexpr} n, count(*) events, min(ts) first, max(ts) last FROM events WHERE {' AND '.join(where)} "
        f"GROUP BY 1 {hv} ORDER BY n DESC LIMIT ${len(args)}", *args)
    return [dict(r) for r in rows]


def title_of(rule: dict[str, Any], key: str, n: int) -> str:
    what = COUNTS[rule["count_of"]][1]
    who = "" if rule["group_by"] == "none" or not key else f" - {GROUPS[rule['group_by']][1]} {key}"
    if rule.get("title"):
        try:
            return rule["title"].format(key=key or "", count=n, name=rule["name"], window=rule["window_min"], what=what)
        except (KeyError, IndexError, ValueError):
            return rule["title"]
    return f"{rule['name']}: {n:,} {what} in {rule['window_min']} min{who}"


async def preview(rule: dict[str, Any], hours: float = 24) -> dict[str, Any]:
    """What the rule would do: who is over the limit right now, and the biggest groups of the last ``hours``."""
    now = await _query(rule, rule["window_min"], 20)
    top = await _query(rule, hours * 60, 10, having=False)
    return {"now": db.jsonable(now), "top": db.jsonable(top), "hours": hours,
            "what": COUNTS[rule["count_of"]][1], "group": GROUPS[rule["group_by"]][1]}


async def run_rule(rule: dict[str, Any], s: Settings) -> int:
    from .detections import raise_alert
    hits = await _query(rule, rule["window_min"], max(1, s.custom_rules_max_alerts))
    bucket = int(time.time() // (rule["cooldown_min"] * 60))
    for h in hits:
        key = str(h["k"] or "")
        is_ip = rule["group_by"] in ("src_ip", "dst_ip") and key
        events = dict(rule["filter"] or {})
        if rule["group_by"] == "src_ip" and key:
            events["src"] = key
        elif rule["group_by"] == "dst_ip" and key:
            events["dst"] = key
        elif rule["group_by"] in ("username", "domain", "host") and key:
            events[{"username": "user"}.get(rule["group_by"], rule["group_by"])] = key
        await raise_alert(
            "custom_rule", rule["severity"], title_of(rule, key, int(h["n"])), f"{rule['id']}:{key}:{bucket}",
            (rule.get("description") + "\n\n" if rule.get("description") else "") +
            f"Your rule “{rule['name']}” matched: {int(h['n']):,} {COUNTS[rule['count_of']][1]} ({int(h['events']):,} events) within "
            f"{rule['window_min']} minutes; the limit is {rule['threshold']:,}. Change or pause it under Detection & response › Custom rules.",
            src_ip=key if is_ip and rule["group_by"] == "src_ip" else None,
            dst_ip=key if is_ip and rule["group_by"] == "dst_ip" else None,
            data={"custom_rule": rule["id"], "rule_name": rule["name"], "key": key, **({"mitre": rule["mitre"]} if rule.get("mitre") else {})},
            count=int(h["n"]), mode="max", events=events, span=(h["first"], h["last"]))
    return len(hits)


async def run_all(s: Settings) -> dict[str, Any]:
    pool = db.pool()
    rules = [dict(r) for r in await pool.fetch("SELECT * FROM custom_rules WHERE enabled ORDER BY id")]
    total = 0
    for r in rules:
        try:
            n = await run_rule(r, s)
            total += n
            await pool.execute("UPDATE custom_rules SET last_run = now(), last_error = NULL, hits = hits + $2, "
                               "last_hit = CASE WHEN $2 > 0 THEN now() ELSE last_hit END WHERE id = $1", r["id"], n)
        except Exception as exc:  # noqa: BLE001 - a broken rule must not stop the others
            await pool.execute("UPDATE custom_rules SET last_run = now(), last_error = $2 WHERE id = $1", r["id"], str(exc)[:500])
            log.warning("custom rule %s failed: %s", r["name"], exc)
    return {"rules": len(rules), "hits": total}
