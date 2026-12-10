"""Firewall rule hygiene: which OPNsense rules never match, which are wide open, which are disabled leftovers.

Reads pf's per-rule counters (Diagnostics › Firewall › Statistics in OPNsense; API privilege "Diagnostics: Firewall
statistics") and remembers when each rule's packet counter last grew. pf resets the counters whenever the rules are
reloaded, so "unused" is judged from what Looking Glass itself saw: no growth for N days since it first saw the rule.
Nothing is changed in OPNsense.
"""
from __future__ import annotations

import fnmatch
import hashlib
import logging
import re
from datetime import datetime, timezone
from typing import Any

from . import db
from .config import Settings
from .feature_config import lines

log = logging.getLogger(__name__)

# descriptions of rules OPNsense makes itself
AUTO = re.compile(r"default deny|state violation|anti-lockout|rfc4890|let out anything from firewall|allow access to dhcp|"
                  r"allow dhcp|bogon|block private networks|allow carp|pfsync|block all targetting port 0|"
                  r"icmpv6|sshlockout|virusprot|allow tunnel|redirect|force gw|dhcpv6|ipv6 requirements|"
                  r"crowdsec|wireguard interface|loopback|allow outgoing|nat reflection|blocked via alias", re.I)


def parse_rule(text: str) -> dict[str, Any]:
    """One pfctl -sr line -> action, direction, interface, label, any-to-any."""
    t = re.sub(r"^@\d+\s+", "", text.strip())
    m = re.match(r"(pass|block|match|scrub|anchor)\b", t)
    label = re.search(r'label "([^"]+)"', t)
    iface = re.search(r"\bon (\S+)", t)
    direction = re.search(r"\b(in|out)\b", t)
    body = re.sub(r'label "[^"]*"', "", t)
    any_any = " port " not in body and bool(re.search(r"\bfrom any to any\b|\ball\b", body))
    proto = re.search(r"\bproto (\S+)", t)
    return {"action": m.group(1) if m else "", "direction": direction.group(1) if direction else "",
            "interface": iface.group(1).strip("{}") if iface else "", "label": label.group(1) if label else None,
            "any_any": bool(any_any) and (m.group(1) if m else "") == "pass", "proto": proto.group(1) if proto else "",
            "quick": " quick " in f" {t} "}


def _int(v: Any) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def summarise(rows: list[dict[str, Any]], s: Settings, now: datetime | None = None) -> dict[str, list[dict[str, Any]]]:
    """Stored rule rows -> what to show / report: unused, wide open, disabled."""
    now = now or datetime.now(timezone.utc)
    ignore = [p.lower() for p in lines(s.fwrules_ignore)]
    out: dict[str, list[dict[str, Any]]] = {"unused": [], "any": [], "disabled": []}
    for r in rows:
        descr = (r.get("descr") or "").lower()
        if ignore and any(fnmatch.fnmatch(descr, p) for p in ignore):
            continue
        if r.get("automatic") and not s.fwrules_include_auto:
            continue
        if not r.get("enabled", True):
            if s.fwrules_include_disabled:
                out["disabled"].append(r)
            continue
        since = r.get("last_hit") or r.get("first_seen")
        if since and (now - since).days >= s.fwrules_unused_days and r.get("action") in ("pass", "block"):
            out["unused"].append({**r, "idle_days": (now - since).days})
        if r.get("any_any") and s.fwrules_flag_any != "off" and \
                (s.fwrules_flag_any == "all" or "wan" in (r.get("interface") or "").lower() or "wan" in descr):
            out["any"].append(r)
    return out


class RuleHygiene:
    def __init__(self, settings: Settings) -> None:
        self.s = settings

    async def collect(self) -> int:
        from .opnsense import ApiError, OPNsenseClient
        s, pool = self.s, db.pool()
        api = OPNsenseClient(s)
        try:
            res = (await api.get("diagnostics/firewall/pf_statistics/rules")) or {}
            pf = ((res.get("rules") or {}).get("filter rules") or {}) if isinstance(res, dict) else {}
            user: dict[str, dict[str, Any]] = {}
            try:  # OPNsense 25.7+: the rules of the new rule editor, with their description and enabled state
                for r in await api.search("firewall/filter/search_rule", rows=5000):
                    if r.get("uuid"):
                        user[str(r["uuid"])] = r
            except ApiError as exc:
                if exc.status not in (400, 403, 404):
                    raise
        finally:
            await api.client.aclose()
        labels = await db.get_snapshot("rule_labels") or {}
        labels = labels if isinstance(labels, dict) else {}
        seen = []
        for text, counters in pf.items():
            c = counters if isinstance(counters, dict) else {}
            info = parse_rule(str(text))
            if info["action"] not in ("pass", "block"):
                continue
            rid = info["label"]
            key = rid or "h:" + hashlib.sha256(re.sub(r"^@\d+\s+", "", str(text)).encode()).hexdigest()[:20]
            urow = user.get(rid or "") or {}
            descr = str(urow.get("description") or urow.get("descr") or labels.get(rid or "") or "")
            packets = _int(c.get("packets"))
            auto = not urow and (not descr or bool(AUTO.search(descr)))
            seen.append(key)
            await pool.execute(
                "INSERT INTO fw_rule_stats (rule_key, rid, descr, rule_text, action, interface, direction, enabled, automatic, "
                "any_any, detail, evaluations, packets, bytes, states, hits_total, last_hit) VALUES ($1, $2, $3, $4, $5, $6, $7, true, "
                "$8, $9, $10, $11, $12, $13, $14, 0, NULL) ON CONFLICT (rule_key) DO UPDATE SET descr = EXCLUDED.descr, "
                "rule_text = EXCLUDED.rule_text, action = EXCLUDED.action, interface = EXCLUDED.interface, direction = EXCLUDED.direction, "
                "enabled = true, automatic = EXCLUDED.automatic, any_any = EXCLUDED.any_any, detail = EXCLUDED.detail, seen_at = now(), "
                # the counter grew (or was reset and grew again): the rule matched since the last look
                "last_hit = CASE WHEN EXCLUDED.packets > coalesce(fw_rule_stats.packets, 0) OR (EXCLUDED.packets > 0 AND "
                "EXCLUDED.packets < coalesce(fw_rule_stats.packets, 0)) THEN now() ELSE fw_rule_stats.last_hit END, "
                "hits_total = fw_rule_stats.hits_total + CASE WHEN EXCLUDED.packets >= coalesce(fw_rule_stats.packets, 0) "
                "THEN EXCLUDED.packets - coalesce(fw_rule_stats.packets, EXCLUDED.packets) ELSE EXCLUDED.packets END, "
                "flagged_at = CASE WHEN EXCLUDED.packets <> coalesce(fw_rule_stats.packets, 0) THEN NULL ELSE fw_rule_stats.flagged_at END, "
                "evaluations = EXCLUDED.evaluations, packets = EXCLUDED.packets, bytes = EXCLUDED.bytes, states = EXCLUDED.states",
                key, rid, descr[:300], str(text)[:1000], info["action"], info["interface"], info["direction"], auto,
                info["any_any"], {"proto": info["proto"], "quick": info["quick"]}, _int(c.get("evaluations")), packets,
                _int(c.get("bytes")), _int(c.get("states")))
        # rules of the editor that are switched off are not in pf at all
        for uuid, r in user.items():
            if str(r.get("enabled", "1")) in ("0", "false"):
                seen.append(uuid)
                await pool.execute(
                    "INSERT INTO fw_rule_stats (rule_key, rid, descr, action, interface, enabled, automatic) VALUES ($1, $1, $2, $3, "
                    "$4, false, false) ON CONFLICT (rule_key) DO UPDATE SET descr = EXCLUDED.descr, enabled = false, seen_at = now()",
                    uuid, str(r.get("description") or "")[:300], str(r.get("action") or ""), str(r.get("interface") or ""))
        if seen:
            await pool.execute("DELETE FROM fw_rule_stats WHERE seen_at < now() - make_interval(days => $1)", self.s.fwrules_keep_days)
        return len(seen)

    async def alerts(self) -> int:
        from .detections import raise_alert
        s, pool = self.s, db.pool()
        if s.fwrules_alert == "off":
            return 0
        rows = [dict(r) for r in await pool.fetch("SELECT * FROM fw_rule_stats WHERE seen_at > now() - interval '2 days'")]
        found = summarise(rows, s)
        now = datetime.now(timezone.utc)

        def line(r: dict[str, Any]) -> str:
            idle = f" - no match for {r['idle_days']} days" if r.get("idle_days") is not None else ""
            return f"• {r.get('descr') or r.get('rule_text') or r['rule_key']} [{r.get('interface') or 'any'} {r.get('action')}]{idle}"
        if s.fwrules_alert == "monthly":
            if now.day != 1 or not (found["unused"] or found["any"]):
                return 0
            body = ""
            if found["unused"]:
                body += f"Not used for {s.fwrules_unused_days}+ days:\n" + "\n".join(line(r) for r in found["unused"][:30]) + "\n\n"
            if found["any"]:
                body += "Allow anything to anything:\n" + "\n".join(line(r) for r in found["any"][:30]) + "\n\n"
            await raise_alert("fw_rule_hygiene", s.fwrules_alert_severity,
                              f"Firewall rules to review: {len(found['unused'])} unused, {len(found['any'])} wide open",
                              f"monthly:{now:%Y-%m}", body + "Details: Infrastructure › Exposure & hygiene › Firewall rules. "
                              "Review them in OPNsense › Firewall › Rules; nothing is changed from here.", mode="max")
            return 1
        new = [r for r in found["unused"] + found["any"] if not r.get("flagged_at")]
        for r in new[:20]:
            what = "is wide open (any to any)" if r in found["any"] and r not in found["unused"] else \
                f"has not matched for {r.get('idle_days')} days"
            await raise_alert("fw_rule_hygiene", s.fwrules_alert_severity,
                              f"Firewall rule “{(r.get('descr') or r['rule_key'])[:80]}” {what}", f"rule:{r['rule_key']}",
                              f"{r.get('rule_text') or ''}\n\nReview it in OPNsense › Firewall › Rules › {r.get('interface') or '…'}. "
                              "Leave it out of this check: Settings › Firewall rule hygiene › Rules to leave out.", mode="max")
        if new:
            await pool.execute("UPDATE fw_rule_stats SET flagged_at = now() WHERE rule_key = ANY($1::text[])", [r["rule_key"] for r in new])
        return len(new)

    async def run_once(self) -> dict[str, Any]:
        if not self.s.opnsense_enabled:
            return {"skipped": "OPNsense is not connected"}
        n = await self.collect()
        return {"rules": n, "alerts": await self.alerts()}
