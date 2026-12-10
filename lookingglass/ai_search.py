"""Event search in plain language (Event search › Ask, Settings › AI analyst › "Event search in plain language").

"what did the TV do last night" -> the search fields of the Events page. One small request to the model, no tools: it
gets the list of fields, the event sources, the current time and the names of your devices, and answers with JSON.
Looking Glass checks every field before it is used - the model cannot run anything, it only fills in the form, and you
see exactly which fields it chose.

Privacy: "Plain-language search: privacy mode" - follow the general privacy mode, or force it on / off for this
feature. With privacy mode the question and the device list go out with pseudonyms, and the answer is translated back.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any

from . import db
from .config import Settings

SOURCES = ("firewall", "nginx", "unbound", "crowdsec", "suricata", "qfeeds", "auth", "vpn", "dhcp", "system", "unifi",
           "unraid", "docker", "swag", "fail2ban")
ACTIONS = ("pass", "block", "alert", "drop", "ban", "reject")

SYSTEM = """You turn a question about network logs into search filters for the Looking Glass "Event search" page.
Answer with ONE JSON object and nothing else. Use only these keys, and only the ones the question needs:

- "hours": number - how far back to search (default 24; "last night" = until now, enough hours to cover it; max 2160)
- "ip": an IP address or CIDR that is source or destination (a device the user names -> its address from the list)
- "source": one of {sources}
- "action": one of {actions}
- "port": destination port number
- "proto": tcp, udp or icmp
- "direction": in or out
- "country": two-letter country code of the source
- "dst_country": two-letter country code of the destination
- "domain": a domain name (DNS / web)
- "user": a user name (logins)
- "q": free text that must be in the log line
- "min_severity": syslog severity number 0-7 (3 = errors and worse, 4 = warnings and worse)
- "explain": one short sentence saying how you read the question (always include this)

Now: {now} ({zone}). The user message starts with the known devices (name = address).

When the question cannot be expressed with these fields, use the closest fields and say what is missing in "explain".
"""

NUMERIC = {"hours": (0.1, 2160.0), "port": (0, 65535), "min_severity": (0, 7)}


def clean(doc: Any) -> dict[str, Any]:
    """Only known fields with valid values survive; ValueError when nothing usable is left."""
    if not isinstance(doc, dict):
        raise ValueError("the AI did not answer with search fields")
    out: dict[str, Any] = {}
    for key, (lo, hi) in NUMERIC.items():
        if doc.get(key) in (None, ""):
            continue
        try:
            v = float(doc[key])
        except (TypeError, ValueError):
            continue
        if lo <= v <= hi:
            out[key] = v if key == "hours" else int(v)
    if doc.get("ip"):
        try:
            out["ip"] = str(ipaddress.ip_network(str(doc["ip"]).strip(), strict=False)) if "/" in str(doc["ip"]) \
                else str(ipaddress.ip_address(str(doc["ip"]).strip()))
        except ValueError:
            pass
    for key, choices in (("source", SOURCES), ("action", ACTIONS), ("proto", ("tcp", "udp", "icmp")), ("direction", ("in", "out"))):
        v = str(doc.get(key) or "").strip().lower()
        if v in choices:
            out[key] = v
    for key in ("country", "dst_country"):
        v = str(doc.get(key) or "").strip().upper()
        if re.fullmatch(r"[A-Z]{2}", v):
            out[key] = v
    for key, n in (("domain", 200), ("user", 100), ("q", 200)):
        v = str(doc.get(key) or "").strip()
        if v:
            out[key] = v[:n]
    explain = str(doc.get("explain") or "").strip()[:400]
    if not out:
        raise ValueError(explain or "the AI could not turn this into a search")
    out.setdefault("hours", 24.0)
    return {"filters": out, "explain": explain}


def parse(text: str) -> dict[str, Any]:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        raise ValueError("the AI did not answer with search fields")
    try:
        return clean(json.loads(m.group(0)))
    except json.JSONDecodeError as exc:
        raise ValueError("the AI's answer could not be read") from exc


async def device_list(limit: int = 300) -> str:
    rows = await db.pool().fetch(
        "SELECT hostname, host(ip) ip FROM devices WHERE hostname IS NOT NULL AND ip IS NOT NULL "
        "ORDER BY last_seen DESC LIMIT $1", limit)
    return "\n".join(f"{r['hostname']} = {r['ip']}" for r in rows) or "(none known)"


async def ask(analyst: Any, s: Settings, question: str) -> dict[str, Any]:
    question = question.strip()[:500]
    if not question:
        raise ValueError("Type a question first.")
    private = analyst.wants_privacy("ai_nl_privacy")
    system = SYSTEM.format(sources=", ".join(SOURCES), actions=", ".join(ACTIONS),
                           now=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), zone=s.timezone or "UTC")
    # the device list is network data: it travels in the user message, which privacy mode pseudonymizes (the system
    # prompt is sent as written)
    devices = await device_list() if s.ai_nl_devices else "(not sent - Settings › AI analyst)"
    user = f"Known devices (name = address):\n{devices}\n\nQuestion: {question}"
    answer = await analyst.ask(system, user, kind="search", private=private)
    out = parse(answer)
    out["private"] = private
    return out
