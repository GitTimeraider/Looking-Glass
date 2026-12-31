"""IP reputation on alerts: what AbuseIPDB and GreyNoise know about an internet address. Opt-in (Settings › Threat intel
& traps): nothing is sent until a key is entered / GreyNoise is switched on.

Only public addresses are ever sent, never one of your own (private ranges and Settings › Ingestion › Extra internal
networks). An answer is kept for ``rep_cache_days``; ``rep_max_day`` is the daily limit per service, and a service that
answers "too many requests" is left alone until it said to come back.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from . import db
from .config import Settings
from .parsers.common import is_internal_ip, parse_networks

log = logging.getLogger(__name__)

NAMES = {"abuseipdb": "AbuseIPDB", "greynoise": "GreyNoise"}
SEVERITIES = ("info", "low", "medium", "high", "critical")
_lock = asyncio.Lock()


class ReputationError(ValueError):
    """Why an address was not looked up, readable."""


def providers(s: Any) -> list[str]:
    return [p for p, on in (("abuseipdb", bool(s.abuseipdb_key)), ("greynoise", bool(s.greynoise_enabled))) if on]


def public_ip(value: Any, s: Any) -> str | None:
    """The address when it may be sent out: on the internet and not yours."""
    try:
        ip = ipaddress.ip_interface(str(value)).ip
    except ValueError:
        return None
    if not ip.is_global or ip.is_multicast or is_internal_ip(str(ip), parse_networks(s.internal_networks)):
        return None
    return str(ip)


async def remotes(alerts: list[dict[str, Any]], s: Any) -> list[str | None]:
    """Per alert the internet address it is about: its source, else its destination. Not one of yours: the firewall's own
    public addresses are in the device list."""
    pairs = [[ip for ip in (public_ip(a.get("src_ip"), s), public_ip(a.get("dst_ip"), s)) if ip] for a in alerts]
    own = await own_addresses(list({ip for p in pairs for ip in p}))
    return [next((ip for ip in p if ip not in own), None) for p in pairs]


async def own_addresses(ips: list[str]) -> set[str]:
    return {r["ip"] for r in await db.pool().fetch(
        "SELECT DISTINCT host(x) ip FROM devices, unnest(coalesce(ips, '{}'::inet[]) || ip) x WHERE x = ANY($1::inet[])", ips)} if ips else set()


def read_abuseipdb(d: dict[str, Any]) -> dict[str, Any]:
    score, reports = int(d.get("abuseConfidenceScore") or 0), int(d.get("totalReports") or 0)
    verdict = "benign" if d.get("isWhitelisted") else "malicious" if score >= 75 else "suspicious" if score >= 25 else "unknown"
    text = f"{score}% confidence of abuse, {reports:,} reports by {int(d.get('numDistinctUsers') or 0):,} users in 90 days" \
        if reports else "no abuse reports in 90 days"
    keep = ("isp", "usageType", "domain", "countryCode", "isTor", "isWhitelisted", "lastReportedAt", "totalReports", "numDistinctUsers")
    return {"score": score, "verdict": verdict, "text": text, "data": {k: d.get(k) for k in keep if d.get(k) not in (None, "")}}


def read_greynoise(status: int, d: dict[str, Any]) -> dict[str, Any]:
    if status == 404:
        return {"score": None, "verdict": "unknown", "text": "not seen scanning the internet: if it came to you, it may "
                                                             "have been looking for you", "data": {}}
    cls, name = str(d.get("classification") or "unknown"), str(d.get("name") or "")
    who = f" ({name})" if name and name.lower() != "unknown" else ""
    if d.get("riot"):
        verdict, text = "benign", f"a common business service{who}"
    elif d.get("noise"):
        verdict = cls if cls in ("malicious", "benign", "suspicious") else "unknown"
        text = f"scans the whole internet, not just you: {cls}{who}"
    else:
        verdict, text = "unknown", "no scanning seen"
    return {"score": None, "verdict": verdict, "text": text,
            "data": {k: d.get(k) for k in ("noise", "riot", "classification", "name", "last_seen") if d.get(k) not in (None, "")}}


async def _ask(client: httpx.AsyncClient, provider: str, ip: str, s: Any) -> httpx.Response:
    if provider == "abuseipdb":
        return await client.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                                headers={"Key": s.abuseipdb_key, "Accept": "application/json"})
    return await client.get(f"https://api.greynoise.io/v3/community/{ip}",
                            headers={"Accept": "application/json", **({"key": s.greynoise_key} if s.greynoise_key else {})})


async def cached(ips: list[str]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    if ips:
        for r in await db.pool().fetch("SELECT host(ip) ip, provider, checked_at, score, verdict, text, data FROM ip_reputation "
                                       "WHERE ip = ANY($1::inet[]) ORDER BY provider", ips):
            out.setdefault(r["ip"], []).append({**db.jsonable(dict(r)), "name": NAMES.get(r["provider"], r["provider"])})
    return out


def _retry_after(r: httpx.Response) -> float:
    """Seconds to leave a service alone after 429: what it says, else until the next day (UTC)."""
    try:
        return min(8 * 86400.0, max(60.0, float(r.headers.get("retry-after", ""))))
    except ValueError:
        return 86400 - time.time() % 86400 + 60


async def lookup(ip: Any, s: Settings, force: bool = False, client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    """Ask every service that is on (from the cache when it is fresh). {ip, results, problems}."""
    addr = public_ip(ip, s)
    if not addr or await own_addresses([addr]):
        raise ReputationError("Only internet addresses are looked up, never your own.")
    on = providers(s)
    if not on:
        raise ReputationError("Set up AbuseIPDB or GreyNoise first: Settings › Threat intel & traps.")
    problems: list[str] = []
    async with _lock:  # one at a time: the daily count and the cache stay right
        have = {r["provider"]: r for r in (await cached([addr])).get(addr, [])}
        now, day = time.time(), datetime.now(timezone.utc).strftime("%Y-%m-%d")
        state = await db.kv_get("reputation:state", {}) or {}
        used = state.get("used", {}) if state.get("day") == day else {}
        pause = {p: t for p, t in (state.get("pause") or {}).items() if t > now}
        own = client is None
        client = client or httpx.AsyncClient(timeout=15)
        try:
            for p in on:
                old = have.get(p)
                if old and not force and now - datetime.fromisoformat(old["checked_at"]).timestamp() < s.rep_cache_days * 86400:
                    continue
                if p in pause:
                    problems.append(f"{NAMES[p]}: its limit is used up until "
                                    f"{datetime.fromtimestamp(pause[p], timezone.utc):%Y-%m-%d %H:%M} UTC")
                    continue
                if used.get(p, 0) >= s.rep_max_day:
                    problems.append(f"{NAMES[p]}: the daily limit of {s.rep_max_day} lookups is reached (Settings › Threat intel & traps)")
                    continue
                used[p] = used.get(p, 0) + 1
                try:
                    r = await _ask(client, p, addr, s)
                    if r.status_code == 429:
                        pause[p] = now + _retry_after(r)
                        problems.append(f"{NAMES[p]}: too many requests, paused")
                        continue
                    if r.status_code in (401, 403):
                        problems.append(f"{NAMES[p]}: the API key is refused")
                        continue
                    if r.status_code != 404 or p != "greynoise":
                        r.raise_for_status()
                    body = r.json() if r.content else {}
                    got = read_abuseipdb(body.get("data") or {}) if p == "abuseipdb" else read_greynoise(r.status_code, body)
                except (httpx.HTTPError, ValueError, TypeError, AttributeError) as exc:
                    problems.append(f"{NAMES[p]}: {type(exc).__name__}: {exc}"[:200])
                    continue
                await db.pool().execute(
                    "INSERT INTO ip_reputation (ip, provider, checked_at, score, verdict, text, data) VALUES ($1::inet, $2, now(), $3, $4, $5, $6) "
                    "ON CONFLICT (ip, provider) DO UPDATE SET checked_at = now(), score = $3, verdict = $4, text = $5, data = $6",
                    addr, p, got["score"], got["verdict"], got["text"], got["data"])
        finally:
            if own:
                await client.aclose()
            await db.kv_set("reputation:state", {"day": day, "used": used, "pause": pause, "problems": problems, "at": now})
    return {"ip": addr, "results": (await cached([addr])).get(addr, []), "problems": problems}


async def run_once(s: Settings) -> dict[str, Any]:
    """The addresses behind new open alerts from the chosen severity on, at most 10 per run."""
    await db.pool().execute("DELETE FROM ip_reputation WHERE checked_at < now() - make_interval(days => $1)", max(90, s.rep_cache_days))
    if s.rep_auto_severity not in SEVERITIES:
        return {}
    rows = db.records(await db.pool().fetch(
        "SELECT DISTINCT host(src_ip) src_ip, host(dst_ip) dst_ip FROM alerts WHERE status = 'open' AND severity = ANY($1::text[]) "
        "AND last_seen > now() - interval '24 hours'", list(SEVERITIES[SEVERITIES.index(s.rep_auto_severity):])))
    ips = list(dict.fromkeys(ip for ip in await remotes(rows, s) if ip))
    n, need = 0, len(providers(s))
    fresh = {r["ip"] for r in await db.pool().fetch(
        "SELECT host(ip) ip FROM ip_reputation WHERE ip = ANY($1::inet[]) AND checked_at > now() - make_interval(days => $2) "
        "GROUP BY ip HAVING count(*) >= $3", ips, s.rep_cache_days, need)} if ips else set()
    problems: list[str] = []
    for ip in [i for i in ips if i not in fresh][:10]:
        problems = (await lookup(ip, s))["problems"]
        n += 1
        if len(problems) >= need:  # nobody answers now: the next run tries again
            break
    return {"looked_up": n, "problems": problems}
