"""TLS certificate watch: connects to each address, reads its certificate and warns before it expires, when it
changes unexpectedly, is for another name, or the address does not answer (Settings › Certificates).

Where the addresses come from (``cert_sources``): the sites SWAG served, the https addresses of your integrations
(OPNsense, UniFi, Unraid, Backrest, Bichon, CrowdSec) and your own list. Only a TLS handshake is made - no request is
sent, the certificate is never trusted or stored beyond its public details.
"""
from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import ipaddress
import logging
import re
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from . import db
from .config import Settings
from .feature_config import lines

log = logging.getLogger(__name__)
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def parse_target(text: str) -> dict[str, Any] | None:
    """'host[:port] [name]' -> {host, port, name}; None when it is not one."""
    parts = text.split()
    if not parts:
        return None
    hp = parts[0]
    if hp.startswith("["):  # [v6]:port
        host, _, rest = hp[1:].partition("]")
        port = rest.lstrip(":") or "443"
    elif hp.count(":") == 1:
        host, port = hp.split(":")
    else:
        host, port = hp, "443"
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        return None
    return {"host": host, "port": int(port), "name": parts[1] if len(parts) > 1 else host}


def from_url(url: str) -> dict[str, Any] | None:
    try:
        u = urlsplit(url.strip())
    except ValueError:
        return None
    if u.scheme != "https" or not u.hostname:
        return None
    return {"host": u.hostname, "port": u.port or 443, "name": u.hostname}


def name_matches(name: str, cert_names: list[str]) -> bool:
    """Does the certificate cover ``name`` (exact, or a *.example.org wildcard for one label)?"""
    name = name.lower().rstrip(".")
    for n in cert_names:
        n = n.lower().rstrip(".")
        if n == name or (n.startswith("*.") and "." in name and name.split(".", 1)[1] == n[2:]):
            return True
    return False


def describe(der: bytes) -> dict[str, Any]:
    """The public details of a certificate (DER)."""
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID
    cert = x509.load_der_x509_certificate(der)

    def cn(name: Any) -> str:
        got = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return str(got[0].value) if got else name.rfc4514_string()
    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        sans = [str(x) for x in ext.get_values_for_type(x509.DNSName)] + [str(x) for x in ext.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    return {"subject": cn(cert.subject), "issuer": cn(cert.issuer), "sans": sans[:100],
            "not_before": cert.not_valid_before_utc, "not_after": cert.not_valid_after_utc,
            "fingerprint": hashlib.sha256(der).hexdigest(), "self_signed": cert.subject == cert.issuer}


async def fetch(host: str, port: int, name: str, timeout: float) -> bytes:
    """The leaf certificate (DER) ``host:port`` presents for ``name``."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we read the certificate, we do not trust it
    sni = None
    try:
        ipaddress.ip_address(name)
    except ValueError:
        sni = name
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni), timeout)
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except Exception:  # noqa: BLE001
            pass
    if not der:
        raise ConnectionError("no certificate was presented")
    return der


def expiry_level(days_left: float, s: Settings) -> str | None:
    if days_left < 0 or days_left <= s.cert_urgent_days:
        return "high"
    if days_left <= s.cert_warn_days:
        return "low"
    return None


class CertWatch:
    def __init__(self, settings: Settings) -> None:
        self.s = settings

    async def targets(self) -> list[dict[str, Any]]:
        s = self.s
        sources = set(lines(s.cert_sources))
        out: dict[str, dict[str, Any]] = {}

        def add(t: dict[str, Any] | None, source: str, label: str = "") -> None:
            if not t:
                return
            key = f"{t['name']}@{t['host']}:{t['port']}".lower()
            out.setdefault(key, {**t, "target": key, "source": source, "label": label})
        if "manual" in sources:
            for line in lines(s.cert_targets):
                add(parse_target(line), "manual")
        if "integrations" in sources:
            for label, url in (("OPNsense", s.opnsense_url), ("UniFi", s.unifi_url), ("Backrest", s.backrest_url),
                               ("Bichon", s.bichon_url), ("CrowdSec", s.crowdsec_lapi_url)):
                add(from_url(url or ""), "integration", label)
            for r in await db.pool().fetch("SELECT name, url FROM unraid_servers WHERE enabled"):
                add(from_url(r["url"] or ""), "integration", f"Unraid {r['name']}")
        if "swag sites" in sources:
            via = parse_target(s.cert_swag_connect) if s.cert_swag_connect.strip() else None
            rows = await db.pool().fetch(
                "SELECT lower(domain) d, count(*) n FROM events WHERE source = 'nginx' AND domain IS NOT NULL "
                "AND ts > now() - make_interval(days => $1) GROUP BY 1 HAVING count(*) >= $2 ORDER BY n DESC LIMIT 300",
                s.cert_swag_days, s.cert_swag_min_requests)
            for r in rows:
                d = r["d"].split(":")[0]
                if _HOST.match(d):
                    add({"host": via["host"] if via else d, "port": via["port"] if via else 443, "name": d}, "swag", "SWAG site")
        ignore = [p.lower() for p in lines(s.cert_ignore)]
        return [t for t in out.values() if not any(fnmatch.fnmatch(t["name"].lower(), p) for p in ignore)]

    async def check(self, t: dict[str, Any]) -> dict[str, Any]:
        try:
            info = describe(await fetch(t["host"], t["port"], t["name"], float(self.s.cert_timeout)))
            info["error"] = None
            info["name_ok"] = name_matches(t["name"], [info["subject"], *info["sans"]])
        except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError) as exc:
            info = {"error": ("timed out" if isinstance(exc, asyncio.TimeoutError) else f"{type(exc).__name__}: {exc}")[:300]}
        return {**t, **info}

    async def run_once(self) -> dict[str, Any]:
        from .detections import close_alerts, raise_alert
        s, pool = self.s, db.pool()
        targets = await self.targets()
        sem = asyncio.Semaphore(8)

        async def one(t: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                return await self.check(t)
        results = await asyncio.gather(*(one(t) for t in targets))
        old = {r["target"]: dict(r) for r in await pool.fetch("SELECT * FROM cert_checks")}
        now = datetime.now(timezone.utc)
        active: dict[str, set[str]] = {"cert_expiry": set(), "cert_changed": set(), "cert_mismatch": set(), "cert_unreachable": set()}
        for r in results:
            prev = old.get(r["target"]) or {}
            where = f"{r['name']} ({r['host']}:{r['port']})" if r["host"] != r["name"] or r["port"] != 443 else r["name"]
            if r.get("error"):
                await pool.execute(
                    "INSERT INTO cert_checks (target, name, host, port, source, label, checked_at, error, seen_at) "
                    "VALUES ($1, $2, $3, $4, $5, $6, now(), $7, now()) ON CONFLICT (target) DO UPDATE SET checked_at = now(), "
                    "error = EXCLUDED.error, seen_at = now(), source = EXCLUDED.source, label = EXCLUDED.label",
                    r["target"], r["name"], r["host"], r["port"], r["source"], r["label"], r["error"])
                if s.cert_alert_unreachable and prev.get("error"):  # twice in a row: not a blip
                    active["cert_unreachable"].add(r["target"])
                    await raise_alert("cert_unreachable", "low", f"Certificate check: {where} does not answer", r["target"],
                                      f"{r['error']}\n\nLooking Glass could not make a TLS connection. Is the service down, or the "
                                      "address wrong? Addresses: Settings › Certificates.", data={"target": r["target"]}, mode="max")
                continue
            changed = bool(prev.get("fingerprint")) and prev["fingerprint"] != r["fingerprint"]
            await pool.execute(
                "INSERT INTO cert_checks (target, name, host, port, source, label, checked_at, error, subject, issuer, sans, "
                "not_before, not_after, fingerprint, self_signed, name_ok, seen_at) VALUES ($1, $2, $3, $4, $5, $6, now(), NULL, "
                "$7, $8, $9, $10, $11, $12, $13, $14, now()) ON CONFLICT (target) DO UPDATE SET checked_at = now(), error = NULL, "
                "source = EXCLUDED.source, label = EXCLUDED.label, subject = EXCLUDED.subject, issuer = EXCLUDED.issuer, "
                "sans = EXCLUDED.sans, not_before = EXCLUDED.not_before, not_after = EXCLUDED.not_after, "
                "prev_fingerprint = CASE WHEN cert_checks.fingerprint IS DISTINCT FROM EXCLUDED.fingerprint THEN cert_checks.fingerprint "
                "ELSE cert_checks.prev_fingerprint END, changed_at = CASE WHEN cert_checks.fingerprint IS DISTINCT FROM "
                "EXCLUDED.fingerprint AND cert_checks.fingerprint IS NOT NULL THEN now() ELSE cert_checks.changed_at END, "
                "fingerprint = EXCLUDED.fingerprint, self_signed = EXCLUDED.self_signed, name_ok = EXCLUDED.name_ok, seen_at = now()",
                r["target"], r["name"], r["host"], r["port"], r["source"], r["label"], r["subject"], r["issuer"],
r["sans"], r["not_before"], r["not_after"], r["fingerprint"], r["self_signed"], r["name_ok"])
            days = (r["not_after"] - now).total_seconds() / 86400
            level = expiry_level(days, s)
            if level:
                active["cert_expiry"].add(r["target"])
                when = f"expired {abs(days):.0f} day(s) ago" if days < 0 else f"expires in {days:.0f} day(s)"
                await raise_alert(
                    "cert_expiry", level, f"Certificate of {where} {when}", r["target"],
                    f"Valid until {r['not_after']:%Y-%m-%d %H:%M} UTC. Issued by {r['issuer']} for {r['subject']}.\n\n"
                    + ("SWAG renews Let's Encrypt certificates by itself: look at the SWAG container's log (Unraid › Docker › swag › "
                       "Logs) for why the renewal fails." if r["source"] == "swag" else
                       "Renew it where it is issued. The limits: Settings › Certificates."),
                    data={"target": r["target"], "not_after": r["not_after"].isoformat(), "days_left": round(days, 1)}, mode="max")
            if s.cert_alert_change and changed and prev.get("not_after"):
                left = (prev["not_after"] - now).total_seconds() / 86400
                if left > s.cert_change_renew_days:
                    await raise_alert(
                        "cert_changed", "medium", f"Certificate of {where} changed {left:.0f} days before it would expire",
                        f"{r['target']}:{r['fingerprint'][:16]}",
                        f"Now: {r['subject']} by {r['issuer']}, valid until {r['not_after']:%Y-%m-%d} (SHA-256 {r['fingerprint'][:32]}…).\n"
                        f"Before: valid until {prev['not_after']:%Y-%m-%d} (SHA-256 {prev['fingerprint'][:32]}…).\n\n"
                        "Fine when you replaced it yourself. Otherwise something else may be answering on this address.",
                        data={"target": r["target"]}, mode="max")
            if s.cert_alert_mismatch and not r["name_ok"]:
                active["cert_mismatch"].add(r["target"])
                await raise_alert("cert_mismatch", "low", f"Certificate of {where} is for another name", r["target"],
                                  f"It is for {r['subject']}" + (f" ({', '.join(r['sans'][:8])})" if r["sans"] else "") +
                                  ". Browsers and apps will warn about it.", data={"target": r["target"]}, mode="max")
        for rule in ("cert_expiry", "cert_mismatch", "cert_unreachable"):
            open_fps = [x["fingerprint"] for x in await pool.fetch(
                "SELECT fingerprint FROM alerts WHERE rule = $1 AND status <> 'closed'", rule)]
            gone = [fp for fp in open_fps if fp not in active[rule]]
            if gone:
                await close_alerts(rule, gone, "it is fine again, or no longer watched")
        seen = [r["target"] for r in results]
        await pool.execute("DELETE FROM cert_checks WHERE NOT target = ANY($1::text[])", seen)
        return {"checked": len(results), "errors": sum(1 for r in results if r.get("error")),
                "expiring": len(active["cert_expiry"])}
