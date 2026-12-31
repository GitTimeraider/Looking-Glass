"""Certificate monitor (Systems & devices › Certificates): expiry, issuer and unexpected changes of the TLS certificates
you depend on.

What is checked: the hosts of Settings › Certificates (``host[:port] [@address]``, the address when the name must be
reached another way than through DNS, e.g. a reverse proxy on the LAN) and the https addresses of the integrations
(OPNsense, UniFi, Unraid …). A check is one TLS handshake: nothing is sent, no page is requested. The certificate is
validated against the system's CAs first; when that fails it is read anyway (a self-signed one on the LAN is normal).

Alerts: ``cert_expiry`` (closes by itself after the renewal), ``cert_changed`` (another issuer, no longer trusted, or
replaced long before it had to be) and ``cert_unreachable`` (only hosts you listed; integrations have their own).
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from . import db
from .config import Settings
from .feature_config import cert_host, cert_hosts

log = logging.getLogger(__name__)

TIMEOUT = 10.0
FAILS = 3  # failed checks in a row before "unreachable"
INTEGRATIONS = (("opnsense_url", "OPNsense"), ("unifi_url", "UniFi"), ("backrest_url", "Backrest"), ("bichon_url", "Bichon"),
                ("crowdsec_lapi_url", "CrowdSec"), ("public_url", "Looking Glass"))


def _key(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


async def targets(s: Settings) -> dict[str, dict[str, Any]]:
    """'host:port' -> {host, port, address, label, origin}. A host you listed wins over the same integration."""
    out: dict[str, dict[str, Any]] = {}
    if s.cert_integrations:
        urls = [(label, str(getattr(s, key, "") or "")) for key, label in INTEGRATIONS]
        urls += [(f"Unraid {r['name']}", r["url"]) for r in await db.pool().fetch(
            "SELECT name, url FROM unraid_servers WHERE enabled ORDER BY id")]
        for label, url in urls:
            try:
                u = urlsplit(url)
                if u.scheme == "https" and u.hostname:
                    out[_key(u.hostname, u.port or 443)] = {"host": u.hostname, "port": u.port or 443, "address": None,
                                                            "label": label, "origin": "integration"}
            except ValueError:
                continue
    for h in cert_hosts(s.cert_hosts):
        out[_key(h["host"], h["port"])] = {**h, "label": out.get(_key(h["host"], h["port"]), {}).get("label"), "origin": "list"}
    return out


def _name(name: x509.Name, oid: Any) -> str | None:
    got = name.get_attributes_for_oid(oid)
    return str(got[0].value) if got else None


def describe(der: bytes) -> dict[str, Any]:
    c = x509.load_der_x509_certificate(der)
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(v) for v in san.get_values_for_type(x509.DNSName)] + [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    except (x509.ExtensionNotFound, ValueError):
        names = []
    return {"fingerprint": c.fingerprint(hashes.SHA256()).hex(), "subject": _name(c.subject, NameOID.COMMON_NAME),
            "issuer": _name(c.issuer, NameOID.COMMON_NAME) or c.issuer.rfc4514_string()[:200] or None,
            "issuer_org": _name(c.issuer, NameOID.ORGANIZATION_NAME), "sans": names[:200], "self_signed": c.issuer == c.subject,
            "not_before": c.not_valid_before_utc, "not_after": c.not_valid_after_utc}


async def _handshake(t: dict[str, Any], ctx: ssl.SSLContext) -> tuple[bytes, str | None]:
    _, writer = await asyncio.wait_for(asyncio.open_connection(
        t.get("address") or t["host"], t["port"], ssl=ctx, server_hostname=t["host"]), TIMEOUT)
    try:
        obj = writer.get_extra_info("ssl_object")
        return obj.getpeercert(binary_form=True), obj.version()
    finally:
        writer.transport.abort()


async def fetch(t: dict[str, Any]) -> dict[str, Any]:
    """The certificate a server shows now; raises OSError / ssl.SSLError / TimeoutError when there is no answer."""
    trusted, why = True, None
    try:
        der, version = await _handshake(t, ssl.create_default_context())
    except ssl.SSLCertVerificationError as exc:
        trusted, why = False, exc.verify_message or str(exc)
        # only to read it: nothing is sent over this connection
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        der, version = await _handshake(t, ctx)
    return {**describe(der), "trusted": trusted, "trust_error": why, "tls_version": version}


def limits(s: Any, cert: dict[str, Any]) -> tuple[float, float]:
    """(warn, urgent) days before expiry; less for a certificate that only lives for days or weeks."""
    life = (cert["not_after"] - cert["not_before"]).total_seconds() / 86400
    return min(s.cert_warn_days, life / 3), min(s.cert_urgent_days, life / 6)


def rate(s: Any, cert: dict[str, Any], now: datetime | None = None) -> tuple[str, float]:
    """(ok | soon | urgent | expired, days left)."""
    left = (cert["not_after"] - (now or datetime.now(timezone.utc))).total_seconds() / 86400
    warn, urgent = limits(s, cert)
    return ("expired" if left <= 0 else "urgent" if left <= urgent else "soon" if left <= warn else "ok"), left


def unchecked(cert: dict[str, Any]) -> bool:
    """Nobody validates it anyway (self-signed, a private CA, another name): its expiry breaks nothing. An expired one
    that was fine before fails with exactly that reason."""
    return bool(cert["self_signed"] or not cert["trusted"] and "expired" not in str(cert["trust_error"] or ""))


def change(old: dict[str, Any], new: dict[str, Any], now: datetime | None = None) -> tuple[str, str] | None:
    """(severity, what is odd) about a replaced certificate, None for an ordinary renewal."""
    now = now or datetime.now(timezone.utc)
    if old["fingerprint"] == new["fingerprint"]:
        return None
    if old["trusted"] and not new["trusted"]:
        return "high", f"the new certificate is not trusted ({new['trust_error']}); the one before it was"
    before, after = (c["issuer_org"] or c["issuer"] for c in (old, new))
    if before != after:
        return "medium", f"it comes from another issuer: {after}, before: {before}"
    life, left = old["not_after"] - old["not_before"], old["not_after"] - now
    if left > life / 2:
        return "low", f"the old one was replaced while it was still valid for {left.days} of its {life.days} days"
    return None


_COLS = ("fingerprint", "subject", "issuer", "issuer_org", "sans", "self_signed", "not_before", "not_after", "trusted",
         "trust_error", "tls_version")


async def run_once(s: Settings) -> dict[str, Any]:
    from .detections import close_alerts, raise_alert
    pool = db.pool()
    todo = await targets(s)
    known = {r["target"]: dict(r) for r in await pool.fetch("SELECT * FROM cert_status")}
    gate = asyncio.Semaphore(8)

    async def one(key: str) -> tuple[str, dict[str, Any] | str]:
        async with gate:
            try:
                return key, await fetch(todo[key])
            except (OSError, ssl.SSLError, asyncio.TimeoutError, ValueError) as exc:
                return key, (str(exc) or "no answer in time")[:300]

    out = {"checked": len(todo), "failed": 0, "expiring": 0, "changed": 0}
    for key, got in await asyncio.gather(*(one(k) for k in todo)):
        t, old = todo[key], known.get(key)
        name = f"{t['label']} ({key})" if t["label"] else key
        base = [key, t["label"], t["origin"]]
        if isinstance(got, str):
            out["failed"] += 1
            fails = (old["fails"] if old else 0) + 1
            await pool.execute(
                "INSERT INTO cert_status (target, label, origin, checked_at, error, fails) VALUES ($1, $2, $3, now(), $4, $5) "
                "ON CONFLICT (target) DO UPDATE SET label = $2, origin = $3, checked_at = now(), error = $4, fails = $5",
                *base, got, fails)
            if fails >= FAILS and t["origin"] == "list" and s.cert_alerts:
                await raise_alert("cert_unreachable", "low", f"Certificate of {name} cannot be checked", f"cert_unreachable:{key}",
                                  f"No TLS answer in the last {fails} checks: {got}. Until it answers, an expired "
                                  "certificate goes unnoticed here.", mode="max", data={"target": key})
            continue
        changed = bool(old and old["fingerprint"] and old["fingerprint"] != got["fingerprint"])
        prev = {k: db.jsonable(old[k]) for k in ("fingerprint", "issuer", "issuer_org", "not_before", "not_after", "trusted")} \
            if changed else None
        marks = ", ".join(f"${i}" for i in range(4, 4 + len(_COLS)))
        sets = ", ".join(f"{c} = EXCLUDED.{c}" for c in ("label", "origin", *_COLS))
        await pool.execute(
            f"INSERT INTO cert_status (target, label, origin, {', '.join(_COLS)}, checked_at, ok_at) "
            f"VALUES ($1, $2, $3, {marks}, now(), now()) ON CONFLICT (target) DO UPDATE SET {sets}, checked_at = now(), "
            "ok_at = now(), error = NULL, fails = 0", *base, *(got[c] for c in _COLS))
        if changed:
            out["changed"] += 1
            await pool.execute("UPDATE cert_status SET changed_at = now(), previous = $2 WHERE target = $1", key, prev)
        await close_alerts("cert_unreachable", [f"cert_unreachable:{key}"], "it answers again")
        state, left = rate(s, got)
        if state == "ok":
            await close_alerts("cert_expiry", [f"cert_expiry:{key}"], f"the certificate is valid for {int(left)} days")
        else:
            out["expiring"] += 1
        if not s.cert_alerts:
            continue
        if state != "ok":
            sev = "low" if unchecked(got) else "medium" if state == "soon" else "high"
            when = got["not_after"].strftime("%Y-%m-%d %H:%M UTC")
            title = f"Certificate of {name} expired" if state == "expired" else \
                f"Certificate of {name} expires in {int(left)} day{'s' if int(left) != 1 else ''}"
            await raise_alert("cert_expiry", sev, title, f"cert_expiry:{key}",
                              f"Valid until {when}, issued by {got['issuer_org'] or got['issuer']}. An automatic renewal "
                              "should have replaced it by now: check the log of whatever renews it (SWAG: the certbot "
                              "log; OPNsense: Services › ACME Client).", mode="max", data={"target": key})
        if changed and (odd := change(old, got)):
            await raise_alert("cert_changed", odd[0], f"Certificate of {name} changed unexpectedly",
                              f"cert_changed:{key}:{got['fingerprint'][:16]}",
                              f"Not an ordinary renewal: {odd[1]}. Fine when you changed it yourself. If not, find out what "
                              "answers on this address: a proxy, a wrong server, or somebody in between.",
                              mode="max", data={"target": key, "previous": prev})
    gone = [k for k in known if k not in todo]
    if gone:
        await pool.execute("DELETE FROM cert_status WHERE target = ANY($1::text[])", gone)
        for rule in ("cert_expiry", "cert_unreachable"):
            await close_alerts(rule, [f"{rule}:{k}" for k in gone], "it is no longer monitored")
    return out


async def listing(s: Settings) -> list[dict[str, Any]]:
    todo = await targets(s)
    rows = {r["target"]: dict(r) for r in await db.pool().fetch("SELECT * FROM cert_status")}
    out = []
    for key, t in todo.items():
        r = rows.get(key) or {"target": key, "checked_at": None, "not_after": None, "error": None}
        state, left = rate(s, r) if r["not_after"] else (None, None)
        out.append(db.jsonable({**r, "label": t["label"], "origin": t["origin"], "address": t["address"], "state": state,
                                "days_left": round(left, 1) if left is not None else None}))
    return sorted(out, key=lambda r: (r["days_left"] is None, r["days_left"] or 0))


async def suggestions(s: Settings) -> list[str]:
    """Sites SWAG answered in the last day that are not monitored yet. Only offered: a Host header is whatever the
    visitor sent, so nothing is ever contacted because of it alone."""
    if not s.cert_enabled:
        return []
    have = {t["host"].lower() for t in (await targets(s)).values()}
    out = []
    for r in await db.pool().fetch(
            "SELECT lower(domain) d, count(*) n FROM events WHERE source = 'nginx' AND program = 'swag' AND action LIKE 'http\\_2%' "
            "AND domain IS NOT NULL AND ts > now() - interval '24 hours' GROUP BY 1 HAVING count(*) >= 5 ORDER BY 2 DESC LIMIT 60"):
        d = r["d"].split(":")[0]
        try:
            ipaddress.ip_address(d)
            continue
        except ValueError:
            pass
        if d in have or "." not in d or not re.fullmatch(r"[a-z0-9.-]{4,253}", d):
            continue
        try:
            cert_host(d)
        except ValueError:
            continue
        have.add(d)
        out.append(d)
    return out[:20]


