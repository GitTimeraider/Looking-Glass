"""The 5-hour and weekly window of a Claude subscription (Tools › AI Analyst › Usage & cost).

With a subscription (Claude Pro / Max, the login Claude Code uses) there is no price per token: what counts is how
much of the 5-hour window and of the week is used. When no prices are set, the usage page and the pause of automatic
AI work follow those numbers instead of a cost. Nothing extra has to be filled in - the address and the key of the AI
analyst are used:

* **the gateway's own usage report** (OmniRoute): ``GET <AI address>/v1/me/status`` with the analyst's API key answers
  ``accountQuotas`` - per connection the used percentage and reset time of every limit. The key needs "Own Cost and
  Token Usage" and "Shared Account Quota" switched on in OmniRoute. A key with the "manage" scope is asked the
  dashboard API instead (``/api/providers`` + ``/api/usage/provider-limits``), which also knows the connection names;
* **the answers to Looking Glass's own AI requests**, when the endpoint passes Anthropic's
  ``anthropic-ratelimit-unified-5h-utilization`` / ``-7d-utilization`` (0-1) and ``-reset`` headers on - used while
  the gateway report is not available.

A failure only shows a message on the usage page and never stops an answer.
"""
from __future__ import annotations

import logging
import re
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from . import db
from .config import Settings
from .feature_config import as_float

log = logging.getLogger(__name__)

KEY = "ai:subscription"
WINDOWS = {"5h": "5-hour window", "five_hour": "5-hour window", "7d": "Week", "seven_day": "Week",
           "7d_opus": "Week (Opus)", "seven_day_opus": "Week (Opus)", "7d_sonnet": "Week (Sonnet)",
           "seven_day_sonnet": "Week (Sonnet)"}
ORDER = ["5-hour window", "Week", "Week (Opus)", "Week (Sonnet)"]
_HEADER = re.compile(r"anthropic-ratelimit-unified-(\w+?)-utilization", re.I)

_pending: dict[str, Any] | None = None  # from the latest answer, not yet stored
_stored_at = 0.0
_polled_at = 0.0
_poll_error = ""
_gateway = False  # the gateway's report works: the headers of the answers are not needed


def applies(s: Settings) -> bool:
    """auto = when no prices are set (a subscription has none), on, off."""
    mode = str(s.ai_sub_usage)
    if mode == "off":
        return False
    return mode == "on" or not (as_float(s.ai_price_in) > 0 or as_float(s.ai_price_out) > 0)


def _when(value: Any) -> str | None:
    """Epoch seconds or an ISO time -> ISO in UTC; None when it is neither."""
    if value in (None, ""):
        return None
    try:
        secs = float(value)
        return datetime.fromtimestamp(secs / 1000 if secs > 1e11 else secs, UTC).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


def _sorted(windows: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"name": n, **windows[n]} for n in sorted(windows, key=lambda n: ORDER.index(n) if n in ORDER else 99)]


def from_headers(headers: Any) -> list[dict[str, Any]]:
    """The windows in the response headers of an AI request ([] when there are none: an API key, or a gateway that
    does not pass headers on). Utilization there is a fraction (0.42 = 42 %)."""
    out: dict[str, dict[str, Any]] = {}
    for name in list(headers.keys()):
        m = _HEADER.fullmatch(str(name))
        if not m:
            continue
        try:
            used = float(headers[name]) * 100
        except (TypeError, ValueError):
            continue
        label = WINDOWS.get(m.group(1).lower(), m.group(1))
        out[label] = {"pct": round(max(0.0, used), 1),
                      "resets_at": _when(headers.get(f"anthropic-ratelimit-unified-{m.group(1)}-reset"))}
    return _sorted(out)


def _named(found: list[tuple[str, str, float, Any]]) -> list[dict[str, Any]]:
    """[(connection, label, percent, reset)] -> windows; the connection is named only when there are several."""
    several = len({c for c, *_ in found}) > 1
    return [{"name": f"{c}: {label}" if several else label, "pct": round(max(0.0, min(100.0, pct)), 1), "resets_at": _when(reset)}
            for c, label, pct, reset in found]


def from_self(account_quotas: Any) -> list[dict[str, Any]]:
    """``accountQuotas`` of OmniRoute's /v1/me/status: [{provider, plan, quotas: {label: {usedPercentage, resetAt}}}]."""
    found, seen = [], {}
    for acc in account_quotas if isinstance(account_quotas, list) else []:
        if not isinstance(acc, dict) or not isinstance(acc.get("quotas"), dict):
            continue
        provider = str(acc.get("provider") or "connection")
        seen[provider] = seen.get(provider, 0) + 1
        name = provider if seen[provider] == 1 else f"{provider} #{seen[provider]}"
        for label, q in acc["quotas"].items():
            try:
                found.append((name, str(label), float(q["usedPercentage"]), q.get("resetAt")))
            except (TypeError, ValueError, KeyError, AttributeError):
                continue
    return _named(found)


def from_dashboard(connections: Any, caches: Any) -> list[dict[str, Any]]:
    """OmniRoute's dashboard API: /api/providers 'connections' + /api/usage/provider-limits 'caches'
    {connection id: {quotas / modelQuotas: {label: {used, total, resetAt, unlimited}}}}."""
    found = []
    for con in connections if isinstance(connections, list) else []:
        if not isinstance(con, dict) or con.get("isActive") is False:
            continue
        entry = (caches or {}).get(str(con.get("id") or "")) if isinstance(caches, dict) else None
        if not isinstance(entry, dict):
            continue
        name = next((str(con[f]).strip() for f in ("displayName", "name", "email") if str(con.get(f) or "").strip()),
                    str(con.get("provider") or "connection"))
        for label, q in {**(entry.get("quotas") or {}), **(entry.get("modelQuotas") or {})}.items():
            try:
                if q.get("unlimited") or float(q["total"]) <= 0:
                    continue
                found.append((name, str(label), float(q["used"]) / float(q["total"]) * 100, q.get("resetAt")))
            except (TypeError, ValueError, KeyError, AttributeError):
                continue
    return _named(found)


def note(headers: Any) -> None:
    """Called with the headers of every answer of the AI endpoint. Never raises; nothing is stored here (flush)."""
    global _pending
    try:
        windows = from_headers(headers)
    except Exception:  # noqa: BLE001
        return
    if windows:
        _pending = {"windows": windows, "source": "answers", "at": datetime.now(UTC).isoformat()}


async def flush() -> None:
    """Store what the latest answer said (at most twice a minute). Never raises."""
    global _pending, _stored_at
    if _gateway:
        _pending = None
    if not _pending or time.monotonic() - _stored_at < 30:
        return
    data, _pending = _pending, None
    _stored_at = time.monotonic()
    try:
        await db.kv_set(KEY, data)
    except Exception:  # noqa: BLE001
        log.debug("subscription usage not stored", exc_info=True)


def gateway_base(s: Settings) -> str:
    """The address of the gateway: the AI address without its /v1 (OmniRoute serves its own API next to it)."""
    return re.sub(r"/v1/?$", "", str(s.ai_base_url or "").strip().rstrip("/"), flags=re.I)


async def _get(client: httpx.AsyncClient, url: str) -> tuple[int, Any]:
    r = await client.get(url)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


async def poll(s: Settings, force: bool = False) -> str:
    """Ask the gateway (the AI analyst's own address and key) for the usage of its connections, at most every
    ``ai_sub_minutes``. Returns the problem ('' = fine, or the address is no gateway that reports usage); the stored
    numbers stay as they were when it fails."""
    global _polled_at, _poll_error, _gateway
    base, key = gateway_base(s), str(s.ai_api_key or "").strip()
    if not base or not key:
        return ""
    if not force and _polled_at and time.monotonic() - _polled_at < max(1, int(s.ai_sub_minutes)) * 60:
        return _poll_error
    _polled_at = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=8, headers={"Authorization": f"Bearer {key}", "Accept": "application/json"}) as client:
            code, data = await _get(client, base + "/v1/me/status")
            windows, problem = [], ""
            if code < 400 and isinstance(data, dict) and isinstance(data.get("accountQuotas"), list):
                windows = from_self(data["accountQuotas"])
                problem = "" if windows else "the gateway knows no usage limits for the connections of this API key"
            else:
                if code in (401, 403):
                    problem = ("the gateway does not let this API key read its usage: in OmniRoute, switch on 'Own Cost and "
                               "Token Usage' and 'Shared Account Quota' for the key of the AI analyst")
                elif code < 400 and isinstance(data, dict):
                    problem = "in OmniRoute, switch on 'Shared Account Quota' for the key of the AI analyst"
                # a key with the 'manage' scope: the dashboard API
                pcode, providers = await _get(client, base + "/api/providers")
                if pcode < 400 and isinstance(providers, dict):
                    lcode, limits = await _get(client, base + "/api/usage/provider-limits")
                    if lcode < 400 and isinstance(limits, dict):
                        windows = from_dashboard(providers.get("connections"), limits.get("caches"))
                        problem = "" if windows else problem
        if windows:
            await db.kv_set(KEY, {"windows": windows, "source": "gateway", "at": datetime.now(UTC).isoformat()})
        _gateway = bool(windows)
        # an address that knows neither API (Anthropic itself, Ollama ...) is no problem: there is nothing to ask
        _poll_error = problem
    except httpx.HTTPError as exc:
        _poll_error = f"the gateway's usage report could not be read: {exc or type(exc).__name__}"
    except Exception as exc:  # noqa: BLE001
        log.debug("subscription usage poll failed", exc_info=True)
        _poll_error = f"the gateway's usage report could not be read: {type(exc).__name__}"
    return _poll_error


def current(data: Any, now: datetime | None = None) -> list[dict[str, Any]]:
    """The stored windows as they stand now: a window whose reset time has passed is empty again."""
    now = now or datetime.now(UTC)
    out = []
    for w in (data or {}).get("windows") or []:
        w = dict(w)
        if w.get("resets_at"):
            try:
                if datetime.fromisoformat(w["resets_at"]) <= now:
                    w.update(pct=0.0, resets_at=None, reset=True)
            except ValueError:
                w["resets_at"] = None
        out.append(w)
    return out


async def state(s: Settings, force: bool = False) -> dict[str, Any]:
    """For the usage page: {applies, windows: [{name, pct, resets_at}], source, at, error, pause_pct, paused}."""
    if not applies(s):
        return {"applies": False, "windows": []}
    await flush()
    error = await poll(s, force)
    data = await db.kv_get(KEY) or {}
    windows = current(data)
    limit = as_float(s.ai_sub_pause_pct)
    return {"applies": True, "windows": windows, "source": data.get("source"), "at": data.get("at"), "error": error,
            "pause_pct": limit,
            "paused": limit > 0 and any(w["pct"] >= limit for w in windows)}


async def over_limit(s: Settings) -> bool:
    """True when automatic AI work has to wait: a window is used up to the percentage of the setting."""
    if as_float(s.ai_sub_pause_pct) <= 0 or not applies(s):
        return False
    try:
        return bool((await state(s))["paused"])
    except Exception:  # noqa: BLE001
        return False
