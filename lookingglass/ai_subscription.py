"""The 5-hour and weekly window of a Claude subscription (Tools › AI Analyst › Usage & cost, Settings › AI analyst).

With a subscription (Claude Pro / Max, the login Claude Code uses) there is no price per token: what counts is how
much of the 5-hour window and of the week is used. When no prices are set, the usage page and the pause of automatic
AI work follow those two numbers instead of a cost. They come from two places:

* **the answers to Looking Glass's own AI requests**: with a subscription Anthropic adds
  ``anthropic-ratelimit-unified-5h-utilization`` / ``-7d-utilization`` (0-1) and ``-reset`` (epoch seconds) headers
  to every answer. They cost nothing extra, but the gateway between Looking Glass and Anthropic has to pass response
  headers on;
* **the usage address** (``ai_sub_url``, default Anthropic's ``/api/oauth/usage``), asked with the subscription's
  OAuth token when one is entered: JSON with ``five_hour`` / ``seven_day`` {utilization 0-100, resets_at}.

Neither is a documented, stable API of Anthropic - that is why the address and the headers are settings, and why a
failure only shows a message on the usage page and never stops an answer.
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
from .feature_config import as_float, parse_headers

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
        return datetime.fromtimestamp(float(value), UTC).isoformat()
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


def from_json(data: Any) -> list[dict[str, Any]]:
    """The windows in the answer of the usage address: {"five_hour": {"utilization": 12.0, "resets_at": "..."}, ...}
    (also one level down, under "usage" or "data"). Utilization there is a percentage."""
    if not isinstance(data, dict):
        return []
    for inner in ("usage", "data"):
        if isinstance(data.get(inner), dict) and not any(k in data for k in ("five_hour", "seven_day")):
            data = data[inner]
    out: dict[str, dict[str, Any]] = {}
    for key, win in data.items():
        if not isinstance(win, dict) or win.get("utilization") is None:
            continue
        try:
            used = float(win["utilization"])
        except (TypeError, ValueError):
            continue
        out[WINDOWS.get(key, key.replace("_", " "))] = {"pct": round(max(0.0, used), 1), "resets_at": _when(win.get("resets_at"))}
    return _sorted(out)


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
    if not _pending or time.monotonic() - _stored_at < 30:
        return
    data, _pending = _pending, None
    _stored_at = time.monotonic()
    try:
        await db.kv_set(KEY, data)
    except Exception:  # noqa: BLE001
        log.debug("subscription usage not stored", exc_info=True)


async def poll(s: Settings, force: bool = False) -> str:
    """Ask the usage address when a token is set and the last answer is older than the interval. Returns the problem
    ('' = fine or nothing to do); the stored numbers stay as they were when it fails."""
    global _polled_at, _poll_error
    token, url = str(s.ai_sub_token or "").strip(), str(s.ai_sub_url or "").strip()
    if not token or not url:
        return ""
    if not force and _polled_at and time.monotonic() - _polled_at < max(1, int(s.ai_sub_minutes)) * 60:
        return _poll_error
    _polled_at = time.monotonic()
    try:
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json", **parse_headers(s.ai_sub_headers)}
        async with httpx.AsyncClient(timeout=20) as client:
            r = await client.get(url, headers=headers)
        if r.status_code in (401, 403):
            _poll_error = (f"the usage address refused the token (HTTP {r.status_code}): it is expired, or it may only be "
                           "used for requests (a token of 'claude setup-token' is such a one)")
        elif r.status_code >= 400:
            _poll_error = f"the usage address answered HTTP {r.status_code}: {r.text[:200]}"
        else:
            windows = from_json(r.json())
            if windows:
                await db.kv_set(KEY, {"windows": windows, "source": "usage address", "at": datetime.now(UTC).isoformat()})
                _poll_error = ""
            else:
                _poll_error = "the usage address answered, but without a 5-hour or weekly window"
    except (httpx.HTTPError, ValueError) as exc:
        _poll_error = f"the usage address could not be read: {exc or type(exc).__name__}"
    except Exception as exc:  # noqa: BLE001
        log.debug("subscription usage poll failed", exc_info=True)
        _poll_error = f"the usage address could not be read: {type(exc).__name__}"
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
            "token": bool(str(s.ai_sub_token or "").strip()), "pause_pct": limit,
            "paused": limit > 0 and any(w["pct"] >= limit for w in windows)}


async def over_limit(s: Settings) -> bool:
    """True when automatic AI work has to wait: a window is used up to the percentage of the setting."""
    if as_float(s.ai_sub_pause_pct) <= 0 or not applies(s):
        return False
    try:
        return bool((await state(s))["paused"])
    except Exception:  # noqa: BLE001
        return False
