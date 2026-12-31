"""The scheduler of the periodic checks that are not part of the event detections: upload volume, container
changes, custom rules, certificates, IP reputation, capacity, SMART and the security score - each with its own switch and interval
(Settings), a "Run now" button on its page and its last result (kv ``checks:status``, shown under Setup & status).
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any

from . import db
from .config import Settings

log = logging.getLogger(__name__)


def _upload(s: Settings):
    from .exfil import UploadWatch
    return UploadWatch(s).run_once()


def _drift(s: Settings):
    from .drift import DriftWatch
    return DriftWatch(s).run_once()


def _custom(s: Settings):
    from .custom_rules import run_all
    return run_all(s)


def _certs(s: Settings):
    from .certs import run_once
    return run_once(s)


def _reputation(s: Settings):
    from .reputation import run_once
    return run_once(s)


def _reputation_on(s: Settings) -> bool:
    from .reputation import providers
    return bool(providers(s))


def _capacity(s: Settings):
    from .capacity import run_once
    return run_once(s)


def _smart(s: Settings):
    from .smart import run_once
    return run_once(s)


def _score(s: Settings):
    from .score import run_once
    return run_once(s)


async def _risk_history(s: Settings) -> dict[str, Any]:
    """Today's highest risk score per device, for the chart on the device page."""
    await db.pool().execute(
        "INSERT INTO risk_history (entity, day, score) SELECT entity, current_date, score FROM risk_scores WHERE score > 0 "
        "ON CONFLICT (entity, day) DO UPDATE SET score = GREATEST(risk_history.score, EXCLUDED.score)")
    await db.pool().execute("DELETE FROM risk_history WHERE day < current_date - 400")
    return {}


# name -> (label, enabled(settings), interval seconds(settings), run(settings))
CHECKS: dict[str, tuple[str, Callable[[Settings], bool], Callable[[Settings], float], Callable[[Settings], Any]]] = {
    "upload": ("Upload volume", lambda s: s.exfil_enabled and s.unifi_enabled, lambda s: 300, _upload),
    "drift": ("Container changes", lambda s: s.drift_enabled, lambda s: s.drift_interval_min * 60, _drift),
    "custom": ("Custom rules", lambda s: s.custom_rules_enabled, lambda s: 60, _custom),
    "risk_history": ("Risk history", lambda s: True, lambda s: 600, _risk_history),
    "certs": ("Certificates", lambda s: s.cert_enabled, lambda s: s.cert_interval_hours * 3600, _certs),
    "reputation": ("IP reputation", _reputation_on, lambda s: 60, _reputation),
    "capacity": ("Capacity forecast", lambda s: s.capacity_enabled, lambda s: 3600, _capacity),
    "smart": ("SMART trends", lambda s: s.smart_enabled, lambda s: 3600, _smart),
    "score": ("Security score", lambda s: True, lambda s: 3600, _score),
}


async def request(name: str) -> None:
    """Ask for a check to run now (the loop picks it up within seconds)."""
    if name not in CHECKS:
        raise ValueError(f"unknown check {name}")
    wanted = list(await db.kv_get("checks:request", []) or [])
    if name not in wanted:
        wanted.append(name)
    await db.kv_set("checks:request", wanted)


async def run_one(name: str, s: Settings, status: dict[str, Any]) -> None:
    label, _, _, run = CHECKS[name]
    started = time.time()
    entry: dict[str, Any] = {"label": label, "at": started}
    try:
        entry["result"] = await asyncio.wait_for(run(s), 1800)
        entry["ok"] = True
    except Exception as exc:  # noqa: BLE001 - shown on the page; the next run tries again
        entry.update(ok=False, error=f"{type(exc).__name__}: {exc}"[:500])
        log.warning("check %s failed: %s", name, entry["error"])
    entry["seconds"] = round(time.time() - started, 1)
    status[name] = entry
    await db.kv_set("checks:status", db.jsonable(status))


async def loop(settings: Settings) -> None:
    status: dict[str, Any] = {k: v for k, v in dict(await db.kv_get("checks:status", {}) or {}).items() if k in CHECKS}
    await asyncio.sleep(20)  # let the pollers fill their snapshots first
    while True:
        wanted = list(await db.kv_get("checks:request", []) or [])
        if wanted:
            await db.kv_set("checks:request", [])
        for name, (_, enabled, interval, _) in CHECKS.items():
            try:
                on = bool(enabled(settings))
            except Exception:  # noqa: BLE001
                on = False
            last = float((status.get(name) or {}).get("at") or 0)
            if name in wanted or (on and time.time() - last >= max(30.0, float(interval(settings)))):
                await run_one(name, settings, status)
        await asyncio.sleep(10)
