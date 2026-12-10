"""Internet speed test on a schedule (Infrastructure › Speed test, Settings › Speed test).

Everything about the measurement is a setting, so it can follow whatever still works in a few years:

* ``http`` (built in): download from / upload to addresses you choose (default: Cloudflare's public speed test
  endpoints) with a chosen number of parallel connections, for at most a chosen time and size; latency from small
  requests to an address you choose. Several addresses are tried in order.
* ``command``: run any program that prints JSON (Ookla ``speedtest``, ``librespeed-cli``, ``iperf3`` …) and say in
  which JSON fields and units its results are.

The schedule (interval, allowed hours, random delay), a monthly data limit, the local address / proxy to use and the
alerts (slower than expected N times in a row, N failures in a row) are settings too. Results: ``speedtest_results``.

The speed is measured from the machine Looking Glass runs on: a slow disk does not matter (nothing is written), a
slow network card or a busy server does.
"""
from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import shlex
import statistics
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from . import db
from .config import Settings
from .feature_config import SPEEDTEST_UNITS, hour_allowed, lines, parse_headers, parse_hours

log = logging.getLogger(__name__)

CHUNK = 64 * 1024
MB = 1_000_000


class SpeedtestError(Exception):
    pass


# ------------------------------------------------------------------ helpers ---
def dig(obj: Any, path: str) -> Any:
    """'download.bandwidth' / 'end.streams[0].receiver.bits_per_second' -> that value in a JSON document (or None)."""
    cur = obj
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", str(path or "").strip()):
        if part.startswith("["):
            idx = int(part[1:-1])
            if not isinstance(cur, list) or idx >= len(cur):
                return None
            cur = cur[idx]
        else:
            if not isinstance(cur, dict) or part not in cur:
                return None
            cur = cur[part]
    return cur


def to_mbps(value: Any, unit: str) -> float | None:
    try:
        return round(float(value) * SPEEDTEST_UNITS.get(unit, 1.0), 3)
    except (TypeError, ValueError):
        return None


def _num(value: Any) -> float | None:
    try:
        return round(float(value), 3)
    except (TypeError, ValueError):
        return None


def parse_command_output(s: Settings, text: str) -> dict[str, Any]:
    """The result of a ``command`` test from the program's output: the last JSON object it printed."""
    doc = None
    try:
        doc = json.loads(text)
    except ValueError:
        for line in reversed(text.strip().splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    doc = json.loads(line)
                    break
                except ValueError:
                    continue
    if not isinstance(doc, dict):
        raise SpeedtestError("the command printed no JSON object: " + (text.strip()[:200] or "(nothing)"))
    down = to_mbps(dig(doc, s.speedtest_cmd_download_key), s.speedtest_cmd_download_unit)
    up = to_mbps(dig(doc, s.speedtest_cmd_upload_key), s.speedtest_cmd_upload_unit) if s.speedtest_cmd_upload_key else None
    if down is None and up is None:
        raise SpeedtestError(f"the JSON has no number at '{s.speedtest_cmd_download_key}' - check the field names under "
                             "Settings › Speed test. Top-level fields: " + ", ".join(list(doc)[:15]))
    used = 0
    for key in lines(s.speedtest_cmd_bytes_keys):
        try:
            used += int(float(dig(doc, key) or 0))
        except (TypeError, ValueError):
            pass
    server = dig(doc, s.speedtest_cmd_server_key) if s.speedtest_cmd_server_key else None
    return {"down_mbps": down, "up_mbps": up, "ping_ms": _num(dig(doc, s.speedtest_cmd_ping_key)),
            "jitter_ms": _num(dig(doc, s.speedtest_cmd_jitter_key)), "server": str(server)[:120] if server else None,
            "bytes_used": used, "detail": {"command": True}}


def jitter_of(samples: list[float]) -> float | None:
    """Mean difference between consecutive latency samples."""
    if len(samples) < 2:
        return None
    return round(statistics.fmean(abs(a - b) for a, b in zip(samples, samples[1:])), 2)


def _host(url: str) -> str:
    return httpx.URL(url).host


# --------------------------------------------------------------- http method ---
def _client(s: Settings) -> httpx.AsyncClient:
    kw: dict[str, Any] = {"verify": bool(s.speedtest_verify_tls)}
    if str(s.speedtest_bind_ip or "").strip():
        kw["local_address"] = s.speedtest_bind_ip.strip()
    transport = httpx.AsyncHTTPTransport(**kw)
    proxy = str(s.speedtest_proxy or "").strip() or None
    headers = {"User-Agent": "looking-glass-speedtest", **parse_headers(s.speedtest_headers)}
    limits = httpx.Limits(max_connections=64, max_keepalive_connections=64)
    if proxy:
        return httpx.AsyncClient(proxy=proxy, verify=bool(s.speedtest_verify_tls), headers=headers, limits=limits,
                                 timeout=httpx.Timeout(20.0, connect=10.0), follow_redirects=True)
    return httpx.AsyncClient(transport=transport, headers=headers, limits=limits,
                             timeout=httpx.Timeout(20.0, connect=10.0), follow_redirects=True)


async def measure_ping(client: httpx.AsyncClient, url: str, count: int) -> tuple[float, float | None, list[float]]:
    """Round-trip time of ``count`` small requests on one kept-open connection (the first, with the TLS handshake,
    is left out)."""
    url = url.replace("{bytes}", "0")
    r = await client.get(url)
    if r.status_code >= 400:
        raise SpeedtestError(f"HTTP {r.status_code}")
    samples = []
    for _ in range(max(1, count)):
        t = time.perf_counter()
        r = await client.get(url)
        samples.append((time.perf_counter() - t) * 1000)
        if r.status_code >= 400:
            raise SpeedtestError(f"HTTP {r.status_code}")
    return round(statistics.median(samples), 2), jitter_of(samples), [round(x, 2) for x in samples]


async def measure_download(client: httpx.AsyncClient, url: str, total_bytes: int, seconds: float, streams: int) -> tuple[float, int, float]:
    """(Mbit/s, bytes, seconds) of ``streams`` parallel downloads that stop at the time or size limit."""
    state = {"bytes": 0, "error": None}
    deadline = time.perf_counter() + seconds
    per = max(CHUNK, total_bytes // max(1, streams))

    async def one() -> None:
        got = 0
        while got < per and time.perf_counter() < deadline:
            target = url.replace("{bytes}", str(per - got))
            try:
                async with client.stream("GET", target) as r:
                    if r.status_code >= 400:
                        raise SpeedtestError(f"HTTP {r.status_code}")
                    before = got
                    async for chunk in r.aiter_raw(CHUNK):
                        got += len(chunk)
                        state["bytes"] += len(chunk)
                        if got >= per or time.perf_counter() >= deadline:
                            break
                    if got == before:
                        raise SpeedtestError("the address sent no data")
            except (httpx.HTTPError, SpeedtestError) as exc:
                state["error"] = state["error"] or f"{type(exc).__name__}: {exc}"
                return

    start = time.perf_counter()
    await asyncio.gather(*(one() for _ in range(max(1, streams))))
    took = time.perf_counter() - start
    if not state["bytes"]:
        raise SpeedtestError(state["error"] or "nothing was downloaded")
    return round(state["bytes"] * 8 / took / 1e6, 2), state["bytes"], round(took, 2)


async def measure_upload(client: httpx.AsyncClient, url: str, total_bytes: int, seconds: float, streams: int) -> tuple[float, int, float]:
    state = {"bytes": 0, "error": None}
    deadline = time.perf_counter() + seconds
    per = max(CHUNK, total_bytes // max(1, streams))
    block = bytes(CHUNK)

    async def body():
        sent = 0
        while sent < per and time.perf_counter() < deadline:
            part = block[: min(CHUNK, per - sent)]
            yield part
            sent += len(part)
            state["bytes"] += len(part)

    async def one() -> None:
        try:
            r = await client.post(url, content=body(), headers={"Content-Type": "application/octet-stream"})
            if r.status_code >= 400:
                raise SpeedtestError(f"HTTP {r.status_code}")
        except (httpx.HTTPError, SpeedtestError) as exc:
            state["error"] = state["error"] or f"{type(exc).__name__}: {exc}"

    start = time.perf_counter()
    await asyncio.gather(*(one() for _ in range(max(1, streams))))
    took = time.perf_counter() - start
    if state["error"] or not state["bytes"]:
        raise SpeedtestError(state["error"] or "nothing was uploaded")
    return round(state["bytes"] * 8 / took / 1e6, 2), state["bytes"], round(took, 2)


async def _first_working(urls: list[str], what: str, fn) -> tuple[Any, str, list[str]]:
    """Run ``fn(url)`` on each address until one works; (result, the address, the errors of the ones before)."""
    errors = []
    for url in urls:
        try:
            return await fn(url), url, errors
        except (httpx.HTTPError, SpeedtestError, OSError) as exc:
            errors.append(f"{what} {_host(url)}: {type(exc).__name__}: {exc}"[:200])
    raise SpeedtestError("; ".join(errors) or f"no {what} address is set (Settings › Speed test)")


async def http_test(s: Settings) -> dict[str, Any]:
    downs, ups = lines(s.speedtest_download_urls), lines(s.speedtest_upload_urls)
    pings = lines(s.speedtest_ping_urls) or downs
    if not downs and not ups:
        raise SpeedtestError("no download or upload address is set (Settings › Speed test)")
    out: dict[str, Any] = {"bytes_used": 0, "detail": {"streams": s.speedtest_streams, "tried": []}}
    seconds, streams = float(s.speedtest_duration_s), int(s.speedtest_streams)
    async with _client(s) as client:
        if pings:
            try:
                (ping, jit, samples), url, errs = await _first_working(
                    pings, "latency", lambda u: measure_ping(client, u, s.speedtest_ping_count))
                out.update(ping_ms=ping, jitter_ms=jit)
                out["detail"].update(ping_from=_host(url), ping_samples=samples[:100])
                out["detail"]["tried"] += errs
            except SpeedtestError as exc:
                out["detail"]["tried"].append(str(exc))
        if downs:
            (mbps, n, took), url, errs = await _first_working(
                downs, "download", lambda u: measure_download(client, u, s.speedtest_download_mb * MB, seconds, streams))
            out.update(down_mbps=mbps, server=_host(url))
            out["bytes_used"] += n
            out["detail"].update(down_bytes=n, down_seconds=took)
            out["detail"]["tried"] += errs
        if ups and s.speedtest_upload_mb > 0:
            try:
                (mbps, n, took), url, errs = await _first_working(
                    ups, "upload", lambda u: measure_upload(client, u, s.speedtest_upload_mb * MB, seconds, streams))
                out.update(up_mbps=mbps)
                out["bytes_used"] += n
                out["detail"].update(up_bytes=n, up_seconds=took, up_to=_host(url))
                out["detail"]["tried"] += errs
            except SpeedtestError as exc:
                if out.get("down_mbps") is None:
                    raise
                out["detail"]["tried"].append(str(exc))
                out["detail"]["upload_error"] = str(exc)[:300]
    return out


# ------------------------------------------------------------ command method ---
async def command_test(s: Settings) -> dict[str, Any]:
    try:
        argv = shlex.split(s.speedtest_command or "")
    except ValueError as exc:
        raise SpeedtestError(f"the command cannot be read: {exc}") from exc
    if not argv:
        raise SpeedtestError("no command is set (Settings › Speed test)")
    try:
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except FileNotFoundError as exc:
        raise SpeedtestError(f"'{argv[0]}' is not installed in the Looking Glass container - add it to the image, or "
                             "use the built-in http method") from exc
    except OSError as exc:
        raise SpeedtestError(f"'{argv[0]}' cannot be started: {exc}") from exc
    try:
        stdout, stderr = await proc.communicate()
    except asyncio.CancelledError:
        proc.kill()
        raise
    text = stdout.decode("utf-8", "replace")
    if proc.returncode != 0 and not text.strip():
        raise SpeedtestError(f"'{argv[0]}' ended with code {proc.returncode}: {stderr.decode('utf-8', 'replace').strip()[:300]}")
    return parse_command_output(s, text)


# -------------------------------------------------------------------- running ---
_lock = asyncio.Lock()


async def run(s: Settings, manual: bool = False) -> dict[str, Any]:
    """One test, stored in ``speedtest_results`` (a failure too, with its error). Never two at once."""
    if _lock.locked():
        raise SpeedtestError("a speed test is running already")
    async with _lock:
        method = "command" if s.speedtest_method == "command" else "http"
        await db.kv_set("speedtest:running", {"since": time.time(), "manual": manual})
        row: dict[str, Any] = {"method": method, "manual": manual, "bytes_used": 0}
        try:
            res = await asyncio.wait_for(command_test(s) if method == "command" else http_test(s),
                                         max(10, int(s.speedtest_timeout_s)))
            row.update(res)
        except asyncio.TimeoutError:
            row["error"] = f"gave up after {s.speedtest_timeout_s} seconds (Settings › Speed test › Give up after)"
        except SpeedtestError as exc:
            row["error"] = str(exc)[:500]
        except Exception as exc:  # noqa: BLE001 - stored and shown, the next test tries again
            log.exception("speed test")
            row["error"] = f"{type(exc).__name__}: {exc}"[:500]
        finally:
            await db.kv_set("speedtest:running", None)
        rid = await db.pool().fetchval(
            "INSERT INTO speedtest_results (method, server, down_mbps, up_mbps, ping_ms, jitter_ms, bytes_used, manual, error, detail) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
            method, row.get("server"), row.get("down_mbps"), row.get("up_mbps"), row.get("ping_ms"), row.get("jitter_ms"),
            int(row.get("bytes_used") or 0), manual, row.get("error"), row.get("detail") or {})
        row["id"] = rid
        if row.get("error"):
            log.warning("speed test failed: %s", row["error"])
        else:
            log.info("speed test: down %s, up %s Mbit/s, ping %s ms", row.get("down_mbps"), row.get("up_mbps"), row.get("ping_ms"))
    try:
        await evaluate(s)
    except Exception:  # noqa: BLE001
        log.exception("speed test alerts")
    return row


async def expected(s: Settings) -> dict[str, Any]:
    """What the line should do: the setting, or else the median of the last 30 days (at least 5 good tests)."""
    r = await db.pool().fetchrow(
        "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY down_mbps) FILTER (WHERE down_mbps IS NOT NULL) down, "
        "percentile_cont(0.5) WITHIN GROUP (ORDER BY up_mbps) FILTER (WHERE up_mbps IS NOT NULL) up, "
        "count(*) FILTER (WHERE down_mbps IS NOT NULL) n FROM speedtest_results "
        "WHERE error IS NULL AND ts > now() - interval '30 days'")
    enough = (r["n"] or 0) >= 5
    return {"down": float(s.speedtest_expected_down) or (round(r["down"], 1) if enough and r["down"] else None),
            "up": float(s.speedtest_expected_up) or (round(r["up"], 1) if enough and r["up"] else None),
            "down_from": "setting" if s.speedtest_expected_down else "median of 30 days",
            "up_from": "setting" if s.speedtest_expected_up else "median of 30 days"}


def slow_verdict(values: list[float | None], want: float | None, pct: int, after: int) -> tuple[bool, float | None]:
    """(slow, limit): the newest ``after`` measured values are all below ``pct`` % of ``want``."""
    if not want or after < 1:
        return False, None
    limit = round(want * pct / 100.0, 2)
    recent = [v for v in values if v is not None][:after]
    return len(recent) >= after and all(v < limit for v in recent), limit


async def evaluate(s: Settings) -> None:
    from .detections import close_alerts, raise_alert
    if not s.speedtest_alerts:
        await close_alerts("speedtest_slow", ["down", "up"], "speed test alerts are off")
        await close_alerts("speedtest_failed", ["failed"], "speed test alerts are off")
        return
    rows = await db.pool().fetch("SELECT ts, down_mbps, up_mbps, ping_ms, error, server FROM speedtest_results "
                                 "ORDER BY ts DESC LIMIT 60")
    if not rows:
        return
    # failures in a row
    streak = 0
    for r in rows:
        if not r["error"]:
            break
        streak += 1
    need = int(s.speedtest_failed_after)
    if need and streak >= need:
        await raise_alert("speedtest_failed", s.speedtest_severity, f"The speed test failed {streak} times in a row",
                          "failed", description=f"Last error: {rows[0]['error']}. Is the internet line down, or did the "
                          "test address change? The addresses and the command are under Settings › Speed test.",
                          data={"streak": streak, "error": rows[0]["error"]}, count=streak, mode="set")
    elif streak == 0:
        await close_alerts("speedtest_failed", ["failed"], "the speed test works again")
    good = [r for r in rows if not r["error"]]
    exp = await expected(s)
    for key, label in (("down", "Download"), ("up", "Upload")):
        slow, limit = slow_verdict([r[f"{key}_mbps"] for r in good], exp[key], int(s.speedtest_alert_pct),
                                   int(s.speedtest_alert_after))
        if slow:
            last = next(r[f"{key}_mbps"] for r in good if r[f"{key}_mbps"] is not None)
            await raise_alert(
                "speedtest_slow", s.speedtest_severity,
                f"{label} speed is {last:g} Mbit/s - expected about {exp[key]:g}", key,
                description=f"The last {s.speedtest_alert_after} speed test(s) were all below {limit:g} Mbit/s "
                            f"({s.speedtest_alert_pct}% of {exp[key]:g}, from the {exp[key + '_from']}). Measured from the "
                            "machine Looking Glass runs on. History: Infrastructure › Speed test.",
                data={"direction": key, "mbps": last, "expected": exp[key], "limit": limit, "from": exp[key + "_from"]},
                mode="set")
        elif good and good[0][f"{key}_mbps"] is not None and (limit is None or good[0][f"{key}_mbps"] >= limit):
            await close_alerts("speedtest_slow", [key], f"the {label.lower()} speed is back to normal")


async def month_bytes() -> int:
    return int(await db.pool().fetchval(
        "SELECT coalesce(sum(bytes_used), 0) FROM speedtest_results WHERE ts >= date_trunc('month', now())") or 0)


def due(s: Settings, last_ts: float | None, now: float, used: int, delay: float = 0.0, hour: int | None = None) -> tuple[bool, str]:
    """Whether a scheduled test should start now, and when not: why."""
    if not s.speedtest_enabled:
        return False, "scheduled tests are off (Settings › Speed test)"
    cap = int(s.speedtest_monthly_cap_gb) * 1_000_000_000
    if cap and used >= cap:
        return False, f"the monthly limit of {s.speedtest_monthly_cap_gb} GB is used up - scheduled tests continue next month"
    wait = (last_ts or 0) + int(s.speedtest_interval_min) * 60 + delay - now
    if wait > 0:
        return False, f"next test in about {max(1, round(wait / 60))} minute(s)"
    try:
        windows = parse_hours(s.speedtest_hours)
    except ValueError:
        windows = []
    hour = datetime.now().astimezone().hour if hour is None else hour
    if not hour_allowed(hour, windows):
        return False, f"waiting for the allowed hours ({s.speedtest_hours})"
    return True, ""


async def request() -> None:
    await db.kv_set("speedtest:request", time.time())


async def status(s: Settings) -> dict[str, Any]:
    return {"running": await db.kv_get("speedtest:running"), "state": await db.kv_get("speedtest:state", {}) or {}}


async def loop(s: Settings) -> None:
    await asyncio.sleep(40)
    await db.kv_set("speedtest:running", None)  # left over from a restart in the middle of a test
    delay = None
    while True:
        try:
            if await db.kv_get("speedtest:request"):
                await db.kv_set("speedtest:request", None)
                await run(s, manual=True)
            last = await db.pool().fetchval("SELECT extract(epoch FROM max(ts)) FROM speedtest_results WHERE NOT manual")
            if delay is None:
                delay = random.uniform(0, max(0, int(s.speedtest_jitter_min)) * 60)
            used = await month_bytes()
            ok, why = due(s, float(last) if last else None, time.time(), used, delay)
            await db.kv_set("speedtest:state", {"at": datetime.now(timezone.utc).isoformat(), "waiting": why,
                                                "month_bytes": used})
            if ok:
                delay = None
                await run(s)
                await db.pool().execute("DELETE FROM speedtest_results WHERE ts < now() - make_interval(days => $1)",
                                        max(7, int(s.speedtest_keep_days)))
        except SpeedtestError as exc:
            log.info("speed test: %s", exc)
        except Exception:  # noqa: BLE001
            log.exception("speed test loop")
        await asyncio.sleep(15)
