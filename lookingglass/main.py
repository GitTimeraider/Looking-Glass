"""Entry point: starts the database, syslog receiver, OPNsense poller, detection engine and web UI."""
from __future__ import annotations

import asyncio
import logging
import secrets
import signal
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import uvicorn

from . import __version__, app_config, audit, auth, backup, blocking, crypto, db, db_config, incidents, notify, partitions, rollup, wan
from .ai import Analyst, request_log
from .backrest import BackrestPoller
from .bichon import BichonPoller
from .config import get_settings
from .detections import DetectionEngine, device_upkeep, dhcp_listener
from .enrich import Enricher
from .ingest import EventWriter, SyslogServer
from .opnsense import Poller
from .reports import build_report, parse_categories, report_due, report_mail, report_title, run_ai_summary
from .unifi import UnifiPoller
from .unraid import UnraidManager
from .web.app import create_app
from .web.wizard import Wizard

log = logging.getLogger("lookingglass")


async def housekeeping(settings) -> None:
    """Retention, once per hour: drop the event partitions past it, delete old metrics / closed alerts."""
    while True:
        try:
            pool = db.pool()
            # events claiming a time after they were received come from a wrong time zone: use the receive time
            # (once over all rows, then hourly for the newest ones)
            if not await db.kv_get("fixed_future_ts_v1"):
                fixed = await pool.execute("UPDATE events SET ts = received_at WHERE ts > received_at + interval '2 minutes'")
                await db.kv_set("fixed_future_ts_v1", True)
                log.info("time stamps after their receive time repaired: %s", fixed)
            else:
                await pool.execute("UPDATE events SET ts = received_at WHERE ts > now() + interval '2 minutes'")
            # events: the partitions of the coming days, then whole days past the retention are dropped
            await partitions.maintain(settings.retention_days)
            await rollup.prune(settings.retention_days)
            await pool.execute("DELETE FROM metrics WHERE ts < now() - make_interval(days => $1)", settings.metrics_retention_days)
            await pool.execute("DELETE FROM backup_runs WHERE started < now() - interval '400 days'")
            await pool.execute("DELETE FROM backup_runs_removed WHERE removed_at < now() - interval '400 days'")
            await pool.execute("DELETE FROM alerts WHERE status = 'closed' AND last_seen < now() - make_interval(days => $1)",
                               max(settings.retention_days, 90))
            # comments of alerts that are gone (deleted here, by hand or with an older version)
            await pool.execute("DELETE FROM alert_comments c WHERE NOT EXISTS (SELECT 1 FROM alerts a WHERE a.id = c.alert_id)")
            await incidents.cleanup(max(settings.retention_days, 90))
            # audit log a year, ended blocks and snoozes 90 days, backups nobody downloaded an hour
            await audit.cleanup(365)
            await pool.execute("DELETE FROM blocks WHERE status <> 'active' AND removed_at < now() - interval '90 days'")
            await pool.execute("DELETE FROM snoozes WHERE ends_at < now() - interval '90 days'")
            backup.cleanup()
        except Exception:  # noqa: BLE001
            log.exception("housekeeping failed")
        await asyncio.sleep(3600)


async def device_upkeep_loop(settings) -> None:
    """Every minute: the device removal of Settings › Data & detection."""
    while True:
        await asyncio.sleep(60)
        try:
            await device_upkeep(settings.device_remove_days)
        except Exception:  # noqa: BLE001
            log.exception("device upkeep failed")


async def _stop_poller(poller, task: asyncio.Task | None) -> None:
    """Stop a poller's main loop and its running jobs - also while the caller itself is being cancelled (shutdown)."""
    async def stop() -> None:
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        try:
            await poller.stop()
        except Exception:  # noqa: BLE001
            log.exception("stopping a poller failed")
    await asyncio.shield(stop())


async def keep_running(name: str, factory, once: bool = False) -> None:
    """Run a background loop for as long as Looking Glass runs. One that crashes (e.g. a database query failed while
    the database was overloaded or restarting) is restarted after a pause instead of shutting the whole app down.
    ``once``: a job that is finished when it returns (e.g. building the dashboard indexes); only a crash restarts it.
    Either way this never returns by itself: its end would stop Looking Glass (main waits for the first task to end)."""
    delay = 10
    while True:
        started = asyncio.get_running_loop().time()
        try:
            await factory()
            if once:
                log.debug("background job %s done", name)
                await asyncio.Event().wait()  # done: stays idle until shutdown
            problem, error = "stopped unexpectedly", None
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            problem, error = "crashed", exc
        if asyncio.get_running_loop().time() - started > 600:
            delay = 10  # it ran fine for a while: the next problem starts with a short pause again
        log.error("background task %s %s, restarting it in %ss", name, problem, delay, exc_info=error)
        await asyncio.sleep(delay)
        delay = min(delay * 2, 300)


async def opnsense_supervisor(settings, writer: EventWriter) -> None:
    """Run the OPNsense poller and restart it whenever its settings change in the web UI."""
    poller: Poller | None = None
    task: asyncio.Task | None = None
    sig = None
    announced = False
    try:
        while True:
            new_sig = app_config.signature(settings, "opnsense")
            if new_sig != sig or (task is not None and task.done()):
                if poller is not None:
                    await _stop_poller(poller, task)
                    poller = task = None
                sig = new_sig
                if settings.opnsense_enabled:
                    poller = Poller(settings, writer)
                    task = asyncio.create_task(poller.run(), name="poller")
                    announced = False
                elif not announced:
                    log.warning("OPNsense API not configured - set URL, API key and secret under Settings in the web UI")
                    announced = True
            await asyncio.sleep(5)
    finally:  # shutdown: its jobs must not go on writing into the closing database
        if poller is not None:
            await _stop_poller(poller, task)


async def unifi_supervisor(settings, writer: EventWriter) -> None:
    """Run the UniFi poller while it is configured; restart it whenever its settings change."""
    poller: UnifiPoller | None = None
    task: asyncio.Task | None = None
    sig = None
    try:
        while True:
            new_sig = app_config.signature(settings, "unifi")
            if new_sig != sig or (task is not None and task.done()):
                if poller is not None:
                    await _stop_poller(poller, task)
                    poller = task = None
                sig = new_sig
                if settings.unifi_enabled:
                    poller = UnifiPoller(settings, writer)
                    task = asyncio.create_task(poller.run(), name="unifi")
            await asyncio.sleep(5)
    finally:  # shutdown: its jobs must not go on writing into the closing database
        if poller is not None:
            await _stop_poller(poller, task)


async def backrest_supervisor(settings, group: str = "backrest") -> None:
    """Run the Backrest (or Bichon) poller while it is configured; restart it whenever its settings change."""
    poller: BackrestPoller | BichonPoller | None = None
    task: asyncio.Task | None = None
    sig = None
    try:
        while True:
            new_sig = app_config.signature(settings, group)
            if new_sig != sig or (task is not None and task.done()):
                if poller is not None:
                    await _stop_poller(poller, task)
                    poller = task = None
                sig = new_sig
                if getattr(settings, f"{group}_enabled"):
                    poller = (BackrestPoller if group == "backrest" else BichonPoller)(settings)
                    task = asyncio.create_task(poller.run(), name=group)
            await asyncio.sleep(5)
    finally:  # shutdown: its jobs must not go on writing into the closing database
        if poller is not None:
            await _stop_poller(poller, task)


async def swag_supervisor(settings, writer: EventWriter) -> None:
    """Follow SWAG's logs and poll the CrowdSec Local API while they are configured (Settings › SWAG & CrowdSec);
    restart each when its settings change."""
    from .crowdsec_lapi import LapiPoller
    from .swag import SwagReader

    class _Reader:  # SwagReader has nothing to close
        def __init__(self, reader: SwagReader) -> None:
            self.reader = reader

        async def run(self) -> None:
            log.info("following SWAG logs in %s", self.reader.root)
            await self.reader.run()

        async def stop(self) -> None:
            try:
                await self.reader.save()
            except Exception:  # noqa: BLE001
                pass

    parts: dict[str, list] = {"swag": [None, None, None], "crowdsec_lapi": [None, None, None]}  # sig, poller, task
    try:
        while True:
            for group, enabled, make in (
                    ("swag", lambda: settings.swag_enabled, lambda: _Reader(SwagReader(settings, writer.put))),
                    ("crowdsec_lapi", lambda: settings.crowdsec_lapi_enabled, lambda: LapiPoller(settings, writer))):
                st = parts[group]
                new_sig = app_config.signature(settings, group)
                if new_sig != st[0] or (st[2] is not None and st[2].done()):
                    if st[1] is not None:
                        await _stop_poller(st[1], st[2])
                        st[1] = st[2] = None
                    st[0] = new_sig
                    if enabled():
                        st[1] = make()
                        st[2] = asyncio.create_task(st[1].run(), name=group)
            await asyncio.sleep(5)
    finally:
        for st in parts.values():
            if st[1] is not None:
                await _stop_poller(st[1], st[2])


async def daily_ai_report(settings, analyst: Analyst) -> None:
    """The scheduled report: every ``report_every_days`` days at the set hour, covering those days; mailed when
    recipients are set."""
    while True:
        await asyncio.sleep(300)
        if not settings.ai_daily_report:
            continue
        try:
            tz = ZoneInfo(settings.timezone or "UTC")
        except Exception:  # noqa: BLE001
            tz = timezone.utc
        now = datetime.now(tz)
        if now.hour != settings.ai_daily_report_hour:
            continue
        key = now.strftime("%Y-%m-%d")
        every = max(1, settings.report_every_days)
        cats = parse_categories(settings.report_categories)  # Settings › Reports › What the report covers
        title = report_title("Daily", cats, key) if every == 1 else report_title("", cats, f"{key} ({every} days)")
        title = title[:1].upper() + title[1:]
        try:
            if not report_due(await db.kv_get("daily_report"), now.date(), every):
                continue
            await db.kv_set("daily_report", key)
            data = await build_report(24 * every, cats)
            from . import stats
            await stats.add_comparison(data, 24 * every, settings)
            rid = await db.pool().fetchval("INSERT INTO reports (period_h, title, data) VALUES ($1, $2, $3) RETURNING id",
                                           24 * every, title, data)
            from . import ai_usage
            if settings.ai_enabled and (reason := await ai_usage.wait_reason(settings)):
                # budget or subscription window used up: the report is made, its analysis waits (Retry on its page)
                await db.pool().execute(
                    "UPDATE reports SET ai_state = 'failed', ai_error = $2 WHERE id = $1", rid,
                    f"Not analysed: {reason}. Press Retry to analyse it anyway.")
            elif settings.ai_enabled:
                request_log.info("scheduled report %s: starting the AI analysis", key)
                await run_ai_summary(analyst, rid)  # a failure is stored with the report (Retry on its page)
            log.info("scheduled report %s created", key)
        except Exception:  # noqa: BLE001
            log.exception("scheduled report failed")
            continue
        if settings.report_mail_to and settings.smtp_enabled:
            try:
                subject, text, body = await report_mail(rid, settings.mail_link_url or settings.public_url)
                from . import scoped_reports
                await notify.send(settings, notify.recipients(settings.report_mail_to), subject, text, body,
                                  attachments=await scoped_reports.attachment(rid, settings))
                log.info("scheduled report %s mailed", key)
            except Exception:  # noqa: BLE001
                log.exception("mailing the scheduled report failed")


async def run_wizard(settings, need_db: bool, need_admin: bool, stop: asyncio.Event) -> bool:
    """Serve the first-start wizard until the database and the first account exist. False = shut down instead."""
    wizard = Wizard(settings, need_db, need_admin)
    server = uvicorn.Server(uvicorn.Config(wizard.app(), host=settings.web_host, port=settings.web_port,
                                           log_level="warning", proxy_headers=True,
                                           forwarded_allow_ips=settings.forwarded_allow_ips.strip() or "127.0.0.1"))
    server.install_signal_handlers = lambda: None
    web = asyncio.create_task(server.serve(), name="wizard")
    waiters = [asyncio.create_task(wizard.done.wait()), asyncio.create_task(stop.wait())]
    await asyncio.wait([web, *waiters], return_when=asyncio.FIRST_COMPLETED)
    if wizard.done.is_set():
        await asyncio.sleep(1)  # let the browser receive the last answer
        log.info("setup complete")
    server.should_exit = True
    await asyncio.gather(web, return_exceptions=True)
    for w in waiters:
        w.cancel()
    return wizard.done.is_set()


async def amain() -> None:
    settings = get_settings()
    logging.basicConfig(level=settings.log_level.upper(), format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    request_log.setLevel(logging.INFO if settings.log_ai_requests else logging.WARNING)
    log.info("Looking Glass %s starting", __version__)
    try:
        crypto.init(settings.data_dir)
    except crypto.KeyFileError as exc:
        log.critical("%s", exc)
        raise SystemExit(2) from exc
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    def on_signal(sig: signal.Signals) -> None:
        log.warning("%s received (container stopped or restarted from outside): shutting down", sig.name)
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, on_signal, sig)

    # database: DATABASE_URL from the environment, else the connection saved by the setup wizard
    need_db = False
    if settings.database_url:
        await db.connect(settings.database_url)
    elif cfg := db_config.load(settings.data_dir):
        await db.connect(**db_config.connect_kwargs(cfg))
    else:
        need_db = True
    need_admin = not need_db and not await auth.ensure_admin(settings.admin_user, settings.admin_password)
    if (need_db or need_admin) and not await run_wizard(settings, need_db, need_admin, stop):
        await db.close()
        return
    await app_config.load(settings)
    from . import ai_models
    await ai_models.load(settings)  # the AI analyst's connections and models (puts the default model into settings)
    from .packages import PackageReader
    if not settings.secret_key:
        # persist a generated cookie key so logins survive restarts
        # (encrypted with the key file: a copy of the database alone cannot forge a login)
        stored = await db.kv_get("secret_key")
        settings.secret_key = crypto.decrypt(stored) or secrets.token_urlsafe(48)
        if not crypto.is_encrypted(stored):
            await db.kv_set("secret_key", crypto.encrypt(settings.secret_key))
    await auth.encrypt_totp_secrets()
    enricher = Enricher(settings)
    writer = EventWriter(enricher)
    writer.listeners.append(dhcp_listener)
    analyst = Analyst(settings)

    tasks: list[asyncio.Task] = []

    def background(name: str, factory, once: bool = False) -> None:
        """A loop that runs as long as Looking Glass does (restarted when it crashes, see keep_running)."""
        tasks.append(asyncio.create_task(keep_running(name, factory, once), name=name))

    detections = DetectionEngine(settings)
    background("writer", writer.run)
    background("detections", detections.run)
    background("housekeeping", lambda: housekeeping(settings))
    background("event_rollup", rollup.loop)
    background("dashboard_indexes", db.background_indexes_loop, once=True)
    background("device_upkeep", lambda: device_upkeep_loop(settings))
    if settings.syslog_enabled:
        await SyslogServer(settings, writer).start()
    background("opnsense", lambda: opnsense_supervisor(settings, writer))
    unraid = UnraidManager(settings, writer)
    background("unraid", unraid.run)
    background("unifi", lambda: unifi_supervisor(settings, writer))
    background("backrest", lambda: backrest_supervisor(settings))
    background("bichon", lambda: backrest_supervisor(settings, "bichon"))
    background("swag", lambda: swag_supervisor(settings, writer))
    background("daily_report", lambda: daily_ai_report(settings, analyst))
    from . import scoped_reports, stats
    background("scoped_reports", lambda: scoped_reports.loop(settings, analyst))  # reports per device / network / tag
    background("monthly_stats", lambda: stats.loop(settings, analyst))  # figures per month, year in review
    from . import ai_triage
    background("ai_triage", lambda: ai_triage.loop(analyst, settings))  # automatic first look at new alerts
    background("notifier", lambda: notify.notifier(settings))
    from . import autobackup
    background("own_backup", lambda: autobackup.loop(settings))  # scheduled, encrypted backups of Looking Glass
    background("incidents", lambda: incidents.loop(settings))  # related alerts -> one case (incidents.py)
    background("blocking", lambda: blocking.loop(settings))  # OPNsense block alias (blocking.py)
    background("wan_quality", lambda: wan.loop(settings))  # daily WAN quality (wan.py)
    from .intel import Intel
    intel = Intel(settings)
    background("threat_feeds", intel.updater)
    packages = PackageReader(settings)
    background("container_packages", packages.run)

    from . import checks
    from .vulns import VulnScanner
    vulns = VulnScanner(settings)
    background("container_vulnerabilities", vulns.run)  # Grype on the package lists (vulns.py)
    background("checks", lambda: checks.loop(settings))  # upload volume, container changes, custom rules

    app = create_app(settings, analyst)
    app.state.packages = packages
    app.state.vulns = vulns
    background("long_periods", app.state.periods.run)  # 7 / 30 day views, counted on a schedule (periods.py)
    server = uvicorn.Server(uvicorn.Config(app, host=settings.web_host, port=settings.web_port, log_level="warning",
                                           proxy_headers=True,
                                           forwarded_allow_ips=settings.forwarded_allow_ips.strip() or "127.0.0.1"))
    server.install_signal_handlers = lambda: None  # we handle signals ourselves

    web = asyncio.create_task(server.serve(), name="web")
    servers = [web]  # web servers are stopped with should_exit: cancelling one logs a CancelledError traceback
    log.info("web UI on http://%s:%s", settings.web_host, settings.web_port)
    done, _ = await asyncio.wait([*servers, asyncio.create_task(stop.wait()), *tasks], return_when=asyncio.FIRST_COMPLETED)
    for t in done:  # why Looking Glass stops (a signal is logged by on_signal)
        if t in servers or t in tasks:
            exc = t.exception() if not t.cancelled() else None
            log.error("%s stopped%s: shutting down", t.get_name(), f" ({exc!r})" if exc else "")
    server.should_exit = True
    for t in tasks:
        t.cancel()
    await asyncio.gather(*servers, *tasks, return_exceptions=True)
    await db.close()


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()
