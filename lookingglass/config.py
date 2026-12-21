"""Configuration.

Two kinds of settings live on the same object:

* **Infrastructure**: how the container runs - listen ports, reverse proxy, log level. These come from environment
  variables (or ``<NAME>_FILE`` for Docker secrets) and need a restart. The database connection and the first
  account can be given here too, but normally the first-start wizard in the web UI asks for them.
* **Application** (everything in ``app_config.FIELDS``): OPNsense / AI credentials, retention, detection
  tuning ... These are edited in the web UI (Settings), stored in the database (secrets encrypted) and applied
  live. Environment values for them are only imported once on first start, then ignored.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any
from urllib.parse import quote
from zoneinfo import ZoneInfo

from pydantic_settings import BaseSettings, SettingsConfigDict

from .feature_config import FeatureSettings

log = logging.getLogger(__name__)


# Shared hosting in the threat feeds (intel.SharedHosts). URLhaus / ThreatFox list malware URLs; a DNS lookup only shows
# the host name, so a URL on a host that many unrelated people use cannot be told apart from all the harmless visits.
# These are the defaults of two settings under Settings › Threat intel & traps (editable there).
# Sites: the domain and ALL its subdomains belong to the platform (raw.githubusercontent.com, cdn.discordapp.com ...).
SHARED_SITES = (
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "sourceforge.net", "codeberg.org", "gitee.com",
    "steamcommunity.com", "steampowered.com", "steamstatic.com",
    "discord.com", "discordapp.com", "discordapp.net", "discord.gg",
    "google.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "youtube.com", "youtu.be",
    "dropbox.com", "dropboxusercontent.com", "mediafire.com", "mega.nz", "mega.io", "box.com", "wetransfer.com", "we.tl",
    "microsoft.com", "live.com", "onedrive.com", "1drv.ms", "office.com", "windows.net",
    "apple.com", "icloud.com", "amazon.com", "cloudflare.com", "archive.org", "jsdelivr.net", "unpkg.com",
    "telegram.org", "t.me", "telegram.me", "telegra.ph", "pastebin.com",
    "twitter.com", "x.com", "facebook.com", "instagram.com", "linkedin.com", "reddit.com", "vk.com", "tiktok.com",
    "bit.ly", "tinyurl.com",
)
# Endpoints: only this exact name is shared (cloud storage reached as endpoint/<bucket>/file); a name IN FRONT of it
# is one customer's own bucket / account (polarsteps.s3-eu-west-1.amazonaws.com) and is still matched - also below a
# shared site (<account>.blob.core.windows.net, <bucket>.storage.googleapis.com). * = one label (no dots).
SHARED_ENDPOINTS = (
    "s3.amazonaws.com", "s3-*.amazonaws.com", "s3.*.amazonaws.com", "s3.dualstack.*.amazonaws.com",
    "s3-website-*.amazonaws.com", "s3-website.*.amazonaws.com",
    "storage.googleapis.com", "*.core.windows.net",
    "*.digitaloceanspaces.com", "*.linodeobjects.com", "*.your-objectstorage.com",
    "s3.wasabisys.com", "s3.*.wasabisys.com", "s3.*.backblazeb2.com", "f*.backblazeb2.com",
)


class Settings(FeatureSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", validate_assignment=False)

    # ===================== infrastructure (environment) =====================
    # optional: without DATABASE_URL the first-start wizard in the web UI asks for the connection and stores it
    # encrypted in <data_dir>/database.conf (see db_config.py)
    database_url: str = ""
    data_dir: str = "/data"  # persistent volume: encryption key file, optional GeoIP database
    web_host: str = "0.0.0.0"
    web_port: int = 8080
    # optional: creates the first account without the wizard (only used while no user exists)
    admin_user: str = "admin"
    admin_password: str = ""
    secret_key: str = ""  # session cookie signing key; generated and stored in the database if empty
    public_url: str = ""  # e.g. https://looking-glass.home.lan - used as WebAuthn origin (auto-detected if empty)
    webauthn_rp_id: str = ""  # passkey relying party id (defaults to the host name of public_url / the request)
    cookie_secure: bool = False  # set true when served over HTTPS
    # FORWARDED_ALLOW_IPS: the reverse proxy (SWAG ...) whose X-Forwarded-For / -Proto headers are believed - its
    # address(es) or network(s), comma separated ("172.18.0.5", "172.18.0.0/16"). Empty = nobody (direct access):
    # anyone else could otherwise pick the address the login limits and the audit log see. "*" = everybody (unsafe).
    forwarded_allow_ips: str = ""
    syslog_enabled: bool = True
    syslog_host: str = "0.0.0.0"
    syslog_udp_port: int = 5514
    syslog_tcp_port: int = 5514
    log_level: str = "INFO"
    log_ai_requests: bool = False  # LOG_AI_REQUESTS=true: log every AI request and what started it

    # ================ application (web UI -> Settings, database) ============
    # Defaults below; see app_config.FIELDS for labels and help texts.
    timezone: str = "UTC"
    time_format: str = "24h"
    theme: str = "dark"
    accent: str = "purple"
    nav_position: str = "top"
    corners: str = "square"
    app_name: str = ""  # empty = Looking Glass
    logo: str = ""  # data:image/...;base64 URL shown in front of the name on the menu bar, empty = none
    favicon: str = ""  # data:image/...;base64 URL, empty = the built-in magnifier icon
    dns_ignore_domains: str = ""
    # behaviour & anomaly detection (Settings › Behaviour & ML)
    behavior_enabled: bool = True
    behavior_exclude: str = ""
    behavior_learn_days: int = 14
    behavior_min_days: int = 5
    behavior_stable_max: int = 3
    behavior_new_country: bool = True
    behavior_new_port: bool = True
    behavior_new_domain: bool = True
    behavior_new_tls: bool = True
    behavior_odd_hours: bool = True
    behavior_peers: bool = True
    behavior_volume_factor: int = 10
    anomaly_ml_enabled: bool = True
    anomaly_ml_sensitivity: str = "medium"
    seasonal_enabled: bool = True
    seasonal_sensitivity: int = 6
    seasonal_ignore: str = ""
    mute_schedule: str = ""  # recurring mute windows (mute_schedule.py)
    risk_enabled: bool = True
    risk_threshold: int = 60
    risk_half_life: int = 24
    risk_exclude: str = ""
    feedback_mode: str = "suggest"
    feedback_min: int = 3
    fp_repeat: str = "close"
    fp_repeat_days: int = 30
    # threat intel & traps (Settings › Threat intel & traps)
    abusech_auth_key: str = ""
    intel_urlhaus: bool = True
    intel_threatfox: bool = True
    intel_feodo: bool = True
    intel_ja3: bool = True
    intel_tor: str = "outbound"
    intel_tor_allow: str = ""
    intel_mining: bool = True
    mining_domains: str = ""
    intel_allow: str = ""
    intel_shared_sites: str = ", ".join(SHARED_SITES)
    intel_shared_endpoints: str = ", ".join(SHARED_ENDPOINTS)
    intel_sources: str = ""
    nod_enabled: bool = True
    nod_rdap: bool = False
    nod_young_days: int = 30
    nod_lookups_per_hour: int = 60
    canary_targets: str = ""
    canary_exclude: str = ""
    canary_internal_only: bool = True
    exposure_watch: bool = True
    arp_watch: bool = True
    arp_exclude: str = ""
    arp_flips: int = 3
    canary_users: str = ""  # decoy account names: any login attempt with one from inside is an alert
    # risky services (services.py): proxyware, reverse tunnels, exploit test domains, drop sites, remote access, DoH
    svc_enabled: bool = True
    svc_kinds: str = "proxyware, tunnels, oast, exfil, remote_access, doh"
    svc_allow: str = ""
    svc_allow_domains: str = ""
    svc_extra: str = ""
    # devices acting together / attacks moving on (coordination.py; Settings › Coordinated attacks)
    coord_enabled: bool = True
    coord_rules: str = ("shared_destination, coordinated_activity, coordinated_beaconing, infection_spread, "
                        "internal_pivot, compromised_login, defense_impairment, cross_system_login")
    coord_min_devices: int = 2
    coord_window: int = 60
    coord_exclude: str = ""
    coord_beacon_max: int = 5
    slow_scan_targets: int = 40
    exposed_ports: str = ("23 telnet, 135 MS-RPC, 139 NetBIOS, 445 SMB, 1433 MS SQL, 1883 MQTT, 2049 NFS, "
                          "2375 Docker API (no login), 3306 MySQL, 3389 RDP, 5432 PostgreSQL, "
                          "5555 ADB (Android debug - no login), 5900 VNC, 5985 WinRM, 6379 Redis, 7547 TR-069, "
                          "8291 MikroTik Winbox, 9200 Elasticsearch, 11211 memcached, "
                          "11434 Ollama (AI model API - no login), 27017 MongoDB")
    exposed_ignore: str = ""
    syslog_allowed_senders: str = ""
    internal_networks: str = ""
    opnsense_url: str = ""
    opnsense_api_key: str = ""
    opnsense_api_secret: str = ""
    opnsense_verify_ssl: bool = False
    opnsense_ca_pem: str = ""
    poll_interval: int = 60
    firewall_log_pull: str = "auto"
    unbound_query_pull: bool = True
    crowdsec_pull: bool = True
    crowdsec_shared_lapi: str = "auto"  # auto / docker / opnsense / no: one CrowdSec Local API for both (crowdsec_shared.py)
    crowdsec_opnsense_alerts: str = "low"  # alert severity of a CrowdSec (OPNsense plugin) alert / ban of an internet address
    blocklist_aliases: str = "CrowdSec: crowdsec_blocklists, crowdsec6_blocklists\nQ-Feeds: __qfeeds_*"
    qfeeds_pull: bool = True
    ids_pull: bool = True
    ids_alert_priority: int = 3
    ids_ignore_sids: str = ""
    web_internet_alerts: str = "through"  # web attacks / scanners from the internet: through / attacks / all
    web_through_min: int = 1
    web_success_codes: str = "2xx"
    service_down_grace: int = 5  # minutes
    vpn_pull: bool = True
    unifi_url: str = ""
    unifi_api_key: str = ""
    unifi_username: str = ""
    unifi_password: str = ""
    unifi_site: str = "default"
    unifi_verify_ssl: bool = False
    unifi_poll_interval: int = 60
    unifi_events: bool = True
    unifi_offline_grace: int = 10  # minutes
    backrest_url: str = ""  # with the port, e.g. http://192.168.1.10:9898
    backrest_username: str = ""
    backrest_password: str = ""
    backrest_verify_ssl: bool = False
    backrest_poll_interval: int = 300
    backrest_overdue_hours: int = 0  # 0 = from each plan's schedule
    backrest_alert_warnings: bool = True
    backrest_offline_grace: int = 15  # minutes
    bichon_url: str = ""  # with the port, e.g. http://192.168.1.10:15630
    bichon_token: str = ""  # a Bichon API token ("Metrics only" is enough)
    bichon_verify_ssl: bool = False
    bichon_poll_interval: int = 120
    bichon_overdue_hours: int = 0  # 0 = from each account's sync interval
    bichon_backup_overdue_hours: int = 0  # Bichon's own backup; 0 = no overdue alert (its schedule is not readable)
    bichon_alert_warnings: bool = True
    bichon_offline_grace: int = 15  # minutes
    # SWAG (linuxserver.io reverse proxy) log folder + CrowdSec Local API in Docker (swag.py, crowdsec_lapi.py)
    swag_log_dir: str = ""  # SWAG's /config/log, mounted read-only into this container, e.g. /swag/log
    swag_name: str = "SWAG"
    swag_access_logs: str = "nginx/access.log"
    swag_error_logs: str = "nginx/error.log"
    swag_fail2ban_log: str = "fail2ban/fail2ban.log"
    swag_backfill_mb: int = 5  # first read of a log: this much of its end is read (0 = only new lines)
    swag_honeypot: str = ""  # honeypot paths (/x), host names, fail2ban jails (jail:name) and log files (file:path)
    swag_honeypot_conf: str = ""  # nginx config file(s) whose location blocks are traps, e.g. /swag/nginx/honeypot.conf
    swag_honeypot_internet: str = "low"  # alert severity of a honeypot hit from the internet ("off" = none)
    swag_proxy_ports: str = "80,443"  # ports OPNsense forwards to SWAG (ban_bypass: other ports = other services)
    swag_fail2ban_alerts: str = "low"  # alert severity of a fail2ban ban of an internet address ("off" = none)
    crowdsec_lapi_alerts: str = "low"  # alert severity of a CrowdSec (SWAG / Docker) alert / ban of an internet address
    crowdsec_lapi_url: str = ""  # e.g. http://crowdsec:8080
    crowdsec_lapi_machine: str = ""
    crowdsec_lapi_password: str = ""
    crowdsec_lapi_bouncer_key: str = ""
    crowdsec_lapi_metrics_url: str = ""  # e.g. http://crowdsec:6060/metrics
    crowdsec_lapi_verify_ssl: bool = False
    crowdsec_lapi_poll_interval: int = 60
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    mail_link_url: str = ""
    ai_base_url: str = "https://api.anthropic.com/v1/"
    ai_api_key: str = ""
    ai_model: str = "claude-opus-5-5"
    ai_name: str = ""  # the default model's name in the AI Analyst's model picker (ai_models.py)
    ai_max_tool_rounds: int = 12
    ai_timeout: int = 300
    ai_stream: bool = True
    ai_notes: str = ""  # the user's facts about their setup, sent with every question (ai.setup_summary)
    ai_privacy: bool = False
    ai_privacy_names: bool = True
    ai_privacy_terms: str = ""
    ai_privacy_keep: str = ""
    ai_privacy_avoid: str = ""
    ai_daily_report: bool = False
    ai_daily_report_hour: int = 7
    report_every_days: int = 1
    report_categories: str = "OPNsense, UniFi, Unraid, Backups"  # what the scheduled report covers (reports.CATEGORIES)
    report_mail_to: str = ""
    geoip_db: str = "/data/GeoLite2-City.mmdb"
    # container packages (Settings › Unraid servers › Container packages, packages.py)
    pkg_enabled: bool = False
    pkg_image_source: str = "auto"
    pkg_exclude: str = ""
    pkg_registry_host: str = "docker.io"
    pkg_registry_user: str = ""
    pkg_registry_password: str = ""
    pkg_syft_path: str = "syft"
    pkg_syft_args: str = ""
    pkg_tool_env: str = ""
    pkg_timeout: int = 30  # minutes per image
    retention_days: int = 30
    device_remove_days: int = 0
    login_quiet_trusted_opnsense: bool = False  # no 'Login to …' alert for OPNsense logins from a trusted device
    login_quiet_trusted_unraid: bool = False  # the same for logins to an Unraid server
    metrics_retention_days: int = 90
    detection_interval: int = 60
    source_silence_hours: int = 3  # alert when a normally continuous source sends nothing for this long (0 = off)
    long_refresh_7d: int = 60  # minutes: 7-day dashboard / Overview results are counted again this often (periods.py)
    long_refresh_30d: int = 360  # minutes: the same for periods over 7 days
    long_keep_days: int = 7  # 7 / 30 day views not opened for this many days are no longer refreshed
    unraid_container_grace: int = 10  # minutes
    unraid_offline_grace: int = 10  # minutes
    unraid_unhealthy_minutes: int = 5  # a failing Docker health check alerts after this long (0 = off)
    unraid_restart_count: int = 5  # restarts in unraid_restart_minutes = "keeps restarting" (0 = off)
    unraid_restart_minutes: int = 15
    unraid_log_error_count: int = 50  # default log rule: error lines in unraid_log_error_minutes (0 = off)
    unraid_log_error_minutes: int = 10
    unraid_log_critical_count: int = 1  # emergency / alert / critical lines ([emerg], FATAL, PANIC) in those minutes (0 = off)
    unraid_log_critical_severity: str = "high"

    # blocking (blocking.py, Settings › Blocking): the OPNsense alias Looking Glass fills; '' = off
    block_alias: str = ""
    block_hours: int = 24  # default duration offered on the Alerts page (0 = until removed)
    block_never: str = ""  # IPs / networks that are never blocked (besides the internal networks)
    block_auto: bool = False
    block_auto_severity: str = "critical"
    block_auto_hours: int = 24
    # WAN quality (wan.py): alerts when a gateway is slower / loses more packets than it normally does
    wan_alerts: bool = True
    wan_latency_factor: int = 200  # % of the 7-day median latency
    wan_latency_min_ms: int = 15  # ... and at least this many ms above it
    wan_loss_pct: int = 2  # average packet loss over 24 hours

    # legacy: only imported once into the Unraid server list (Settings -> Integrations)
    unraid_name: str = "Unraid"
    unraid_url: str = ""
    unraid_api_key: str = ""
    unraid_verify_ssl: bool = False
    unraid_docker_url: str = ""

    @property
    def opnsense_enabled(self) -> bool:
        return bool(self.opnsense_url and self.opnsense_api_key and self.opnsense_api_secret)

    @property
    def unifi_enabled(self) -> bool:
        return bool(self.unifi_url and (self.unifi_api_key or (self.unifi_username and self.unifi_password)))

    @property
    def backrest_enabled(self) -> bool:
        return bool(self.backrest_url)

    @property
    def bichon_enabled(self) -> bool:
        return bool(self.bichon_url and self.bichon_token)

    @property
    def backups_enabled(self) -> bool:
        """Any backup tool connected (Systems & devices › Backups, the reports' Backups part)."""
        return self.backrest_enabled or self.bichon_enabled

    @property
    def swag_enabled(self) -> bool:
        """SWAG's log folder is set (Settings › SWAG & CrowdSec)."""
        return bool(self.swag_log_dir.strip())

    @property
    def fail2ban_enabled(self) -> bool:
        """SWAG's log folder and its fail2ban log are set (Settings › SWAG & CrowdSec): the fail2ban tab and widgets."""
        return self.swag_enabled and bool(self.swag_fail2ban_log.strip())

    @property
    def crowdsec_lapi_enabled(self) -> bool:
        """A CrowdSec Local API with a machine login (alerts) or a bouncer key (decisions)."""
        return bool(self.crowdsec_lapi_url and ((self.crowdsec_lapi_machine and self.crowdsec_lapi_password)
                                                or self.crowdsec_lapi_bouncer_key))

    @property
    def smtp_enabled(self) -> bool:
        return bool(self.smtp_host and self.smtp_from)

    @property
    def ai_enabled(self) -> bool:
        return bool(self.ai_base_url and self.ai_model and self.ai_api_key)


# Docker secrets: DATABASE_URL_FILE=/run/secrets/db_url etc.
_FILE_VARS = ("database_url", "admin_password", "secret_key")


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    for name in _FILE_VARS:
        path = os.environ.get(f"{name.upper()}_FILE")
        if path:
            try:
                with open(path, encoding="utf-8") as fh:
                    setattr(s, name, fh.read().strip())
            except OSError as exc:
                log.error("cannot read %s_FILE (%s): %s", name.upper(), path, exc)
    # DATABASE_PASSWORD_FILE: same secret file as POSTGRES_PASSWORD_FILE, injected into DATABASE_URL
    pw_file = os.environ.get("DATABASE_PASSWORD_FILE")
    if pw_file:
        try:
            with open(pw_file, encoding="utf-8") as fh:
                password = quote(fh.read().strip(), safe="")
            scheme, rest = s.database_url.split("://", 1)
            creds, host = rest.rsplit("@", 1)
            user = creds.split(":", 1)[0]
            s.database_url = f"{scheme}://{user}:{password}@{host}"
        except (OSError, ValueError) as exc:
            log.error("cannot use DATABASE_PASSWORD_FILE (%s): %s", pw_file, exc)
    return s


def local_time(s: Settings, dt: datetime | None = None, seconds: bool = False, date: bool = False) -> str:
    """``dt`` (default: now) in the configured time zone and time format (Settings › Display), e.g. "14:05" or
    "2:05 PM"; with ``date``: "2026-10-19 14:05"."""
    try:
        tz: Any = ZoneInfo(s.timezone or "UTC")
    except Exception:  # noqa: BLE001 - unknown zone name
        tz = timezone.utc
    t = (dt or datetime.now(timezone.utc)).astimezone(tz)
    fmt = ("%I:%M:%S %p" if seconds else "%I:%M %p") if s.time_format == "12h" else ("%H:%M:%S" if seconds else "%H:%M")
    out = t.strftime(fmt)
    if s.time_format == "12h":
        out = out.lstrip("0")
    return f"{t:%Y-%m-%d} {out}" if date else out


def time_style(s: Settings) -> str:
    """How times should be written in text for the user (AI prompts)."""
    zone = s.timezone or "UTC"
    clock = "12-hour clock with AM/PM (e.g. 2:05 PM)" if s.time_format == "12h" else "24-hour clock (e.g. 14:05)"
    return f"{zone} local time, {clock}"
