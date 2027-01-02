"""Settings of the newer features: container vulnerabilities, upload volume, container drift,
custom rules, maps, export / PDF, AI triage and more.

Kept apart from config.py / app_config.py so those stay readable: ``FeatureSettings`` holds the defaults (config.Settings
inherits them), ``FIELDS`` how each is shown under Settings (app_config turns the rows into its Field objects) and
``validate`` the checks beyond type and range. This module imports nothing from the rest of Looking Glass.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from typing import Any

from pydantic_settings import BaseSettings

SEVERITIES = ("info", "low", "medium", "high", "critical")
ALERT_LEVELS = ("off", "info", "low", "medium", "high")

GROUPS = {
    "vulns": "Container vulnerabilities",
    "drift": "Container changes",
    "exfil": "Upload volume",
    "custom": "Custom rules & ATT&CK",
    "maps": "Maps & search",
    "export": "Export & PDF",
    "certs": "Certificates",
    "capacity": "Capacity & disks",
    "ownbackup": "Own backups",
}

GEO_VIEWS = ("blocked inbound", "allowed inbound", "all inbound", "outbound", "blocked outbound", "threat detections")


class FeatureSettings(BaseSettings):
    # ------------------------------------------------ blocking: more targets ---
    block_targets: str = "opnsense"  # opnsense, crowdsec, unifi (multi)
    block_crowdsec_type: str = "ban"
    quarantine_alias: str = ""  # a second OPNsense alias, for internal devices ('' = off)
    quarantine_hours: int = 0
    quarantine_auto: bool = False
    quarantine_auto_severity: str = "critical"
    quarantine_auto_rules: str = ""  # only alerts of these rules ('' = any)
    quarantine_never: str = ""

    # ------------------------------------------- Unraid container actions ---
    unraid_container_actions: bool = False
    unraid_container_never: str = ""

    # ---------------------------------------------------------- incidents ---
    incident_auto: bool = True
    incident_window_hours: int = 24
    incident_min_alerts: int = 2
    incident_min_severity: str = "medium"
    incident_auto_close: bool = True
    incident_checklists: bool = True

    # ------------------------------------------------------- certificates ---
    cert_enabled: bool = True
    cert_alerts: bool = True
    cert_hosts: str = ""
    cert_integrations: bool = True
    cert_warn_days: int = 21
    cert_urgent_days: int = 7
    cert_interval_hours: int = 6

    # ------------------------------------------------------ IP reputation ---
    abuseipdb_key: str = ""
    greynoise_enabled: bool = False
    greynoise_key: str = ""
    rep_auto_severity: str = "high"
    rep_max_day: int = 50
    rep_cache_days: int = 7

    # --------------------------------------------------- capacity & disks ---
    capacity_enabled: bool = True
    capacity_kinds: str = "opnsense, array, pools, shares, database, repositories"
    capacity_alert_kinds: str = "opnsense, pools, database, repositories"
    capacity_warn_days: int = 30
    capacity_urgent_days: int = 7
    capacity_history_days: int = 30
    capacity_min_days: int = 7
    capacity_limits: str = ""
    capacity_ignore: str = ""
    smart_enabled: bool = True
    smart_alerts: bool = True
    smart_dirs: str = ""
    smart_window_days: int = 30

    # ----------------------------------------------------- security score ---
    score_skip: str = ""

    # -------------------------------------------------------- own backups ---
    backup_auto: bool = False
    backup_auto_passphrase: str = ""
    backup_auto_kind: str = "config"
    backup_auto_days: int = 1
    backup_auto_hour: int = 4
    backup_auto_keep: int = 14
    backup_auto_dir: str = ""

    # ------------------------------------------- container vulnerabilities ---
    vuln_enabled: bool = False
    vuln_grype_path: str = "grype"
    vuln_grype_args: str = ""
    vuln_tool_env: str = ""
    vuln_timeout: int = 15  # minutes per image
    vuln_db_update_hours: int = 24  # 0 = never update the vulnerability database by itself
    vuln_scan_hours: int = 24  # every image is matched against the database again this often
    vuln_in_use: str = "running"  # running | all
    vuln_final_fs_only: bool = True
    vuln_os_match: str = "strict"
    vuln_match_types: str = "exact-direct, exact-indirect"
    vuln_min_severity: str = "high"
    vuln_hide_negligible: bool = False  # negligible ones that do not count are not shown at all
    vuln_min_cvss: str = "0"
    vuln_min_epss: str = "0"
    vuln_only_fixed: bool = True
    vuln_ignore_wontfix: bool = True
    vuln_kev_always: bool = True
    vuln_kev_only: bool = False
    vuln_skip_kernel: bool = True
    vuln_skip_other_os: bool = True  # "On Windows, ..." in a Linux container
    vuln_package_types: str = ""
    vuln_skip_package_types: str = ""
    vuln_ignore_cves: str = ""
    vuln_ignore_packages: str = ""
    vuln_ignore_images: str = ""
    vuln_ignore_paths: str = "/usr/share/doc/*, */test/*, */tests/*, */testdata/*, */examples/*"
    vuln_grace_days: int = 0
    vuln_baseline_first: bool = False
    vuln_alert_mode: str = "per image"
    vuln_alert_min_count: int = 1
    vuln_alert_critical: str = "high"
    vuln_alert_high: str = "medium"
    vuln_alert_other: str = "low"
    vuln_kev_bump: bool = True
    vuln_keep_fixed_days: int = 30

    # -------------------------------------------------- container changes ---
    drift_enabled: bool = True
    drift_alerts: bool = True
    drift_interval_min: int = 10
    drift_watch: str = "privileged, capabilities, ports, mounts, network, user, security options"
    drift_image: str = "info"
    drift_severity: str = "medium"
    drift_new_container: str = "off"
    drift_ignore: str = ""
    drift_sensitive_mounts: str = "/var/run/docker.sock, /, /etc, /boot, /root, /proc, /sys, /dev"
    drift_auto_accept_hours: int = 0  # 0 = a change stays the alert until you accept it

    # ------------------------------------------------------ upload volume ---
    exfil_enabled: bool = True
    exfil_unifi_counter: str = "rx_bytes"
    exfil_window_hours: int = 24
    exfil_factor: int = 5
    exfil_min_mb: int = 2000
    exfil_abs_mb: int = 0
    exfil_hour_mb: int = 0
    exfil_min_days: int = 7
    exfil_baseline_days: int = 28
    exfil_ignore: str = ""
    exfil_severity: str = "medium"
    exfil_keep_days: int = 90

    # ------------------------------------------- custom rules and ATT&CK ---
    custom_rules_enabled: bool = True
    custom_rules_max_alerts: int = 20  # per rule and run
    mitre_overrides: str = ""

    # ------------------------------------------------------ maps & search ---
    geo_default_view: str = "blocked inbound"
    geo_default_hours: int = 24
    geo_home_country: str = ""
    geo_ignore_countries: str = ""
    geo_top: int = 15
    palette_enabled: bool = True
    palette_max_results: int = 8

    # ------------------------------------------------------- export & PDF ---
    export_max_rows: int = 50000
    export_csv_delimiter: str = "comma"
    export_csv_bom: bool = True
    export_time: str = "local"
    export_include_data: bool = False
    pdf_page: str = "A4"
    pdf_orientation: str = "portrait"
    pdf_max_rows: int = 15
    pdf_include_ai: bool = True
    pdf_skip_empty: bool = True
    pdf_font_path: str = ""
    pdf_footer: str = ""
    pdf_attach_mail: bool = False

    # ------------------------------------------------------------------ AI ---
    ai_triage: bool = False
    ai_triage_min_severity: str = "high"
    ai_triage_rules: str = ""
    ai_triage_skip_rules: str = ""
    ai_triage_internal_only: bool = False
    ai_triage_delay_min: int = 2
    ai_triage_max_hour: int = 5
    ai_triage_max_day: int = 30
    ai_triage_tool_rounds: int = 6
    ai_triage_retriage: bool = True
    ai_triage_instructions: str = ""
    ai_triage_benign: str = "nothing"
    ai_triage_hold_mail_min: int = 0
    ai_triage_privacy: str = "follow"  # follow (the general privacy mode) / on / off
    ai_triage_mail: bool = True  # the verdict in notification mails
    ai_actions: bool = True
    ai_actions_allowed: str = "block, snooze, mute filter, close alert, change severity"
    ai_nl_search: bool = True
    ai_nl_privacy: str = "follow"
    ai_nl_devices: bool = True  # send the device names + addresses along, so "the TV" can be resolved
    ai_price_in: str = "0"
    ai_price_out: str = "0"
    ai_currency: str = "$"
    ai_budget_month: str = "0"
    ai_usage_keep_days: int = 400
    ai_sub_usage: str = "auto"
    ai_sub_pause_pct: str = "0"
    ai_sub_minutes: int = 5

    # ------------------------------------------------------------ reports ---
    report_scopes: str = ""
    report_scopes_ai: bool = False
    report_scopes_keep: int = 0
    report_compare: bool = True
    report_year_review: bool = True
    report_stats_keep_years: int = 5


def _f(key: str, group: str, label: str, kind: str, help: str = "", **extra: Any) -> dict[str, Any]:  # noqa: A002
    return {"key": key, "group": group, "label": label, "kind": kind, "help": help, **extra}


FIELDS: list[dict[str, Any]] = [
    # ----------------------------------------------------------- blocking ---
    _f("block_targets", "blocking", "Internet addresses and own devices: where a block is put", "multi",
       "opnsense = the OPNsense aliases of this page (internet addresses in the block alias, your own devices in the "
       "quarantine alias). crowdsec = internet addresses only: also a CrowdSec decision through the Local API of "
       "Settings › SWAG & CrowdSec (needs its machine login), so SWAG's bouncer and every other bouncer refuse the "
       "address too. unifi = your own devices only: the device is also blocked in UniFi by its MAC address (needs a "
       "UniFi local account or an API key that may change clients). Every block and unblock goes to all ticked "
       "targets that apply; Detection & response › Blocked addresses shows per target whether it worked.",
       choices=("opnsense", "crowdsec", "unifi")),
    _f("block_crowdsec_type", "blocking", "Internet addresses: CrowdSec decision type", "choice",
       "Only used when crowdsec is ticked above. ban refuses the address; captcha lets a person through after a puzzle (only bouncers that support it).",
       choices=("ban", "captcha")),
    _f("quarantine_alias", "blocking", "Own devices: OPNsense alias for quarantine", "str",
       "For cutting off a device INSIDE your network. A second alias of type 'External (advanced)'. Use it in a block rule at the "
       "top of each internal interface (Firewall › Rules › LAN / VLAN: Block, source = this alias) - a device you "
       "quarantine (Alerts › Block… › Quarantine, or the device page) then reaches nothing that passes the firewall. "
       "Empty = quarantine is off.", placeholder="LookingGlass_quarantine"),
    _f("quarantine_hours", "blocking", "Own devices: default quarantine duration (hours)", "int",
       "Offered when you quarantine a device by hand, and used for automatic quarantines. 0 = until you release it.",
       min=0, max=8760),
    _f("quarantine_auto", "blocking", "Own devices: quarantine automatically", "bool",
       "Quarantine the internal device behind every new open alert whose severity is at least the one chosen in “Own devices: quarantine automatically from severity”. Off by "
       "default: "
       "a false alarm then cuts off one of your own devices."),
    _f("quarantine_auto_severity", "blocking", "Own devices: quarantine automatically from severity", "choice",
       "Only used when “Own devices: quarantine automatically” is on.",
       choices=("critical", "high")),
    _f("quarantine_auto_rules", "blocking", "Own devices: quarantine automatically only for these alert rules", "list",
       "Rule names as shown in the Rule column of the Alerts page (attack_chain, infection_spread …). Empty = every rule.",
       placeholder="attack_chain, infection_spread"),
    _f("quarantine_never", "blocking", "Own devices: never quarantine", "list",
       "IP addresses, networks (CIDR) or MAC addresses that are never quarantined, by hand or automatically - your "
       "servers, the machine Looking Glass runs on."),
    _f("unraid_container_actions", "blocking", "Unraid: stop and pause containers", "bool",
       "Adds Stop / Pause / Start to the containers under Systems & devices › Unraid › Docker and a “Stop container…” "
       "button to alerts about a container - to cut off a container that was broken into or misbehaves. Off by "
       "default: the API key of the Unraid server must be allowed to change Docker (Unraid web UI › Settings › "
       "Management Access › API Keys: the Docker permission “Update”, or the Admin role); the Viewer key of the "
       "installation guide can only read. Looking Glass never stops the container it runs in. Every action is in "
       "the audit log."),
    _f("unraid_container_never", "blocking", "Unraid: never stop or pause these containers", "list",
       "Only used when “Unraid: stop and pause containers” is on. Container names, * as wildcard (postgres*, swag, "
       "looking-glass*): the database of Looking Glass, your reverse proxy, VPN … Starting a container is always allowed.",
       placeholder="looking-glass*, postgres*, swag"),
    # ---------------------------------------------------------- incidents ---
    _f("incident_auto", "data", "Incidents: group related alerts automatically", "bool",
       "Opens an incident (General › Incidents) as soon as several open alerts are about the same device or the same "
       "internet address, and puts later alerts about it in the same incident until you close it. Off = incidents "
       "only when you make them yourself (Alerts › select › Incident…). Alerts without an address (a disk, a backup, "
       "a WAN line) are never grouped."),
    _f("incident_min_alerts", "data", "Incidents: open one from this many alerts", "int",
       "Only used when “Incidents: group related alerts automatically” is on. Alerts below the severity of the next "
       "setting do not count, but do join an incident that exists.", min=2, max=50),
    _f("incident_min_severity", "data", "Incidents: count alerts from severity", "choice",
       "Only used when “Incidents: group related alerts automatically” is on.", choices=SEVERITIES),
    _f("incident_window_hours", "data", "Incidents: alerts belong together within (hours)", "int",
       "Only used when “Incidents: group related alerts automatically” is on. Alerts last seen longer ago are left alone.",
       min=1, max=720),
    _f("incident_auto_close", "data", "Incidents: close when all alerts are closed", "bool",
       "An incident closes by itself (within a minute) once every alert in it is closed - by you, or by a detection "
       "that resolved. New alerts about the same device or address then start a new incident. An incident without "
       "alerts stays open, and a closed one is not reopened when you re-open one of its alerts. Off = an incident "
       "only closes when you close it, e.g. to keep writing notes."),
    _f("incident_checklists", "data", "Incidents: add response checklists", "bool",
       "An incident gets the steps of every checklist that fits its alerts (General › Incidents › Checklists), to tick off "
       "while you work on it. Off = only the checklists you add yourself."),
    _f("score_skip", "data", "Security score: checks that do not apply", "list",
       "Filled by the button “Does not apply” on General › Security score; those checks count for nothing."),
    # ------------------------------------------------------- certificates ---
    _f("cert_enabled", "certs", "Check certificates", "bool",
       "Reads the TLS certificate of the hosts below: valid until when, from whom, and whether it changed. Shown under "
       "Systems & devices › Certificates. One TLS handshake per check; no page is requested."),
    _f("cert_alerts", "certs", "Make alerts", "bool", "About to expire, changed unexpectedly, or a listed host that cannot be checked. "
       "Off = only shown on the page."),
    _f("cert_hosts", "certs", "Hosts to check", "text",
       "One per line: host, or host:port when it is not 443. When Looking Glass must reach it another way than your visitors "
       "do (no hairpin NAT, split DNS), add the address behind an @: cloud.example.com @192.168.1.10 asks 192.168.1.10 for "
       "the certificate of cloud.example.com. No wildcards. The page suggests sites it saw in the logs of SWAG.",
       placeholder="cloud.example.com\nmail.example.com:993\nwiki.example.com @192.168.1.10"),
    _f("cert_integrations", "certs", "Also check the integrations", "bool",
       "The https addresses under Settings: OPNsense, UniFi, Unraid, Backrest, Bichon, CrowdSec and Looking Glass itself (PUBLIC_URL)."),
    _f("cert_warn_days", "certs", "Alert this many days before it expires", "int",
       "Let's Encrypt certificates are normally renewed 30 days ahead: below that, the renewal is not working. For a certificate "
       "that lives for days or weeks, a third of its life is used when that is less.", min=1, max=365),
    _f("cert_urgent_days", "certs", "… and raise it to high at (days)", "int", "", min=0, max=90),
    _f("cert_interval_hours", "certs", "Check every (hours)", "int", "", min=1, max=168),
    # ------------------------------------------------------ IP reputation ---
    _f("abuseipdb_key", "intel", "IP reputation: AbuseIPDB API key", "secret",
       "Shows on an alert what others reported about its internet address. Free key: abuseipdb.com › Sign up › API › Create key. "
       "The internet address of the alert is sent to AbuseIPDB, never one of yours. Empty = off."),
    _f("greynoise_enabled", "intel", "IP reputation: ask GreyNoise", "bool",
       "Tells whether an address scans the whole internet or came looking for you. Sends the internet address to GreyNoise. "
       "Works without a key, but then only for a few addresses a day."),
    _f("greynoise_key", "intel", "IP reputation: GreyNoise API key", "secret", "Optional, for more lookups: viz.greynoise.io › your account › API key."),
    _f("rep_auto_severity", "intel", "IP reputation: look up by itself from severity", "choice",
       "Open alerts of this severity and higher are looked up without asking. off = only when you press “Check reputation” on an alert.",
       choices=("off", "medium", "high", "critical")),
    _f("rep_max_day", "intel", "IP reputation: at most this many lookups a day", "int", "Per service.", min=1, max=100000),
    _f("rep_cache_days", "intel", "IP reputation: keep an answer for (days)", "int", "", min=1, max=90),
    # --------------------------------------------------- capacity & disks ---
    _f("capacity_enabled", "capacity", "Forecast when something is full", "bool",
       "OPNsense disks, Unraid array, pools, disks and shares, this database and the backup repositories. Shown under Systems & "
       "devices › Capacity & disks."),
    _f("capacity_kinds", "capacity", "Show in the forecast", "multi",
       "Only what the page lists: alerts have their own setting, and the history of what is not ticked is still kept. "
       "opnsense = the OPNsense disks; array, pools = the Unraid array and every pool as a whole; disks = every single Unraid disk (off "
       "by default: Unraid fills the disks of an array one after the other, so a full one says little); shares = Unraid shares, which "
       "use the space of the array and pools; database = the database of Looking Glass; repositories = the backup repositories.",
       choices=("opnsense", "array", "pools", "disks", "shares", "database", "repositories")),
    _f("capacity_alert_kinds", "capacity", "Make alerts about", "multi",
       "Only these alert, whether the forecast shows them or not; pools includes the Unraid array. Single "
       "Unraid disks and shares are off by default: Unraid fills one disk after the other on purpose, and shares use the space of the array and pools.",
       choices=("opnsense", "pools", "disks", "shares", "database", "repositories")),
    _f("capacity_warn_days", "capacity", "Alert when it is full within (days)", "int", "", min=1, max=365),
    _f("capacity_urgent_days", "capacity", "… and raise it to high within (days)", "int", "", min=0, max=90),
    _f("capacity_history_days", "capacity", "Trend over the last (days)", "int", "Shorter reacts faster, longer is steadier.", min=7, max=365),
    _f("capacity_min_days", "capacity", "Days of history before the first forecast", "int", "", min=3, max=60),
    _f("capacity_limits", "capacity", "Sizes", "text",
       "Looking Glass cannot see how much room the database and the backup repositories have. One per line: database = 50 GB, or "
       "the name of the repository = 2 TB. Without a size only their growth is shown.", placeholder="database = 50 GB\nb2-offsite = 2 TB"),
    _f("capacity_ignore", "capacity", "Never alert about", "list", "Names as shown on the page.", placeholder="Tower: cache\n/var/log"),
    _f("smart_enabled", "capacity", "SMART: follow the values of every disk", "bool",
       "Keeps reallocated, pending and uncorrectable sectors, CRC errors and wear per disk and day. Never wakes a disk."),
    _f("smart_dirs", "capacity", "SMART: folder with Unraid's SMART data", "text",
       "Unraid saves the SMART table of every disk that is spinning anyway. Mount that folder read only into the Looking Glass "
       "container: /var/local/emhttp/smart of the server as /unraid/smart (Unraid web UI › Docker › Looking Glass › Edit › Add another Path), "
       "and enter /unraid/smart here. With several servers one per line: Tower = /unraid/smart. Without it only the values in "
       "Unraid's own warnings are known.", placeholder="/unraid/smart"),
    _f("smart_alerts", "capacity", "SMART: alert when a disk gets worse", "bool",
       "Only growth alerts, not a value that stays the same. Needs the folder; about its own warnings Unraid alerts already."),
    _f("smart_window_days", "capacity", "SMART: look at growth over (days)", "int", "", min=2, max=365),
    # -------------------------------------------------------- own backups ---
    _f("backup_auto", "ownbackup", "Back up Looking Glass on a schedule", "bool",
       "Writes an encrypted backup (database and encryption key) to a folder, reads it back to prove that it works, and removes the "
       "oldest ones. An alert says when it fails. Needs the passphrase below."),
    _f("backup_auto_passphrase", "ownbackup", "Passphrase", "secret",
       "At least 12 characters. KEEP IT SOMEWHERE ELSE, e.g. in your password manager: without it nobody can open the backups, also not "
       "you. A backup keeps the passphrase it was made with; after a change you need the old one for the older files."),
    _f("backup_auto_kind", "ownbackup", "What to back up", "choice",
       "config = settings, accounts, devices, alerts, rules, reports and learned behaviour, without logs and graphs: small. full = everything; "
       "needs the size of the database as free space while it is made.", choices=("config", "full")),
    _f("backup_auto_days", "ownbackup", "Every (days)", "int", "", min=1, max=90),
    _f("backup_auto_hour", "ownbackup", "At hour (0-23)", "int", "In your time zone.", min=0, max=23),
    _f("backup_auto_keep", "ownbackup", "Keep the newest", "int", "Older scheduled backups are removed. Other files in the folder are never touched.",
       min=1, max=365),
    _f("backup_auto_dir", "ownbackup", "Folder", "str",
       "Inside the container. Empty = the folder backups in the data folder. That is the same disk: better mount a folder of another "
       "disk or a network share, e.g. as /backups, and enter that. The user of the container must be allowed to write there.",
       placeholder="/data/backups"),
    # ---------------------------------------------------- vulnerabilities ---
    _f("vuln_enabled", "vulns", "Check container packages for known vulnerabilities", "bool",
       "Matches the package list of every image (Settings › Unraid servers › Container packages must be on) against "
       "the Grype vulnerability database (included in the image, like Syft). Results: Systems & devices › Unraid › "
       "Vulnerabilities. Needs outbound HTTPS to grype.anchore.io for the database."),
    _f("vuln_alert_mode", "vulns", "Make alerts", "choice",
       "off = no alerts at all: vulnerabilities are only listed under Systems & devices › Unraid › Vulnerabilities and in "
       "the reports. per image = one alert per image listing what counts; per container = one per container; "
       "summary = one alert for everything.", choices=("per image", "per container", "summary", "off")),
    _f("vuln_in_use", "vulns", "Which containers count", "choice",
       "running = only images with at least one running container; all = also images whose containers are all "
       "stopped. Images no container uses are never checked.", choices=("running", "all")),
    _f("vuln_final_fs_only", "vulns", "Only what is in the final file system", "bool",
       "Count only packages that exist in the image as it runs (Syft scope 'squashed'): files of build stages and "
       "files a later layer removed are left out. When Extra Syft arguments ask for --scope all-layers, the "
       "vulnerability check reads the image once more with the squashed scope."),
    _f("vuln_os_match", "vulns", "Operating system match", "choice",
       "strict = a vulnerability in an operating system package (deb, apk, rpm …) only counts when the advisory is "
       "of the image's own distribution and release (Debian 12, Alpine 3.20 …); advisories of other distributions "
       "and guesses by product name are dropped. loose = everything Grype reports.", choices=("strict", "loose")),
    _f("vuln_match_types", "vulns", "How sure the match must be", "multi",
       "exact-direct = this exact package and version is listed. exact-indirect = its source package is listed "
       "(normal for Debian / Alpine). cpe = matched by product name only: many false positives, off by default.",
       choices=("exact-direct", "exact-indirect", "cpe")),
    _f("vuln_min_severity", "vulns", "Lowest severity that counts", "choice", "",
       choices=("negligible", "low", "medium", "high", "critical")),
    _f("vuln_hide_negligible", "vulns", "Hide negligible vulnerabilities", "bool",
       "Vulnerabilities of severity 'negligible' are not shown at all on Unraid › Vulnerabilities: not under Left out, "
       "All or Solved, not in Found in total, not in the reasons at the bottom and not in the CSV. They are still "
       "kept, so switching this off shows them again. They also never count or alert - not even a known exploited "
       "one, and whatever “Lowest severity that counts” says."),
    _f("vuln_min_cvss", "vulns", "Lowest CVSS score that counts", "str", "0 - 10, e.g. 7.5. 0 = any.", placeholder="0"),
    _f("vuln_min_epss", "vulns", "Lowest EPSS chance of exploitation (%)", "str",
       "EPSS estimates how likely a vulnerability is exploited within 30 days. 1 leaves out most of the long tail. "
       "0 = any.", placeholder="0"),
    _f("vuln_only_fixed", "vulns", "Only vulnerabilities that have a fix", "bool",
       "Leave out what no update can solve yet."),
    _f("vuln_ignore_wontfix", "vulns", "Leave out 'will not be fixed'", "bool",
       "Vulnerabilities the distribution decided not to fix (usually because they do not apply or are minor). Also "
       "leaves out known exploited ones."),
    _f("vuln_kev_always", "vulns", "Always count known exploited vulnerabilities", "bool",
       "A vulnerability on CISA's Known Exploited Vulnerabilities list counts whatever “Lowest severity that "
       "counts”, the CVSS and EPSS limits and “Only vulnerabilities that have a fix” say. It does NOT override “Leave "
       "out 'will not be fixed'”, “Hide negligible vulnerabilities” and the ignore lists: what those leave out stays out."),
    _f("vuln_kev_only", "vulns", "Count ONLY known exploited vulnerabilities", "bool",
       "The quietest setting: everything that is not on the Known Exploited list is left out."),
    _f("vuln_skip_kernel", "vulns", "Leave out Linux kernel packages", "bool",
       "A container uses the kernel of its host, not the kernel headers / libc-dev files that happen to be in its "
       "image."),
    _f("vuln_skip_other_os", "vulns", "Leave out vulnerabilities of another operating system", "bool",
       "A vulnerability whose description says it only applies on Windows, macOS, Android, iOS or a BSD (“On Windows, "
       "when …”) is left out: a container runs Linux. Common for Go and other language packages, whose code for every "
       "system is in one module. Decided from the text of the description - the databases have no field for it - so "
       "one that also names Linux or says “all platforms” is kept. Also applies to known exploited ones."),
    _f("vuln_package_types", "vulns", "Only these package types", "list",
       "Empty = all. Types as shown in the Type column under Unraid › Packages: deb, apk, rpm, python, npm, "
       "go-module, java-archive, gem, binary …", placeholder="deb, apk, rpm"),
    _f("vuln_skip_package_types", "vulns", "Never these package types", "list", "", placeholder="binary"),
    _f("vuln_ignore_cves", "vulns", "Vulnerabilities to ignore", "list",
       "One per line: an id (CVE-2024-1234, GHSA-…), optionally followed by an image or container name pattern it "
       "is ignored for (CVE-2024-1234 nextcloud*). * matches any characters.", placeholder="CVE-2024-1234 nextcloud*"),
    _f("vuln_ignore_packages", "vulns", "Packages to ignore", "list",
       "Package name patterns, optionally followed by an image or container pattern (busybox*  alpine*).",
       placeholder="linux-libc-dev"),
    _f("vuln_ignore_images", "vulns", "Images / containers to ignore", "list",
       "Image or container name patterns that are never checked.", placeholder="*/my-test-image*"),
    _f("vuln_ignore_paths", "vulns", "File locations to ignore", "list",
       "A package found only in these places is left out (documentation, tests and examples bundled with a program "
       "but never run)."),
    _f("vuln_grace_days", "vulns", "Days before a new vulnerability alerts", "int",
       "Gives the image's maintainers (and your update routine) time: a vulnerability only raises an alert once it "
       "was first seen in the image this many days ago. It is listed on the page right away. 0 = at once.", min=0, max=365),
    _f("vuln_baseline_first", "vulns", "No alert for what is found the first time", "bool",
       "What the first check of an image finds is only listed; alerts are for vulnerabilities that turn up later."),
    _f("vuln_alert_min_count", "vulns", "Alert from this many vulnerabilities", "int", "Per alert.", min=1, max=1000),
    _f("vuln_alert_critical", "vulns", "Alert severity for Critical vulnerabilities", "choice", "", choices=SEVERITIES[:4]),
    _f("vuln_alert_high", "vulns", "Alert severity for High vulnerabilities", "choice", "", choices=SEVERITIES[:4]),
    _f("vuln_alert_other", "vulns", "Alert severity for the rest", "choice", "", choices=SEVERITIES[:4]),
    _f("vuln_kev_bump", "vulns", "One step higher when known exploited", "bool", ""),
    _f("vuln_scan_hours", "vulns", "Check every image again every (hours)", "int",
       "New vulnerabilities are published for packages you already run.", min=1, max=720),
    _f("vuln_db_update_hours", "vulns", "Update the vulnerability database every (hours)", "int",
       "0 = never by itself (use 'Update database' on the page).", min=0, max=720),
    _f("vuln_keep_fixed_days", "vulns", "Keep solved vulnerabilities listed (days)", "int", "", min=0, max=365),
    _f("vuln_grype_path", "vulns", "Grype program", "str", "Included in the image; change only to use another one.",
       placeholder="grype"),
    _f("vuln_grype_args", "vulns", "Extra Grype arguments", "str", "Added to every check.", placeholder="--by-cve"),
    _f("vuln_tool_env", "vulns", "Extra environment for Grype", "text",
       "NAME=value per line - any Grype setting, e.g. a mirror of the database (GRYPE_DB_UPDATE_URL=…) or a proxy.",
       placeholder="HTTPS_PROXY=http://proxy:3128"),
    _f("vuln_timeout", "vulns", "Time limit per image (minutes)", "int", "", min=1, max=240),
    # -------------------------------------------------- container changes ---
    _f("drift_enabled", "drift", "Watch containers for risky changes", "bool",
       "Remembers how every container is set up and alerts when that changes. Needs the Docker API of the Unraid "
       "server (Settings › Unraid servers; the docker-socket-proxy with CONTAINERS=1). Shown under Systems & devices › "
       "Unraid › Container changes."),
    _f("drift_alerts", "drift", "Make alerts", "bool",
       "Off = no alerts at all: changes are only listed under Systems & devices › Unraid › Container changes, where they "
       "stay until you press Accept (or until 'Accept a change by itself after' has passed, when that is above 0)."),
    _f("drift_watch", "drift", "What to watch", "multi",
       "privileged = the container got full access to the host. capabilities = added Linux capabilities. ports = "
       "published ports. mounts = host folders it can reach. network = network mode (host …). user = the user it "
       "runs as. security options = apparmor / seccomp switched off.",
       choices=("privileged", "capabilities", "ports", "mounts", "network", "user", "security options", "environment")),
    _f("drift_severity", "drift", "Alert severity of a change", "choice",
       "Becoming privileged, a new sensitive mount or the Docker socket is always high.", choices=SEVERITIES[:4]),
    _f("drift_image", "drift", "A container runs a new image", "choice",
       "Normal after an update - info by default. off = not reported.", choices=ALERT_LEVELS),
    _f("drift_new_container", "drift", "A new container appears", "choice", "", choices=ALERT_LEVELS),
    _f("drift_sensitive_mounts", "drift", "Sensitive host folders", "list",
       "A NEW mount of one of these (or anything below '/' itself) is rated high."),
    _f("drift_ignore", "drift", "Containers to ignore", "list", "Name patterns (* matches any characters).",
       placeholder="test-*"),
    _f("drift_auto_accept_hours", "drift", "Accept a change by itself after (hours)", "int",
       "0 = a change is accepted the moment it is reported (one alert per change). Higher: the alert keeps saying "
       "what differs from the accepted setup until you press Accept or this time has passed.", min=0, max=720),
    _f("drift_interval_min", "drift", "Check every (minutes)", "int", "", min=1, max=1440),
    # ------------------------------------------------------ upload volume ---
    _f("exfil_enabled", "exfil", "Watch how much every device uploads", "bool",
       "Learns each device's normal upload volume and alerts when it sends far more - a backup you did not start, or "
       "data leaving. Per device: Devices › a device › Upload volume (other limits, silent, off). Needs UniFi "
       "(traffic counters per client); the firewall log holds no byte counts."),
    _f("exfil_unifi_counter", "exfil", "UniFi counter that is the upload", "choice",
       "UniFi counts from the access point's / switch's side: rx_bytes = received from the client = the client's "
       "upload. Change it if the numbers on a device page are clearly the download.", choices=("rx_bytes", "tx_bytes")),
    _f("exfil_window_hours", "exfil", "Look at the last (hours)", "int", "", min=1, max=168),
    _f("exfil_factor", "exfil", "Alert at this many times the device's normal", "int",
       "Normal = the median of the same window over the baseline days. 0 = no comparison with normal.", min=0, max=1000),
    _f("exfil_min_mb", "exfil", "…and at least (MB)", "int", "Keeps small devices that double a tiny volume quiet.",
       min=0, max=10_000_000),
    _f("exfil_abs_mb", "exfil", "Always alert above (MB in the window)", "int", "Whatever is normal. 0 = off.",
       min=0, max=100_000_000),
    _f("exfil_hour_mb", "exfil", "Always alert above (MB in one hour)", "int", "A burst. 0 = off.", min=0, max=10_000_000),
    _f("exfil_min_days", "exfil", "Days of history before comparing with normal", "int", "", min=1, max=90),
    _f("exfil_baseline_days", "exfil", "Normal is learned over (days)", "int", "", min=7, max=90),
    _f("exfil_ignore", "exfil", "Devices to leave out", "list",
       "IP addresses, networks, MAC addresses or tag:name (Devices › tags) - e.g. tag:backup.", placeholder="tag:backup"),
    _f("exfil_severity", "exfil", "Alert severity", "choice", "One step higher when other alerts about the device are open.",
       choices=SEVERITIES[:4]),
    _f("exfil_keep_days", "exfil", "Keep the hourly volumes (days)", "int", "", min=30, max=730),
    # ------------------------------------------- custom rules and ATT&CK ---
    _f("custom_rules_enabled", "custom", "Run your own rules", "bool",
       "The rules you build under Detection & response › Custom rules. Off pauses all of them at once."),
    _f("custom_rules_max_alerts", "custom", "At most this many alerts per rule and run", "int",
       "A rule that matches too widely then cannot flood the alert list.", min=1, max=500),
    _f("mitre_overrides", "custom", "ATT&CK: your own mapping", "text",
       "One per line: rule = technique ids. Replaces the built-in mapping of that rule on Detection & response › ATT&CK; 'rule =' "
       "(nothing) takes a rule off the matrix. A technique Looking Glass does not know yet is placed under Command and "
       "Control unless you add the tactic: T1552@credential-access.", placeholder="beaconing = T1071.001, T1573\nnew_device ="),
    # ------------------------------------------------------ maps & search ---
    _f("geo_default_view", "maps", "World map: what to show first", "choice", "",
       choices=GEO_VIEWS),
    _f("geo_default_hours", "maps", "World map: period (hours)", "int", "", min=1, max=2160),
    _f("geo_home_country", "maps", "World map: your country", "str", "Two letters (NL, DE, US): marked on the map.",
       placeholder="NL"),
    _f("geo_ignore_countries", "maps", "World map: countries to leave out", "list", "Two-letter codes.", placeholder="NL"),
    _f("geo_top", "maps", "World map: rows in the country table", "int", "", min=5, max=250),
    _f("palette_enabled", "maps", "Search everything with Ctrl+K", "bool",
       "Ctrl+K (or ⌘K, or / outside a text field) opens a search box on every page: devices, addresses, alerts, "
       "domains, pages and settings."),
    _f("palette_max_results", "maps", "Search: results per kind", "int", "", min=3, max=50),
    # ------------------------------------------------------- export & PDF ---
    _f("export_max_rows", "export", "Export at most this many rows", "int",
       "Per download (Event search, Alerts, Devices › Export).", min=100, max=1_000_000),
    _f("export_csv_delimiter", "export", "CSV separator", "choice",
       "Excel in most European languages expects a semicolon.", choices=("comma", "semicolon", "tab")),
    _f("export_csv_bom", "export", "CSV: mark as UTF-8 for Excel", "bool", "Adds a byte order mark."),
    _f("export_time", "export", "Times in exports", "choice",
       "local = your time zone (Settings › Display), utc = ISO 8601 in UTC.", choices=("local", "utc")),
    _f("export_include_data", "export", "Events: include the raw data column", "bool", "The JSON details of each event."),
    _f("pdf_page", "export", "PDF: paper size", "choice", "", choices=("A4", "Letter")),
    _f("pdf_orientation", "export", "PDF: orientation", "choice", "", choices=("portrait", "landscape")),
    _f("pdf_max_rows", "export", "PDF: rows per table", "int", "", min=3, max=200),
    _f("pdf_include_ai", "export", "PDF: include the AI analysis", "bool", ""),
    _f("pdf_skip_empty", "export", "PDF: leave out empty tables", "bool",
       "Tables with nothing in the period are named in one line at the end instead of taking a heading each."),
    _f("pdf_footer", "export", "PDF: footer text", "str", "", placeholder="Confidential"),
    _f("pdf_font_path", "export", "PDF: font file", "str",
       "A .ttf file inside the container. Empty = DejaVu Sans (in the image); without it only Latin characters are "
       "printed.", placeholder="/data/fonts/NotoSans-Regular.ttf"),
    _f("pdf_attach_mail", "export", "Attach the PDF to mailed reports", "bool", ""),
    # ------------------------------------------------------------------ AI ---
    _f("ai_triage", "ai", "Let the AI look at new alerts by itself", "bool",
       "Switches automatic AI triage on: the analyst investigates every new alert whose severity is at least the one "
       "chosen in “Triage alerts from severity” and writes a verdict (likely benign / needs attention / likely "
       "malicious), why, and what to do. Shown on the alert and in notification mails. Costs tokens: see the settings "
       "“At most … per hour” and “… per day”. Off: only when you press AI triage on an alert."),
    _f("ai_triage_min_severity", "ai", "Triage alerts from severity", "choice",
       "Only used when “Let the AI look at new alerts by itself” is on: alerts of this severity and higher are "
       "triaged automatically, lower ones are not.", choices=("low", "medium", "high", "critical")),
    _f("ai_triage_rules", "ai", "Triage only these rules", "list", "Rule names (Rule column on the Alerts page). Empty = all.",
       placeholder="attack_chain, beaconing"),
    _f("ai_triage_skip_rules", "ai", "Never triage these rules", "list", "", placeholder="firmware, new_device"),
    _f("ai_triage_internal_only", "ai", "Triage only alerts about your own devices", "bool",
       "Leaves out alerts whose source is an internet address."),
    _f("ai_triage_delay_min", "ai", "Wait before triage (minutes)", "int",
       "Gives related events and alerts time to arrive.", min=0, max=120),
    _f("ai_triage_max_hour", "ai", "At most this many triages per hour", "int", "", min=1, max=200),
    _f("ai_triage_max_day", "ai", "At most this many triages per day", "int", "", min=1, max=2000),
    _f("ai_triage_tool_rounds", "ai", "Triage: tool rounds", "int",
       "How many times the analyst may look something up per alert. Fewer = cheaper and faster.", min=1, max=30),
    _f("ai_triage_retriage", "ai", "Triage again when the severity rises", "bool", ""),
    _f("ai_triage_instructions", "ai", "Triage: extra instructions", "text",
       "Added to every triage request, e.g. what you consider normal.", placeholder="Port scans from 192.168.1.5 are my scanner."),
    _f("ai_triage_benign", "ai", "When the verdict is 'likely benign'", "choice",
       "nothing = only show the verdict. acknowledge = also set the alert to acknowledged (it leaves the open list; "
       "never closed or muted by the AI).", choices=("nothing", "acknowledge")),
    _f("ai_triage_hold_mail_min", "ai", "Hold notification mails for the verdict (minutes)", "int",
       "A mail about an alert that will be triaged waits at most this long so it can include the verdict. 0 = "
       "mails are never held.", min=0, max=60),
    _f("ai_triage_privacy", "ai", "Triage: privacy mode", "choice",
       "follow = as the general switch 'Privacy mode' above. on / off = for automatic triage alone, whatever the "
       "general switch says - e.g. privacy mode on for triage (it runs unattended over all your alerts) while your "
       "own conversations go without. The verdict you read always shows the real names and addresses.",
       choices=("follow", "on", "off")),
    _f("ai_triage_mail", "ai", "Triage: put the verdict in notification mails", "bool", ""),
    _f("ai_actions", "ai", "Let the AI propose actions", "bool",
       "In a conversation the analyst can propose to block an address, snooze, mute, re-rate or close alerts. "
       "Nothing happens until you press Approve on the proposal."),
    _f("ai_actions_allowed", "ai", "Actions it may propose", "multi",
       "Proposals are made inside a conversation, so they follow that conversation's privacy mode: the AI only sees "
       "the pseudonyms, and the card (and Approve) use the real address.",
       choices=("block", "snooze", "mute filter", "close alert", "change severity")),
    _f("ai_nl_search", "ai", "Event search in plain language", "bool",
       "Event search › Ask: 'what did the TV do last night' is turned into the search fields by the AI."),
    _f("ai_nl_privacy", "ai", "Plain-language search: privacy mode", "choice",
       "follow = as the general switch 'Privacy mode'. on / off = for this feature alone.", choices=("follow", "on", "off")),
    _f("ai_nl_devices", "ai", "Plain-language search: send the device list", "bool",
       "The names and addresses of your devices go along with the question, so 'the TV' can be turned into its "
       "address (pseudonymized in privacy mode). Off = only the question is sent; name devices by address then."),
    _f("ai_price_in", "ai_legacy", "Price per million input tokens", "str", "For the cost counter (Tools › AI Analyst › Usage & cost). 0 = "
       "count tokens only.", placeholder="3"),
    _f("ai_price_out", "ai_legacy", "Price per million output tokens", "str", "", placeholder="15"),
    _f("ai_currency", "ai", "Currency sign", "str", "", placeholder="$"),
    _f("ai_budget_month", "ai", "Monthly budget", "str",
       "When this month's cost passes it, automatic AI work (triage, the analysis of scheduled reports) stops until "
       "next month; your own questions still work. 0 = no limit.", placeholder="0"),
    _f("ai_usage_keep_days", "ai", "Keep the usage log (days)", "int", "", min=30, max=3650),
    _f("ai_sub_usage", "ai", "Subscription: show the 5-hour and weekly window", "choice",
       "For a subscription (Claude Pro / Max, ChatGPT Plus / Pro) instead of an API key with a price per token. "
       "auto = for a model without prices (Models list). Tools › AI Analyst › Usage & cost then shows how much of "
       "the 5-hour window and of the week is used, per connection. Nothing else to fill in: the connection's address "
       "and API key are used to ask the gateway (OmniRoute: switch on 'Own Cost and Token Usage' and 'Shared Account "
       "Quota' for that key). An API key's rate limits are shown whenever the provider reports them.",
       choices=("auto", "on", "off")),
    _f("ai_sub_pause_pct", "ai", "Subscription: pause automatic AI work at this percentage", "str",
       "When the 5-hour window or the week of the default model's connection is used up to this percentage, automatic work (triage, the analysis of "
       "scheduled reports) waits until the window starts again, so something is left for you. Your own questions "
       "still work. 0 = never pause.", placeholder="80"),
    _f("ai_sub_minutes", "ai", "Subscription: ask the gateway at most every (minutes)", "int", "", min=1, max=1440),
    # ------------------------------------------------------------ reports ---
    _f("report_scopes", "reports", "Extra scheduled reports for a device, network or tag", "text",
       "One per line: name | every N days | what | mail addresses (optional). What is device:<MAC or IP>, "
       "net:<CIDR or interface name> or tag:<tag>. Written at the hour of the scheduled report.",
       placeholder="IoT weekly | 7 | tag:iot\nKids VLAN | 7 | net:192.168.30.0/24 | me@example.org"),
    _f("report_scopes_ai", "reports", "AI analysis for these extra reports", "bool",
       "Off: the figures only (no AI cost). Reports you make by hand have their own tick box."),
    _f("report_scopes_keep", "reports", "Keep extra reports (days)", "int",
       "Scheduled reports for a device, network or tag older than this are removed. 0 = keep them.", min=0, max=3650),
    _f("report_compare", "reports", "Compare with the period before", "bool",
       "Reports of 7 days and longer show the change against the same number of days before."),
    _f("report_year_review", "reports", "Write a year in review in January", "bool",
       "From the monthly figures Looking Glass keeps (they outlive the event retention)."),
    _f("report_stats_keep_years", "reports", "Keep monthly figures (years)", "int", "", min=1, max=20),
]


# ---------------------------------------------------------------- checks ---
def lines(value: Any) -> list[str]:
    """A list setting (stored ', ' separated) or a text setting (one per line) as entries."""
    return [p.strip() for p in re.split(r"[,\n;]+", str(value or "")) if p.strip()]


def text_lines(value: Any) -> list[str]:
    return [ln.strip() for ln in str(value or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]


def as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(str(value).strip().replace(",", "."))
    except (TypeError, ValueError):
        return default


def device_matcher(value: Any):
    """Entries of a 'devices to leave out' list -> match(ips, mac, tags). Entries: IP, CIDR, MAC or tag:name."""
    nets, macs, tags = [], set(), set()
    for e in lines(value):
        low = e.lower()
        if low.startswith("tag:"):
            tags.add(low[4:].strip())
        elif re.fullmatch(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", low):
            macs.add(low.replace("-", ":"))
        else:
            try:
                nets.append(ipaddress.ip_network(e, strict=False))
            except ValueError:
                continue

    def match(ips: Any = (), mac: str | None = None, dev_tags: Any = ()) -> bool:
        if mac and mac.lower() in macs:
            return True
        if tags & {str(t).lower() for t in dev_tags or ()}:
            return True
        for ip in ips or ():
            try:
                addr = ipaddress.ip_address(str(ip))
            except ValueError:
                continue
            if any(addr.version == n.version and addr in n for n in nets):
                return True
        return False
    return match


def check_device_list(value: Any) -> None:
    for e in lines(value):
        low = e.lower()
        if low.startswith("tag:") and low[4:].strip():
            continue
        if re.fullmatch(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", low):
            continue
        try:
            ipaddress.ip_network(e, strict=False)
        except ValueError as exc:
            raise ValueError(f"'{e}' is not an IP address, network, MAC address or tag:name") from exc


def cert_host(text: str) -> dict[str, Any]:
    """'host[:port] [@address]' -> {host, port, address}; raises ValueError."""
    name, _, address = (p.strip() for p in text.partition("@"))
    m = re.fullmatch(r"(?:\[([0-9A-Fa-f:.]+)\]|([^\s:/\[\]]+))(?::(\d{1,5}))?", name)
    port = int(m[3] or 443) if m else 0
    host = (m[1] or m[2]).lower() if m else ""
    if not m or not 0 < port < 65536 or not re.fullmatch(r"[a-z0-9:._-]{1,253}", host.encode("idna").decode() if not host.isascii() else host):
        raise ValueError(f"'{text}': use host, host:port or host @address (no https://, no wildcards)")
    if address and not re.fullmatch(r"[A-Za-z0-9:._-]{1,253}", address):
        raise ValueError(f"'{address}' is not an address or host name")
    return {"host": host if host.isascii() else host.encode("idna").decode(), "port": port, "address": address or None}


def cert_hosts(value: Any) -> list[dict[str, Any]]:
    return [cert_host(line) for line in text_lines(value)]


# GB = GiB here: backup sizes are shown in units of 1024, so a limit of 12 TB has to count the same way
_SIZES = {"mb": 2 ** 20, "gb": 2 ** 30, "tb": 2 ** 40, "mib": 2 ** 20, "gib": 2 ** 30, "tib": 2 ** 40}


def capacity_limits(value: Any) -> dict[str, float]:
    """'database = 50 GB' lines -> {name in lower case: bytes}; raises ValueError."""
    out = {}
    for n, line in enumerate(text_lines(value), 1):
        name, sep, size = line.rpartition("=")
        m = re.fullmatch(r"(\d+(?:[.,]\d+)?)\s*([a-z]+)", size.strip().lower())
        if not sep or not name.strip() or not m or m[2] not in _SIZES or not as_float(m[1]):
            raise ValueError(f"line {n}: use name = size, e.g. database = 50 GB (MB, GB, TB, MiB, GiB, TiB)")
        out[name.strip().lower()] = as_float(m[1]) * _SIZES[m[2]]
    return out


def smart_dirs(value: Any) -> dict[str, str]:
    """'Tower = /unraid/smart' or only a folder ('' = the one server there is) -> {server in lower case: folder}."""
    out = {}
    for n, line in enumerate(text_lines(value), 1):
        name, _, path = line.rpartition("=")
        if not path.strip().startswith("/"):
            raise ValueError(f"line {n}: use a folder inside the container (/unraid/smart), or server = folder")
        out[name.strip().lower()] = path.strip()
    return out


def parse_mitre_overrides(value: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for n, line in enumerate(text_lines(value), 1):
        rule, sep, ids = line.partition("=")
        if not sep or not rule.strip():
            raise ValueError(f"line {n}: use rule = T1234, T1234.001")
        found = [i.strip() for i in re.split(r"[,\s]+", ids) if i.strip()]
        for i in found:
            if not re.fullmatch(r"[Tt]\d{4}(\.\d{3})?(@[a-z-]+)?", i):
                raise ValueError(f"line {n}: '{i}' is not a technique id (T1234, T1234.001 or T1234@tactic)")
        out[rule.strip()] = found
    return out


def parse_report_scopes(value: Any) -> list[dict[str, Any]]:
    """'name | days | scope | mails' lines -> [{name, days, kind, value, mail}]; raises ValueError."""
    out = []
    for n, line in enumerate(text_lines(value), 1):
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3 or not parts[0]:
            raise ValueError(f"line {n}: use name | every N days | device:… / net:… / tag:… | mail (optional)")
        if not parts[1].isdigit() or not 1 <= int(parts[1]) <= 366:
            raise ValueError(f"line {n}: '{parts[1]}' must be a number of days (1-366)")
        kind, sep, val = parts[2].partition(":")
        kind, val = kind.strip().lower(), val.strip()
        if not sep or kind not in ("device", "net", "tag") or not val:
            raise ValueError(f"line {n}: '{parts[2]}' must be device:<MAC or IP>, net:<CIDR or interface> or tag:<tag>")
        mail = [m.strip() for m in re.split(r"[,; ]+", parts[3]) if m.strip()] if len(parts) > 3 else []
        for m in mail:
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", m):
                raise ValueError(f"line {n}: '{m}' is not a mail address")
        out.append({"name": parts[0][:80], "days": int(parts[1]), "kind": kind, "value": val, "mail": mail})
    return out


def pattern_pairs(value: Any) -> list[tuple[str, str | None]]:
    """'CVE-1 nextcloud*' lines -> [(first pattern lowercased, optional second pattern)]."""
    out = []
    for e in lines(value):
        first, _, second = e.partition(" ")
        out.append((first.strip().lower(), second.strip().lower() or None))
    return out


def pair_match(pairs: list[tuple[str, str | None]], first: str, names: list[str]) -> bool:
    low = [n.lower() for n in names if n]
    for pat, scope in pairs:
        if fnmatch.fnmatch(first.lower(), pat) and (scope is None or any(fnmatch.fnmatch(n, scope) for n in low)):
            return True
    return False


def validate(key: str, v: str) -> None:
    """Checks beyond type and range; raises ValueError with what is wrong."""
    if not v:
        return
    if key in ("exfil_ignore", "quarantine_never"):
        check_device_list(v)
    elif key == "mitre_overrides":
        parse_mitre_overrides(v)
    elif key == "report_scopes":
        parse_report_scopes(v)
    elif key == "cert_hosts":
        cert_hosts(v)
    elif key == "capacity_limits":
        capacity_limits(v)
    elif key == "smart_dirs":
        smart_dirs(v)
    elif key == "backup_auto_dir" and not v.startswith("/"):
        raise ValueError("must be a full path inside the container, e.g. /backups")
    elif key in ("vuln_min_cvss", "vuln_min_epss", "ai_price_in", "ai_price_out", "ai_budget_month", "ai_sub_pause_pct"):
        try:
            n = float(v.replace(",", "."))
        except ValueError as exc:
            raise ValueError("must be a number") from exc
        top = {"vuln_min_cvss": 10, "vuln_min_epss": 100}.get(key)
        if n < 0 or (top is not None and n > top):
            raise ValueError(f"must be between 0 and {top}" if top else "must not be negative")
    elif key in ("geo_home_country", "geo_ignore_countries"):
        for c in lines(v):
            if not re.fullmatch(r"[A-Za-z]{2}", c):
                raise ValueError(f"'{c}' is not a two-letter country code")
    elif key == "vuln_grype_args":
        import shlex
        shlex.split(v)
    elif key == "vuln_tool_env":
        for n, line in enumerate(text_lines(v), 1):
            k, sep, _ = line.partition("=")
            if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k.strip()):
                raise ValueError(f"line {n}: use NAME=value")
