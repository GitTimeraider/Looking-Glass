"""Settings of the newer features: container vulnerabilities, certificates, external exposure, upload volume,
firewall rule hygiene, container drift, custom rules, speed test, maps, export / PDF, AI triage and more.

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
    "certs": "Certificates",
    "exposure": "External exposure",
    "exfil": "Upload volume",
    "fwrules": "Firewall rule hygiene",
    "custom": "Custom rules & ATT&CK",
    "speedtest": "Speed test",
    "maps": "Maps & search",
    "export": "Export & PDF",
}

GEO_VIEWS = ("blocked inbound", "allowed inbound", "all inbound", "outbound", "blocked outbound", "threat detections")
SPEEDTEST_UNITS = {"bit/s": 1e-6, "kbit/s": 1e-3, "Mbit/s": 1.0, "Gbit/s": 1000.0, "byte/s": 8e-6, "kB/s": 8e-3, "MB/s": 8.0}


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
    vuln_min_cvss: str = "0"
    vuln_min_epss: str = "0"
    vuln_only_fixed: bool = True
    vuln_ignore_wontfix: bool = True
    vuln_kev_always: bool = True
    vuln_kev_only: bool = False
    vuln_skip_kernel: bool = True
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
    drift_interval_min: int = 10
    drift_watch: str = "privileged, capabilities, ports, mounts, network, user, security options"
    drift_image: str = "info"
    drift_severity: str = "medium"
    drift_new_container: str = "off"
    drift_ignore: str = ""
    drift_sensitive_mounts: str = "/var/run/docker.sock, /, /etc, /boot, /root, /proc, /sys, /dev"
    drift_auto_accept_hours: int = 0  # 0 = a change stays the alert until you accept it

    # ------------------------------------------------------- certificates ---
    cert_enabled: bool = True
    cert_sources: str = "swag sites, integrations, manual"
    cert_targets: str = ""
    cert_swag_connect: str = ""
    cert_swag_days: int = 7
    cert_swag_min_requests: int = 5
    cert_ignore: str = ""
    cert_warn_days: int = 21
    cert_urgent_days: int = 7
    cert_interval_hours: int = 12
    cert_timeout: int = 10
    cert_alert_change: bool = False
    cert_change_renew_days: int = 35
    cert_alert_unreachable: bool = False
    cert_alert_mismatch: bool = False

    # -------------------------------------------------- external exposure ---
    extscan_enabled: bool = False
    extscan_ip_source: str = "opnsense"
    extscan_ips: str = ""
    extscan_ip_lookup_url: str = "https://api.ipify.org"
    extscan_url: str = "https://internetdb.shodan.io/{ip}"
    extscan_ports_key: str = "ports"
    extscan_vulns_key: str = "vulns"
    extscan_interval_hours: int = 24
    extscan_timeout: int = 20
    extscan_use_forwards: bool = True
    extscan_expected_ports: str = ""
    extscan_alert_unexpected: str = "medium"
    extscan_alert_vulns: str = "low"
    extscan_ignore_vulns: str = ""
    extscan_probe: bool = False
    extscan_probe_ports: str = ""

    # ------------------------------------------------------ upload volume ---
    exfil_enabled: bool = True
    exfil_sources: str = "unifi"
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

    # ----------------------------------------------- firewall rule hygiene ---
    fwrules_enabled: bool = True
    fwrules_interval_min: int = 30
    fwrules_unused_days: int = 90
    fwrules_ignore: str = ""
    fwrules_include_disabled: bool = False
    fwrules_include_auto: bool = False
    fwrules_flag_any: str = "all"
    fwrules_alert: str = "off"
    fwrules_alert_severity: str = "info"
    fwrules_keep_days: int = 400

    # ------------------------------------------- custom rules and ATT&CK ---
    custom_rules_enabled: bool = True
    custom_rules_max_alerts: int = 20  # per rule and run
    mitre_overrides: str = ""

    # --------------------------------------------------------- speed test ---
    speedtest_enabled: bool = False
    speedtest_method: str = "http"
    speedtest_interval_min: int = 360
    speedtest_hours: str = ""
    speedtest_jitter_min: int = 10
    speedtest_download_urls: str = "https://speed.cloudflare.com/__down?bytes={bytes}"
    speedtest_upload_urls: str = "https://speed.cloudflare.com/__up"
    speedtest_ping_urls: str = "https://speed.cloudflare.com/__down?bytes=0"
    speedtest_download_mb: int = 100
    speedtest_upload_mb: int = 50
    speedtest_duration_s: int = 10
    speedtest_streams: int = 4
    speedtest_ping_count: int = 10
    speedtest_timeout_s: int = 60
    speedtest_monthly_cap_gb: int = 0
    speedtest_bind_ip: str = ""
    speedtest_proxy: str = ""
    speedtest_headers: str = ""
    speedtest_verify_tls: bool = True
    speedtest_command: str = "speedtest --accept-license --accept-gdpr --format=json"
    speedtest_cmd_download_key: str = "download.bandwidth"
    speedtest_cmd_download_unit: str = "byte/s"
    speedtest_cmd_upload_key: str = "upload.bandwidth"
    speedtest_cmd_upload_unit: str = "byte/s"
    speedtest_cmd_ping_key: str = "ping.latency"
    speedtest_cmd_jitter_key: str = "ping.jitter"
    speedtest_cmd_server_key: str = "server.name"
    speedtest_cmd_bytes_keys: str = "download.bytes, upload.bytes"
    speedtest_alerts: bool = True
    speedtest_expected_down: int = 0
    speedtest_expected_up: int = 0
    speedtest_alert_pct: int = 60
    speedtest_alert_after: int = 2
    speedtest_failed_after: int = 3
    speedtest_severity: str = "low"
    speedtest_keep_days: int = 730

    # ------------------------------------------------------ maps & search ---
    netmap_show_offline: bool = False
    netmap_max_clients: int = 400
    netmap_labels: str = "name"
    netmap_hide: str = ""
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
    _f("block_targets", "blocking", "Where a block is put", "multi",
       "opnsense = the alias above. crowdsec = also a CrowdSec decision through the Local API of Settings › SWAG & "
       "CrowdSec (needs its machine login), so SWAG's bouncer and every other bouncer refuse the address too. unifi = "
       "an internal device is also blocked in UniFi by its MAC address (needs a UniFi local account or an API key "
       "that may change clients). Every block and unblock goes to all ticked targets; General › Blocked addresses "
       "shows per target whether it worked.", choices=("opnsense", "crowdsec", "unifi")),
    _f("block_crowdsec_type", "blocking", "CrowdSec decision type", "choice",
       "ban refuses the address; captcha lets a person through after a puzzle (only bouncers that support it).",
       choices=("ban", "captcha")),
    _f("quarantine_alias", "blocking", "OPNsense alias for quarantined devices", "str",
       "A second alias of type 'External (advanced)', for devices INSIDE your network. Use it in a block rule at the "
       "top of each internal interface (Firewall › Rules › LAN / VLAN: Block, source = this alias) - a device you "
       "quarantine (Alerts › Block… › Quarantine, or the device page) then reaches nothing that passes the firewall. "
       "Empty = quarantine is off.", placeholder="LookingGlass_quarantine"),
    _f("quarantine_hours", "blocking", "Default quarantine duration (hours)", "int", "0 = until you release it.",
       min=0, max=8760),
    _f("quarantine_auto", "blocking", "Quarantine automatically", "bool",
       "Quarantine the internal device behind every new open alert of the severity below (or worse). Off by default: "
       "a false alarm then cuts off one of your own devices."),
    _f("quarantine_auto_severity", "blocking", "Automatically quarantine from severity", "choice", "",
       choices=("critical", "high")),
    _f("quarantine_auto_rules", "blocking", "Only for these alert rules", "list",
       "Rule names as shown in the Rule column of the Alerts page (attack_chain, infection_spread …). Empty = every rule.",
       placeholder="attack_chain, infection_spread"),
    _f("quarantine_never", "blocking", "Never quarantine", "list",
       "IP addresses, networks (CIDR) or MAC addresses that are never quarantined, by hand or automatically - your "
       "servers, the machine Looking Glass runs on."),
    # ---------------------------------------------------- vulnerabilities ---
    _f("vuln_enabled", "vulns", "Check container packages for known vulnerabilities", "bool",
       "Matches the package list of every image (Settings › Unraid servers › Container packages must be on) against "
       "the Grype vulnerability database (included in the image, like Syft). Results: Infrastructure › Container "
       "security. Needs outbound HTTPS to grype.anchore.io for the database."),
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
    _f("vuln_min_cvss", "vulns", "Lowest CVSS score that counts", "str", "0 - 10, e.g. 7.5. 0 = any.", placeholder="0"),
    _f("vuln_min_epss", "vulns", "Lowest EPSS chance of exploitation (%)", "str",
       "EPSS estimates how likely a vulnerability is exploited within 30 days. 1 leaves out most of the long tail. "
       "0 = any.", placeholder="0"),
    _f("vuln_only_fixed", "vulns", "Only vulnerabilities that have a fix", "bool",
       "Leave out what no update can solve yet."),
    _f("vuln_ignore_wontfix", "vulns", "Leave out 'will not be fixed'", "bool",
       "Vulnerabilities the distribution decided not to fix (usually because they do not apply or are minor)."),
    _f("vuln_kev_always", "vulns", "Always count known exploited vulnerabilities", "bool",
       "A vulnerability on CISA's Known Exploited Vulnerabilities list counts whatever the severity, CVSS, EPSS and "
       "fix settings above say. The ignore lists below still apply."),
    _f("vuln_kev_only", "vulns", "Count ONLY known exploited vulnerabilities", "bool",
       "The quietest setting: everything that is not on the Known Exploited list is left out."),
    _f("vuln_skip_kernel", "vulns", "Leave out Linux kernel packages", "bool",
       "A container uses the kernel of its host, not the kernel headers / libc-dev files that happen to be in its "
       "image."),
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
    _f("vuln_alert_mode", "vulns", "Alerts", "choice",
       "per image = one alert per image listing what counts; per container = one per container; summary = one alert "
       "for everything; off = only the page and the reports.", choices=("per image", "per container", "summary", "off")),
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
       "server (Settings › Unraid servers; the docker-socket-proxy with CONTAINERS=1). Shown under Infrastructure › "
       "Container security › Changes."),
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
    # ------------------------------------------------------- certificates ---
    _f("cert_enabled", "certs", "Watch TLS certificates", "bool",
       "Connects to each address, reads its certificate and alerts before it expires. Shown under Infrastructure › "
       "Exposure & hygiene › Certificates."),
    _f("cert_sources", "certs", "Which certificates", "multi",
       "swag sites = every site SWAG served in the last days. integrations = OPNsense, UniFi, Unraid, Backrest, "
       "Bichon and CrowdSec as entered under Settings (https only). manual = the list below.",
       choices=("swag sites", "integrations", "manual")),
    _f("cert_targets", "certs", "Extra addresses", "list",
       "host or host:port (443 when left out), optionally followed by the name to ask for: 192.168.1.10:8443 "
       "nas.example.org", placeholder="mail.example.org:993"),
    _f("cert_swag_connect", "certs", "Reach SWAG sites through", "str",
       "host:port of SWAG itself (e.g. swag:443 or 192.168.1.5:443). Each site is then asked for there by name, so "
       "the check does not depend on public DNS or NAT reflection. Empty = connect to the site's own name.",
       placeholder="swag:443"),
    _f("cert_swag_days", "certs", "SWAG sites seen in the last (days)", "int", "", min=1, max=90),
    _f("cert_swag_min_requests", "certs", "…with at least this many requests", "int",
       "Keeps names that scanners made up out of the list.", min=1, max=100000),
    _f("cert_ignore", "certs", "Names to ignore", "list", "Host name patterns.", placeholder="*.internal.example.org"),
    _f("cert_warn_days", "certs", "Warn (low) this many days before expiry", "int", "", min=1, max=365),
    _f("cert_urgent_days", "certs", "Urgent (high) this many days before expiry", "int",
       "An expired certificate is always high.", min=0, max=365),
    _f("cert_alert_change", "certs", "Alert when a certificate changes unexpectedly", "bool",
       "A different certificate long before the old one would expire: a renewal you did by hand, or something "
       "answering in its place."),
    _f("cert_change_renew_days", "certs", "A change this close to expiry is a normal renewal (days)", "int", "",
       min=0, max=365),
    _f("cert_alert_mismatch", "certs", "Alert when the certificate is for another name", "bool", ""),
    _f("cert_alert_unreachable", "certs", "Alert when an address cannot be reached", "bool", ""),
    _f("cert_interval_hours", "certs", "Check every (hours)", "int", "", min=1, max=168),
    _f("cert_timeout", "certs", "Time limit per address (seconds)", "int", "", min=2, max=120),
    # -------------------------------------------------- external exposure ---
    _f("extscan_enabled", "exposure", "Check what the internet sees of you", "bool",
       "Asks an outside service which ports are open on your public address and compares them with your port "
       "forwards. This sends your public IP address to that service (Shodan InternetDB by default - free, no "
       "account). Shown under Infrastructure › Exposure & hygiene › From the internet."),
    _f("extscan_ip_source", "exposure", "Your public address", "choice",
       "opnsense = the address(es) of the OPNsense gateways' interfaces (when those are private - a modem in front "
       "- the lookup service is used). lookup = ask the service below. manual = the list below.",
       choices=("opnsense", "lookup", "manual")),
    _f("extscan_ips", "exposure", "Public addresses (manual)", "list", "", placeholder="203.0.113.7"),
    _f("extscan_ip_lookup_url", "exposure", "Service that tells your public address", "str",
       "Must answer with just the address as text.", placeholder="https://api.ipify.org"),
    _f("extscan_url", "exposure", "Scan service URL", "str",
       "{ip} is replaced by the address. The answer must be JSON.", placeholder="https://internetdb.shodan.io/{ip}"),
    _f("extscan_ports_key", "exposure", "JSON field with the open ports", "str",
       "A list of numbers; dots go into nested objects (data.ports).", placeholder="ports"),
    _f("extscan_vulns_key", "exposure", "JSON field with vulnerabilities", "str", "A list of CVE ids. Empty = none.",
       placeholder="vulns"),
    _f("extscan_use_forwards", "exposure", "Ports of your port forwards are expected", "bool",
       "Destination ports of the enabled port forwards in OPNsense (Firewall › NAT › Port Forward) never alert."),
    _f("extscan_expected_ports", "exposure", "Other ports that are meant to be open", "list",
       "Ports and ranges: services on the firewall itself (WireGuard 51820, the web GUI …).", placeholder="51820"),
    _f("extscan_alert_unexpected", "exposure", "Alert: a port is open that you did not forward", "choice", "",
       choices=ALERT_LEVELS),
    _f("extscan_alert_vulns", "exposure", "Alert: the service reports vulnerabilities", "choice",
       "Shodan derives these from version banners: an indication, not proof.", choices=ALERT_LEVELS),
    _f("extscan_ignore_vulns", "exposure", "Vulnerabilities to ignore", "list", "", placeholder="CVE-2023-1234"),
    _f("extscan_probe", "exposure", "Also try the ports yourself", "bool",
       "Looking Glass connects to your public address on the ports of your forwards and the list below. From inside "
       "your network this only works when OPNsense reflects the forward (Firewall › Settings › Advanced › Reflection "
       "for port forwards): a closed result then says little."),
    _f("extscan_probe_ports", "exposure", "Extra ports to try", "list", "", placeholder="22, 3389"),
    _f("extscan_interval_hours", "exposure", "Check every (hours)", "int", "", min=1, max=720),
    _f("extscan_timeout", "exposure", "Time limit (seconds)", "int", "", min=2, max=120),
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
    # ----------------------------------------------- firewall rule hygiene ---
    _f("fwrules_enabled", "fwrules", "Keep track of which firewall rules are used", "bool",
       "Reads the counters of every pf rule and remembers when each last matched. Shown under Infrastructure › "
       "Exposure & hygiene › Firewall rules and in the monthly report. API privilege: Diagnostics: Firewall "
       "statistics (and Firewall: Rules for the rule details, OPNsense 25.7+)."),
    _f("fwrules_unused_days", "fwrules", "Unused after (days without a match)", "int",
       "Counted from when Looking Glass first saw the rule.", min=7, max=730),
    _f("fwrules_flag_any", "fwrules", "Flag 'allow any to any' rules", "choice",
       "Pass rules with any source, any destination and any port. wan = only on WAN interfaces.",
       choices=("off", "wan", "all")),
    _f("fwrules_include_disabled", "fwrules", "Also list disabled rules", "bool", ""),
    _f("fwrules_include_auto", "fwrules", "Also list automatic rules", "bool",
       "Rules OPNsense makes itself (anti-lockout, IPv6 requirements, plugin rules)."),
    _f("fwrules_ignore", "fwrules", "Rules to leave out", "list",
       "Patterns on the rule's description (* matches any characters).", placeholder="Temporary*"),
    _f("fwrules_alert", "fwrules", "Alerts", "choice",
       "off = page and report only. monthly = one alert on the first of the month with what is unused or too wide. "
       "new = an alert when a rule becomes unused or a new 'any to any' rule appears.", choices=("off", "monthly", "new")),
    _f("fwrules_alert_severity", "fwrules", "Alert severity", "choice", "", choices=("info", "low", "medium")),
    _f("fwrules_interval_min", "fwrules", "Read the counters every (minutes)", "int", "", min=5, max=1440),
    _f("fwrules_keep_days", "fwrules", "Forget rules that are gone after (days)", "int", "", min=30, max=1095),
    # ------------------------------------------- custom rules and ATT&CK ---
    _f("custom_rules_enabled", "custom", "Run your own rules", "bool",
       "The rules you build under General › Custom rules. Off pauses all of them at once."),
    _f("custom_rules_max_alerts", "custom", "At most this many alerts per rule and run", "int",
       "A rule that matches too widely then cannot flood the alert list.", min=1, max=500),
    _f("mitre_overrides", "custom", "ATT&CK: your own mapping", "text",
       "One per line: rule = technique ids. Replaces the built-in mapping of that rule on General › ATT&CK; 'rule =' "
       "(nothing) takes a rule off the matrix. A technique Looking Glass does not know yet is placed under Command and "
       "Control unless you add the tactic: T1552@credential-access.", placeholder="beaconing = T1071.001, T1573\nnew_device ="),
    # --------------------------------------------------------- speed test ---
    _f("speedtest_enabled", "speedtest", "Measure the internet speed on a schedule", "bool",
       "Measured from the machine Looking Glass runs on, so it includes that machine's network connection. Shown "
       "under Infrastructure › Speed test."),
    _f("speedtest_method", "speedtest", "How", "choice",
       "http = built in: downloads from and uploads to the addresses below. command = run a program of your own "
       "(Ookla speedtest, librespeed-cli, iperf3 … must be installed in the container) and read its JSON output.",
       choices=("http", "command")),
    _f("speedtest_interval_min", "speedtest", "Every (minutes)", "int", "", min=5, max=10080),
    _f("speedtest_hours", "speedtest", "Only between these hours", "str",
       "Local time, e.g. 1-6 or 22-6 or 0-6, 12-13. Empty = any time.", placeholder="1-6"),
    _f("speedtest_jitter_min", "speedtest", "Random delay up to (minutes)", "int",
       "So the test does not always start at the same second as everybody else's.", min=0, max=120),
    _f("speedtest_download_urls", "speedtest", "Download addresses", "list",
       "Tried in order until one works. {bytes} is replaced by the size to fetch; an address without it is simply "
       "downloaded for the test duration.", placeholder="https://speed.cloudflare.com/__down?bytes={bytes}"),
    _f("speedtest_upload_urls", "speedtest", "Upload addresses", "list",
       "Must accept an HTTP POST of any size. Empty = no upload test.", placeholder="https://speed.cloudflare.com/__up"),
    _f("speedtest_ping_urls", "speedtest", "Latency addresses", "list",
       "The round-trip time of small requests. Empty = the download addresses.",
       placeholder="https://speed.cloudflare.com/__down?bytes=0"),
    _f("speedtest_download_mb", "speedtest", "Download at most (MB)", "int", "Per test, all streams together.", min=1, max=100000),
    _f("speedtest_upload_mb", "speedtest", "Upload at most (MB)", "int", "0 = no upload test.", min=0, max=100000),
    _f("speedtest_duration_s", "speedtest", "Each direction takes at most (seconds)", "int", "", min=2, max=120),
    _f("speedtest_streams", "speedtest", "Parallel connections", "int", "Fast lines need several to fill up.", min=1, max=32),
    _f("speedtest_ping_count", "speedtest", "Latency samples", "int", "", min=1, max=100),
    _f("speedtest_timeout_s", "speedtest", "Give up after (seconds)", "int", "The whole test.", min=10, max=900),
    _f("speedtest_monthly_cap_gb", "speedtest", "Use at most (GB per month)", "int",
       "Scheduled tests stop for the month when this much was transferred. 0 = no limit.", min=0, max=100000),
    _f("speedtest_bind_ip", "speedtest", "Send from this local address", "str", "Empty = the default route.",
       placeholder="192.168.1.5"),
    _f("speedtest_proxy", "speedtest", "Proxy", "str", "", placeholder="http://proxy:3128"),
    _f("speedtest_headers", "speedtest", "Extra HTTP headers", "text", "Name: value per line.",
       placeholder="Authorization: Bearer …"),
    _f("speedtest_verify_tls", "speedtest", "Verify TLS certificates", "bool", ""),
    _f("speedtest_command", "speedtest", "Command", "str",
       "Run as is (no shell); must print one JSON object.", placeholder="speedtest --accept-license --accept-gdpr --format=json"),
    _f("speedtest_cmd_download_key", "speedtest", "Command: JSON field of the download speed", "str",
       "Dots go into nested objects; [0] takes an entry of a list.", placeholder="download.bandwidth"),
    _f("speedtest_cmd_download_unit", "speedtest", "Command: its unit", "choice", "", choices=tuple(SPEEDTEST_UNITS)),
    _f("speedtest_cmd_upload_key", "speedtest", "Command: JSON field of the upload speed", "str", "", placeholder="upload.bandwidth"),
    _f("speedtest_cmd_upload_unit", "speedtest", "Command: its unit", "choice", "", choices=tuple(SPEEDTEST_UNITS)),
    _f("speedtest_cmd_ping_key", "speedtest", "Command: JSON field of the latency (ms)", "str", "", placeholder="ping.latency"),
    _f("speedtest_cmd_jitter_key", "speedtest", "Command: JSON field of the jitter (ms)", "str", "", placeholder="ping.jitter"),
    _f("speedtest_cmd_server_key", "speedtest", "Command: JSON field of the server name", "str", "", placeholder="server.name"),
    _f("speedtest_cmd_bytes_keys", "speedtest", "Command: JSON fields of the bytes used", "list",
       "Added up for the monthly limit.", placeholder="download.bytes, upload.bytes"),
    _f("speedtest_alerts", "speedtest", "Alert when the line is slow", "bool", ""),
    _f("speedtest_expected_down", "speedtest", "Expected download (Mbit/s)", "int",
       "What you pay for. 0 = compare with the median of the last 30 days.", min=0, max=100000),
    _f("speedtest_expected_up", "speedtest", "Expected upload (Mbit/s)", "int", "0 = the median of the last 30 days.",
       min=0, max=100000),
    _f("speedtest_alert_pct", "speedtest", "Slow = below (% of expected)", "int", "", min=1, max=100),
    _f("speedtest_alert_after", "speedtest", "…in this many tests in a row", "int", "", min=1, max=20),
    _f("speedtest_failed_after", "speedtest", "Alert when this many tests in a row fail", "int", "0 = never.", min=0, max=50),
    _f("speedtest_severity", "speedtest", "Alert severity", "choice", "", choices=SEVERITIES[:4]),
    _f("speedtest_keep_days", "speedtest", "Keep results (days)", "int", "", min=7, max=3650),
    # ------------------------------------------------------ maps & search ---
    _f("netmap_show_offline", "maps", "Network map: show offline devices", "bool", "The default; the page has a switch."),
    _f("netmap_labels", "maps", "Network map: label devices with", "choice", "", choices=("name", "ip", "name + ip")),
    _f("netmap_max_clients", "maps", "Network map: draw at most this many clients", "int",
       "Above it clients are folded into a count per switch / access point.", min=10, max=5000),
    _f("netmap_hide", "maps", "Network map: devices to hide", "list",
       "IP addresses, networks, MAC addresses or tag:name.", placeholder="tag:guest"),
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
       "For every new alert of the severity below the analyst investigates and writes a verdict (likely benign / "
       "needs attention / likely malicious), why, and what to do. Shown on the alert and in notification mails. "
       "Costs tokens: see the limits below."),
    _f("ai_triage_min_severity", "ai", "Triage alerts from severity", "choice", "", choices=("low", "medium", "high", "critical")),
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
    _f("ai_price_in", "ai", "Price per million input tokens", "str", "For the cost counter (Tools › AI usage & cost). 0 = "
       "count tokens only.", placeholder="3"),
    _f("ai_price_out", "ai", "Price per million output tokens", "str", "", placeholder="15"),
    _f("ai_currency", "ai", "Currency sign", "str", "", placeholder="$"),
    _f("ai_budget_month", "ai", "Monthly budget", "str",
       "When this month's cost passes it, automatic AI work (triage, the analysis of scheduled reports) stops until "
       "next month; your own questions still work. 0 = no limit.", placeholder="0"),
    _f("ai_usage_keep_days", "ai", "Keep the usage log (days)", "int", "", min=30, max=3650),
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


def parse_ports(value: Any) -> tuple[set[int], list[tuple[int, int]]]:
    """'22, 8000-8100' -> ({22}, [(8000, 8100)]); raises ValueError."""
    single: set[int] = set()
    ranges: list[tuple[int, int]] = []
    for part in lines(str(value or "").replace("–", "-")):
        if "-" in part:
            a, _, b = part.partition("-")
            if not (a.strip().isdigit() and b.strip().isdigit()) or not 0 < int(a) <= int(b) < 65536:
                raise ValueError(f"'{part}' is not a port range")
            ranges.append((int(a), int(b)))
        elif part.isdigit() and 0 < int(part) < 65536:
            single.add(int(part))
        else:
            raise ValueError(f"'{part}' is not a port (1-65535)")
    return single, ranges


def port_in(port: int, spec: tuple[set[int], list[tuple[int, int]]]) -> bool:
    return port in spec[0] or any(a <= port <= b for a, b in spec[1])


def parse_hours(value: Any) -> list[tuple[int, int]]:
    """'1-6, 22-2' -> [(1, 6), (22, 2)] (start hour inclusive, end hour exclusive); raises ValueError."""
    out = []
    for part in lines(value):
        a, sep, b = part.partition("-")
        if not sep or not a.strip().isdigit() or not b.strip().isdigit() or not (0 <= int(a) <= 24 and 0 <= int(b) <= 24):
            raise ValueError(f"'{part}': use from-to in whole hours, e.g. 1-6")
        out.append((int(a) % 24, int(b) % 24))
    return out


def hour_allowed(hour: int, windows: list[tuple[int, int]]) -> bool:
    if not windows:
        return True
    for a, b in windows:
        if a == b or (a < b and a <= hour < b) or (a > b and (hour >= a or hour < b)):
            return True
    return False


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


def parse_headers(value: Any) -> dict[str, str]:
    out = {}
    for n, line in enumerate(text_lines(value), 1):
        k, sep, v = line.partition(":")
        if not sep or not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", k.strip()):
            raise ValueError(f"line {n}: use Name: value")
        out[k.strip()] = v.strip()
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
    if key in ("extscan_expected_ports", "extscan_probe_ports"):
        parse_ports(v)
    elif key == "speedtest_hours":
        parse_hours(v)
    elif key in ("exfil_ignore", "netmap_hide", "quarantine_never"):
        check_device_list(v)
    elif key == "speedtest_headers":
        parse_headers(v)
    elif key == "mitre_overrides":
        parse_mitre_overrides(v)
    elif key == "report_scopes":
        parse_report_scopes(v)
    elif key in ("vuln_min_cvss", "vuln_min_epss", "ai_price_in", "ai_price_out", "ai_budget_month"):
        try:
            n = float(v.replace(",", "."))
        except ValueError as exc:
            raise ValueError("must be a number") from exc
        top = {"vuln_min_cvss": 10, "vuln_min_epss": 100}.get(key)
        if n < 0 or (top is not None and n > top):
            raise ValueError(f"must be between 0 and {top}" if top else "must not be negative")
    elif key in ("extscan_url", "extscan_ip_lookup_url"):
        if not v.startswith(("http://", "https://")):
            raise ValueError("must start with http:// or https://")
        if key == "extscan_url" and "{ip}" not in v:
            raise ValueError("must contain {ip}")
    elif key in ("speedtest_download_urls", "speedtest_upload_urls", "speedtest_ping_urls"):
        for u in lines(v):
            if not u.startswith(("http://", "https://")):
                raise ValueError(f"'{u}' must start with http:// or https://")
    elif key in ("geo_home_country", "geo_ignore_countries"):
        for c in lines(v):
            if not re.fullmatch(r"[A-Za-z]{2}", c):
                raise ValueError(f"'{c}' is not a two-letter country code")
    elif key in ("speedtest_command", "vuln_grype_args"):
        import shlex
        shlex.split(v)
    elif key == "vuln_tool_env":
        for n, line in enumerate(text_lines(v), 1):
            k, sep, _ = line.partition("=")
            if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k.strip()):
                raise ValueError(f"line {n}: use NAME=value")
    elif key == "speedtest_bind_ip":
        ipaddress.ip_address(v)
    elif key == "cert_swag_connect":
        host, sep, port = v.rpartition(":")
        if not sep or not host or not port.isdigit():
            raise ValueError("use host:port, e.g. swag:443")
