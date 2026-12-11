"""Known vulnerabilities (CVEs) in the packages of your containers.

Syft (packages.py) writes down what is inside every image; Grype (included in the Looking Glass image as well) compares
that list with its vulnerability database. Everything Grype reports is stored (table vuln_findings); what *counts* is
decided afterwards by ``judge`` with the settings of Settings › Container vulnerabilities - so changing a setting takes
effect at once, without reading an image again, and the page can say for every vulnerability why it does not count.

What keeps the noise down, in the order it is checked:

* **in use** - only images a container uses (packages.py already drops the rest), by default only *running* ones;
* **final file system** - the list comes from Syft's "squashed" scope: files of build stages and files a later layer
  deleted are not in it;
* **operating system match** - a vulnerability in a deb / apk / rpm package only counts when the advisory is for the
  image's own distribution and release (Grype's distro namespace), never a guess by product name;
* match certainty, severity, CVSS, EPSS, fix available, "won't fix", kernel packages, package types, file locations and
  your own ignore lists - and the Known Exploited list (CISA KEV) can overrule the thresholds.
"""
from __future__ import annotations

import asyncio
import fnmatch
import gzip
import hashlib
import json
import logging
import os
import re
import shlex
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import db
from .config import Settings
from .feature_config import as_float, lines, pair_match, pattern_pairs
from .packages import ToolError, parse_env, parse_image, run_tool, safe_name

log = logging.getLogger(__name__)

JUDGE_VERSION = 3
# A description that says the flaw is in the code for another operating system ("On Windows, when ...", "only affects
# macOS"). The databases carry no field for it, so the text is all there is; anything that also names Linux / Unix or
# says "all platforms" is kept.
_OTHER_OS = r"(Windows|macOS|Mac OS X|OS X|Darwin|Android|iOS|Plan ?9|Solaris|illumos|AIX|OpenBSD|FreeBSD|NetBSD|z/OS)"
OTHER_OS = re.compile(
    rf"(?:^|[.;:(]\s*|\b(?:only|when running|when run|running|systems?|platforms?|hosts?)\s+)on {_OTHER_OS}\b(?! Subsystem)"
    rf"|\b(?:only affects?|affects? only|specific to|limited to|exclusive to)\s+(?:the\s+)?{_OTHER_OS}\b"
    rf"|\b{_OTHER_OS}[- ](?:only|specific)\b", re.I)
THIS_OS = re.compile(r"\b(linux|unix|posix|all (?:platforms|operating systems)|every platform|other (?:platforms|operating systems)|"
                     r"non-windows|cross-platform|any (?:platform|operating system))\b", re.I)


def other_os(description: str | None) -> str | None:
    """The operating system a vulnerability is limited to according to its description, when that is not Linux."""
    text = description or ""
    m = OTHER_OS.search(text)
    if not m or THIS_OS.search(text):
        return None
    return next(g for g in m.groups() if g)
SEV_RANK = {"unknown": 0, "negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
OS_TYPES = {"deb", "apk", "rpm", "alpm", "portage", "nix", "apk-db", "dpkg", "msrc", "kb"}
KERNEL = re.compile(r"^(linux(-(libc-dev|headers|image|modules|kbuild|compiler|source|tools|perf|doc|cloud-tools|base)\b.*)?"
                    r"|kernel(-(headers|devel|core|modules|tools|uek|rt)\b.*)?|linux-[0-9].*)$")
ALERT_STEPS = ("info", "low", "medium", "high", "critical")


def sbom_path(settings: Settings, key: str) -> Path:
    """Where packages.py keeps the full Syft document of an image for Grype (gzip)."""
    return Path(settings.data_dir) / "packages" / f"{safe_name(key)}.sbom.json.gz"


# ---------------------------------------------------------------- parsing ---
def _best_cvss(entries: list[dict[str, Any]]) -> float | None:
    """The base score to show: the newest CVSS version of the primary source, else the highest."""
    best: tuple[int, float, float] | None = None
    for c in entries or []:
        try:
            score = float(((c.get("metrics") or {}).get("baseScore")))
            ver = float(str(c.get("version") or "0"))
        except (TypeError, ValueError):
            continue
        cand = (1 if str(c.get("type") or "").lower() == "primary" else 0, ver, score)
        if best is None or cand > best:
            best = cand
    return best[2] if best else None


def parse(doc: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Grype's JSON -> (distro {id, version}, findings). One finding per vulnerability + package + version."""
    d = doc.get("distro") or {}
    distro = {"id": str(d.get("name") or "").lower(), "version": str(d.get("version") or ""),
              "like": [str(x).lower() for x in d.get("idLike") or []]}
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for m in doc.get("matches") or []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        vid, name = str(v.get("id") or ""), str(a.get("name") or "")
        if not vid or not name:
            continue
        related = m.get("relatedVulnerabilities") or []
        everything = [v, *related]
        cvss = _best_cvss([c for x in everything for c in x.get("cvss") or []])
        epss = max((float(e.get("epss") or 0) for x in everything for e in x.get("epss") or []), default=None)
        kev = any(x.get("knownExploited") for x in everything)
        types = [str(md.get("type") or "").replace("-match", "") for md in m.get("matchDetails") or []]
        # the surest way this was matched
        mtype = next((t for t in ("exact-direct", "exact-indirect", "cpe") if t in types), types[0] if types else "")
        fix = v.get("fix") or {}
        ids = [vid] + [str(r.get("id")) for r in related if r.get("id") and r.get("id") != vid]
        item = {
            "vuln_id": vid, "aliases": ids[1:6], "package": name, "version": str(a.get("version") or ""),
            "pkg_type": str(a.get("type") or ""), "severity": str(v.get("severity") or "unknown").lower(),
            "cvss": cvss, "epss": round(epss * 100, 3) if epss is not None else None, "kev": bool(kev),
            "fix_state": str(fix.get("state") or "unknown"), "fix_versions": [str(x) for x in fix.get("versions") or []][:5],
            "match_type": mtype, "namespace": str(v.get("namespace") or ""),
            "locations": list(dict.fromkeys(str(x.get("path")) for x in a.get("locations") or [] if x.get("path")))[:5],
            "upstreams": [str(u.get("name")) for u in a.get("upstreams") or [] if u.get("name")][:3],
            "description": str(v.get("description") or next((r.get("description") for r in related if r.get("description")), "") or "")[:600],
            "url": str(v.get("dataSource") or next(iter(v.get("urls") or []), "") or ""),
        }
        key = (vid, name, item["version"])
        old = out.get(key)
        if old is None or SEV_RANK.get(item["severity"], 0) > SEV_RANK.get(old["severity"], 0):
            out[key] = item
    return distro, list(out.values())


# ----------------------------------------------------------------- judging ---
def _version_match(a: str, b: str) -> bool:
    """'12' ~ '12.5', '3.20' ~ '3.20.3', but not '3.2' ~ '3.20'."""
    a, b = a.strip().lower(), b.strip().lower()
    if not a or not b:
        return False
    short, long = sorted((a, b), key=len)
    return long == short or long.startswith(short + ".") or (short in ("rolling", "edge", "sid", "unstable") and short == long)


def os_match(namespace: str, distro: dict[str, Any]) -> bool:
    """Is this advisory (Grype namespace 'debian:distro:debian:12') for the image's own distribution and release?"""
    m = re.search(r":distro:([^:]+):(.+)$", namespace or "")
    if not m:
        return False
    return m.group(1).lower() == (distro.get("id") or "") and _version_match(m.group(2), distro.get("version") or "")


class Rules:
    """The settings, parsed once per evaluation."""

    def __init__(self, s: Settings) -> None:
        self.s = s
        self.match_types = set(lines(s.vuln_match_types))
        self.min_sev = SEV_RANK.get(s.vuln_min_severity, 0)
        self.min_cvss = as_float(s.vuln_min_cvss)
        self.min_epss = as_float(s.vuln_min_epss)
        self.types = {t.lower() for t in lines(s.vuln_package_types)}
        self.skip_types = {t.lower() for t in lines(s.vuln_skip_package_types)}
        self.ignore_cves = pattern_pairs(s.vuln_ignore_cves)
        self.ignore_pkgs = pattern_pairs(s.vuln_ignore_packages)
        self.ignore_images = [p.lower() for p in lines(s.vuln_ignore_images)]
        self.ignore_paths = lines(s.vuln_ignore_paths)

    def image_reason(self, image: dict[str, Any]) -> str | None:
        """Why nothing of this image counts (ignored, not running), else None."""
        names = image.get("names") or []
        if any(fnmatch.fnmatch(n.lower(), p) for p in self.ignore_images for n in names):
            return "image / container on the ignore list"
        if self.s.vuln_in_use == "running" and not image.get("running"):
            return "no running container uses this image"
        return None

    def judge(self, f: dict[str, Any], image: dict[str, Any]) -> str | None:
        """None = this vulnerability counts; else the reason it does not (shown on the page)."""
        s = self.s
        if why := self.image_reason(image):
            return why
        names = image.get("names") or []
        ids = [f["vuln_id"], *(f.get("aliases") or [])]
        if any(pair_match(self.ignore_cves, i, names) for i in ids):
            return "on your ignore list (vulnerability)"
        if pair_match(self.ignore_pkgs, f["package"], names):
            return "on your ignore list (package)"
        ptype = (f.get("pkg_type") or "").lower()
        if self.types and ptype not in self.types:
            return f"package type {ptype or '?'} is not in 'Only these package types'"
        if ptype in self.skip_types:
            return f"package type {ptype} is left out"
        if s.vuln_skip_kernel and (KERNEL.match(f["package"].lower()) or
                                   any(u.lower() == "linux" for u in f.get("upstreams") or [])):
            return "Linux kernel package (a container uses its host's kernel)"
        locs = f.get("locations") or []
        if locs and self.ignore_paths and all(any(fnmatch.fnmatch(p, pat) for pat in self.ignore_paths) for p in locs):
            return "only found in ignored file locations"
        mtype = f.get("match_type") or ""
        if self.match_types and mtype not in self.match_types:
            return f"match by {mtype or 'unknown'} is not sure enough" + (" (product name only)" if mtype == "cpe" else "")
        if s.vuln_os_match == "strict" and ptype in OS_TYPES:
            distro = image.get("distro") or {}
            if not distro.get("id"):
                return "operating system package, but the image's distribution is unknown"
            if not os_match(f.get("namespace") or "", distro):
                return (f"advisory is not for this image's {distro['id']} {distro.get('version') or ''}".rstrip() +
                        f" ({f.get('namespace') or 'no distribution'})")
        if s.vuln_skip_other_os and (system := other_os(f.get("description"))):
            return f"only affects {system} (says its description) - a container runs Linux"
        sev = f.get("severity") or "unknown"
        if s.vuln_hide_negligible and sev == "negligible":
            return "negligible (hidden by a setting)"  # hidden means hidden: also a known exploited one
        state = f.get("fix_state") or "unknown"
        if s.vuln_ignore_wontfix and state == "wont-fix":
            return "the distribution will not fix it"  # their decision that it does not apply: also for a known exploited one
        if f.get("kev") and s.vuln_kev_always:
            return None  # known exploited: the thresholds below do not apply
        if s.vuln_kev_only and not f.get("kev"):
            return "not on the Known Exploited list"
        if SEV_RANK.get(sev, 0) < self.min_sev:
            return f"severity {sev} is below {s.vuln_min_severity}"
        if self.min_cvss > 0 and (f.get("cvss") is None or f["cvss"] < self.min_cvss):
            return "no CVSS score" if f.get("cvss") is None else f"CVSS {f['cvss']:g} is below {self.min_cvss:g}"
        if self.min_epss > 0 and (f.get("epss") is None or f["epss"] < self.min_epss):
            return "no EPSS score" if f.get("epss") is None else f"EPSS {f['epss']:g}% is below {self.min_epss:g}%"
        if s.vuln_only_fixed and state != "fixed":
            return "no fix available yet"
        return None

    def alert_severity(self, findings: list[dict[str, Any]]) -> str:
        s = self.s
        best = 0
        for f in findings:
            sev = s.vuln_alert_critical if f["severity"] == "critical" else s.vuln_alert_high if f["severity"] == "high" \
                else s.vuln_alert_other
            n = ALERT_STEPS.index(sev) if sev in ALERT_STEPS else 1
            if f.get("kev") and s.vuln_kev_bump:
                n = min(n + 1, len(ALERT_STEPS) - 1)
            best = max(best, n)
        return ALERT_STEPS[best]

    def signature(self) -> str:
        s = self.s
        keys = sorted(k for k in type(s).model_fields if k.startswith("vuln_"))
        # JUDGE_VERSION: raised when judge() itself changes, so everything stored is judged again after an update
        return hashlib.sha256(json.dumps([JUDGE_VERSION, *((k, getattr(s, k)) for k in keys)], default=str).encode()).hexdigest()[:16]


def image_context(row: dict[str, Any]) -> dict[str, Any]:
    """An image_packages row -> what ``judge`` needs to know about the image."""
    containers = row.get("containers") or []
    name = parse_image(row.get("image") or "")
    return {"names": list(dict.fromkeys([*name.names(), row.get("image") or "", *(c.get("name") or "" for c in containers)])),
            "running": any(str(c.get("state") or "").lower() == "running" for c in containers),
            "containers": containers,
            "distro": {"id": row.get("distro_id") or "", "version": row.get("distro_version") or ""}}


# ---------------------------------------------------------------- scanner ---
class VulnScanner:
    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.status: dict[str, Any] = {}
        self.wake = asyncio.Event()
        self.base = Path(settings.data_dir) / "grype"

    async def save_status(self, **kw: Any) -> None:
        self.status.update(kw)
        await db.kv_set("vulns:status", self.status)

    def tool_env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
                                                             "https_proxy", "http_proxy", "no_proxy", "SSL_CERT_FILE",
                                                             "SSL_CERT_DIR")}
        env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
        env.setdefault("HOME", str(self.base))
        env.update({"GRYPE_CHECK_FOR_APP_UPDATE": "false", "GRYPE_DB_AUTO_UPDATE": "false",
                    "GRYPE_DB_CACHE_DIR": str(self.base / "db"), "XDG_CACHE_HOME": str(self.base / "cache"),
                    # the database is refreshed on our own schedule; never refuse to work because it got older
                    "GRYPE_DB_VALIDATE_AGE": "false"})
        try:
            env.update(parse_env(self.s.vuln_tool_env))
        except ValueError:
            pass
        return env

    def grype(self) -> str:
        return (self.s.vuln_grype_path or "grype").strip() or "grype"

    async def update_db(self) -> None:
        self.base.mkdir(parents=True, exist_ok=True)
        await self.save_status(phase="updating the vulnerability database")
        try:
            await run_tool([self.grype(), "db", "update"], self.tool_env(), 30 * 60.0)
            await self.save_status(db_updated=time.time(), db_error=None)
        except ToolError as exc:
            msg = str(exc).replace("Settings › Unraid servers › Container packages", "Settings › Container vulnerabilities")
            await self.save_status(db_error=msg[:700], db_tried=time.time())
            log.warning("vulnerability database update failed: %s", msg)

    async def scan(self, key: str) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
        """Grype on the stored package list of one image: (distro, findings, database info)."""
        src = sbom_path(self.s, key)
        if not src.exists():
            raise ToolError("its package list has to be read again first (Unraid › Packages › Update on this image) - "
                            "the full list is kept from the moment the vulnerability check is switched on")
        self.base.mkdir(parents=True, exist_ok=True)
        plain = self.base / f"{safe_name(key)}.sbom.json"
        try:
            plain.write_bytes(gzip.decompress(src.read_bytes()))
            out = await run_tool([self.grype(), f"sbom:{plain}", "-o", "json", *shlex.split(self.s.vuln_grype_args or "")],
                                 self.tool_env(), max(1, self.s.vuln_timeout) * 60.0)
        except ToolError as exc:
            raise ToolError(str(exc).replace("Settings › Unraid servers › Container packages",
                                             "Settings › Container vulnerabilities")) from exc
        finally:
            plain.unlink(missing_ok=True)
        doc = json.loads(out)
        distro, findings = parse(doc)
        return distro, findings, ((doc.get("descriptor") or {}).get("db") or {})

    async def store(self, key: str, distro: dict[str, Any], findings: list[dict[str, Any]]) -> None:
        pool = db.pool()
        async with pool.acquire() as conn, conn.transaction():
            await conn.execute("CREATE TEMP TABLE _vf (LIKE vuln_findings INCLUDING DEFAULTS) ON COMMIT DROP")
            await conn.executemany(
                "INSERT INTO _vf (image_key, vuln_id, package, version, pkg_type, severity, cvss, epss, kev, fix_state, "
                "fix_versions, match_type, namespace, locations, description, url, detail) "
                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
                [(key, f["vuln_id"], f["package"], f["version"], f["pkg_type"], f["severity"], f["cvss"], f["epss"], f["kev"],
                  f["fix_state"], ", ".join(f["fix_versions"]), f["match_type"], f["namespace"], ", ".join(f["locations"]),
                  f["description"], f["url"], {"aliases": f["aliases"], "upstreams": f["upstreams"], "fix_versions": f["fix_versions"],
                                               "locations": f["locations"]}) for f in findings])
            await conn.execute(
                "INSERT INTO vuln_findings (image_key, vuln_id, package, version, pkg_type, severity, cvss, epss, kev, fix_state, "
                "fix_versions, match_type, namespace, locations, description, url, detail) "
                "SELECT image_key, vuln_id, package, version, pkg_type, severity, cvss, epss, kev, fix_state, fix_versions, "
                "match_type, namespace, locations, description, url, detail FROM _vf "
                "ON CONFLICT (image_key, vuln_id, package, version) DO UPDATE SET pkg_type = EXCLUDED.pkg_type, "
                "severity = EXCLUDED.severity, cvss = EXCLUDED.cvss, epss = EXCLUDED.epss, kev = EXCLUDED.kev, "
                "fix_state = EXCLUDED.fix_state, fix_versions = EXCLUDED.fix_versions, match_type = EXCLUDED.match_type, "
                "namespace = EXCLUDED.namespace, locations = EXCLUDED.locations, description = EXCLUDED.description, "
                "url = EXCLUDED.url, detail = EXCLUDED.detail, last_seen = now(), fixed_at = NULL")
            # no longer reported for this image: solved (an update, or the advisory was withdrawn)
            await conn.execute(
                "UPDATE vuln_findings v SET fixed_at = now(), counts = false WHERE image_key = $1 AND fixed_at IS NULL AND NOT EXISTS "
                "(SELECT 1 FROM _vf t WHERE t.vuln_id = v.vuln_id AND t.package = v.package AND t.version = v.version)", key)
            await conn.execute(
                "UPDATE image_packages SET vuln_at = now(), vuln_error = NULL, vuln_first_at = coalesce(vuln_first_at, now()), "
                "distro_id = $2, distro_version = $3 WHERE key = $1", key, distro.get("id") or None, distro.get("version") or None)

    async def evaluate(self) -> dict[str, Any]:
        """Apply the settings to every stored vulnerability (counts / why not) and raise or close the alerts."""
        from .detections import close_alerts, raise_alert
        s, pool = self.s, db.pool()
        rules = Rules(s)
        images = {r["key"]: dict(r) for r in await pool.fetch(
            "SELECT key, image, containers, distro_id, distro_version, vuln_first_at FROM image_packages")}
        rows = await pool.fetch(
            "SELECT image_key, vuln_id, package, version, pkg_type, severity, cvss, epss, kev, fix_state, match_type, "
            "namespace, detail, counts, why_not, first_seen, description FROM vuln_findings WHERE fixed_at IS NULL")
        changes: list[tuple[bool, str | None, str, str, str, str]] = []
        active: dict[str, list[dict[str, Any]]] = {}
        ctx = {k: image_context(v) for k, v in images.items()}
        now = datetime.now(timezone.utc)
        grace = timedelta(days=max(0, s.vuln_grace_days))
        total = 0
        for r in rows:
            f = dict(r)
            f.update({"fix_versions": [], "locations": [], **(f.pop("detail") or {})})
            image = ctx.get(f["image_key"])
            why = "the image is no longer used by a container" if image is None else rules.judge(f, image)
            counts = why is None
            if counts != r["counts"] or why != r["why_not"]:
                changes.append((counts, why, f["image_key"], f["vuln_id"], f["package"], f["version"]))
            if not counts:
                continue
            total += 1
            first = images[f["image_key"]].get("vuln_first_at")
            if grace and now - r["first_seen"] < grace:
                continue
            if s.vuln_baseline_first and first and r["first_seen"] <= first + timedelta(minutes=5):
                continue
            active.setdefault(f["image_key"], []).append(f)
        if changes:
            await pool.executemany("UPDATE vuln_findings SET counts = $1, why_not = $2 WHERE image_key = $3 AND vuln_id = $4 "
                                   "AND package = $5 AND version = $6", changes)
        if s.vuln_keep_fixed_days >= 0:
            await pool.execute("DELETE FROM vuln_findings WHERE fixed_at < now() - make_interval(days => $1)", s.vuln_keep_fixed_days)
        await pool.execute("DELETE FROM vuln_findings v WHERE NOT EXISTS (SELECT 1 FROM image_packages i WHERE i.key = v.image_key)")

        # ---- alerts
        def describe(fs: list[dict[str, Any]], limit: int = 15) -> str:
            fs = sorted(fs, key=lambda f: (-int(f["kev"]), -SEV_RANK.get(f["severity"], 0), -(f["epss"] or 0)))
            out = []
            for f in fs[:limit]:
                fix = f"fixed in {', '.join(f['fix_versions'])}" if f["fix_versions"] else f["fix_state"].replace("-", " ")
                extra = [f["severity"], *([f"CVSS {f['cvss']:g}"] if f["cvss"] is not None else []),
                         *([f"EPSS {f['epss']:g}%"] if f["epss"] is not None else []), *(["KNOWN EXPLOITED"] if f["kev"] else [])]
                out.append(f"• {f['vuln_id']} in {f['package']} {f['version']} ({f['pkg_type']}) - {', '.join(extra)} - {fix}")
            if len(fs) > limit:
                out.append(f"… and {len(fs) - limit} more")
            return "\n".join(out)

        want: dict[str, tuple[str, str, str, dict[str, Any], int]] = {}
        how = ("Update the container (Unraid › Docker › the container › Update / force update) once its maintainer "
               "released a fixed image. All vulnerabilities and why others do not count: Systems & devices › Unraid › "
               "Vulnerabilities. To silence one: Settings › Container vulnerabilities › Vulnerabilities to ignore.")
        mode = s.vuln_alert_mode
        if mode == "per image":
            for key, fs in active.items():
                if len(fs) < s.vuln_alert_min_count:
                    continue
                names = ", ".join(sorted({c.get("name") or "?" for c in ctx[key]["containers"]})) or "no container"
                want[f"image:{key}"] = (
                    rules.alert_severity(fs), f"{len(fs)} vulnerabilit{'y' if len(fs) == 1 else 'ies'} in {images[key]['image']} ({names})",
                    describe(fs) + "\n\n" + how, {"image": images[key]["image"], "containers": names, "vulns": len(fs),
                                                   "kev": sum(1 for f in fs if f["kev"])}, len(fs))
        elif mode == "per container":
            for key, fs in active.items():
                if len(fs) < s.vuln_alert_min_count:
                    continue
                for c in ctx[key]["containers"]:
                    if s.vuln_in_use == "running" and str(c.get("state") or "").lower() != "running":
                        continue
                    cname = f"{c.get('name')} on {c.get('server')}"
                    want[f"container:{c.get('server')}:{c.get('name')}"] = (
                        rules.alert_severity(fs), f"{len(fs)} vulnerabilit{'y' if len(fs) == 1 else 'ies'} in container {cname}",
                        f"Image {images[key]['image']}\n" + describe(fs) + "\n\n" + how,
                        {"image": images[key]["image"], "container": c.get("name"), "server": c.get("server"), "vulns": len(fs)},
                        len(fs))
        elif mode == "summary":
            every = [f for fs in active.values() for f in fs]
            if len(every) >= s.vuln_alert_min_count:
                per = "\n".join(f"{images[k]['image']}: {len(fs)}" for k, fs in sorted(active.items(), key=lambda x: -len(x[1])))
                want["summary"] = (rules.alert_severity(every),
                                   f"{len(every)} vulnerabilities in {len(active)} container image(s)",
                                   per + "\n\n" + describe(every, 10) + "\n\n" + how, {"vulns": len(every), "images": len(active)},
                                   len(every))
        for fp, (sev, title, desc, data, n) in want.items():
            await raise_alert("container_vuln", sev, title, fp, desc, data=data, count=n, mode="max")
        open_fps = [r["fingerprint"] for r in await pool.fetch(
            "SELECT fingerprint FROM alerts WHERE rule = 'container_vuln' AND status <> 'closed'")]
        gone = [fp for fp in open_fps if fp not in want]
        if gone:
            await close_alerts("container_vuln", gone, "nothing that counts is left (updated, ignored, or the settings changed)")
        return {"counting": total, "alerting": sum(len(v) for v in active.values()), "images": len(images)}

    async def tick(self) -> None:
        s = self.s
        if not s.vuln_enabled:
            return
        pool = db.pool()
        req = await db.kv_get("vulns:request")
        if req:
            await pool.execute("DELETE FROM kv WHERE key = 'vulns:request'")
        req = req or {}
        if not s.pkg_enabled:
            await self.save_status(error="Container packages are off: switch on Settings › Unraid servers › Container packages "
                                         "first - the vulnerability check uses its package lists.")
            return
        db_age = time.time() - float(self.status.get("db_updated") or 0)
        tried = time.time() - float(self.status.get("db_tried") or 0)
        if req.get("db") or not self.status.get("db_updated") and tried > 3600 or \
                (s.vuln_db_update_hours and db_age > s.vuln_db_update_hours * 3600 and tried > 3600):
            await self.save_status(running=True)
            await self.update_db()
        rules = Rules(s)
        rows = [dict(r) for r in await pool.fetch(
            "SELECT key, image, containers, status, vuln_at, read_at FROM image_packages WHERE status = 'ok' ORDER BY vuln_at NULLS FIRST")]
        todo = []
        for r in rows:
            if rules.image_reason(image_context(r)):
                continue  # ignored / not running: not even matched
            due = r["vuln_at"] is None or (r["read_at"] and r["read_at"] > r["vuln_at"]) or \
                time.time() - r["vuln_at"].timestamp() > s.vuln_scan_hours * 3600
            if req.get("all") or req.get("image") == r["key"] or due:
                todo.append(r)
        scanned = 0
        if todo and self.status.get("db_updated"):
            await self.save_status(running=True, error=None)
            for i, r in enumerate(todo, 1):
                await self.save_status(phase=f"checking {r['image']} ({i}/{len(todo)})")
                try:
                    distro, findings, dbinfo = await self.scan(r["key"])
                    await self.store(r["key"], distro, findings)
                    scanned += 1
                    if dbinfo:
                        self.status["db"] = {k: dbinfo.get(k) for k in ("built", "schemaVersion", "status") if k in dbinfo} or dbinfo
                except (ToolError, ValueError, OSError) as exc:
                    await pool.execute("UPDATE image_packages SET vuln_error = $2, vuln_at = now() WHERE key = $1",
                                       r["key"], str(exc)[:1000])
                    log.warning("vulnerability check of %s failed: %s", r["image"], exc)
        elif todo:
            await self.save_status(error="The vulnerability database could not be downloaded yet: " +
                                         str(self.status.get("db_error") or "unknown reason"))
        sig = rules.signature() + "|" + hashlib.sha256(json.dumps(
            [(r["key"], sorted((c.get("name"), c.get("state")) for c in r["containers"] or [])) for r in rows],
            default=str).encode()).hexdigest()[:16]
        if scanned or req or sig != self.status.get("signature"):
            summary = await self.evaluate()
            await self.save_status(signature=sig, last_run=time.time(), **summary)
        if self.status.get("running") or self.status.get("phase"):
            await self.save_status(running=False, phase=None)

    async def run(self) -> None:
        self.status = await db.kv_get("vulns:status", {}) or {}
        if self.status.get("running"):
            await self.save_status(running=False, phase=None)
        while True:
            try:
                await self.tick()
            except Exception as exc:
                log.exception("vulnerability check loop failed")
                try:
                    await self.save_status(running=False, phase=None, error=f"{type(exc).__name__}: {exc}"[:600])
                except Exception:  # noqa: BLE001
                    pass
            try:
                await asyncio.wait_for(self.wake.wait(), 60)
            except asyncio.TimeoutError:
                pass
            self.wake.clear()
