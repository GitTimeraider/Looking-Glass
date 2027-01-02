"""Scheduled, encrypted backups of Looking Glass itself (Settings › Own backups).

The same backup as the one made by hand (backup.py: database + encryption key), but written to a folder on a schedule,
encrypted with your passphrase, read back to prove it can be restored, and rotated. Without a passphrase nothing is
written: the file holds the key to every stored credential.

File format (.lgbackup): MAGIC, 16 bytes salt, 7 bytes nonce prefix, then chunks of 1 MiB, each AES-256-GCM encrypted
with key = scrypt(passphrase, salt) and nonce = prefix + 4 bytes counter + 1 byte "last chunk" (the STREAM construction:
a chunk that is changed, moved, missing or cut off is noticed). Restore: cli.py asks for the passphrase.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import secrets
import shutil
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import backup, db
from .config import Settings

log = logging.getLogger(__name__)

MAGIC = b"LGBACKUP1\n"
CHUNK = 1 << 20
SUFFIX = ".lgbackup"
NAME = re.compile(r"looking-glass-auto-(full|config)-\d{8}-\d{6}\.lgbackup")
MIN_PASSPHRASE = 12
RETRY = 3600.0  # after a failure
_lock = asyncio.Lock()
RUNNING: dict[str, Any] = {}  # progress of the backup being made, empty = none


class BackupError(ValueError):
    """Why no backup was made, readable."""


# -------------------------------------------------------------- encryption ---
def _key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=1 << 15, r=8, p=1, maxmem=1 << 26, dklen=32)


def encrypt_file(src: Path, dst: Path, passphrase: str) -> None:
    salt, prefix = secrets.token_bytes(16), secrets.token_bytes(7)
    aes, head = AESGCM(_key(passphrase, salt)), MAGIC + salt + prefix
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out, src.open("rb") as fh:
        out.write(head)
        n, block = 0, fh.read(CHUNK)
        while True:
            following = fh.read(CHUNK)
            last = not following
            out.write(aes.encrypt(prefix + n.to_bytes(4, "big") + bytes([last]), block, head))
            if last:
                break
            n, block = n + 1, following
        out.flush()
        os.fsync(out.fileno())


def is_encrypted(path: str | Path) -> bool:
    with open(path, "rb") as fh:
        return fh.read(len(MAGIC)) == MAGIC


def decrypt_file(src: Path, dst: Path, passphrase: str) -> None:
    """Raises ValueError when the passphrase is wrong or the file is damaged (dst is removed then)."""
    size = CHUNK + 16
    try:
        with src.open("rb") as fh:
            head = fh.read(len(MAGIC) + 23)
            if not head.startswith(MAGIC) or len(head) < len(MAGIC) + 23:
                raise ValueError("this is not an encrypted Looking Glass backup")
            salt, prefix = head[len(MAGIC):-7], head[-7:]
            aes = AESGCM(_key(passphrase, salt))
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                n, block = 0, fh.read(size)
                while True:
                    following = fh.read(size)
                    last = not following
                    try:
                        out.write(aes.decrypt(prefix + n.to_bytes(4, "big") + bytes([last]), block, head))
                    except InvalidTag as exc:
                        raise ValueError("wrong passphrase, or the file is damaged" if n == 0 else
                                         "the file is damaged or incomplete") from exc
                    if last:
                        break
                    n, block = n + 1, following
    except ValueError:
        dst.unlink(missing_ok=True)
        raise


def verify(path: Path, passphrase: str) -> dict[str, Any]:
    """Read the whole backup back: it can be decrypted, unpacked and has every table. Returns its manifest."""
    tmp = backup.tmp_root() / f"verify-{secrets.token_hex(4)}.tar.gz"
    try:
        decrypt_file(path, tmp, passphrase)
        with tarfile.open(tmp, "r:gz") as tar:
            names = {m.name for m in tar}  # reads to the end: a damaged archive raises
            m = backup.read_manifest(tar)
        missing = [t for t in m["tables"] if f"tables/{t}.csv" not in names]
        if missing or "lookingglass.key" not in names:
            raise ValueError(f"the backup is incomplete ({', '.join(missing) or 'no encryption key'})")
        return m
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ValueError(f"the backup cannot be read back: {exc}") from exc
    finally:
        tmp.unlink(missing_ok=True)


# ------------------------------------------------------------------- files ---
def folder(s: Any) -> Path:
    return Path(s.backup_auto_dir.strip() or Path(s.data_dir) / "backups")


def files(s: Any) -> list[dict[str, Any]]:
    """The backups in the folder, newest first. Only files this module made; anything else is never listed or deleted."""
    out = []
    try:
        for p in folder(s).iterdir():
            if (m := NAME.fullmatch(p.name)) and p.is_file() and not p.is_symlink():
                st = p.stat()
                out.append({"name": p.name, "kind": m[1], "size": st.st_size,
                            "at": datetime.strptime(p.name[-24:-9], "%Y%m%d-%H%M%S").replace(tzinfo=timezone.utc).isoformat()})
    except OSError:
        return []
    return sorted(out, key=lambda f: f["at"], reverse=True)


def path_of(s: Any, name: str) -> Path:
    if not any(f["name"] == name for f in files(s)):
        raise BackupError("That backup does not exist (any more).")
    return folder(s) / name


def rotate(s: Any) -> list[str]:
    gone = [f["name"] for f in files(s)[max(1, s.backup_auto_keep):]]
    for name in gone:
        (folder(s) / name).unlink(missing_ok=True)
    return gone


# ---------------------------------------------------------------- schedule ---
def problem(s: Any) -> str | None:
    """What keeps the scheduled backup from running."""
    if len(s.backup_auto_passphrase or "") < MIN_PASSPHRASE:
        return f"Set a passphrase of at least {MIN_PASSPHRASE} characters: the backup is encrypted with it"
    return None


def due(s: Any, last_ok: float, now: datetime) -> bool:
    """now: in the time zone of Settings. At the set hour, every N days - later the same day when it was missed."""
    slot = now.replace(hour=s.backup_auto_hour, minute=0, second=0, microsecond=0)
    if slot > now:
        slot -= timedelta(days=1)
    last = datetime.fromtimestamp(last_ok, now.tzinfo)
    return last < slot and (slot.date() - last.date()).days >= s.backup_auto_days or not last_ok


async def make(s: Settings) -> dict[str, Any]:
    """Make one backup now: create, encrypt, read back, rotate. Raises BackupError / OSError / ValueError."""
    if _lock.locked():
        raise BackupError("A backup is already being made.")
    async with _lock:
        if why := problem(s):
            raise BackupError(why + ".")
        target = folder(s)
        plain = part = None
        started = time.time()
        RUNNING.update(step="starting", at=started)
        try:
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            passphrase, kind = s.backup_auto_passphrase, s.backup_auto_kind
            plain = await backup.create(s.data_dir, kind, RUNNING)
            size = plain.stat().st_size
            if shutil.disk_usage(target).free < size * 1.05 + (16 << 20):
                raise BackupError(f"Not enough free space in {target} for a backup of {size / 2 ** 20:,.0f} MB.")
            name = f"looking-glass-auto-{kind}-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}{SUFFIX}"
            part = target / f".{name}.part"
            RUNNING.update(step="encrypting")
            await asyncio.to_thread(encrypt_file, plain, part, passphrase)
            plain.unlink(missing_ok=True)
            RUNNING.update(step="reading it back")
            manifest = await asyncio.to_thread(verify, part, passphrase)
            os.replace(part, target / name)
            removed = rotate(s)
            return {"file": name, "size": (target / name).stat().st_size, "tables": len(manifest["tables"]), "removed": removed,
                    "seconds": round(time.time() - started, 1)}
        finally:
            for p in (plain, part):
                if p:
                    p.unlink(missing_ok=True)
            RUNNING.clear()


async def run(s: Settings) -> dict[str, Any]:
    """make() with its result remembered and an alert when it fails. Returns the status."""
    from .detections import close_alerts, raise_alert
    status = dict(await db.kv_get("autobackup:status", {}) or {})
    status["last_try"] = time.time()
    try:
        status.update(error=None, last_ok=time.time(), result=await make(s))
        log.info("own backup %s made (%s bytes)", status["result"]["file"], status["result"]["size"])
        await close_alerts("own_backup_failed", ["own_backup"], "a new backup was made and read back")
    except Exception as exc:  # noqa: BLE001 - shown in Settings and as an alert; tried again in an hour
        status["error"] = str(exc)[:400] if isinstance(exc, (BackupError, ValueError)) else f"{type(exc).__name__}: {exc}"[:400]
        log.warning("own backup failed: %s", status["error"])
        old = status.get("last_ok") or 0
        late = old and time.time() - old > 3 * s.backup_auto_days * 86400
        await raise_alert("own_backup_failed", "high" if late else "medium", "Looking Glass could not back itself up", "own_backup",
                          f"{status['error']}\n\nLast good backup: " +
                          (datetime.fromtimestamp(old, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if old else "none yet") +
                          ". It is tried again every hour. Settings › Own backups.", mode="max")
    await db.kv_set("autobackup:status", status)
    return status


async def loop(s: Settings) -> None:
    await asyncio.sleep(90)
    while True:
        try:
            status = await db.kv_get("autobackup:status", {}) or {}
            if s.backup_auto:
                try:
                    tz: Any = ZoneInfo(s.timezone or "UTC")
                except Exception:  # noqa: BLE001
                    tz = timezone.utc
                waiting = status.get("error") and time.time() - (status.get("last_try") or 0) < RETRY
                if not waiting and not _lock.locked() and due(s, status.get("last_ok") or 0, datetime.now(tz)):
                    await run(s)
        except Exception:  # noqa: BLE001
            log.exception("own backup schedule failed")
        await asyncio.sleep(60)
