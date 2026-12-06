"""WAL-safe backups, optional AES-256-GCM encrypted exports, scheduling, pruning, and hardened restore."""

from __future__ import annotations

import asyncio
import base64
import fcntl
import hashlib
import io
import json
import logging
import os
import shutil
import sqlite3
import struct
import tarfile
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from sqlalchemy.engine import Engine

from config import APP_VERSION, Settings
from database import (
    AuditLogDB,
    create_session_factory,
    get_app_settings,
    set_app_settings,
    setting_bool,
    setting_int,
    utc_now_iso,
)
from migrations import CURRENT_SCHEMA_VERSION, run_migrations
from security import is_safe_asset_filename, is_safe_backup_filename, is_safe_original_asset_filename

logger = logging.getLogger("opensigweave.backups")

ENC_MAGIC = b"OSWENC1\n"
MIN_PASSPHRASE_LENGTH = 12
ALLOWED_BRANDING_FILES = {"logo.png", "favicon.ico", "settings.json"}

BACKUP_RESTORE_LOCK = threading.RLock()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _sqlite_db_path(db_engine: Engine) -> Path:
    db_file = db_engine.url.database
    if not db_file or db_file == ":memory:":
        raise RuntimeError("Backup and restore require a file-backed SQLite database.")
    return Path(str(db_file)).resolve()


def _is_allowed_archive_member(rel_path: str) -> bool:
    if not rel_path or rel_path.startswith("/") or rel_path.startswith("\\") or "\x00" in rel_path:
        return False
    parts = Path(rel_path).parts
    if ".." in parts:
        return False
    if rel_path in {"manifest.json", "opensigweave.db", ".env"}:
        return True
    if len(parts) == 2 and parts[0] == "branding" and parts[1] in ALLOWED_BRANDING_FILES:
        return True
    if len(parts) == 2 and parts[0] == "assets":
        fname = parts[1]
        return is_safe_asset_filename(fname) or is_safe_original_asset_filename(fname)
    return False


def _tar_strip_metadata(tarinfo: tarfile.TarInfo) -> tarfile.TarInfo:
    tarinfo.uid = 0
    tarinfo.gid = 0
    tarinfo.uname = "root"
    tarinfo.gname = "root"
    return tarinfo


def is_branding_dir_writable(branding_dir: Path) -> bool:
    """Return True if branding_dir exists (or can be created) and accepts file writes."""
    try:
        branding_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".write-test-", dir=str(branding_dir))
        os.close(fd)
        Path(tmp_name).unlink(missing_ok=True)
        return True
    except OSError:
        return False


def create_backup_archive(
    settings: Settings,
    db_engine: Engine,
    *,
    trigger: str,
    include_env: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Build a verified WAL-safe .tar.gz backup archive in memory and return (bytes, manifest)."""
    clean_trigger = "".join(ch for ch in (trigger or "manual").lower() if ch.isalnum() or ch == "-") or "manual"
    src_db_path = _sqlite_db_path(db_engine)
    if not src_db_path.is_file():
        raise RuntimeError("Database file does not exist.")

    with BACKUP_RESTORE_LOCK, tempfile.TemporaryDirectory(prefix="osw-bak-") as tmp_dir_str:
        staging = Path(tmp_dir_str)
        staged_db = staging / "opensigweave.db"

        src_conn = sqlite3.connect(str(src_db_path), timeout=10.0)
        dst_conn = sqlite3.connect(str(staged_db))
        try:
            src_conn.backup(dst_conn)
            integrity_row = dst_conn.execute("PRAGMA integrity_check").fetchone()
            if not integrity_row or str(integrity_row[0]).lower() != "ok":
                raise RuntimeError("Snapshot SQLite integrity verification failed.")
            row_ver = dst_conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
            schema_version = int(row_ver[0]) if row_ver else CURRENT_SCHEMA_VERSION
        finally:
            dst_conn.close()
            src_conn.close()

        staged_assets_dir = staging / "assets"
        staged_assets_dir.mkdir(parents=True, exist_ok=True)
        asset_count = 0
        if settings.assets_dir.is_dir():
            for entry in sorted(settings.assets_dir.iterdir(), key=lambda p: p.name):
                if entry.is_file() and (
                    is_safe_asset_filename(entry.name) or is_safe_original_asset_filename(entry.name)
                ):
                    shutil.copy2(entry, staged_assets_dir / entry.name)
                    asset_count += 1

        staged_branding_dir = staging / "branding"
        staged_branding_dir.mkdir(parents=True, exist_ok=True)
        branding_files: list[str] = []
        if settings.branding_dir.is_dir():
            for name in sorted(ALLOWED_BRANDING_FILES):
                candidate = settings.branding_dir / name
                if candidate.is_file():
                    shutil.copy2(candidate, staged_branding_dir / name)
                    branding_files.append(name)

        env_included = False
        if include_env and settings.env_file_path.is_file():
            shutil.copy2(settings.env_file_path, staging / ".env")
            env_included = True

        file_hashes: dict[str, dict[str, Any]] = {}
        for item in sorted(staging.rglob("*"), key=lambda p: p.as_posix()):
            if item.is_file():
                rel = item.relative_to(staging).as_posix()
                file_hashes[rel] = {
                    "sha256": _sha256_file(item),
                    "size_bytes": item.stat().st_size,
                }

        manifest: dict[str, Any] = {
            "format_version": 1,
            "app_version": APP_VERSION,
            "schema_version": schema_version,
            "created_at": utc_now_iso(),
            "trigger": clean_trigger,
            "includes_env": env_included,
            "asset_count": asset_count,
            "branding_files": branding_files,
            "files": file_hashes,
        }
        manifest_path = staging / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tar:
            tar.add(manifest_path, arcname="manifest.json", filter=_tar_strip_metadata)
            for rel in sorted(file_hashes.keys()):
                tar.add(staging / rel, arcname=rel, filter=_tar_strip_metadata)

        return tar_buf.getvalue(), manifest


def save_backup_to_disk(
    settings: Settings,
    db_engine: Engine,
    *,
    trigger: str = "manual",
) -> dict[str, Any]:
    """Create a data-only .tar.gz backup archive (never containing .env) and save to DATA_DIR/backups."""
    clean_trigger = "".join(ch for ch in (trigger or "manual").lower() if ch.isalnum() or ch == "-") or "manual"
    with BACKUP_RESTORE_LOCK:
        archive_bytes, manifest = create_backup_archive(
            settings,
            db_engine,
            trigger=clean_trigger,
            include_env=False,
        )
        settings.backups_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(settings.backups_dir, 0o700)
        except OSError:
            pass

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        filename = f"osw-backup-{stamp}-{clean_trigger}.tar.gz"
        dest_path = settings.backups_dir / filename
        counter = 1
        while dest_path.exists():
            filename = f"osw-backup-{stamp}-{counter}-{clean_trigger}.tar.gz"
            dest_path = settings.backups_dir / filename
            counter += 1

        fd, tmp_name = tempfile.mkstemp(prefix=".bak-", dir=str(settings.backups_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(archive_bytes)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, dest_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

        return {
            "filename": filename,
            "size_bytes": len(archive_bytes),
            "created_at": manifest["created_at"],
            "trigger": clean_trigger,
            "app_version": manifest["app_version"],
            "schema_version": manifest["schema_version"],
            "asset_count": manifest["asset_count"],
            "branding_files": manifest["branding_files"],
            "includes_env": False,
        }


def encrypt_backup_bytes(tar_gz_bytes: bytes, passphrase: str, *, includes_env: bool) -> bytes:
    """Encrypt a backup tarball using scrypt + AES-256-GCM authenticated encryption."""
    if not passphrase or len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long.")

    salt = os.urandom(16)
    nonce = os.urandom(12)
    n_param, r_param, p_param = 2**15, 8, 1
    kdf = Scrypt(salt=salt, length=32, n=n_param, r=r_param, p=p_param)
    key = kdf.derive(passphrase.encode("utf-8"))

    header = {
        "v": 1,
        "kdf": "scrypt",
        "n": n_param,
        "r": r_param,
        "p": p_param,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "includes_env": bool(includes_env),
        "created_at": utc_now_iso(),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, tar_gz_bytes, associated_data=header_bytes)
    return ENC_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes + ciphertext


def decrypt_backup_bytes(raw_bytes: bytes, passphrase: str) -> tuple[bytes, dict[str, Any]]:
    """Decrypt and authenticate an .oswbak.enc encrypted backup archive."""
    if not raw_bytes.startswith(ENC_MAGIC):
        raise ValueError("Not a valid OpenSigWeave encrypted backup.")
    if not passphrase:
        raise ValueError("Passphrase is required to decrypt this backup.")

    offset = len(ENC_MAGIC)
    if len(raw_bytes) < offset + 4:
        raise ValueError("Encrypted backup header is truncated.")
    (header_len,) = struct.unpack(">I", raw_bytes[offset : offset + 4])
    offset += 4
    if header_len <= 0 or header_len > 8192 or len(raw_bytes) < offset + header_len + 16:
        raise ValueError("Encrypted backup header is malformed.")

    header_bytes = raw_bytes[offset : offset + header_len]
    ciphertext = raw_bytes[offset + header_len :]
    try:
        header = json.loads(header_bytes.decode("utf-8"))
        if header.get("kdf") != "scrypt":
            raise ValueError("Unsupported key derivation function.")
        n_param = int(header["n"])
        r_param = int(header["r"])
        p_param = int(header["p"])
        if n_param < 16384 or n_param > 2**18 or r_param < 1 or r_param > 16 or p_param < 1 or p_param > 4:
            raise ValueError("Invalid scrypt parameters.")
        salt = base64.b64decode(header["salt"])
        nonce = base64.b64decode(header["nonce"])
    except Exception as exc:
        raise ValueError("Corrupted encrypted backup metadata.") from exc

    kdf = Scrypt(salt=salt, length=32, n=n_param, r=r_param, p=p_param)
    key = kdf.derive(passphrase.encode("utf-8"))
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, associated_data=header_bytes)
    except InvalidTag as exc:
        raise ValueError("Invalid passphrase or corrupted encrypted backup.") from exc

    return plaintext, header


def _read_manifest_from_file(path: Path) -> Optional[dict[str, Any]]:
    try:
        with tarfile.open(path, mode="r:gz") as tar:
            member = tar.getmember("manifest.json")
            if not member.isfile() or member.size > 5 * 1024 * 1024:
                return None
            extracted = tar.extractfile(member)
            if not extracted:
                return None
            return json.loads(extracted.read().decode("utf-8"))
    except Exception:
        return None


def list_stored_backups(settings: Settings) -> list[dict[str, Any]]:
    """Return metadata for stored backups in DATA_DIR/backups, newest first."""
    if not settings.backups_dir.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for entry in settings.backups_dir.iterdir():
        if not entry.is_file() or not is_safe_backup_filename(entry.name):
            continue
        stat = entry.stat()
        manifest = _read_manifest_from_file(entry) or {}
        trigger = manifest.get("trigger")
        if not trigger:
            stem = entry.name[:-7]  # strip .tar.gz
            trigger = stem.rsplit("-", 1)[-1] if "-" in stem else "unknown"
        items.append(
            {
                "filename": entry.name,
                "size_bytes": stat.st_size,
                "created_at": manifest.get("created_at")
                or datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "trigger": trigger,
                "app_version": manifest.get("app_version", "unknown"),
                "schema_version": manifest.get("schema_version", 0),
                "asset_count": manifest.get("asset_count", 0),
                "branding_files": manifest.get("branding_files", []),
                "includes_env": bool(manifest.get("includes_env", False)),
            }
        )
    items.sort(key=lambda x: (x["created_at"], x["filename"]), reverse=True)
    return items


def prune_scheduled_backups(settings: Settings, keep_count: int) -> int:
    """Prune oldest scheduled backups beyond retention count (manual backups are never deleted)."""
    keep = max(int(keep_count), 1)
    if not settings.backups_dir.is_dir():
        return 0
    all_backups = list_stored_backups(settings)
    scheduled = [b for b in all_backups if b["trigger"] == "scheduled"]
    removed = 0
    for stale in scheduled[keep:]:
        target = settings.backups_dir / stale["filename"]
        if target.is_file():
            target.unlink(missing_ok=True)
            removed += 1

    # Also cap safety snapshots so repeated restores/updates cannot exhaust disk.
    safety = [b for b in all_backups if b["trigger"] in {"pre-restore", "pre-update"}]
    for stale in safety[10:]:
        target = settings.backups_dir / stale["filename"]
        if target.is_file():
            target.unlink(missing_ok=True)
            removed += 1
    return removed


def _stage_and_verify_archive(
    settings: Settings,
    raw_bytes: bytes,
    staging: Path,
    *,
    passphrase: Optional[str] = None,
) -> tuple[dict[str, Any], int, bool]:
    """Safely unpack and verify checksums/SQLite integrity of an uploaded or stored archive inside `staging`."""
    if not raw_bytes:
        raise ValueError("Uploaded backup archive is empty.")
    if len(raw_bytes) > settings.max_backup_upload_bytes:
        raise ValueError("Backup archive exceeds maximum upload limit.")

    archive_bytes = raw_bytes
    was_encrypted = raw_bytes.startswith(ENC_MAGIC)
    if was_encrypted:
        archive_bytes, _enc_header = decrypt_backup_bytes(raw_bytes, passphrase or "")

    total_uncompressed = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
            for member in tar.getmembers():
                clean_name = member.name
                while clean_name.startswith("./"):
                    clean_name = clean_name[2:]
                clean_name = clean_name.rstrip("/")
                if member.isdir() and clean_name in {"", ".", "assets", "branding"}:
                    continue
                if not member.isfile():
                    raise ValueError(f"Unsafe or non-regular tar member rejected: {member.name}")
                if not _is_allowed_archive_member(clean_name):
                    raise ValueError(f"Disallowed file path in backup archive: {member.name}")
                if member.size < 0:
                    raise ValueError("Invalid negative member size.")
                total_uncompressed += int(member.size)
                if total_uncompressed > settings.max_backup_uncompressed_bytes:
                    raise ValueError("Backup archive exceeds maximum uncompressed size limit.")

                extracted = tar.extractfile(member)
                if extracted is None:
                    raise ValueError(f"Failed to read archive member: {clean_name}")
                out_file = (staging / clean_name).resolve()
                if staging.resolve() not in out_file.parents and out_file != staging.resolve():
                    raise ValueError("Archive path traversal rejected.")
                out_file.parent.mkdir(parents=True, exist_ok=True)
                with out_file.open("wb") as out_handle:
                    shutil.copyfileobj(extracted, out_handle, length=65536)
    except tarfile.TarError as exc:
        raise ValueError("Invalid or corrupted .tar.gz backup archive.") from exc

    manifest_path = staging / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("Backup archive is missing manifest.json.")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        files_meta = manifest["files"]
        schema_version = int(manifest.get("schema_version", 0))
    except Exception as exc:
        raise ValueError("Backup manifest.json is invalid.") from exc

    if not isinstance(files_meta, dict):
        raise ValueError("Backup manifest.json files index is invalid.")

    if schema_version > CURRENT_SCHEMA_VERSION:
        raise ValueError(
            f"Backup was created by a newer schema version (v{schema_version}) than this server supports (v{CURRENT_SCHEMA_VERSION})."
        )

    for rel_path, meta in files_meta.items():
        if not _is_allowed_archive_member(rel_path) or rel_path == "manifest.json":
            raise ValueError(f"Unexpected file listed in manifest: {rel_path}")
        candidate = staging / rel_path
        if not candidate.is_file():
            raise ValueError(f"Backup archive is missing expected file: {rel_path}")
        expected_hash = str((meta or {}).get("sha256", "")).lower()
        actual_hash = _sha256_file(candidate)
        if not expected_hash or actual_hash != expected_hash:
            raise ValueError(f"Checksum mismatch for {rel_path}.")

    staged_db = staging / "opensigweave.db"
    if not staged_db.is_file():
        raise ValueError("Backup archive is missing opensigweave.db.")

    conn = sqlite3.connect(str(staged_db))
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
        if not row or str(row[0]).lower() != "ok":
            raise ValueError("Restored SQLite database failed integrity check.")
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if not {"domains", "user_overrides"}.issubset(tables):
            raise ValueError("Database inside archive does not look like an OpenSigWeave database.")
    finally:
        conn.close()

    return manifest, schema_version, was_encrypted


def inspect_backup_archive(
    settings: Settings,
    raw_bytes: bytes,
    *,
    passphrase: Optional[str] = None,
) -> dict[str, Any]:
    """Inspect and verify a backup archive in isolation without touching live server state."""
    with tempfile.TemporaryDirectory(prefix="osw-inspect-") as tmp_dir_str:
        staging = Path(tmp_dir_str)
        manifest, schema_version, was_encrypted = _stage_and_verify_archive(
            settings,
            raw_bytes,
            staging,
            passphrase=passphrase,
        )
        conn = sqlite3.connect(str(staging / "opensigweave.db"))
        try:
            tables = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            def _count(tbl: str) -> int:
                if tbl not in tables:
                    return 0
                r = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()
                return int(r[0]) if r else 0

            domain_count = _count("domains")
            override_count = _count("user_overrides")
            asset_count = _count("assets")
            delegated_user_count = _count("delegated_users")
            local_profile_count = _count("local_profiles")
        finally:
            conn.close()

        staged_branding = staging / "branding"
        branding_files = (
            sorted(p.name for p in staged_branding.iterdir() if p.is_file())
            if staged_branding.is_dir()
            else []
        )
        return {
            "valid": True,
            "encrypted": was_encrypted,
            "app_version": manifest.get("app_version", "unknown"),
            "schema_version": schema_version,
            "compatible": schema_version <= CURRENT_SCHEMA_VERSION,
            "created_at": manifest.get("created_at", ""),
            "trigger": manifest.get("trigger", "unknown"),
            "has_env": (staging / ".env").is_file(),
            "domain_count": domain_count,
            "override_count": override_count,
            "asset_count": asset_count,
            "delegated_user_count": delegated_user_count,
            "local_profile_count": local_profile_count,
            "branding_files": branding_files,
            "branding_writable": is_branding_dir_writable(settings.branding_dir),
        }


def restore_backup_archive(
    settings: Settings,
    db_engine: Engine,
    raw_bytes: bytes,
    *,
    passphrase: Optional[str] = None,
    restore_branding: bool = True,
    restore_env: bool = False,
) -> dict[str, Any]:
    """Validate and restore DB, assets, branding, and optional .env from a backup archive."""
    db_path = _sqlite_db_path(db_engine)
    warnings: list[str] = []

    with BACKUP_RESTORE_LOCK, tempfile.TemporaryDirectory(prefix="osw-restore-") as tmp_dir_str:
        staging = Path(tmp_dir_str)
        manifest, schema_version, _was_encrypted = _stage_and_verify_archive(
            settings,
            raw_bytes,
            staging,
            passphrase=passphrase,
        )
        staged_db = staging / "opensigweave.db"

        # Always capture a safety snapshot of current live state before overwriting.
        safety = save_backup_to_disk(settings, db_engine, trigger="pre-restore")

        # Swap SQLite DB cleanly after disposing pooled connections.
        db_engine.dispose()
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{db_path}{suffix}")
            if sidecar.exists():
                sidecar.unlink(missing_ok=True)
        tmp_db_dest = db_path.parent / f".restore-db-{os.getpid()}.tmp"
        shutil.copy2(staged_db, tmp_db_dest)
        os.replace(tmp_db_dest, db_path)
        run_migrations(db_engine)

        # Swap assets directory atomically via staged replacement.
        staged_assets = staging / "assets"
        settings.assets_dir.mkdir(parents=True, exist_ok=True)
        if staged_assets.is_dir():
            for existing in list(settings.assets_dir.iterdir()):
                if existing.is_file() and (
                    is_safe_asset_filename(existing.name) or is_safe_original_asset_filename(existing.name)
                ):
                    existing.unlink(missing_ok=True)
            for item in staged_assets.iterdir():
                if item.is_file() and (
                    is_safe_asset_filename(item.name) or is_safe_original_asset_filename(item.name)
                ):
                    shutil.copy2(item, settings.assets_dir / item.name)
                    os.chmod(settings.assets_dir / item.name, 0o644)

        # Restore branding directory if requested and writable.
        branding_restored = False
        staged_branding = staging / "branding"
        if restore_branding and staged_branding.is_dir():
            if is_branding_dir_writable(settings.branding_dir):
                for name in ALLOWED_BRANDING_FILES:
                    dest_file = settings.branding_dir / name
                    src_file = staged_branding / name
                    if src_file.is_file():
                        shutil.copy2(src_file, dest_file)
                        os.chmod(dest_file, 0o644)
                    elif dest_file.is_file():
                        dest_file.unlink(missing_ok=True)
                branding_restored = True
            else:
                warnings.append(
                    f"Branding directory '{settings.branding_dir}' is mounted read-only; database and assets were restored, but branding files were skipped."
                )

        # Optionally handle .env restoration if included in encrypted backup and requested.
        env_restored = False
        env_manual_required = False
        env_text: Optional[str] = None
        staged_env = staging / ".env"
        if staged_env.is_file() and restore_env:
            raw_env_text = staged_env.read_text(encoding="utf-8", errors="replace")
            target_env = settings.env_file_path
            can_write_env = False
            if target_env.exists():
                can_write_env = os.access(target_env, os.W_OK)
            elif target_env.parent.is_dir():
                can_write_env = os.access(target_env.parent, os.W_OK)

            if settings.deploy_mode == "bare_metal" and can_write_env:
                fd, tmp_env = tempfile.mkstemp(prefix=".env-tmp-", dir=str(target_env.parent))
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(raw_env_text)
                os.chmod(tmp_env, 0o600)
                os.replace(tmp_env, target_env)
                env_restored = True
                warnings.append(".env file was restored; restart OpenSigWeave for environment variable changes to take effect.")
            else:
                env_manual_required = True
                env_text = raw_env_text
                warnings.append(
                    f"Target .env path '{target_env}' is not writable from this process. Apply the decrypted .env manually and restart the service."
                )

        return {
            "status": "restored",
            "pre_restore_backup": safety["filename"],
            "restored_app_version": manifest.get("app_version", "unknown"),
            "restored_schema_version": schema_version,
            "branding_restored": branding_restored,
            "env_included_in_archive": staged_env.is_file(),
            "env_restored": env_restored,
            "env_manual_required": env_manual_required,
            "env_text": env_text,
            "warnings": warnings,
        }


def _parse_iso_utc(raw: str) -> Optional[datetime]:
    if not raw:
        return None
    try:
        return datetime.strptime(raw.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def is_scheduled_backup_due(settings_map: dict[str, str], now: Optional[datetime] = None) -> bool:
    """Return True if scheduled automatic backup should execute at `now`."""
    if not setting_bool(settings_map, "backup_schedule_enabled", False):
        return False

    now_utc = now or datetime.now(timezone.utc)
    last_run = _parse_iso_utc(settings_map.get("backup_last_run_at", ""))
    freq = (settings_map.get("backup_schedule_frequency") or "daily").strip().lower()

    if freq == "interval_hours":
        hours = setting_int(settings_map, "backup_schedule_interval_hours", 24, minimum=1)
        if last_run is None:
            return True
        return (now_utc - last_run) >= timedelta(hours=hours)

    target_hour = min(23, setting_int(settings_map, "backup_schedule_hour_utc", 3, minimum=0))
    if freq == "weekly":
        target_weekday = min(6, setting_int(settings_map, "backup_schedule_weekday", 0, minimum=0))
        if now_utc.weekday() != target_weekday or now_utc.hour < target_hour:
            return False
        return last_run is None or last_run.date() < now_utc.date()

    # Default: daily
    if now_utc.hour < target_hour:
        return False
    return last_run is None or last_run.date() < now_utc.date()


def run_scheduled_backup_tick(settings: Settings, db_engine: Engine) -> Optional[dict[str, Any]]:
    """Run one serialized scheduler tick using an advisory file lock across workers."""
    settings.backups_dir.mkdir(parents=True, exist_ok=True)
    lock_path = settings.backups_dir / ".scheduler.lock"
    session_factory = create_session_factory(db_engine)

    with lock_path.open("a+") as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return None

        try:
            with session_factory() as db:
                cfg = get_app_settings(db)
                if not is_scheduled_backup_due(cfg):
                    return None
                retention = setting_int(cfg, "backup_retention_count", 7, minimum=1)

            result = save_backup_to_disk(settings, db_engine, trigger="scheduled")
            pruned = prune_scheduled_backups(settings, retention)

            with session_factory() as db:
                set_app_settings(db, {"backup_last_run_at": result["created_at"]})
                db.add(
                    AuditLogDB(
                        actor_email="system-scheduler",
                        action="backup.scheduled",
                        target=result["filename"],
                        domain_name="",
                        details_json=json.dumps({"size_bytes": result["size_bytes"], "pruned": pruned}),
                    )
                )
                db.commit()
            return result
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


async def run_backup_scheduler_loop(settings: Settings, db_engine: Engine) -> None:
    """Background asyncio task polling every 60 seconds for due scheduled backups."""
    while True:
        await asyncio.sleep(60)
        try:
            await asyncio.to_thread(run_scheduled_backup_tick, settings, db_engine)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Scheduled backup check failed: %s", exc)
