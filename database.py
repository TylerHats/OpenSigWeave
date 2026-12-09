"""SQLAlchemy models, settings helpers, and SQLite engine setup for OpenSigWeave."""

from __future__ import annotations

import json
import threading
import time
import weakref
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import Boolean, Column, ForeignKey, Index, Integer, String, Text, UniqueConstraint, create_engine, event
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

DEFAULT_TEMPLATE_HTML = (
    "<p>Best Regards,</p><p><br></p>"
    "<p><strong>{{ first_name }} {{ last_name }}</strong></p>"
    "<p>{{ title }} | {{ domain_name }}</p>"
)

DEFAULT_APP_SETTINGS: dict[str, str] = {
    "domain_admin_audit_log_enabled": "true",
    "upload_max_file_bytes": "1048576",  # 1 MB
    "upload_max_count_per_user": "0",  # 0 = unlimited
    "upload_max_user_total_bytes": "10485760",  # 10 MB
    "upload_max_domain_total_bytes": "52428800",  # 50 MB
    "backup_schedule_enabled": "false",
    "backup_schedule_frequency": "daily",  # daily | weekly | interval_hours
    "backup_schedule_hour_utc": "3",
    "backup_schedule_weekday": "0",
    "backup_schedule_interval_hours": "24",
    "backup_retention_count": "7",
    "backup_last_run_at": "",
    "audit_log_retention_days": "0",
    "roles_invalidated_at": "0",
    "update_channel": "stable",  # stable | alpha
    "authentik_api_token_enc": "",
    "authentik_webhook_secret_enc": "",
    "plus_address_handling_enabled": "false",
    "plus_address_fallback_override": "true",
    "plus_address_preserve_tag_in_email_var": "false",
}

Base = declarative_base()


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DomainDB(Base):
    """Per-domain signature policy, master template, footer, and custom attributes."""

    __tablename__ = "domains"

    id = Column(Integer, primary_key=True, index=True)
    domain_name = Column(String, unique=True, index=True, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    allow_overrides = Column(Boolean, default=True, nullable=False)
    inject_on_replies = Column(Boolean, default=False, nullable=False)
    trim_whitespace = Column(Boolean, default=True, nullable=False)
    strip_device_signatures = Column(Boolean, default=False, nullable=False)
    template_html = Column(Text, default=DEFAULT_TEMPLATE_HTML, nullable=False)
    footer_enabled = Column(Boolean, default=False, nullable=False)
    footer_html = Column(Text, default="", nullable=False)
    custom_attributes_json = Column(Text, default="[]", nullable=False)
    embed_inline_images = Column(Boolean, default=False, nullable=False)


class UserOverrideDB(Base):
    """Per-user custom override or kill switch."""

    __tablename__ = "user_overrides"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String, unique=True, index=True, nullable=False)
    domain_name = Column(String, default="", index=True, nullable=False)
    html_content = Column(Text, default="", nullable=False)
    is_disabled = Column(Boolean, default=False, nullable=False)
    set_by_admin = Column(Boolean, default=False, nullable=False)


@event.listens_for(UserOverrideDB, "before_insert")
@event.listens_for(UserOverrideDB, "before_update")
def _sync_override_domain_name(_mapper: Any, _connection: Any, target: UserOverrideDB) -> None:
    email_val = (target.user_email or "").strip().lower()
    target.domain_name = email_val.rsplit("@", 1)[-1] if "@" in email_val else ""


class TemplateRevisionDB(Base):
    """Historical snapshot of a domain template, footer, and custom attributes."""

    __tablename__ = "template_revisions"

    id = Column(Integer, primary_key=True, index=True)
    domain_id = Column(Integer, index=True, nullable=False)
    domain_name = Column(String, index=True, nullable=False)
    template_html = Column(Text, nullable=False)
    footer_enabled = Column(Boolean, default=False, nullable=False)
    footer_html = Column(Text, default="", nullable=False)
    custom_attributes_json = Column(Text, default="[]", nullable=False)
    saved_by = Column(String, nullable=False)
    note = Column(String, default="", nullable=False)
    created_at = Column(String, default=utc_now_iso, nullable=False)


class AuditLogDB(Base):
    """Administrative and user mutation audit log."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_domain_id", "domain_name", "id"),)

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String, default=utc_now_iso, index=True, nullable=False)
    actor_email = Column(String, index=True, nullable=False)
    action = Column(String, index=True, nullable=False)
    target = Column(String, nullable=False)
    domain_name = Column(String, default="", index=True, nullable=False)
    details_json = Column(Text, default="{}", nullable=False)


class AssetDB(Base):
    """Hosted image assets across personal, domain, and global scopes."""

    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, unique=True, index=True, nullable=False)
    original_filename = Column(String, default="", nullable=False)
    original_name = Column(String, nullable=False)
    content_type = Column(String, nullable=False)
    size_bytes = Column(Integer, nullable=False)
    original_size_bytes = Column(Integer, default=0, nullable=False)
    uploaded_by = Column(String, nullable=False)
    scope = Column(String, default="global", index=True, nullable=False)  # personal | domain | global
    owner_email = Column(String, default="", index=True, nullable=False)
    domain_id = Column(Integer, ForeignKey("domains.id", ondelete="CASCADE"), index=True, nullable=True)
    all_domains = Column(Boolean, default=True, nullable=False)
    visible_to_users = Column(Boolean, default=True, nullable=False)
    domain_admin_can_edit = Column(Boolean, default=False, nullable=False)
    counts_toward_quota = Column(Boolean, default=False, nullable=False)
    width = Column(Integer, default=0, nullable=False)
    height = Column(Integer, default=0, nullable=False)
    orig_width = Column(Integer, default=0, nullable=False)
    orig_height = Column(Integer, default=0, nullable=False)
    is_animated = Column(Boolean, default=False, nullable=False)
    edit_params_json = Column(Text, default="{}", nullable=False)
    edit_version = Column(Integer, default=1, nullable=False)
    created_at = Column(String, default=utc_now_iso, nullable=False)
    updated_at = Column(String, default=utc_now_iso, nullable=False)


class AssetDomainAssignmentDB(Base):
    """Explicit domain assignment for global-scoped assets when all_domains is False."""

    __tablename__ = "asset_domain_assignments"
    __table_args__ = (UniqueConstraint("asset_id", "domain_id", name="uq_asset_domain"),)

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), index=True, nullable=False)
    domain_id = Column(Integer, ForeignKey("domains.id", ondelete="CASCADE"), index=True, nullable=False)


class AppSettingDB(Base):
    """Key-value persistent application configuration managed by Global Admins."""

    __tablename__ = "app_settings"

    key = Column(String, primary_key=True)
    value = Column(Text, nullable=False)
    updated_at = Column(String, default=utc_now_iso, nullable=False)


class DelegatedUserDB(Base):
    """Manually assigned Authentik SSO user with delegated domain and/or signature permissions."""

    __tablename__ = "delegated_users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    notes = Column(Text, default="", nullable=False)
    created_by = Column(String, default="", nullable=False)
    created_at = Column(String, default=utc_now_iso, nullable=False)
    updated_at = Column(String, default=utc_now_iso, nullable=False)


class DelegatedUserDomainDB(Base):
    """Scoped domain-admin grant for a delegated user."""

    __tablename__ = "delegated_user_domains"
    __table_args__ = (UniqueConstraint("delegated_user_id", "domain_id", name="uq_delegated_user_domain"),)

    id = Column(Integer, primary_key=True, index=True)
    delegated_user_id = Column(Integer, ForeignKey("delegated_users.id", ondelete="CASCADE"), index=True, nullable=False)
    domain_id = Column(Integer, ForeignKey("domains.id", ondelete="CASCADE"), index=True, nullable=False)


class DelegatedUserSignatureDB(Base):
    """Individual email signature grant for a delegated user."""

    __tablename__ = "delegated_user_signatures"
    __table_args__ = (UniqueConstraint("delegated_user_id", "target_email", name="uq_delegated_user_signature"),)

    id = Column(Integer, primary_key=True, index=True)
    delegated_user_id = Column(Integer, ForeignKey("delegated_users.id", ondelete="CASCADE"), index=True, nullable=False)
    target_email = Column(String, index=True, nullable=False)


class LocalProfileDB(Base):
    """Fallback profile attributes for addresses absent from Authentik directory."""

    __tablename__ = "local_profiles"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    first_name = Column(String, default="", nullable=False)
    last_name = Column(String, default="", nullable=False)
    title = Column(String, default="", nullable=False)
    phone = Column(String, default="", nullable=False)
    custom_attributes_json = Column(Text, default="{}", nullable=False)
    updated_by = Column(String, default="", nullable=False)
    updated_at = Column(String, default=utc_now_iso, nullable=False)


def create_db_engine(database_url: str) -> Engine:
    """Create SQLAlchemy engine with SQLite WAL mode and concurrency PRAGMAs."""
    is_sqlite = database_url.startswith("sqlite")
    connect_args = {"check_same_thread": False} if is_sqlite else {}
    engine = create_engine(database_url, connect_args=connect_args)

    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
                cursor.execute("PRAGMA busy_timeout=5000;")
                cursor.execute("PRAGMA foreign_keys=ON;")
            finally:
                cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker:
    """Return configured SQLAlchemy sessionmaker."""
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


APP_SETTINGS_CACHE_TTL = 60.0
_APP_SETTINGS_CACHE_LOCK = threading.RLock()
_APP_SETTINGS_CACHE: weakref.WeakKeyDictionary[Engine, tuple[float, dict[str, str]]] = weakref.WeakKeyDictionary()


def _resolve_db_engine(db: Session) -> Optional[Engine]:
    try:
        bind = db.get_bind()
    except Exception:
        return None
    if isinstance(bind, Connection):
        return bind.engine
    return bind if isinstance(bind, Engine) else None


def invalidate_app_settings_cache(engine: Optional[Engine] = None) -> None:
    """Clear in-memory AppSettingDB cache for one engine or all engines."""
    with _APP_SETTINGS_CACHE_LOCK:
        if engine is None:
            _APP_SETTINGS_CACHE.clear()
        else:
            _APP_SETTINGS_CACHE.pop(engine, None)


def _has_pending_app_setting_changes(db: Session) -> bool:
    return bool(db.info.get("_osw_settings_dirty_tx")) or any(
        isinstance(obj, AppSettingDB) for obj in (*db.new, *db.dirty, *db.deleted)
    )


def get_cached_app_setting_fast(engine: Optional[Engine], key: str) -> Optional[str]:
    """Return cached app setting string when cache is warm and fresh, else None without hitting DB."""
    if engine is None:
        return None
    now = time.monotonic()
    with _APP_SETTINGS_CACHE_LOCK:
        cached_entry = _APP_SETTINGS_CACHE.get(engine)
        if cached_entry and (now - cached_entry[0]) < APP_SETTINGS_CACHE_TTL:
            return cached_entry[1].get(key, DEFAULT_APP_SETTINGS.get(key, ""))
    return None


def get_app_settings(db: Session) -> dict[str, str]:
    """Return merged application settings from DB overlaid onto defaults (TTL-cached per engine)."""
    engine = _resolve_db_engine(db)
    bypass_cache = engine is None or _has_pending_app_setting_changes(db)
    now = time.monotonic()

    if not bypass_cache and engine is not None:
        with _APP_SETTINGS_CACHE_LOCK:
            cached_entry = _APP_SETTINGS_CACHE.get(engine)
            if cached_entry and (now - cached_entry[0]) < APP_SETTINGS_CACHE_TTL:
                return dict(cached_entry[1])

    merged = dict(DEFAULT_APP_SETTINGS)
    rows = db.query(AppSettingDB).all()
    for row in rows:
        merged[str(row.key)] = str(row.value)

    if not bypass_cache and engine is not None:
        with _APP_SETTINGS_CACHE_LOCK:
            _APP_SETTINGS_CACHE[engine] = (now, dict(merged))
    return merged


def get_app_setting(db: Session, key: str) -> str:
    """Fetch a single persistent app setting with default fallback."""
    return get_app_settings(db).get(key, DEFAULT_APP_SETTINGS.get(key, ""))


def set_app_settings(db: Session, updates: dict[str, str]) -> dict[str, str]:
    """Upsert app settings keys in DB within caller's session/transaction and invalidate cache safely."""
    engine = _resolve_db_engine(db)
    db.info["_osw_settings_dirty_tx"] = True
    if engine is not None and not db.info.get("_osw_settings_invalidation_hooked"):
        db.info["_osw_settings_invalidation_hooked"] = True

        def _clear_on_finish(session: Session, *_args: Any) -> None:
            if not session.info.pop("_osw_settings_dirty_tx", False):
                return
            invalidate_app_settings_cache(_resolve_db_engine(session) or engine)

        event.listen(db, "after_commit", _clear_on_finish)
        event.listen(db, "after_rollback", _clear_on_finish)

    now = utc_now_iso()
    for key, val in updates.items():
        str_val = str(val)
        row = db.query(AppSettingDB).filter(AppSettingDB.key == key).first()
        if row is not None:
            row.value = str_val
            row.updated_at = now
        else:
            db.add(AppSettingDB(key=key, value=str_val, updated_at=now))
    db.flush()
    invalidate_app_settings_cache(engine)
    return get_app_settings(db)


def setting_bool(settings_map: dict[str, str], key: str, default: bool = False) -> bool:
    raw = settings_map.get(key)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def setting_int(settings_map: dict[str, str], key: str, default: int = 0, minimum: int = 0) -> int:
    raw = settings_map.get(key)
    if raw is None or raw == "":
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(val, minimum)


def parse_custom_attributes(domain_obj: Optional[DomainDB]) -> list[dict[str, str]]:
    """Safely deserialize custom_attributes_json from a DomainDB record."""
    if not domain_obj or not getattr(domain_obj, "custom_attributes_json", None):
        return []
    try:
        parsed = json.loads(domain_obj.custom_attributes_json)
    except (ValueError, TypeError):
        return []
    if not isinstance(parsed, list):
        return []
    cleaned: list[dict[str, str]] = []
    for item in parsed:
        if isinstance(item, dict) and item.get("key") and item.get("authentik_attr"):
            cleaned.append(
                {
                    "key": str(item["key"]),
                    "authentik_attr": str(item["authentik_attr"]),
                    "label": str(item.get("label") or item["key"]),
                }
            )
    return cleaned


def parse_local_profile_custom_attrs(profile: Optional[LocalProfileDB]) -> dict[str, str]:
    """Safely deserialize custom attribute overrides from LocalProfileDB."""
    if not profile or not getattr(profile, "custom_attributes_json", None):
        return {}
    try:
        parsed = json.loads(profile.custom_attributes_json)
    except (ValueError, TypeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(k): str(v) for k, v in parsed.items() if k and v is not None}


def serialize_local_profile(profile: Optional[LocalProfileDB]) -> dict[str, Any]:
    """Serialize LocalProfileDB (or return empty structure when unset)."""
    if not profile:
        return {
            "exists": False,
            "email": "",
            "first_name": "",
            "last_name": "",
            "title": "",
            "phone": "",
            "custom_attributes": {},
            "updated_by": "",
            "updated_at": "",
        }
    return {
        "exists": True,
        "email": profile.email,
        "first_name": profile.first_name or "",
        "last_name": profile.last_name or "",
        "title": profile.title or "",
        "phone": profile.phone or "",
        "custom_attributes": parse_local_profile_custom_attrs(profile),
        "updated_by": profile.updated_by or "",
        "updated_at": profile.updated_at or "",
    }


def serialize_domain(domain_obj: DomainDB) -> dict[str, Any]:
    """Serialize DomainDB to JSON-safe dictionary."""
    return {
        "id": domain_obj.id,
        "domain_name": domain_obj.domain_name,
        "is_active": bool(domain_obj.is_active),
        "allow_overrides": bool(domain_obj.allow_overrides),
        "inject_on_replies": bool(domain_obj.inject_on_replies),
        "trim_whitespace": bool(domain_obj.trim_whitespace),
        "strip_device_signatures": bool(domain_obj.strip_device_signatures),
        "template_html": domain_obj.template_html or "",
        "footer_enabled": bool(domain_obj.footer_enabled),
        "footer_html": domain_obj.footer_html or "",
        "custom_attributes": parse_custom_attributes(domain_obj),
        "embed_inline_images": bool(getattr(domain_obj, "embed_inline_images", False)),
    }


def serialize_override(override_obj: UserOverrideDB) -> dict[str, Any]:
    """Serialize UserOverrideDB to JSON-safe dictionary."""
    return {
        "id": override_obj.id,
        "user_email": override_obj.user_email,
        "html_content": override_obj.html_content or "",
        "is_disabled": bool(override_obj.is_disabled),
        "set_by_admin": bool(override_obj.set_by_admin),
    }
