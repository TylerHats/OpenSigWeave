"""SQLAlchemy models and SQLite engine setup for OpenSigWeave."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, Column, Integer, String, Text, create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import declarative_base, sessionmaker

DEFAULT_TEMPLATE_HTML = (
    "<p>Best Regards,</p><p><br></p>"
    "<p><strong>{{ first_name }} {{ last_name }}</strong></p>"
    "<p>{{ title }} | {{ domain_name }}</p>"
)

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


class UserOverrideDB(Base):
    """Per-user custom override or kill switch."""

    __tablename__ = "user_overrides"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String, unique=True, index=True, nullable=False)
    html_content = Column(Text, default="", nullable=False)
    is_disabled = Column(Boolean, default=False, nullable=False)
    set_by_admin = Column(Boolean, default=False, nullable=False)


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

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String, default=utc_now_iso, index=True, nullable=False)
    actor_email = Column(String, index=True, nullable=False)
    action = Column(String, index=True, nullable=False)
    target = Column(String, nullable=False)
    details_json = Column(Text, default="{}", nullable=False)


class AssetDB(Base):
    """Hosted image assets uploaded by administrators."""

    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, unique=True, index=True, nullable=False)
    original_name = Column(String, nullable=False)
    content_type = Column(String, nullable=False)
    size_bytes = Column(Integer, nullable=False)
    uploaded_by = Column(String, nullable=False)
    created_at = Column(String, default=utc_now_iso, nullable=False)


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
