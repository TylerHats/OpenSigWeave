"""OpenSigWeave FastAPI application."""

from __future__ import annotations

import asyncio
import csv
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import time
import uuid
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote, urlparse

import anyio
from authlib.integrations.starlette_client import OAuth
from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.background import BackgroundTask
from starlette.middleware.sessions import SessionMiddleware

from authentik import AuthentikClient, extract_template_variables
from backups import (
    ALLOWED_BRANDING_FILES,
    MIN_PASSPHRASE_LENGTH,
    create_backup_archive,
    create_backup_archive_to_file,
    encrypt_backup_bytes,
    encrypt_backup_file,
    inspect_backup_archive,
    is_branding_dir_writable,
    list_stored_backups,
    restore_backup_archive,
    run_backup_scheduler_loop,
    save_backup_to_disk,
)
from config import APP_VERSION, Settings, get_settings
from database import (
    AssetDB,
    AssetDomainAssignmentDB,
    AuditLogDB,
    DelegatedUserDB,
    DelegatedUserDomainDB,
    DelegatedUserSignatureDB,
    DomainDB,
    LocalProfileDB,
    TemplateRevisionDB,
    UserOverrideDB,
    create_db_engine,
    create_session_factory,
    get_app_settings,
    invalidate_app_settings_cache,
    parse_custom_attributes,
    parse_local_profile_custom_attrs,
    serialize_domain,
    serialize_local_profile,
    serialize_override,
    set_app_settings,
    setting_bool,
    setting_int,
    utc_now_iso,
)
from images import (
    atomic_write_bytes,
    convert_branding_favicon,
    convert_branding_logo,
    process_uploaded_image,
    render_image_edits,
)
from migrations import run_migrations
from security import (
    AccessContext,
    SlidingWindowRateLimiter,
    assert_domain_access,
    assert_signature_access,
    build_access_context,
    decrypt_app_secret,
    encrypt_app_secret,
    ensure_csrf_token,
    escape_like_pattern,
    is_effectively_empty_html,
    is_safe_asset_filename,
    is_safe_backup_filename,
    is_safe_original_asset_filename,
    normalize_domain,
    normalize_email,
    normalize_url_host,
    require_global_admin,
    require_portal_user,
    revalidate_session_user,
    sanitize_signature_html,
    strip_plus_address,
    validate_custom_attributes,
    validate_git_ref,
    validate_hex_color,
    verify_csrf,
    verify_engine_key,
    verify_origin_and_csrf_value,
)
from templating import (
    compile_signature_bundle,
    extract_and_rewrite_cid_images,
    lint_template_html,
    render_combined_parts,
    select_delivery_templates,
)
from updates import (
    UpdaterStatusCache,
    queue_bare_metal_update,
    trigger_docker_update_webhook,
)

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("opensigweave.app")

BASE_DIR = Path(__file__).resolve().parent

ASSET_MEDIA_TYPES: dict[str, str] = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
}

MAX_GLOBAL_QUOTA_BYTES = 1024 * 1024 * 1024  # 1 GB ceiling for configured quota settings
_ASSET_FILENAME_REF_RE = re.compile(r"\b([a-f0-9]{32}\.(?:png|jpg|jpeg|gif|webp))\b", re.IGNORECASE)


class CustomAttributePayload(BaseModel):
    key: str
    authentik_attr: str
    label: str = ""


class DomainCreate(BaseModel):
    domain_name: str
    is_active: bool = True


class DomainUpdate(BaseModel):
    is_active: bool
    allow_overrides: bool
    inject_on_replies: bool
    trim_whitespace: bool
    strip_device_signatures: bool
    template_html: str
    footer_enabled: bool = False
    footer_html: str = ""
    custom_attributes: list[CustomAttributePayload] = Field(default_factory=list)
    embed_inline_images: bool = False


class LintTemplateRequest(BaseModel):
    template_html: str = ""
    footer_html: str = ""
    footer_enabled: bool = False
    domain_name: Optional[str] = None
    custom_attributes: Optional[list[CustomAttributePayload]] = None


class OverrideUpdate(BaseModel):
    html_content: str
    target_email: Optional[str] = None


class RefreshProfileRequest(BaseModel):
    target_email: Optional[str] = None


class AdminOverrideSave(BaseModel):
    user_email: str
    html_content: str = ""
    is_disabled: bool = False
    set_by_admin: bool = True
    domain_name: Optional[str] = None


class SanitizeRequest(BaseModel):
    html_content: str


class PreviewRequest(BaseModel):
    mode: str = "personal"  # personal | domain | footer | admin_user
    html_content: str = ""
    footer_enabled: Optional[bool] = None
    footer_html: Optional[str] = None
    domain_name: Optional[str] = None
    target_email: Optional[str] = None
    is_disabled: bool = False
    custom_attributes: Optional[list[CustomAttributePayload]] = None


class DryRunRequest(BaseModel):
    email: str
    is_reply: bool = False
    bypass_cache: bool = False


class BrandingSettingsPayload(BaseModel):
    app_name: str
    app_color: str


class GlobalSettingsPayload(BaseModel):
    domain_admin_audit_log_enabled: bool
    upload_max_file_bytes: int
    upload_max_count_per_user: int
    upload_max_user_total_bytes: int
    upload_max_domain_total_bytes: int
    plus_address_handling_enabled: bool = False
    plus_address_fallback_override: bool = True
    plus_address_preserve_tag_in_email_var: bool = False
    audit_log_retention_days: int = 0


class DelegatedUserPayload(BaseModel):
    email: str
    domain_ids: list[int] = Field(default_factory=list)
    signature_emails: list[str] = Field(default_factory=list)
    notes: str = ""


class AssetMetadataPayload(BaseModel):
    original_name: Optional[str] = None
    visible_to_users: Optional[bool] = None
    domain_admin_can_edit: Optional[bool] = None
    all_domains: Optional[bool] = None
    assigned_domain_ids: Optional[list[int]] = None


class CropRectPayload(BaseModel):
    x: int
    y: int
    w: int
    h: int


class LocalProfilePayload(BaseModel):
    target_email: str
    first_name: str = ""
    last_name: str = ""
    title: str = ""
    phone: str = ""
    custom_attributes: dict[str, str] = Field(default_factory=dict)


class AssetEditPayload(BaseModel):
    rotate: int = 0
    flip_h: bool = False
    flip_v: bool = False
    crop: Optional[CropRectPayload] = None
    resize_w: Optional[int] = None
    resize_h: Optional[int] = None


class BackupCreatePayload(BaseModel):
    trigger: str = "manual"


class BackupEncryptedExportPayload(BaseModel):
    passphrase: str
    include_env: bool = True


class BackupSchedulePayload(BaseModel):
    enabled: bool
    frequency: str = "daily"
    hour_utc: int = 3
    weekday: int = 0
    interval_hours: int = 24
    retention_count: int = 7


class BackupRestoreStoredPayload(BaseModel):
    filename: str
    restore_branding: bool = True


class UpdateSettingsPayload(BaseModel):
    channel: str = "stable"


class UpdateApplyPayload(BaseModel):
    channel: str
    target_ref: str


class AuthentikTokenPayload(BaseModel):
    token: str = ""


class AuthentikWebhookSecretPayload(BaseModel):
    secret: str = ""


class AuthentikTestPayload(BaseModel):
    token: Optional[str] = None


class OrphanCleanupPayload(BaseModel):
    asset_ids: list[int] = Field(default_factory=list)


class BrandingCache:
    """In-memory branding cache keyed by file mtimes."""

    def __init__(self, branding_dir: Path) -> None:
        self._dir = branding_dir
        self._stamp: Optional[tuple[Any, ...]] = None
        self._cached: dict[str, Any] = {
            "has_logo": False,
            "has_favicon": False,
            "logo_version": 0,
            "favicon_version": 0,
            "app_name": "OpenSigWeave",
            "app_color": "#60a5fa",
        }

    def _file_stat(self, path: Path) -> tuple[bool, int]:
        try:
            st = path.stat()
            return path.is_file(), st.st_mtime_ns
        except OSError:
            return False, 0

    def invalidate(self) -> None:
        self._stamp = None

    def get(self) -> dict[str, Any]:
        logo_path = self._dir / "logo.png"
        favicon_path = self._dir / "favicon.ico"
        settings_path = self._dir / "settings.json"
        stamp = (
            self._file_stat(logo_path),
            self._file_stat(favicon_path),
            self._file_stat(settings_path),
        )
        if stamp == self._stamp:
            return self._cached

        has_logo, logo_mtime = stamp[0]
        has_favicon, favicon_mtime = stamp[1]
        app_name = "OpenSigWeave"
        app_color = "#60a5fa"

        if stamp[2][0]:
            try:
                parsed = json.loads(settings_path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    if isinstance(parsed.get("app_name"), str) and parsed["app_name"].strip():
                        app_name = parsed["app_name"].strip()[:80]
                    app_color = validate_hex_color(parsed.get("app_color"), default="#60a5fa")
            except Exception as exc:
                logger.warning("Failed to parse branding/settings.json: %s", exc)

        self._cached = {
            "has_logo": has_logo,
            "has_favicon": has_favicon,
            "logo_version": logo_mtime // 1_000_000 if logo_mtime else 0,
            "favicon_version": favicon_mtime // 1_000_000 if favicon_mtime else 0,
            "app_name": app_name,
            "app_color": app_color,
        }
        self._stamp = stamp
        return self._cached


def _record_audit(
    db: Session,
    *,
    actor_email: str,
    action: str,
    target: str,
    domain_name: str = "",
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditLogDB(
            timestamp=utc_now_iso(),
            actor_email=actor_email,
            action=action,
            target=target,
            domain_name=(domain_name or "").strip().lower(),
            details_json=json.dumps(details or {}, sort_keys=True),
        )
    )


def _record_revision(
    db: Session,
    *,
    domain_obj: DomainDB,
    saved_by: str,
    note: str = "",
) -> None:
    db.add(
        TemplateRevisionDB(
            domain_id=domain_obj.id,
            domain_name=domain_obj.domain_name,
            template_html=domain_obj.template_html or "",
            footer_enabled=bool(domain_obj.footer_enabled),
            footer_html=domain_obj.footer_html or "",
            custom_attributes_json=domain_obj.custom_attributes_json or "[]",
            saved_by=saved_by,
            note=note[:200],
            created_at=utc_now_iso(),
        )
    )


def _trim_session_attributes(raw_attrs: Any) -> dict[str, Any]:
    """Keep session cookie compact by preserving primitive attributes only."""
    if not isinstance(raw_attrs, dict):
        return {}
    trimmed: dict[str, Any] = {}
    for k, v in list(raw_attrs.items())[:30]:
        key = str(k)[:64]
        if isinstance(v, (str, int, float, bool)):
            trimmed[key] = str(v)[:256] if isinstance(v, str) else v
        elif isinstance(v, list) and v:
            first = v[0]
            if isinstance(first, (str, int, float, bool)):
                trimmed[key] = str(first)[:256]
    return trimmed


def _compute_edit_lock(
    domain_obj: Optional[DomainDB],
    override_obj: Optional[UserOverrideDB],
) -> tuple[bool, str]:
    if override_obj and override_obj.is_disabled:
        return False, "This signature has been explicitly disabled by an administrator."
    if override_obj and override_obj.set_by_admin:
        return False, "This custom signature override is currently managed by an administrator."
    if not domain_obj:
        return False, "This email domain is not registered in this system."
    if not domain_obj.is_active:
        return False, "Signatures for this domain are currently disabled by the administrator."
    if not domain_obj.allow_overrides:
        return False, "Custom overrides have been disabled for this domain. The master template will be used."
    return True, ""


def _user_has_any_editable_signature(ctx: AccessContext, db: Session) -> bool:
    """Return True if caller holds at least one signature email where custom editing is allowed."""
    if ctx.is_global_admin:
        return True
    for candidate_email in ctx.manageable_signature_emails:
        domain_part = candidate_email.split("@")[-1]
        d = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        o = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == candidate_email).first()
        can_edit, _reason = _compute_edit_lock(d, o)
        if can_edit:
            return True
    return False


def _has_valid_app_base_url(app_base_url: str) -> bool:
    """Return True when APP_BASE_URL has an explicit http(s) scheme and valid host."""
    value = (app_base_url or "").strip()
    if not value:
        return False
    parsed = urlparse(value)
    return parsed.scheme.lower() in {"http", "https"} and bool(normalize_url_host(value))


def _build_asset_urls(request: Request, settings: Settings, filename: str, edit_version: int = 1) -> dict[str, str]:
    rel_url = f"/assets/{filename}?v={max(int(edit_version or 1), 1)}"
    if _has_valid_app_base_url(settings.app_base_url):
        public_url = f"{settings.app_base_url}{rel_url}"
    else:
        base = str(request.base_url).rstrip("/")
        if settings.session_https_only and base.startswith("http://"):
            base = "https://" + base[len("http://") :]
        public_url = f"{base}{rel_url}"
    return {"url": rel_url, "public_url": public_url}


def _external_url(request: Request, settings: Settings, route_name: str) -> str:
    path = request.app.url_path_for(route_name)
    if _has_valid_app_base_url(settings.app_base_url):
        return f"{settings.app_base_url}{path}"
    url = str(request.url_for(route_name))
    if settings.session_https_only and url.startswith("http://"):
        url = "https://" + url[len("http://") :]
    return url


def _resolve_forwarded_allow_ips(argv: Optional[list[str]] = None) -> tuple[str, str]:
    """Return effective (forwarded_allow_ips, source) from CLI flags, env var, or default."""
    args = sys.argv[1:] if argv is None else argv
    cli_val: Optional[str] = None
    i = 0
    while i < len(args):
        arg = str(args[i])
        if arg.startswith("--forwarded-allow-ips="):
            candidate = arg.split("=", 1)[1].strip().strip("\"'")
            if candidate:
                cli_val = candidate
        elif arg == "--forwarded-allow-ips" and (i + 1) < len(args):
            candidate = str(args[i + 1]).strip().strip("\"'")
            if candidate:
                cli_val = candidate
            i += 1
        i += 1
    if cli_val is not None:
        return cli_val, "cli"

    env_val = os.environ.get("FORWARDED_ALLOW_IPS", "").strip()
    if env_val:
        return env_val, "env"
    return "127.0.0.1", "default"


def _build_reverse_proxy_diagnostics(request: Request, settings: Settings) -> dict[str, Any]:
    """Inspect reverse-proxy headers, APP_BASE_URL, and cookie settings for admin OOBE diagnostics."""
    forwarded_allow_ips, forwarded_allow_ips_source = _resolve_forwarded_allow_ips()
    forwarded_allow_ips_configured = forwarded_allow_ips_source in {"cli", "env"}

    request_scheme = (request.url.scheme or "http").lower()
    request_host = normalize_url_host(str(request.url))
    client_ip = request.client.host if request.client else ""

    raw_xfp = (request.headers.get("x-forwarded-proto") or "").strip()
    saw_x_forwarded_proto = bool(raw_xfp)
    first_xfp = raw_xfp.split(",")[0].strip().lower() if raw_xfp else ""

    raw_xff = (request.headers.get("x-forwarded-for") or "").strip()
    saw_x_forwarded_for = bool(raw_xff)
    parsed_xff_ips: set[str] = set()
    first_xff_ip = ""
    if raw_xff:
        for part in raw_xff.split(","):
            token = part.strip()
            if not token:
                continue
            try:
                ip_str = str(ipaddress.ip_address(token))
            except ValueError:
                continue
            if not first_xff_ip:
                first_xff_ip = ip_str
            parsed_xff_ips.add(ip_str)

    app_base_url_valid = _has_valid_app_base_url(settings.app_base_url)
    proxy_headers_trusted = True
    warnings: list[str] = []

    if first_xfp in {"http", "https"} and first_xfp != request_scheme:
        proxy_headers_trusted = False
        warnings.append(
            f"Reverse proxy sent X-Forwarded-Proto={first_xfp}, but the app received scheme '{request_scheme}'. "
            f"Uvicorn is ignoring proxy headers — verify FORWARDED_ALLOW_IPS (currently '{forwarded_allow_ips}')."
        )

    if parsed_xff_ips and client_ip not in parsed_xff_ips and not forwarded_allow_ips_configured:
        proxy_headers_trusted = False
        warnings.append(
            f"Reverse proxy sent X-Forwarded-For={first_xff_ip}, but client IP resolved to '{client_ip or 'unknown'}' "
            "because FORWARDED_ALLOW_IPS is not configured (defaulting to 127.0.0.1)."
        )

    if not settings.app_base_url:
        warnings.append(
            "APP_BASE_URL is not set. Set it to your external HTTPS URL (e.g. https://signature.yourdomain.com) "
            "for reliable OIDC callbacks, hosted image URLs, and CSRF origin checks."
        )
    elif not app_base_url_valid:
        warnings.append(
            f"APP_BASE_URL ('{settings.app_base_url}') is invalid; include an explicit http:// or https:// scheme and hostname."
        )
    else:
        parsed_base = urlparse(settings.app_base_url)
        if parsed_base.path and parsed_base.path != "/":
            warnings.append(
                f"APP_BASE_URL includes a subpath ('{parsed_base.path}'). Serve OpenSigWeave at a domain or subdomain root."
            )
        if parsed_base.scheme.lower() == "http" and settings.session_https_only:
            warnings.append(
                "APP_BASE_URL starts with http:// while SESSION_HTTPS_ONLY=true; browsers over HTTP will drop session cookies."
            )
        base_host = normalize_url_host(settings.app_base_url)
        if base_host and request_host and base_host != request_host:
            warnings.append(
                f"APP_BASE_URL host ('{base_host}') does not match the current request host ('{request_host}'); "
                "browser mutations may fail CSRF Origin validation."
            )

    if settings.deploy_mode == "docker" and not forwarded_allow_ips_configured and proxy_headers_trusted:
        warnings.append(
            "Docker deployment detected without FORWARDED_ALLOW_IPS set (defaults to 127.0.0.1). "
            'Behind a host or Docker bridge reverse proxy, set FORWARDED_ALLOW_IPS="127.0.0.1,172.16.0.0/12".'
        )

    app_uses_https = app_base_url_valid and urlparse(settings.app_base_url).scheme.lower() == "https"
    if not settings.session_https_only and (request_scheme == "https" or app_uses_https):
        warnings.append(
            "SESSION_HTTPS_ONLY is disabled while HTTPS is in use; enable SESSION_HTTPS_ONLY=true in production so session cookies carry the Secure flag."
        )

    return {
        "deploy_mode": settings.deploy_mode,
        "app_base_url": settings.app_base_url,
        "app_base_url_valid": app_base_url_valid,
        "session_https_only": bool(settings.session_https_only),
        "forwarded_allow_ips": forwarded_allow_ips,
        "forwarded_allow_ips_source": forwarded_allow_ips_source,
        "forwarded_allow_ips_configured": forwarded_allow_ips_configured,
        "request_scheme": request_scheme,
        "request_host": request_host,
        "client_ip": client_ip,
        "saw_x_forwarded_proto": saw_x_forwarded_proto,
        "saw_x_forwarded_for": saw_x_forwarded_for,
        "proxy_headers_trusted": proxy_headers_trusted,
        "oidc_redirect_uri": _external_url(request, settings, "auth"),
        "oidc_post_logout_uri": _external_url(request, settings, "read_root"),
        "warnings": warnings,
    }


def _asset_assigned_domain_map(db: Session, asset_ids: list[int]) -> dict[int, list[int]]:
    if not asset_ids:
        return {}
    rows = (
        db.query(AssetDomainAssignmentDB.asset_id, AssetDomainAssignmentDB.domain_id)
        .filter(AssetDomainAssignmentDB.asset_id.in_(asset_ids))
        .all()
    )
    mapping: dict[int, list[int]] = {}
    for aid, did in rows:
        mapping.setdefault(int(aid), []).append(int(did))
    return mapping


def _domain_id_name_map(db: Session) -> dict[int, str]:
    return {int(row[0]): str(row[1]) for row in db.query(DomainDB.id, DomainDB.domain_name).all()}


def _can_edit_asset(ctx: AccessContext, asset: AssetDB, assigned_ids: list[int]) -> bool:
    if ctx.is_global_admin:
        return True
    if asset.scope == "personal":
        return (asset.owner_email or "").lower() == ctx.email
    if asset.scope == "domain":
        return asset.domain_id is not None and int(asset.domain_id) in ctx.admin_domain_ids
    if asset.scope == "global":
        if not asset.domain_admin_can_edit or not ctx.admin_domain_ids:
            return False
        if asset.all_domains:
            return True
        return bool(set(assigned_ids) & ctx.admin_domain_ids)
    return False


def _can_delete_asset(ctx: AccessContext, asset: AssetDB) -> bool:
    if ctx.is_global_admin:
        return True
    if asset.scope == "personal":
        return (asset.owner_email or "").lower() == ctx.email
    if asset.scope == "domain":
        return asset.domain_id is not None and int(asset.domain_id) in ctx.admin_domain_ids
    return False


def _serialize_asset(
    request: Request,
    settings: Settings,
    ctx: AccessContext,
    asset: AssetDB,
    *,
    assigned_ids: list[int],
    domain_names: dict[int, str],
) -> dict[str, Any]:
    try:
        edit_params = json.loads(asset.edit_params_json or "{}")
        if not isinstance(edit_params, dict):
            edit_params = {}
    except Exception:
        edit_params = {}

    dom_name = domain_names.get(int(asset.domain_id), "") if asset.domain_id is not None else ""
    assigned_domains = [
        {"id": did, "domain_name": domain_names[did]}
        for did in assigned_ids
        if did in domain_names
    ]
    can_edit = _can_edit_asset(ctx, asset, assigned_ids)
    can_delete = _can_delete_asset(ctx, asset)
    can_manage_meta = ctx.is_global_admin or (
        asset.scope == "domain" and asset.domain_id is not None and int(asset.domain_id) in ctx.admin_domain_ids
    )
    has_orig = bool(
        asset.original_filename
        and is_safe_original_asset_filename(asset.original_filename)
        and (settings.assets_dir / asset.original_filename).is_file()
    )
    if not has_orig and is_safe_asset_filename(asset.filename) and (settings.assets_dir / asset.filename).is_file():
        has_orig = True

    return {
        "id": asset.id,
        "filename": asset.filename,
        "original_name": asset.original_name,
        "content_type": asset.content_type,
        "size_bytes": asset.size_bytes,
        "original_size_bytes": asset.original_size_bytes or asset.size_bytes,
        "uploaded_by": asset.uploaded_by,
        "scope": asset.scope,
        "owner_email": asset.owner_email or "",
        "domain_id": asset.domain_id,
        "domain_name": dom_name,
        "all_domains": bool(asset.all_domains),
        "assigned_domain_ids": assigned_ids,
        "assigned_domains": assigned_domains,
        "visible_to_users": bool(asset.visible_to_users),
        "domain_admin_can_edit": bool(asset.domain_admin_can_edit),
        "counts_toward_quota": bool(asset.counts_toward_quota),
        "width": int(asset.width or 0),
        "height": int(asset.height or 0),
        "orig_width": int(asset.orig_width or asset.width or 0),
        "orig_height": int(asset.orig_height or asset.height or 0),
        "is_animated": bool(asset.is_animated),
        "edit_params": edit_params,
        "edit_version": int(asset.edit_version or 1),
        "has_original": has_orig,
        "can_edit": can_edit,
        "can_delete": can_delete,
        "can_manage_metadata": can_manage_meta,
        "created_at": asset.created_at,
        "updated_at": asset.updated_at or asset.created_at,
        **_build_asset_urls(request, settings, asset.filename, int(asset.edit_version or 1)),
    }


def _quota_limits_from_settings(cfg: dict[str, str]) -> dict[str, int]:
    return {
        "max_file_bytes": setting_int(cfg, "upload_max_file_bytes", 1_048_576, minimum=65536),
        "max_count_per_user": setting_int(cfg, "upload_max_count_per_user", 0, minimum=0),
        "max_user_total_bytes": setting_int(cfg, "upload_max_user_total_bytes", 10_485_760, minimum=65536),
        "max_domain_total_bytes": setting_int(cfg, "upload_max_domain_total_bytes", 52_428_800, minimum=65536),
    }


def _asset_total_disk_bytes(size_bytes: int, original_size_bytes: int, original_filename: str) -> int:
    total = int(size_bytes or 0)
    if original_filename:
        total += int(original_size_bytes or 0)
    return total


def _personal_quota_usage(db: Session, owner_email: str) -> tuple[int, int]:
    rows = (
        db.query(AssetDB.size_bytes, AssetDB.original_size_bytes, AssetDB.original_filename)
        .filter(
            AssetDB.scope == "personal",
            AssetDB.owner_email == owner_email,
            AssetDB.counts_toward_quota == True,  # noqa: E712
        )
        .all()
    )
    return len(rows), sum(_asset_total_disk_bytes(r[0], r[1], r[2]) for r in rows)


def _domain_quota_usage(db: Session, domain_id: int) -> tuple[int, int]:
    rows = (
        db.query(AssetDB.size_bytes, AssetDB.original_size_bytes, AssetDB.original_filename)
        .filter(
            AssetDB.scope == "domain",
            AssetDB.domain_id == domain_id,
            AssetDB.counts_toward_quota == True,  # noqa: E712
        )
        .all()
    )
    return len(rows), sum(_asset_total_disk_bytes(r[0], r[1], r[2]) for r in rows)


def create_app(custom_settings: Optional[Settings] = None) -> FastAPI:
    """Create and configure the OpenSigWeave FastAPI application."""
    settings = custom_settings or get_settings(validate_secret=True)
    db_engine = create_db_engine(settings.database_url)
    session_local = create_session_factory(db_engine)
    branding_cache = BrandingCache(settings.branding_dir)
    updater_cache = UpdaterStatusCache(ttl_seconds=600)

    oauth = OAuth()
    if settings.oidc_configured:
        oauth.register(
            name="authentik",
            server_metadata_url=f"{settings.authentik_url}/application/o/{settings.authentik_slug}/.well-known/openid-configuration",
            client_id=settings.client_id,
            client_secret=settings.client_secret,
            client_kwargs={
                "scope": "openid email profile attributes",
                "verify": settings.build_authentik_httpx_verify(),
            },
        )

    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

    def _hydrate_runtime_secrets(db: Session, ak_client: AuthentikClient, app_state: Any) -> None:
        cfg = get_app_settings(db)
        if not settings.authentik_api_token:
            plain_token = decrypt_app_secret(cfg.get("authentik_api_token_enc", ""), settings.secret_key)
            ak_client.set_runtime_token(plain_token)
        if not settings.authentik_webhook_secret:
            plain_wh = decrypt_app_secret(cfg.get("authentik_webhook_secret_enc", ""), settings.secret_key)
            app_state.runtime_webhook_secret = plain_wh

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        settings.assets_dir.mkdir(parents=True, exist_ok=True)
        settings.backups_dir.mkdir(parents=True, exist_ok=True)
        run_migrations(db_engine)
        invalidate_app_settings_cache(db_engine)
        ak_client = AuthentikClient(settings)
        application.state.runtime_webhook_secret = ""
        with session_local() as init_db:
            _hydrate_runtime_secrets(init_db, ak_client, application.state)
        application.state.authentik_client = ak_client
        application.state.rate_limiter = SlidingWindowRateLimiter()
        scheduler_task = asyncio.create_task(run_backup_scheduler_loop(settings, db_engine))
        logger.info("OpenSigWeave started (version=%s, data_dir=%s, mode=%s)", APP_VERSION, settings.data_dir, settings.deploy_mode)
        if settings.app_base_url:
            if not _has_valid_app_base_url(settings.app_base_url):
                logger.warning(
                    "APP_BASE_URL=%r is not a valid http(s) URL; falling back to request host headers for URL generation.",
                    settings.app_base_url,
                )
            else:
                parsed_base = urlparse(settings.app_base_url)
                if parsed_base.path and parsed_base.path != "/":
                    logger.warning(
                        "APP_BASE_URL=%r includes a subpath (%s); OpenSigWeave expects to be served at a domain/subdomain root.",
                        settings.app_base_url,
                        parsed_base.path,
                    )
                if parsed_base.scheme.lower() == "http" and settings.session_https_only:
                    logger.warning(
                        "APP_BASE_URL uses http:// while SESSION_HTTPS_ONLY=true; browsers over HTTP will drop session cookies unless HTTPS is terminated at a reverse proxy."
                    )
        if settings.deploy_mode == "docker" and _resolve_forwarded_allow_ips()[1] == "default":
            logger.warning(
                "Docker mode detected without FORWARDED_ALLOW_IPS set (defaulting to 127.0.0.1). Set FORWARDED_ALLOW_IPS (e.g. 127.0.0.1,172.16.0.0/12) when behind a reverse proxy."
            )
        try:
            yield
        finally:
            scheduler_task.cancel()
            with suppress(asyncio.CancelledError):
                await scheduler_task
            await updater_cache.close()
            await application.state.authentik_client.close()
            invalidate_app_settings_cache(db_engine)
            db_engine.dispose()

    application = FastAPI(
        title="OpenSigWeave API",
        version=APP_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    application.state.settings = settings
    application.state.engine = db_engine
    application.state.session_local = session_local
    application.state.oauth = oauth
    application.state.branding_cache = branding_cache
    application.state.updater_cache = updater_cache
    application.state.templates = templates
    application.state.runtime_webhook_secret = ""

    application.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        https_only=settings.session_https_only,
        same_site="lax",
        max_age=settings.session_max_age,
    )

    form_action_sources = f"'self' {settings.authentik_url}".strip() if settings.authentik_url else "'self'"
    csp_policy = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' https: data: blob:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        f"form-action {form_action_sources}; "
        "frame-ancestors 'none'; "
        "object-src 'none'; "
        "base-uri 'self'"
    )

    @application.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", csp_policy)
        return response

    application.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

    def get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    def get_access_ctx(
        user: dict[str, Any] = Depends(require_portal_user),
        db: Session = Depends(get_db),
    ) -> AccessContext:
        return build_access_context(user, db)

    def require_any_admin_ctx(
        ctx: AccessContext = Depends(get_access_ctx),
    ) -> AccessContext:
        if not ctx.is_any_admin:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admins only")
        return ctx

    def require_global_admin_ctx(
        global_user: dict[str, Any] = Depends(require_global_admin),
        db: Session = Depends(get_db),
    ) -> AccessContext:
        return build_access_context(global_user, db)

    def _enforce_rate_limit(request: Request, bucket: str, subject: str, limit: int, window_seconds: int) -> None:
        limiter: SlidingWindowRateLimiter = application.state.rate_limiter
        client_ip = request.client.host if request.client else "unknown"
        key = f"{bucket}:{subject or client_ip}"
        allowed, retry_after = limiter.check(key, limit, window_seconds)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded. Please retry in {retry_after} seconds.",
                headers={"Retry-After": str(retry_after)},
            )

    def _clean_profile_text(value: Optional[str], max_len: int = 160) -> str:
        cleaned = re.sub(r"[\x00-\x1f\x7f]", "", str(value or "")).strip()
        return cleaned[:max_len]

    def _assert_local_profile_access(ctx: AccessContext, raw_email: str) -> str:
        try:
            norm = normalize_email(raw_email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if ctx.is_global_admin:
            return norm
        domain_part = norm.split("@")[-1]
        if domain_part in ctx.admin_domain_names or norm in ctx.manageable_signature_emails:
            return norm
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view or edit local profile attributes for this address.",
        )

    async def _resolve_profile_attributes(
        db: Session,
        ak_client: AuthentikClient,
        *,
        lookup_email: str,
        display_email: str,
        custom_attrs: list[dict[str, str]],
        session_fallback_record: Optional[dict[str, Any]] = None,
        bypass_cache: bool = False,
    ) -> dict[str, Any]:
        """Resolve Authentik attributes with LocalProfileDB fallback strictly when absent from Authentik."""
        local_profile = await anyio.to_thread.run_sync(
            lambda: db.query(LocalProfileDB).filter(LocalProfileDB.email == lookup_email).first()
        )
        effective_record: dict[str, Any] = dict(session_fallback_record) if session_fallback_record else {}
        lookup_status = "session" if session_fallback_record else "unconfigured"
        ak_user_found = False

        if ak_client.is_configured:
            if bypass_cache:
                ak_client.invalidate(lookup_email)
            lookup = await ak_client.fetch_user(lookup_email, bypass_cache=bypass_cache)
            lookup_status = lookup.status
            if lookup.user_data:
                ak_user_found = True
                merged_attrs = dict(effective_record.get("attributes") or {})
                merged_attrs.update(lookup.user_data.get("attributes") or {})
                effective_record["attributes"] = merged_attrs
                if lookup.user_data.get("name"):
                    effective_record["name"] = lookup.user_data["name"]

        local_editable = False
        local_inactive = False
        if ak_user_found or session_fallback_record is not None:
            profile_source = "authentik"
            local_inactive = local_profile is not None
            variables = extract_template_variables(display_email, effective_record, custom_attrs, fallback_first_name=True)
        elif ak_client.is_configured and lookup_status == "not_found":
            profile_source = "local"
            local_editable = True
            variables = extract_template_variables(display_email, {}, custom_attrs, fallback_first_name=True)
            if local_profile is not None:
                if local_profile.first_name or local_profile.last_name:
                    variables["first_name"] = local_profile.first_name or ""
                    variables["last_name"] = local_profile.last_name or ""
                if local_profile.title:
                    variables["title"] = local_profile.title
                if local_profile.phone:
                    variables["phone"] = local_profile.phone
                stored_custom = parse_local_profile_custom_attrs(local_profile)
                for entry in custom_attrs:
                    key = entry["key"]
                    if key in stored_custom:
                        variables[key] = stored_custom[key]
        else:
            profile_source = "unavailable"
            variables = extract_template_variables(display_email, {}, custom_attrs, fallback_first_name=True)

        return {
            "variables": variables,
            "authentik_status": lookup_status,
            "profile_source": profile_source,
            "local_profile_editable": local_editable,
            "has_local_profile": local_profile is not None,
            "local_profile_inactive": local_inactive,
            "local_profile": serialize_local_profile(local_profile),
            "effective_record": effective_record,
        }

    async def _resolve_target_signature_state(
        db: Session,
        user_session: dict[str, Any],
        actor_email: str,
        target_email: str,
        *,
        bypass_cache: bool = False,
    ) -> dict[str, Any]:
        domain_part = target_email.split("@")[-1]

        def _load():
            d = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
            o = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == target_email).first()
            return d, o

        domain_obj, override_obj = await anyio.to_thread.run_sync(_load)
        custom_attrs = parse_custom_attributes(domain_obj)

        ak_client: AuthentikClient = application.state.authentik_client
        # Never bleed the logged-in actor's personal Authentik attributes onto a delegated alias email.
        session_fallback = dict(user_session) if target_email == actor_email else None
        resolved = await _resolve_profile_attributes(
            db,
            ak_client,
            lookup_email=target_email,
            display_email=target_email,
            custom_attrs=custom_attrs,
            session_fallback_record=session_fallback,
            bypass_cache=bypass_cache,
        )
        variables = resolved["variables"]
        variables["domain_name"] = domain_part
        can_edit, lock_reason = _compute_edit_lock(domain_obj, override_obj)
        footer_active = bool(
            domain_obj and domain_obj.is_active and domain_obj.footer_enabled and not (override_obj and override_obj.is_disabled)
        )
        if domain_obj:
            domain_preview = render_combined_parts(
                main_raw=domain_obj.template_html or "",
                footer_raw=domain_obj.footer_html or "",
                footer_enabled=footer_active,
                variables=variables,
                base_source="domain_master",
            )
            default_template_html = (
                domain_preview["html"] or "<p style='color:#6b7280'>No domain signature or footer configured.</p>"
            )
            default_includes_footer = bool(domain_preview["includes_footer"])
        else:
            default_template_html = "<p style='color:#dc2626'>No active domain template found for this email domain.</p>"
            default_includes_footer = False

        custom_var_items = [
            {
                "key": entry["key"],
                "label": entry.get("label") or entry["key"],
                "value": variables.get(entry["key"], ""),
            }
            for entry in custom_attrs
        ]

        return {
            "target_email": target_email,
            "domain_name": domain_part,
            "domain_registered": domain_obj is not None,
            "domain_active": bool(domain_obj and domain_obj.is_active),
            "html_content": override_obj.html_content if override_obj else "",
            "can_edit": can_edit,
            "lock_reason": lock_reason,
            "is_disabled": bool(override_obj and override_obj.is_disabled),
            "set_by_admin": bool(override_obj and override_obj.set_by_admin),
            "footer_enabled": footer_active,
            "default_template_html": default_template_html,
            "default_includes_footer": default_includes_footer,
            "variables": variables,
            "custom_attributes": custom_var_items,
            "authentik_status": resolved["authentik_status"],
            "profile_source": resolved["profile_source"],
            "local_profile_editable": resolved["local_profile_editable"],
            "has_local_profile": resolved["has_local_profile"],
            "local_profile_inactive": resolved["local_profile_inactive"],
            "local_profile": resolved["local_profile"],
            "effective_record": resolved["effective_record"],
        }

    # --- Safe Branding & Public Asset Serving ---
    @application.get("/branding/logo.png")
    def get_branding_logo():
        path = settings.branding_dir / "logo.png"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Logo not found")
        return FileResponse(path, media_type="image/png", headers={"Cache-Control": "no-cache"})

    @application.get("/branding/favicon.ico")
    def get_branding_favicon():
        path = settings.branding_dir / "favicon.ico"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Favicon not found")
        return FileResponse(path, media_type="image/x-icon", headers={"Cache-Control": "no-cache"})

    @application.get("/assets/{filename}")
    def get_hosted_asset(request: Request, filename: str):
        # Note: Only active filenames are served publicly; orig_* originals are NEVER exposed here.
        if not is_safe_asset_filename(filename):
            raise HTTPException(status_code=404, detail="Asset not found")
        assets_root = settings.assets_dir.resolve()
        file_path = (assets_root / filename).resolve()
        if assets_root not in file_path.parents or not file_path.is_file():
            raise HTTPException(status_code=404, detail="Asset not found")
        st = file_path.stat()
        etag = f'"{st.st_mtime_ns}-{st.st_size}"'
        headers = {
            "Cache-Control": "public, max-age=3600",
            "ETag": etag,
            "X-Content-Type-Options": "nosniff",
        }
        inm = request.headers.get("if-none-match", "")
        if inm:
            candidates = [part.strip() for part in inm.split(",")]
            if "*" in candidates or etag in candidates or f"W/{etag}" in candidates:
                return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
        ext = filename.rsplit(".", 1)[-1].lower()
        media_type = ASSET_MEDIA_TYPES.get(ext, "application/octet-stream")
        return FileResponse(file_path, media_type=media_type, headers=headers)

    @application.get("/healthz")
    def healthcheck(db: Session = Depends(get_db)):
        try:
            db.execute(text("SELECT 1")).scalar()
        except Exception as exc:
            logger.error("Healthcheck database check failed: %s", exc)
            return JSONResponse(status_code=503, content={"status": "error", "database": "error"})
        ak_client: AuthentikClient = application.state.authentik_client
        return {
            "status": "ok",
            "database": "ok",
            "authentik_configured": ak_client.is_configured,
            "cache_entries": ak_client.cache_size,
            "version": APP_VERSION,
        }

    def _oidc_setup_error_response(request: Request):
        missing = [
            name
            for name, val in (
                ("AUTHENTIK_URL", settings.authentik_url),
                ("AUTHENTIK_SLUG", settings.authentik_slug),
                ("CLIENT_ID", settings.client_id),
                ("CLIENT_SECRET", settings.client_secret),
            )
            if not val
        ]
        missing_str = ", ".join(missing) if missing else "AUTHENTIK_URL, AUTHENTIK_SLUG, CLIENT_ID, CLIENT_SECRET"
        redirect_uri = _external_url(request, settings, "auth")
        return templates.TemplateResponse(
            request,
            "error.html",
            {
                "title": "SSO Setup Required",
                "message": f"OpenID Connect SSO is not configured yet. Missing environment variable(s): {missing_str}.",
                "hint": f"Configure Authentik OIDC credentials in your environment/.env and set the Authentik Redirect URI to {redirect_uri} (matching APP_BASE_URL).",
                "csrf_token": ensure_csrf_token(request),
                "authenticated": False,
                "show_retry": False,
            },
            status_code=503,
        )

    # --- OIDC Auth Routes ---
    @application.get("/login")
    async def login(request: Request):
        if not settings.oidc_configured:
            return _oidc_setup_error_response(request)
        redirect_uri = _external_url(request, settings, "auth")
        return await oauth.authentik.authorize_redirect(request, redirect_uri)

    @application.get("/auth")
    async def auth(request: Request):
        if not settings.oidc_configured:
            return _oidc_setup_error_response(request)
        try:
            token = await oauth.authentik.authorize_access_token(request)
            userinfo = token.get("userinfo")
            if not isinstance(userinfo, dict) or not userinfo.get("email"):
                raise ValueError("Missing userinfo or email claim in OIDC token")
        except Exception as exc:
            logger.warning("OIDC login failed: %s", exc.__class__.__name__)
            request.session.pop("user", None)
            hint = ""
            if settings.session_https_only and request.url.scheme == "http":
                hint = (
                    "The request reached OpenSigWeave over HTTP while SESSION_HTTPS_ONLY=true. "
                    "Verify HTTPS termination at your reverse proxy, X-Forwarded-Proto, FORWARDED_ALLOW_IPS, "
                    "and APP_BASE_URL (or set SESSION_HTTPS_ONLY=false for local HTTP testing)."
                )
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "title": "Sign-In Failed",
                    "message": "Single Sign-On authentication failed. Please try signing in again.",
                    "hint": hint,
                    "csrf_token": ensure_csrf_token(request),
                    "authenticated": False,
                },
                status_code=401,
            )

        try:
            email = normalize_email(str(userinfo.get("email", "")))
        except ValueError:
            request.session.pop("user", None)
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "message": "Your Authentik account does not have a valid email address configured.",
                    "csrf_token": ensure_csrf_token(request),
                    "authenticated": False,
                },
                status_code=403,
            )

        raw_groups = userinfo.get("groups") or []
        groups = [str(g) for g in raw_groups] if isinstance(raw_groups, list) else []
        is_admin = settings.admin_group in groups
        is_user = settings.user_group in groups

        if not is_admin and not is_user:
            request.session.pop("user", None)
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "message": "You do not have permission to access the Signature Portal.",
                    "csrf_token": ensure_csrf_token(request),
                    "authenticated": False,
                },
                status_code=403,
            )

        request.session["user"] = {
            "sub": str(userinfo.get("sub", ""))[:128],
            "email": email,
            "name": str(userinfo.get("name", ""))[:200],
            "given_name": str(userinfo.get("given_name", ""))[:100],
            "family_name": str(userinfo.get("family_name", ""))[:100],
            "is_admin": is_admin,
            "is_user": is_user,
            "roles_verified_at": time.time(),
            "attributes": _trim_session_attributes(userinfo.get("attributes")),
        }
        ensure_csrf_token(request)
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    @application.post("/logout")
    async def logout(request: Request, csrf_token: Optional[str] = Form(None)):
        submitted = csrf_token or request.headers.get("X-CSRF-Token")
        verify_origin_and_csrf_value(request, submitted)
        request.session.clear()
        if settings.authentik_url and settings.authentik_slug:
            return_url = _external_url(request, settings, "read_root")
            encoded_return = quote(return_url, safe="")
            logout_url = (
                f"{settings.authentik_url}/application/o/{settings.authentik_slug}/end-session/"
                f"?post_logout_redirect_uri={encoded_return}"
            )
            return RedirectResponse(url=logout_url, status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

    # --- Web UI ---
    @application.get("/")
    async def read_root(request: Request, db: Session = Depends(get_db)):
        user = await revalidate_session_user(request)
        if not user:
            return RedirectResponse(url="/login")

        is_global_admin = bool(user.get("is_admin"))
        is_user = bool(user.get("is_user"))
        csrf_token = ensure_csrf_token(request)

        if not is_global_admin and not is_user:
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "message": "You do not have permission to access the Signature Portal.",
                    "csrf_token": csrf_token,
                    "authenticated": True,
                },
                status_code=403,
            )

        try:
            def _ctx_and_settings():
                c = build_access_context(user, db)
                cfg = get_app_settings(db)
                can_upload = _user_has_any_editable_signature(c, db)
                return c, cfg, can_upload

            ctx, app_cfg, can_upload_personal = await anyio.to_thread.run_sync(_ctx_and_settings)
        except HTTPException:
            request.session.pop("user", None)
            return RedirectResponse(url="/login")

        sig_state = await _resolve_target_signature_state(db, user, ctx.email, ctx.email)
        branding = branding_cache.get()
        domain_audit_enabled = setting_bool(app_cfg, "domain_admin_audit_log_enabled", True)
        can_view_audit_log = ctx.is_global_admin or (ctx.is_scoped_domain_admin and domain_audit_enabled)

        manageable_emails = [
            {
                "email": em,
                "domain_name": em.split("@")[-1],
                "is_primary": em == ctx.email,
            }
            for em in ctx.manageable_signature_emails
        ]

        bootstrap_data = {
            "csrfToken": csrf_token,
            "userEmail": ctx.email,
            "isAdmin": ctx.is_global_admin,
            "isGlobalAdmin": ctx.is_global_admin,
            "isAnyAdmin": ctx.is_any_admin,
            "isScopedDomainAdmin": ctx.is_scoped_domain_admin,
            "canViewAuditLog": can_view_audit_log,
            "manageableEmails": manageable_emails,
            "activeTargetEmail": ctx.email,
            "canEdit": sig_state["can_edit"],
            "lockReason": sig_state["lock_reason"],
            "canUploadPersonalAssets": can_upload_personal,
            "userData": sig_state["variables"],
            "customAttrs": sig_state["custom_attributes"],
            "profileSource": sig_state["profile_source"],
            "authentikStatus": sig_state["authentik_status"],
            "localProfileEditable": sig_state["local_profile_editable"],
            "hasLocalProfile": sig_state["has_local_profile"],
            "localProfileInactive": sig_state["local_profile_inactive"],
            "localProfile": sig_state["local_profile"],
            "domainRegistered": sig_state["domain_registered"],
            "domainActive": sig_state["domain_active"],
            "footerEnabled": sig_state["footer_enabled"],
            "defaultTemplateHtml": sig_state["default_template_html"],
            "defaultIncludesFooter": sig_state["default_includes_footer"],
            "deployMode": settings.deploy_mode,
            "appVersion": APP_VERSION,
            "branding": branding,
        }

        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "has_logo": branding["has_logo"],
                "has_favicon": branding["has_favicon"],
                "logo_version": branding["logo_version"],
                "favicon_version": branding["favicon_version"],
                "app_name": branding["app_name"],
                "app_color": branding["app_color"],
                "user": user,
                "is_admin": ctx.is_global_admin,
                "is_global_admin": ctx.is_global_admin,
                "is_any_admin": ctx.is_any_admin,
                "is_scoped_domain_admin": ctx.is_scoped_domain_admin,
                "can_view_audit_log": can_view_audit_log,
                "authentik_settings_url": f"{settings.authentik_url}/if/user/#/settings" if settings.authentik_url else "#",
                "variables": sig_state["variables"],
                "custom_var_items": sig_state["custom_attributes"],
                "can_edit": sig_state["can_edit"],
                "lock_reason": sig_state["lock_reason"],
                "csrf_token": csrf_token,
                "domain_includes_footer": sig_state["default_includes_footer"],
                "bootstrap_data": bootstrap_data,
            },
        )

    # --- User Self-Service Endpoints (Single & Multi-Signature Delegated) ---
    @application.get("/api/my-signature")
    async def get_my_signature(
        email: Optional[str] = Query(None),
        ctx: AccessContext = Depends(get_access_ctx),
        db: Session = Depends(get_db),
    ):
        target_email = assert_signature_access(ctx, email) if email else ctx.email
        state = await _resolve_target_signature_state(db, ctx.user, ctx.email, target_email)
        return {
            "target_email": state["target_email"],
            "domain_name": state["domain_name"],
            "domain_registered": state["domain_registered"],
            "domain_active": state["domain_active"],
            "html_content": state["html_content"],
            "can_edit": state["can_edit"],
            "lock_reason": state["lock_reason"],
            "is_disabled": state["is_disabled"],
            "set_by_admin": state["set_by_admin"],
            "variables": state["variables"],
            "custom_attributes": state["custom_attributes"],
            "footer_enabled": state["footer_enabled"],
            "default_template_html": state["default_template_html"],
            "default_includes_footer": state["default_includes_footer"],
            "authentik_status": state["authentik_status"],
            "profile_source": state["profile_source"],
            "local_profile_editable": state["local_profile_editable"],
            "has_local_profile": state["has_local_profile"],
            "local_profile_inactive": state["local_profile_inactive"],
            "local_profile": state["local_profile"],
        }

    @application.post("/api/my-signature")
    def save_my_signature(
        req: OverrideUpdate,
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(req.html_content.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Signature HTML exceeds maximum size limit.")

        target_email = assert_signature_access(ctx, req.target_email) if req.target_email else ctx.email
        domain_part = target_email.split("@")[-1]
        domain_obj = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        override = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == target_email).first()

        can_edit, lock_reason = _compute_edit_lock(domain_obj, override)
        if not can_edit:
            raise HTTPException(status_code=403, detail=lock_reason)

        sanitized_html = sanitize_signature_html(req.html_content)
        if is_effectively_empty_html(sanitized_html):
            if override:
                db.delete(override)
                _record_audit(
                    db,
                    actor_email=ctx.email,
                    action="user.override.clear",
                    target=target_email,
                    domain_name=domain_part,
                    details={"reason": "empty_save", "delegated": target_email != ctx.email},
                )
                db.commit()
            return {"status": "cleared", "target_email": target_email, "html_content": ""}

        if override:
            override.html_content = sanitized_html
            override.set_by_admin = False
        else:
            db.add(UserOverrideDB(user_email=target_email, html_content=sanitized_html, is_disabled=False, set_by_admin=False))

        _record_audit(
            db,
            actor_email=ctx.email,
            action="user.override.save",
            target=target_email,
            domain_name=domain_part,
            details={"delegated": target_email != ctx.email},
        )
        db.commit()
        return {"status": "success", "target_email": target_email, "html_content": sanitized_html}

    @application.delete("/api/my-signature")
    def delete_my_signature(
        email: Optional[str] = Query(None),
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        target_email = assert_signature_access(ctx, email) if email else ctx.email
        domain_part = target_email.split("@")[-1]
        domain_obj = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        override = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == target_email).first()

        if override and override.is_disabled:
            raise HTTPException(
                status_code=403,
                detail="This signature has been explicitly disabled by an administrator and cannot be reset.",
            )
        if override and override.set_by_admin:
            raise HTTPException(
                status_code=403,
                detail="This signature override is managed by an administrator.",
            )
        if not domain_obj or not domain_obj.is_active or not domain_obj.allow_overrides:
            raise HTTPException(status_code=403, detail="Custom overrides are disabled for this domain.")

        if override:
            db.delete(override)
            _record_audit(
                db,
                actor_email=ctx.email,
                action="user.override.clear",
                target=target_email,
                domain_name=domain_part,
                details={"delegated": target_email != ctx.email},
            )
            db.commit()
            return {"status": "deleted", "target_email": target_email}
        return {"status": "not_found", "target_email": target_email}

    @application.post("/api/refresh-profile")
    async def refresh_profile(
        request: Request,
        email: Optional[str] = Query(None),
        payload: Optional[RefreshProfileRequest] = Body(default=None),
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        raw_target = (payload.target_email if payload else None) or email
        target_email = assert_signature_access(ctx, raw_target) if raw_target else ctx.email
        state = await _resolve_target_signature_state(db, ctx.user, ctx.email, target_email, bypass_cache=True)

        if target_email == ctx.email and state["authentik_status"] == "live":
            session_user = dict(ctx.user)
            eff = state["effective_record"]
            if eff.get("name"):
                session_user["name"] = eff["name"]
            session_user["attributes"] = _trim_session_attributes(eff.get("attributes"))
            request.session["user"] = session_user

        return {
            "status": state["authentik_status"],
            "target_email": state["target_email"],
            "variables": state["variables"],
            "custom_attributes": state["custom_attributes"],
            "default_template_html": state["default_template_html"],
            "default_includes_footer": state["default_includes_footer"],
            "profile_source": state["profile_source"],
            "local_profile_editable": state["local_profile_editable"],
            "has_local_profile": state["has_local_profile"],
            "local_profile_inactive": state["local_profile_inactive"],
            "local_profile": state["local_profile"],
        }

    @application.get("/api/local-profile")
    async def get_local_profile_endpoint(
        email: Optional[str] = Query(None),
        ctx: AccessContext = Depends(get_access_ctx),
        db: Session = Depends(get_db),
    ):
        target_email = _assert_local_profile_access(ctx, email or ctx.email)
        domain_part = target_email.split("@")[-1]
        domain_obj = await anyio.to_thread.run_sync(
            lambda: db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        )
        custom_attrs = parse_custom_attributes(domain_obj)
        ak_client: AuthentikClient = application.state.authentik_client
        session_fallback = dict(ctx.user) if target_email == ctx.email else None
        resolved = await _resolve_profile_attributes(
            db,
            ak_client,
            lookup_email=target_email,
            display_email=target_email,
            custom_attrs=custom_attrs,
            session_fallback_record=session_fallback,
        )
        return {
            "target_email": target_email,
            "profile_source": resolved["profile_source"],
            "authentik_status": resolved["authentik_status"],
            "local_profile_editable": resolved["local_profile_editable"],
            "has_local_profile": resolved["has_local_profile"],
            "local_profile_inactive": resolved["local_profile_inactive"],
            "local_profile": resolved["local_profile"],
            "variables": resolved["variables"],
        }

    @application.put("/api/local-profile")
    async def upsert_local_profile_endpoint(
        payload: LocalProfilePayload,
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        target_email = _assert_local_profile_access(ctx, payload.target_email)
        if target_email == ctx.email:
            raise HTTPException(
                status_code=400,
                detail="Primary SSO accounts should be updated directly in Authentik.",
            )

        ak_client: AuthentikClient = application.state.authentik_client
        if not ak_client.is_configured:
            raise HTTPException(
                status_code=400,
                detail="Authentik API must be configured to verify that this address is absent from Authentik before saving a local profile.",
            )

        ak_client.invalidate(target_email)
        lookup = await ak_client.fetch_user(target_email, bypass_cache=True)
        if lookup.user_data is not None or lookup.status in {"live", "cache_hit", "stale_fallback"}:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This email exists in Authentik and must be managed via Authentik attributes.",
            )
        if lookup.status != "not_found":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to reach Authentik API to verify whether this address exists in Authentik.",
            )

        domain_part = target_email.split("@")[-1]

        def _save_local() -> None:
            dom = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
            allowed_keys = {entry["key"] for entry in parse_custom_attributes(dom)}
            cleaned_custom = {
                str(k): _clean_profile_text(v, 240)
                for k, v in (payload.custom_attributes or {}).items()
                if str(k) in allowed_keys and _clean_profile_text(v, 240) != ""
            }
            now = utc_now_iso()
            row = db.query(LocalProfileDB).filter(LocalProfileDB.email == target_email).first()
            first_name = _clean_profile_text(payload.first_name, 120)
            last_name = _clean_profile_text(payload.last_name, 120)
            title = _clean_profile_text(payload.title, 160)
            phone = _clean_profile_text(payload.phone, 80)

            if row:
                row.first_name = first_name
                row.last_name = last_name
                row.title = title
                row.phone = phone
                row.custom_attributes_json = json.dumps(cleaned_custom, sort_keys=True)
                row.updated_by = ctx.email
                row.updated_at = now
            else:
                db.add(
                    LocalProfileDB(
                        email=target_email,
                        first_name=first_name,
                        last_name=last_name,
                        title=title,
                        phone=phone,
                        custom_attributes_json=json.dumps(cleaned_custom, sort_keys=True),
                        updated_by=ctx.email,
                        updated_at=now,
                    )
                )

            _record_audit(
                db,
                actor_email=ctx.email,
                action="local_profile.save",
                target=target_email,
                domain_name=domain_part,
                details={"custom_keys": sorted(cleaned_custom.keys())},
            )
            db.commit()

        await anyio.to_thread.run_sync(_save_local)
        state = await _resolve_target_signature_state(db, ctx.user, ctx.email, target_email, bypass_cache=False)
        return {
            "status": "saved",
            "target_email": state["target_email"],
            "variables": state["variables"],
            "custom_attributes": state["custom_attributes"],
            "default_template_html": state["default_template_html"],
            "default_includes_footer": state["default_includes_footer"],
            "authentik_status": state["authentik_status"],
            "profile_source": state["profile_source"],
            "local_profile_editable": state["local_profile_editable"],
            "has_local_profile": state["has_local_profile"],
            "local_profile_inactive": state["local_profile_inactive"],
            "local_profile": state["local_profile"],
        }

    @application.delete("/api/local-profile")
    async def delete_local_profile_endpoint(
        email: str = Query(...),
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        target_email = _assert_local_profile_access(ctx, email)
        domain_part = target_email.split("@")[-1]

        def _delete_local() -> bool:
            row = db.query(LocalProfileDB).filter(LocalProfileDB.email == target_email).first()
            if not row:
                return False
            db.delete(row)
            _record_audit(
                db,
                actor_email=ctx.email,
                action="local_profile.delete",
                target=target_email,
                domain_name=domain_part,
            )
            db.commit()
            return True

        deleted = await anyio.to_thread.run_sync(_delete_local)
        state = await _resolve_target_signature_state(db, ctx.user, ctx.email, target_email, bypass_cache=False)
        return {
            "status": "deleted" if deleted else "not_found",
            "target_email": state["target_email"],
            "variables": state["variables"],
            "custom_attributes": state["custom_attributes"],
            "default_template_html": state["default_template_html"],
            "default_includes_footer": state["default_includes_footer"],
            "authentik_status": state["authentik_status"],
            "profile_source": state["profile_source"],
            "local_profile_editable": state["local_profile_editable"],
            "has_local_profile": state["has_local_profile"],
            "local_profile_inactive": state["local_profile_inactive"],
            "local_profile": state["local_profile"],
        }

    @application.post("/api/sanitize")
    def sanitize_endpoint(
        req: SanitizeRequest,
        _user: dict[str, Any] = Depends(require_portal_user),
        _csrf: None = Depends(verify_csrf),
    ):
        if len(req.html_content.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="HTML input exceeds maximum size limit.")
        return {"html_content": sanitize_signature_html(req.html_content)}

    @application.post("/api/lint-template")
    async def lint_template_endpoint(
        req: LintTemplateRequest,
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(req.template_html.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Template HTML exceeds maximum size limit.")
        if len(req.footer_html.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Footer HTML exceeds maximum size limit.")

        target_domain = ""
        if (req.domain_name or "").strip():
            try:
                target_domain = normalize_domain(req.domain_name or "")
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

        if not ctx.is_global_admin and target_domain:
            allowed_domains = set(ctx.admin_domain_names) | {
                em.split("@")[-1] for em in ctx.manageable_signature_emails if "@" in em
            }
            if target_domain not in allowed_domains:
                raise HTTPException(status_code=403, detail="Domain not accessible for this user.")

        allowed_custom_keys: list[str] = []
        if ctx.is_any_admin and req.custom_attributes is not None:
            try:
                validated = validate_custom_attributes([c.model_dump() for c in req.custom_attributes])
                allowed_custom_keys = [entry["key"] for entry in validated]
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        else:
            if not target_domain and "@" in ctx.email:
                target_domain = ctx.email.split("@")[-1]

            if target_domain:
                dom_obj = await anyio.to_thread.run_sync(
                    lambda: db.query(DomainDB).filter(DomainDB.domain_name == target_domain).first()
                )
                allowed_custom_keys = [entry["key"] for entry in parse_custom_attributes(dom_obj)]

        tpl_report = lint_template_html(req.template_html, allowed_custom_keys=allowed_custom_keys)
        if req.footer_enabled or (req.footer_html or "").strip():
            ftr_report = lint_template_html(req.footer_html, allowed_custom_keys=allowed_custom_keys)
        else:
            ftr_report = {"ok": True, "has_errors": False, "has_warnings": False, "errors": [], "warnings": []}

        combined_errors = [
            {**item, "section": "template"} for item in tpl_report["errors"]
        ] + [
            {**item, "section": "footer"} for item in ftr_report["errors"]
        ]
        combined_warnings = [
            {**item, "section": "template"} for item in tpl_report["warnings"]
        ] + [
            {**item, "section": "footer"} for item in ftr_report["warnings"]
        ]
        return {
            "ok": not combined_errors and not combined_warnings,
            "has_errors": bool(combined_errors),
            "has_warnings": bool(combined_warnings),
            "template": tpl_report,
            "footer": ftr_report,
            "errors": combined_errors,
            "warnings": combined_warnings,
        }

    @application.post("/api/preview")
    async def preview_signature(
        req: PreviewRequest,
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(req.html_content.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="HTML input exceeds maximum size limit.")
        if req.footer_html and len(req.footer_html.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Footer HTML exceeds maximum size limit.")

        mode = req.mode
        if mode not in {"personal", "domain", "footer", "admin_user"}:
            raise HTTPException(status_code=400, detail="Unsupported preview mode.")

        if mode in {"domain", "footer", "admin_user"} and not ctx.is_any_admin:
            raise HTTPException(status_code=403, detail="Admins only")

        if mode == "personal":
            target_email = assert_signature_access(ctx, req.target_email) if req.target_email else ctx.email
            target_domain_name = target_email.split("@")[-1]
        else:
            target_email = ctx.email
            if mode == "admin_user" and req.target_email:
                try:
                    target_email = normalize_email(req.target_email)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc))

            if req.domain_name:
                try:
                    target_domain_name = normalize_domain(req.domain_name)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc))
            else:
                target_domain_name = target_email.split("@")[-1]

            assert_domain_access(ctx, domain_name=target_domain_name)
            if mode == "admin_user" and target_email.split("@")[-1] != target_domain_name:
                raise HTTPException(status_code=403, detail="Target email domain does not match accessible domain.")

        def _load_preview_records():
            d = db.query(DomainDB).filter(DomainDB.domain_name == target_domain_name).first()
            o = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == target_email).first()
            return d, o

        domain_obj, override_obj = await anyio.to_thread.run_sync(_load_preview_records)

        if req.custom_attributes is not None and ctx.is_any_admin:
            try:
                custom_attrs = validate_custom_attributes([c.model_dump() for c in req.custom_attributes])
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        else:
            custom_attrs = parse_custom_attributes(domain_obj)

        ak_client: AuthentikClient = application.state.authentik_client
        session_fallback = dict(ctx.user) if target_email == ctx.email else None
        resolved_prof = await _resolve_profile_attributes(
            db,
            ak_client,
            lookup_email=target_email,
            display_email=target_email,
            custom_attrs=custom_attrs,
            session_fallback_record=session_fallback,
        )
        variables = resolved_prof["variables"]
        variables["domain_name"] = target_domain_name

        if mode == "admin_user" and req.is_disabled:
            return {
                "html": "",
                "text": "",
                "includes_footer": False,
                "footer_only": False,
                "is_disabled": True,
            }

        if mode == "personal":
            is_user_disabled = bool(override_obj and override_obj.is_disabled)
            if is_user_disabled:
                return {"html": "", "text": "", "includes_footer": False, "footer_only": False, "is_disabled": True}
            sanitized_draft = sanitize_signature_html(req.html_content)
            main_raw = (
                sanitized_draft
                if not is_effectively_empty_html(sanitized_draft)
                else (domain_obj.template_html if domain_obj else "")
            )
            footer_enabled = bool(domain_obj and domain_obj.is_active and domain_obj.footer_enabled)
            footer_raw = (domain_obj.footer_html or "") if footer_enabled else ""
            base_source = "user_override" if not is_effectively_empty_html(sanitized_draft) else "domain_master"
        elif mode == "domain":
            main_raw = sanitize_signature_html(req.html_content)
            footer_enabled = (
                bool(req.footer_enabled)
                if req.footer_enabled is not None
                else bool(domain_obj and domain_obj.footer_enabled)
            )
            footer_raw = (
                sanitize_signature_html(req.footer_html)
                if req.footer_html is not None
                else (domain_obj.footer_html if domain_obj else "")
            )
            base_source = "domain_master"
        elif mode == "footer":
            main_raw = (
                sanitize_signature_html(req.html_content)
                if req.html_content.strip()
                else (domain_obj.template_html if domain_obj else "")
            )
            footer_enabled = True
            footer_raw = sanitize_signature_html(req.footer_html if req.footer_html is not None else req.html_content)
            base_source = "domain_master"
        else:  # admin_user
            sanitized_draft = sanitize_signature_html(req.html_content)
            main_raw = (
                sanitized_draft
                if not is_effectively_empty_html(sanitized_draft)
                else (domain_obj.template_html if domain_obj else "")
            )
            footer_enabled = bool(domain_obj and domain_obj.footer_enabled)
            footer_raw = (domain_obj.footer_html or "") if footer_enabled else ""
            base_source = "admin_override"

        rendered = render_combined_parts(
            main_raw=main_raw,
            footer_raw=footer_raw,
            footer_enabled=footer_enabled,
            variables=variables,
            base_source=base_source,
        )
        rendered["is_disabled"] = False
        return rendered

    # --- Reworked Scoped Image Assets & Non-Destructive Editor ---
    @application.get("/api/assets/quota-status")
    def get_asset_quota_status(
        domain_id: Optional[int] = Query(None),
        ctx: AccessContext = Depends(get_access_ctx),
        db: Session = Depends(get_db),
    ):
        app_cfg = get_app_settings(db)
        limits = _quota_limits_from_settings(app_cfg)
        p_count, p_bytes = _personal_quota_usage(db, ctx.email)
        can_upload_personal = _user_has_any_editable_signature(ctx, db)

        domain_usage: Optional[dict[str, Any]] = None
        if domain_id is not None and ctx.is_any_admin:
            assert_domain_access(ctx, domain_id=domain_id)
            d_count, d_bytes = _domain_quota_usage(db, domain_id)
            domain_usage = {"domain_id": domain_id, "count": d_count, "used_bytes": d_bytes}

        return {
            "is_global_admin": ctx.is_global_admin,
            "exempt_from_limits": ctx.is_global_admin,
            "can_upload_personal": can_upload_personal,
            "limits": limits,
            "personal": {"count": p_count, "used_bytes": p_bytes},
            "domain": domain_usage,
        }

    @application.get("/api/assets")
    def list_picker_assets(
        request: Request,
        domain_name: Optional[str] = Query(None),
        context: str = Query("personal"),  # personal | admin
        ctx: AccessContext = Depends(get_access_ctx),
        db: Session = Depends(get_db),
    ):
        target_domain_name = ""
        if domain_name:
            try:
                target_domain_name = normalize_domain(domain_name)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        else:
            target_domain_name = ctx.email.split("@")[-1]

        allowed_personal_domains = {em.split("@")[-1] for em in ctx.manageable_signature_emails}
        if context == "admin":
            if not ctx.is_any_admin:
                raise HTTPException(status_code=403, detail="Admins only")
            if domain_name:
                assert_domain_access(ctx, domain_name=target_domain_name)
        else:
            if not ctx.is_global_admin and target_domain_name not in allowed_personal_domains and target_domain_name not in ctx.admin_domain_names:
                raise HTTPException(status_code=403, detail="Domain not accessible for this user.")

        target_domain_obj = db.query(DomainDB).filter(DomainDB.domain_name == target_domain_name).first()
        target_domain_id = target_domain_obj.id if target_domain_obj else None

        assets = db.query(AssetDB).order_by(AssetDB.id.desc()).all()
        assign_map = _asset_assigned_domain_map(db, [a.id for a in assets])
        dom_map = _domain_id_name_map(db)

        visible_items: list[dict[str, Any]] = []
        for a in assets:
            assigned_ids = assign_map.get(a.id, [])
            if context == "admin":
                if a.scope == "personal":
                    continue
                if a.scope == "domain":
                    if domain_name:
                        if a.domain_id != target_domain_id:
                            continue
                    elif not ctx.is_global_admin and a.domain_id not in ctx.admin_domain_ids:
                        continue
                elif a.scope == "global":
                    if target_domain_id is not None and not a.all_domains and target_domain_id not in assigned_ids:
                        continue
            else:
                if a.scope == "personal":
                    if (a.owner_email or "").lower() != ctx.email:
                        continue
                elif a.scope == "domain":
                    if not a.visible_to_users:
                        continue
                    if target_domain_id is None or a.domain_id != target_domain_id:
                        continue
                elif a.scope == "global":
                    if not a.visible_to_users:
                        continue
                    if not a.all_domains and (target_domain_id is None or target_domain_id not in assigned_ids):
                        continue

            visible_items.append(
                _serialize_asset(request, settings, ctx, a, assigned_ids=assigned_ids, domain_names=dom_map)
            )
        return visible_items

    @application.get("/api/admin/assets")
    def list_admin_assets(
        request: Request,
        scope: str = Query("all"),  # all | global | domain | personal
        domain_id: Optional[int] = Query(None),
        ctx: AccessContext = Depends(require_any_admin_ctx),
        db: Session = Depends(get_db),
    ):
        if domain_id is not None:
            assert_domain_access(ctx, domain_id=domain_id)
        if scope == "personal" and not ctx.is_global_admin:
            raise HTTPException(status_code=403, detail="Only Global Admins can browse user personal bins.")

        assets = db.query(AssetDB).order_by(AssetDB.id.desc()).all()
        assign_map = _asset_assigned_domain_map(db, [a.id for a in assets])
        dom_map = _domain_id_name_map(db)

        filtered: list[dict[str, Any]] = []
        for a in assets:
            assigned_ids = assign_map.get(a.id, [])
            if scope in {"global", "domain", "personal"} and a.scope != scope:
                continue

            if not ctx.is_global_admin:
                if a.scope == "personal":
                    continue
                if a.scope == "domain":
                    if a.domain_id not in ctx.admin_domain_ids:
                        continue
                    if domain_id is not None and a.domain_id != domain_id:
                        continue
                elif a.scope == "global":
                    matching_domains = ctx.admin_domain_ids if a.all_domains else (set(assigned_ids) & ctx.admin_domain_ids)
                    if not matching_domains:
                        continue
                    if domain_id is not None and (not a.all_domains and domain_id not in assigned_ids):
                        continue
            else:
                if domain_id is not None:
                    if a.scope == "domain" and a.domain_id != domain_id:
                        continue
                    if a.scope == "global" and (not a.all_domains and domain_id not in assigned_ids):
                        continue
                    if a.scope == "personal":
                        continue

            filtered.append(
                _serialize_asset(request, settings, ctx, a, assigned_ids=assigned_ids, domain_names=dom_map)
            )
        return filtered

    def _save_processed_asset_files(processed_active: bytes, processed_orig: bytes, ext: str) -> tuple[str, str]:
        uid = uuid.uuid4().hex
        active_name = f"{uid}.{ext}"
        orig_name = f"orig_{uid}.{ext}"
        settings.assets_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(settings.assets_dir / orig_name, processed_orig)
        atomic_write_bytes(settings.assets_dir / active_name, processed_active)
        return active_name, orig_name

    @application.post("/api/assets/personal", status_code=status.HTTP_201_CREATED)
    async def upload_personal_asset(
        request: Request,
        file: UploadFile = File(...),
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        _enforce_rate_limit(request, "personal_asset_upload", ctx.email, 30, 300)

        def _check_personal_upload_policy():
            can_up = _user_has_any_editable_signature(ctx, db)
            cfg = get_app_settings(db)
            return can_up, _quota_limits_from_settings(cfg)

        can_upload, limits = await anyio.to_thread.run_sync(_check_personal_upload_policy)
        if not can_upload:
            raise HTTPException(
                status_code=403,
                detail="Image uploads are disabled because none of your signatures allow custom edits.",
            )

        file_limit = settings.max_asset_bytes if ctx.is_global_admin else min(limits["max_file_bytes"], settings.max_asset_bytes)

        raw_bytes = await file.read(file_limit + 1)
        if len(raw_bytes) > file_limit:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {file_limit // 1024} KB.",
            )

        try:
            processed = await anyio.to_thread.run_sync(process_uploaded_image, raw_bytes, file_limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        if not ctx.is_global_admin:
            cur_count, cur_bytes = await anyio.to_thread.run_sync(_personal_quota_usage, db, ctx.email)
            new_disk_bytes = len(processed.active_bytes) + len(processed.original_bytes)
            if limits["max_count_per_user"] > 0 and cur_count >= limits["max_count_per_user"]:
                raise HTTPException(
                    status_code=403,
                    detail=f"Personal image limit reached ({limits['max_count_per_user']} images maximum).",
                )
            if cur_bytes + new_disk_bytes > limits["max_user_total_bytes"]:
                raise HTTPException(
                    status_code=413,
                    detail="Personal image storage quota exceeded.",
                )

        stored_name, orig_stored_name = await anyio.to_thread.run_sync(
            _save_processed_asset_files, processed.active_bytes, processed.original_bytes, processed.ext
        )
        orig_label = Path(file.filename or f"upload.{processed.ext}").name[:120]

        def _persist_personal_asset():
            now = utc_now_iso()
            asset = AssetDB(
                filename=stored_name,
                original_filename=orig_stored_name,
                original_name=orig_label,
                content_type=processed.mime_type,
                size_bytes=len(processed.active_bytes),
                original_size_bytes=len(processed.original_bytes),
                uploaded_by=ctx.email,
                scope="personal",
                owner_email=ctx.email,
                domain_id=None,
                all_domains=False,
                visible_to_users=True,
                domain_admin_can_edit=False,
                counts_toward_quota=not ctx.is_global_admin,
                width=processed.width,
                height=processed.height,
                orig_width=processed.width,
                orig_height=processed.height,
                is_animated=processed.is_animated,
                edit_params_json="{}",
                edit_version=1,
                created_at=now,
                updated_at=now,
            )
            db.add(asset)
            _record_audit(
                db,
                actor_email=ctx.email,
                action="asset.personal.upload",
                target=stored_name,
                details={
                    "original_name": orig_label,
                    "size_bytes": len(processed.active_bytes),
                    "original_size_bytes": len(processed.original_bytes),
                },
            )
            db.commit()
            db.refresh(asset)
            return _serialize_asset(
                request,
                settings,
                ctx,
                asset,
                assigned_ids=[],
                domain_names=_domain_id_name_map(db),
            )

        return await anyio.to_thread.run_sync(_persist_personal_asset)

    @application.post("/api/admin/assets", status_code=status.HTTP_201_CREATED)
    async def upload_admin_asset(
        request: Request,
        file: UploadFile = File(...),
        scope: Optional[str] = Form(None),
        domain_id: Optional[int] = Form(None),
        all_domains: Optional[bool] = Form(None),
        assigned_domain_ids: str = Form("[]"),
        visible_to_users: bool = Form(True),
        domain_admin_can_edit: bool = Form(False),
        ctx: AccessContext = Depends(require_any_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        _enforce_rate_limit(request, "admin_asset_upload", ctx.email, 60, 300)
        effective_scope = scope or ("global" if ctx.is_global_admin else "domain")
        if effective_scope not in {"global", "domain"}:
            raise HTTPException(status_code=400, detail="Admin upload scope must be 'global' or 'domain'.")

        if not ctx.is_global_admin and effective_scope != "domain":
            raise HTTPException(status_code=403, detail="Domain Admins can only upload domain-scoped assets.")

        target_domain_obj: Optional[DomainDB] = None
        parsed_assigned_ids: list[int] = []
        if effective_scope == "domain":
            if domain_id is None:
                raise HTTPException(status_code=400, detail="domain_id is required for domain-scoped asset uploads.")
            target_domain_obj = await anyio.to_thread.run_sync(
                lambda: db.query(DomainDB).filter(DomainDB.id == domain_id).first()
            )
            if not target_domain_obj:
                raise HTTPException(status_code=404, detail="Target domain not found.")
            assert_domain_access(ctx, domain_id=target_domain_obj.id)
        else:
            if not ctx.is_global_admin:
                raise HTTPException(status_code=403, detail="Global admins only")
            try:
                raw_ids = json.loads(assigned_domain_ids or "[]")
                if isinstance(raw_ids, list):
                    parsed_assigned_ids = sorted({int(x) for x in raw_ids})
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Invalid assigned_domain_ids payload.") from exc
            if parsed_assigned_ids:
                valid_ids = await anyio.to_thread.run_sync(
                    lambda: {
                        int(row[0])
                        for row in db.query(DomainDB.id).filter(DomainDB.id.in_(parsed_assigned_ids)).all()
                    }
                )
                if len(valid_ids) != len(parsed_assigned_ids):
                    raise HTTPException(status_code=400, detail="One or more assigned domain IDs do not exist.")

        app_cfg = await anyio.to_thread.run_sync(get_app_settings, db)
        limits = _quota_limits_from_settings(app_cfg)
        file_limit = settings.max_asset_bytes if ctx.is_global_admin else min(limits["max_file_bytes"], settings.max_asset_bytes)

        raw_bytes = await file.read(file_limit + 1)
        if len(raw_bytes) > file_limit:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {file_limit // 1024} KB.",
            )

        try:
            processed = await anyio.to_thread.run_sync(process_uploaded_image, raw_bytes, file_limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        if not ctx.is_global_admin and target_domain_obj is not None:
            _cnt, dom_bytes = await anyio.to_thread.run_sync(_domain_quota_usage, db, target_domain_obj.id)
            new_disk_bytes = len(processed.active_bytes) + len(processed.original_bytes)
            if dom_bytes + new_disk_bytes > limits["max_domain_total_bytes"]:
                raise HTTPException(
                    status_code=413,
                    detail="Domain image storage quota exceeded.",
                )

        stored_name, orig_stored_name = await anyio.to_thread.run_sync(
            _save_processed_asset_files, processed.active_bytes, processed.original_bytes, processed.ext
        )
        orig_label = Path(file.filename or f"upload.{processed.ext}").name[:120]
        effective_all_domains = (
            bool(all_domains) if all_domains is not None else (effective_scope == "global" and not parsed_assigned_ids)
        )
        if effective_scope == "domain":
            effective_all_domains = False
            parsed_assigned_ids = []

        def _persist_admin_asset():
            now = utc_now_iso()
            asset = AssetDB(
                filename=stored_name,
                original_filename=orig_stored_name,
                original_name=orig_label,
                content_type=processed.mime_type,
                size_bytes=len(processed.active_bytes),
                original_size_bytes=len(processed.original_bytes),
                uploaded_by=ctx.email,
                scope=effective_scope,
                owner_email="",
                domain_id=target_domain_obj.id if target_domain_obj else None,
                all_domains=effective_all_domains,
                visible_to_users=bool(visible_to_users),
                domain_admin_can_edit=bool(domain_admin_can_edit) if effective_scope == "global" else False,
                counts_toward_quota=not ctx.is_global_admin,
                width=processed.width,
                height=processed.height,
                orig_width=processed.width,
                orig_height=processed.height,
                is_animated=processed.is_animated,
                edit_params_json="{}",
                edit_version=1,
                created_at=now,
                updated_at=now,
            )
            db.add(asset)
            db.flush()
            for did in parsed_assigned_ids:
                db.add(AssetDomainAssignmentDB(asset_id=asset.id, domain_id=did))

            _record_audit(
                db,
                actor_email=ctx.email,
                action="asset.upload",
                target=stored_name,
                domain_name=target_domain_obj.domain_name if target_domain_obj else "",
                details={
                    "original_name": orig_label,
                    "size_bytes": len(processed.active_bytes),
                    "original_size_bytes": len(processed.original_bytes),
                    "scope": effective_scope,
                    "domain_id": target_domain_obj.id if target_domain_obj else None,
                },
            )
            db.commit()
            db.refresh(asset)
            return _serialize_asset(
                request,
                settings,
                ctx,
                asset,
                assigned_ids=parsed_assigned_ids,
                domain_names=_domain_id_name_map(db),
            )

        return await anyio.to_thread.run_sync(_persist_admin_asset)

    @application.get("/api/assets/{asset_id}/original")
    def get_asset_original(
        asset_id: int,
        ctx: AccessContext = Depends(get_access_ctx),
        db: Session = Depends(get_db),
    ):
        asset = db.query(AssetDB).filter(AssetDB.id == asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        assign_map = _asset_assigned_domain_map(db, [asset.id])
        if not _can_edit_asset(ctx, asset, assign_map.get(asset.id, [])):
            raise HTTPException(status_code=403, detail="You do not have permission to edit this asset.")

        candidate_name = asset.original_filename or asset.filename
        if not (is_safe_original_asset_filename(candidate_name) or is_safe_asset_filename(candidate_name)):
            raise HTTPException(status_code=404, detail="Original image not found")
        orig_path = (settings.assets_dir / candidate_name).resolve()
        if not str(orig_path).startswith(str(settings.assets_dir.resolve())) or not orig_path.is_file():
            fallback_path = (settings.assets_dir / asset.filename).resolve()
            if fallback_path.is_file():
                orig_path = fallback_path
            else:
                raise HTTPException(status_code=404, detail="Original image file missing")
        return FileResponse(
            orig_path,
            media_type=asset.content_type,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @application.put("/api/assets/{asset_id}/metadata")
    def update_asset_metadata(
        request: Request,
        asset_id: int,
        payload: AssetMetadataPayload,
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        asset = db.query(AssetDB).filter(AssetDB.id == asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        assign_map = _asset_assigned_domain_map(db, [asset.id])
        assigned_ids = assign_map.get(asset.id, [])

        if asset.scope == "personal":
            if not ctx.is_global_admin and (asset.owner_email or "").lower() != ctx.email:
                raise HTTPException(status_code=403, detail="You do not have permission to modify this asset.")
            if payload.original_name is not None and payload.original_name.strip():
                asset.original_name = payload.original_name.strip()[:120]
        elif asset.scope == "domain":
            if not ctx.is_global_admin and (asset.domain_id is None or int(asset.domain_id) not in ctx.admin_domain_ids):
                raise HTTPException(status_code=403, detail="You do not have permission to modify this asset.")
            if payload.original_name is not None and payload.original_name.strip():
                asset.original_name = payload.original_name.strip()[:120]
            if payload.visible_to_users is not None:
                asset.visible_to_users = bool(payload.visible_to_users)
        else:  # global
            if not ctx.is_global_admin:
                raise HTTPException(status_code=403, detail="Only Global Admins can modify global asset metadata.")
            if payload.original_name is not None and payload.original_name.strip():
                asset.original_name = payload.original_name.strip()[:120]
            if payload.visible_to_users is not None:
                asset.visible_to_users = bool(payload.visible_to_users)
            if payload.domain_admin_can_edit is not None:
                asset.domain_admin_can_edit = bool(payload.domain_admin_can_edit)
            if payload.all_domains is not None:
                asset.all_domains = bool(payload.all_domains)
            if payload.assigned_domain_ids is not None:
                clean_ids = sorted({int(x) for x in payload.assigned_domain_ids})
                if clean_ids:
                    valid_ids = {
                        int(r[0]) for r in db.query(DomainDB.id).filter(DomainDB.id.in_(clean_ids)).all()
                    }
                    if len(valid_ids) != len(clean_ids):
                        raise HTTPException(status_code=400, detail="One or more assigned domain IDs do not exist.")
                db.query(AssetDomainAssignmentDB).filter(AssetDomainAssignmentDB.asset_id == asset.id).delete()
                for did in clean_ids:
                    db.add(AssetDomainAssignmentDB(asset_id=asset.id, domain_id=did))
                assigned_ids = clean_ids

        asset.updated_at = utc_now_iso()
        dom_map = _domain_id_name_map(db)
        dom_name = dom_map.get(int(asset.domain_id), "") if asset.domain_id is not None else ""
        _record_audit(
            db,
            actor_email=ctx.email,
            action="asset.metadata.update",
            target=asset.filename,
            domain_name=dom_name,
            details={"scope": asset.scope, "visible_to_users": bool(asset.visible_to_users)},
        )
        db.commit()
        db.refresh(asset)
        return _serialize_asset(request, settings, ctx, asset, assigned_ids=assigned_ids, domain_names=dom_map)

    @application.post("/api/assets/{asset_id}/edit")
    async def edit_asset_image(
        request: Request,
        asset_id: int,
        payload: AssetEditPayload,
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        _enforce_rate_limit(request, "asset_edit", ctx.email, 30, 300)

        def _load_asset_and_quota():
            a = db.query(AssetDB).filter(AssetDB.id == asset_id).first()
            if not a:
                return None, [], {}, 0
            a_map = _asset_assigned_domain_map(db, [a.id])
            a_ids = a_map.get(a.id, [])
            cfg = get_app_settings(db)
            limits = _quota_limits_from_settings(cfg)
            used_bytes = 0
            if a.counts_toward_quota and not ctx.is_global_admin:
                if a.scope == "personal":
                    _cnt, used_bytes = _personal_quota_usage(db, a.owner_email or ctx.email)
                elif a.scope == "domain" and a.domain_id is not None:
                    _cnt, used_bytes = _domain_quota_usage(db, int(a.domain_id))
            return a, a_ids, limits, used_bytes

        asset, assigned_ids, limits, current_used_bytes = await anyio.to_thread.run_sync(_load_asset_and_quota)
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        if not _can_edit_asset(ctx, asset, assigned_ids):
            raise HTTPException(status_code=403, detail="You do not have permission to edit this asset.")

        if not is_safe_asset_filename(asset.filename):
            raise HTTPException(status_code=400, detail="Invalid stored asset filename.")
        if bool(asset.is_animated):
            raise HTTPException(
                status_code=400,
                detail="Animated GIFs cannot be cropped or transformed without losing animation.",
            )

        active_path = settings.assets_dir / asset.filename

        def _prepare_edit_paths():
            pending_orig: Optional[bytes] = None
            if asset.original_filename and is_safe_original_asset_filename(asset.original_filename):
                o_path = settings.assets_dir / asset.original_filename
                if o_path.is_file():
                    src = o_path
                elif active_path.is_file():
                    src = active_path
                    pending_orig = active_path.read_bytes()
                else:
                    return None, None, None, None, None
                return o_path, src, pending_orig, None, None

            o_name = f"orig_{asset.filename}"
            o_path = settings.assets_dir / o_name
            if o_path.is_file():
                src = o_path
                o_size = o_path.stat().st_size
            elif active_path.is_file():
                src = active_path
                pending_orig = active_path.read_bytes()
                o_size = len(pending_orig)
            else:
                return None, None, None, None, None
            return o_path, src, pending_orig, o_name, o_size

        orig_path, source_path, pending_orig_bytes, new_orig_name, new_orig_size = await anyio.to_thread.run_sync(
            _prepare_edit_paths
        )
        if orig_path is None or source_path is None:
            raise HTTPException(status_code=404, detail="Asset file missing on disk.")

        ext = asset.filename.rsplit(".", 1)[-1].lower()
        params_dict = {
            "rotate": payload.rotate,
            "flip_h": payload.flip_h,
            "flip_v": payload.flip_v,
            "crop": payload.crop.model_dump() if payload.crop else None,
            "resize_w": payload.resize_w,
            "resize_h": payload.resize_h,
        }
        try:
            new_w, new_h, out_bytes, clean_params = await anyio.to_thread.run_sync(
                render_image_edits, source_path, ext, params_dict
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        new_size = len(out_bytes)
        if asset.counts_toward_quota and not ctx.is_global_admin:
            file_limit = min(limits["max_file_bytes"], settings.max_asset_bytes)
            if new_size > file_limit:
                raise HTTPException(
                    status_code=413,
                    detail=f"Edited image exceeds maximum allowed file size of {file_limit // 1024} KB.",
                )
            delta = new_size - int(asset.size_bytes or 0) + (new_orig_size if new_orig_name else 0)
            if delta > 0:
                total_limit = (
                    limits["max_user_total_bytes"]
                    if asset.scope == "personal"
                    else limits["max_domain_total_bytes"]
                )
                if current_used_bytes + delta > total_limit:
                    raise HTTPException(
                        status_code=413,
                        detail="Image storage quota exceeded by edited output size.",
                    )

        if pending_orig_bytes is not None:
            await anyio.to_thread.run_sync(atomic_write_bytes, orig_path, pending_orig_bytes)
        await anyio.to_thread.run_sync(atomic_write_bytes, active_path, out_bytes)

        def _commit_edit():
            if new_orig_name is not None and new_orig_size is not None:
                asset.original_filename = new_orig_name
                asset.original_size_bytes = new_orig_size
            asset.width = new_w
            asset.height = new_h
            asset.size_bytes = new_size
            asset.edit_params_json = json.dumps(clean_params)
            asset.edit_version = int(asset.edit_version or 1) + 1
            asset.updated_at = utc_now_iso()

            dom_map = _domain_id_name_map(db)
            dom_name = dom_map.get(int(asset.domain_id), "") if asset.domain_id is not None else ""
            _record_audit(
                db,
                actor_email=ctx.email,
                action="asset.edit",
                target=asset.filename,
                domain_name=dom_name,
                details={"width": new_w, "height": new_h, "size_bytes": new_size, "edit_version": asset.edit_version},
            )
            db.commit()
            db.refresh(asset)
            return _serialize_asset(request, settings, ctx, asset, assigned_ids=assigned_ids, domain_names=dom_map)

        return await anyio.to_thread.run_sync(_commit_edit)

    @application.post("/api/assets/{asset_id}/revert")
    async def revert_asset_image(
        request: Request,
        asset_id: int,
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        _enforce_rate_limit(request, "asset_edit", ctx.email, 30, 300)

        def _load_revert_ctx():
            a = db.query(AssetDB).filter(AssetDB.id == asset_id).first()
            if not a:
                return None, [], {}, 0
            a_map = _asset_assigned_domain_map(db, [a.id])
            a_ids = a_map.get(a.id, [])
            cfg = get_app_settings(db)
            limits = _quota_limits_from_settings(cfg)
            used_bytes = 0
            if a.counts_toward_quota and not ctx.is_global_admin:
                if a.scope == "personal":
                    _cnt, used_bytes = _personal_quota_usage(db, a.owner_email or ctx.email)
                elif a.scope == "domain" and a.domain_id is not None:
                    _cnt, used_bytes = _domain_quota_usage(db, int(a.domain_id))
            return a, a_ids, limits, used_bytes

        asset, assigned_ids, limits, current_used_bytes = await anyio.to_thread.run_sync(_load_revert_ctx)
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        if not _can_edit_asset(ctx, asset, assigned_ids):
            raise HTTPException(status_code=403, detail="You do not have permission to revert this asset.")

        if not asset.original_filename or not is_safe_original_asset_filename(asset.original_filename):
            raise HTTPException(status_code=404, detail="No preserved original file exists for this asset.")
        orig_path = settings.assets_dir / asset.original_filename
        active_path = settings.assets_dir / asset.filename

        def _read_orig_if_exists() -> Optional[bytes]:
            return orig_path.read_bytes() if orig_path.is_file() else None

        orig_bytes = await anyio.to_thread.run_sync(_read_orig_if_exists)
        if orig_bytes is None:
            raise HTTPException(status_code=404, detail="Original image file not found on disk.")
        if asset.counts_toward_quota and not ctx.is_global_admin:
            delta = len(orig_bytes) - int(asset.size_bytes or 0)
            if delta > 0:
                total_limit = (
                    limits["max_user_total_bytes"]
                    if asset.scope == "personal"
                    else limits["max_domain_total_bytes"]
                )
                if current_used_bytes + delta > total_limit:
                    raise HTTPException(
                        status_code=413,
                        detail="Reverting to original image exceeds storage quota.",
                    )

        await anyio.to_thread.run_sync(atomic_write_bytes, active_path, orig_bytes)

        def _commit_revert():
            asset.width = int(asset.orig_width or asset.width or 0)
            asset.height = int(asset.orig_height or asset.height or 0)
            asset.size_bytes = len(orig_bytes)
            asset.edit_params_json = "{}"
            asset.edit_version = int(asset.edit_version or 1) + 1
            asset.updated_at = utc_now_iso()

            dom_map = _domain_id_name_map(db)
            dom_name = dom_map.get(int(asset.domain_id), "") if asset.domain_id is not None else ""
            _record_audit(
                db,
                actor_email=ctx.email,
                action="asset.revert",
                target=asset.filename,
                domain_name=dom_name,
                details={"edit_version": asset.edit_version},
            )
            db.commit()
            db.refresh(asset)
            return _serialize_asset(request, settings, ctx, asset, assigned_ids=assigned_ids, domain_names=dom_map)

        return await anyio.to_thread.run_sync(_commit_revert)

    def _scan_asset_references(db: Session, filenames: set[str]) -> dict[str, dict[str, Any]]:
        results: dict[str, dict[str, Any]] = {
            fname: {
                "domain_template_count": 0,
                "domain_footer_count": 0,
                "user_override_count": 0,
                "total_references": 0,
                "domain_names": set(),
            }
            for fname in filenames
        }
        if not filenames:
            return results

        domains = db.query(DomainDB.domain_name, DomainDB.template_html, DomainDB.footer_html).all()
        for dname, tpl_html, ftr_html in domains:
            dom_lower = str(dname).lower()
            tpl_refs = {m.lower() for m in _ASSET_FILENAME_REF_RE.findall(tpl_html or "")} & filenames
            ftr_refs = {m.lower() for m in _ASSET_FILENAME_REF_RE.findall(ftr_html or "")} & filenames
            for fname in tpl_refs:
                results[fname]["domain_template_count"] += 1
                results[fname]["total_references"] += 1
                results[fname]["domain_names"].add(dom_lower)
            for fname in ftr_refs:
                results[fname]["domain_footer_count"] += 1
                results[fname]["total_references"] += 1
                results[fname]["domain_names"].add(dom_lower)

        overrides = db.query(UserOverrideDB.user_email, UserOverrideDB.html_content).all()
        for uemail, uhtml in overrides:
            ov_refs = {m.lower() for m in _ASSET_FILENAME_REF_RE.findall(uhtml or "")} & filenames
            if not ov_refs:
                continue
            dom_part = str(uemail or "").rsplit("@", 1)[-1].lower()
            for fname in ov_refs:
                results[fname]["user_override_count"] += 1
                results[fname]["total_references"] += 1
                if dom_part:
                    results[fname]["domain_names"].add(dom_part)

        return results

    def _delete_asset_files_and_row(asset: AssetDB, db: Session) -> None:
        for fname in (asset.filename, asset.original_filename):
            if fname and (is_safe_asset_filename(fname) or is_safe_original_asset_filename(fname)):
                fpath = settings.assets_dir / fname
                if fpath.is_file():
                    try:
                        fpath.unlink()
                    except OSError as exc:
                        logger.warning("Failed to remove asset file %s: %s", fname, exc)
        db.delete(asset)

    def _delete_asset_impl(asset_id: int, ctx: AccessContext, db: Session) -> dict[str, Any]:
        asset = db.query(AssetDB).filter(AssetDB.id == asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        if not _can_delete_asset(ctx, asset):
            raise HTTPException(status_code=403, detail="You do not have permission to delete this asset.")

        filename = asset.filename
        dom_map = _domain_id_name_map(db)
        dom_name = dom_map.get(int(asset.domain_id), "") if asset.domain_id is not None else ""
        _record_audit(
            db,
            actor_email=ctx.email,
            action="asset.delete",
            target=filename,
            domain_name=dom_name,
            details={"original_name": asset.original_name, "scope": asset.scope},
        )
        _delete_asset_files_and_row(asset, db)
        db.commit()
        return {"status": "deleted"}

    @application.get("/api/assets/{asset_id}/usage")
    def get_asset_usage(
        asset_id: int,
        ctx: AccessContext = Depends(get_access_ctx),
        db: Session = Depends(get_db),
    ):
        asset = db.query(AssetDB).filter(AssetDB.id == asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        if not _can_delete_asset(ctx, asset):
            raise HTTPException(status_code=403, detail="You do not have permission to inspect usage for this asset.")

        ref_map = _scan_asset_references(db, {asset.filename})
        info = ref_map[asset.filename]
        visible_domains = (
            sorted(info["domain_names"])
            if ctx.is_global_admin
            else sorted(info["domain_names"] & ctx.admin_domain_names)
        )
        return {
            "asset_id": asset.id,
            "domain_template_count": info["domain_template_count"],
            "domain_footer_count": info["domain_footer_count"],
            "user_override_count": info["user_override_count"],
            "total_references": info["total_references"],
            "domain_names": visible_domains,
        }

    @application.get("/api/admin/assets/orphans")
    def list_orphan_assets(
        request: Request,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        db: Session = Depends(get_db),
    ):
        assets = db.query(AssetDB).order_by(AssetDB.id.desc()).all()
        assign_map = _asset_assigned_domain_map(db, [a.id for a in assets])
        dom_map = _domain_id_name_map(db)
        ref_map = _scan_asset_references(db, {a.filename for a in assets})

        orphans: list[dict[str, Any]] = []
        total_bytes = 0
        for a in assets:
            info = ref_map.get(a.filename, {})
            if info.get("total_references", 0) == 0:
                orphans.append(
                    _serialize_asset(
                        request,
                        settings,
                        ctx,
                        a,
                        assigned_ids=assign_map.get(a.id, []),
                        domain_names=dom_map,
                    )
                )
                total_bytes += int(a.size_bytes or 0) + int(a.original_size_bytes or 0)
        return {
            "orphans": orphans,
            "count": len(orphans),
            "total_reclaimable_bytes": total_bytes,
        }

    @application.post("/api/admin/assets/orphans/cleanup")
    def cleanup_orphan_assets(
        payload: OrphanCleanupPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        clean_ids = sorted({int(i) for i in payload.asset_ids})
        if not clean_ids:
            return {"deleted_count": 0, "reclaimed_bytes": 0, "skipped_referenced": 0}

        targets = db.query(AssetDB).filter(AssetDB.id.in_(clean_ids)).all()
        ref_map = _scan_asset_references(db, {a.filename for a in targets})

        deleted_count = 0
        reclaimed_bytes = 0
        skipped_referenced = 0
        for a in targets:
            if ref_map.get(a.filename, {}).get("total_references", 0) > 0:
                skipped_referenced += 1
                continue
            reclaimed_bytes += int(a.size_bytes or 0) + int(a.original_size_bytes or 0)
            _delete_asset_files_and_row(a, db)
            deleted_count += 1

        if deleted_count > 0:
            _record_audit(
                db,
                actor_email=ctx.email,
                action="asset.orphans.cleanup",
                target="assets",
                details={"deleted_count": deleted_count, "reclaimed_bytes": reclaimed_bytes},
            )
        db.commit()
        return {
            "deleted_count": deleted_count,
            "reclaimed_bytes": reclaimed_bytes,
            "skipped_referenced": skipped_referenced,
        }

    @application.delete("/api/assets/{asset_id}")
    def delete_asset_unified(
        asset_id: int,
        ctx: AccessContext = Depends(get_access_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        return _delete_asset_impl(asset_id, ctx, db)

    @application.delete("/api/admin/assets/{asset_id}")
    def delete_asset_admin_alias(
        asset_id: int,
        ctx: AccessContext = Depends(require_any_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        return _delete_asset_impl(asset_id, ctx, db)

    # --- Admin Domain Routes (Scoped for Domain Admins; Global-only for Create/Delete) ---
    @application.get("/domains/")
    def read_domains(
        ctx: AccessContext = Depends(require_any_admin_ctx),
        db: Session = Depends(get_db),
    ):
        query = db.query(DomainDB)
        if not ctx.is_global_admin:
            if not ctx.admin_domain_ids:
                return []
            query = query.filter(DomainDB.id.in_(ctx.admin_domain_ids))
        domains = query.order_by(DomainDB.domain_name.asc()).all()
        return [serialize_domain(d) for d in domains]

    @application.post("/domains/", status_code=status.HTTP_201_CREATED)
    def create_domain(
        domain: DomainCreate,
        admin: dict[str, Any] = Depends(require_global_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        try:
            norm_domain = normalize_domain(domain.domain_name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        db_domain = DomainDB(domain_name=norm_domain, is_active=domain.is_active)
        db.add(db_domain)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail=f"Domain '{norm_domain}' already exists.")

        _record_revision(db, domain_obj=db_domain, saved_by=admin["email"], note="Initial domain creation")
        _record_audit(
            db,
            actor_email=admin["email"],
            action="domain.create",
            target=norm_domain,
            domain_name=norm_domain,
        )
        db.commit()
        db.refresh(db_domain)
        return serialize_domain(db_domain)

    @application.put("/domains/{domain_id}")
    def update_domain(
        domain_id: int,
        domain_update: DomainUpdate,
        ctx: AccessContext = Depends(require_any_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(domain_update.template_html.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Master template HTML exceeds maximum size limit.")
        if len(domain_update.footer_html.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Footer HTML exceeds maximum size limit.")

        db_domain = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
        if not db_domain:
            raise HTTPException(status_code=404, detail="Domain not found")
        assert_domain_access(ctx, domain_id=db_domain.id)

        try:
            validated_attrs = validate_custom_attributes([c.model_dump() for c in domain_update.custom_attributes])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        sanitized_template = sanitize_signature_html(domain_update.template_html)
        sanitized_footer = sanitize_signature_html(domain_update.footer_html)
        attrs_json = json.dumps(validated_attrs)

        content_changed = (
            db_domain.template_html != sanitized_template
            or bool(db_domain.footer_enabled) != bool(domain_update.footer_enabled)
            or (db_domain.footer_html or "") != sanitized_footer
            or (db_domain.custom_attributes_json or "[]") != attrs_json
        )

        db_domain.is_active = domain_update.is_active
        db_domain.allow_overrides = domain_update.allow_overrides
        db_domain.inject_on_replies = domain_update.inject_on_replies
        db_domain.trim_whitespace = domain_update.trim_whitespace
        db_domain.strip_device_signatures = domain_update.strip_device_signatures
        db_domain.template_html = sanitized_template
        db_domain.footer_enabled = domain_update.footer_enabled
        db_domain.footer_html = sanitized_footer
        db_domain.custom_attributes_json = attrs_json
        db_domain.embed_inline_images = bool(domain_update.embed_inline_images)

        if content_changed:
            _record_revision(db, domain_obj=db_domain, saved_by=ctx.email, note="Settings update")

        _record_audit(
            db,
            actor_email=ctx.email,
            action="domain.update",
            target=db_domain.domain_name,
            domain_name=db_domain.domain_name,
            details={
                "is_active": db_domain.is_active,
                "allow_overrides": db_domain.allow_overrides,
                "inject_on_replies": db_domain.inject_on_replies,
                "footer_enabled": db_domain.footer_enabled,
                "embed_inline_images": db_domain.embed_inline_images,
                "custom_attr_count": len(validated_attrs),
            },
        )
        db.commit()
        db.refresh(db_domain)
        return serialize_domain(db_domain)

    @application.delete("/domains/{domain_id}")
    def delete_domain(
        domain_id: int,
        admin: dict[str, Any] = Depends(require_global_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        db_domain = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
        if not db_domain:
            raise HTTPException(status_code=404, detail="Domain not found")

        domain_name = db_domain.domain_name
        deleted_overrides = (
            db.query(UserOverrideDB)
            .filter(UserOverrideDB.domain_name == domain_name.lower())
            .delete(synchronize_session=False)
        )
        deleted_revisions = (
            db.query(TemplateRevisionDB)
            .filter(TemplateRevisionDB.domain_id == domain_id)
            .delete(synchronize_session=False)
        )
        escaped_domain = escape_like_pattern(domain_name)
        matching_profiles = (
            db.query(LocalProfileDB)
            .filter(LocalProfileDB.email.like(f"%@{escaped_domain}", escape="\\"))
            .all()
        )
        deleted_local_profiles = 0
        for lp in matching_profiles:
            if lp.email.rsplit("@", 1)[-1].lower() == domain_name.lower():
                db.delete(lp)
                deleted_local_profiles += 1

        # Remove disk files for domain-scoped assets owned by this domain before cascade deleting DB rows.
        domain_assets = db.query(AssetDB).filter(AssetDB.domain_id == domain_id).all()
        for a in domain_assets:
            for fname in (a.filename, a.original_filename):
                if fname and (is_safe_asset_filename(fname) or is_safe_original_asset_filename(fname)):
                    fpath = settings.assets_dir / fname
                    if fpath.is_file():
                        fpath.unlink(missing_ok=True)
            db.delete(a)

        db.delete(db_domain)
        _record_audit(
            db,
            actor_email=admin["email"],
            action="domain.delete",
            target=domain_name,
            domain_name=domain_name,
            details={
                "deleted_overrides": deleted_overrides,
                "deleted_revisions": deleted_revisions,
                "deleted_local_profiles": deleted_local_profiles,
            },
        )
        db.commit()
        return {"status": "deleted", "deleted_overrides": deleted_overrides}

    # --- Admin Overrides (Scoped by Domain) ---
    @application.get("/api/admin/overrides/{domain_name}")
    def get_domain_overrides(
        domain_name: str,
        ctx: AccessContext = Depends(require_any_admin_ctx),
        db: Session = Depends(get_db),
    ):
        try:
            norm_domain = normalize_domain(domain_name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        assert_domain_access(ctx, domain_name=norm_domain)

        candidates = (
            db.query(UserOverrideDB)
            .filter(UserOverrideDB.domain_name == norm_domain)
            .order_by(UserOverrideDB.user_email.asc())
            .all()
        )
        return [serialize_override(ov) for ov in candidates]

    @application.post("/api/admin/overrides")
    def save_admin_override(
        req: AdminOverrideSave,
        ctx: AccessContext = Depends(require_any_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(req.html_content.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Override HTML exceeds maximum size limit.")

        try:
            norm_email = normalize_email(req.user_email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        email_domain = norm_email.rsplit("@", 1)[-1]
        if req.domain_name:
            try:
                expected_domain = normalize_domain(req.domain_name)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            if email_domain != expected_domain:
                raise HTTPException(
                    status_code=400,
                    detail=f"Email '{norm_email}' does not belong to domain '{expected_domain}'.",
                )

        assert_domain_access(ctx, domain_name=email_domain)

        sanitized_html = sanitize_signature_html(req.html_content)
        override = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == norm_email).first()
        if override:
            override.html_content = sanitized_html
            override.is_disabled = req.is_disabled
            override.set_by_admin = req.set_by_admin
        else:
            override = UserOverrideDB(
                user_email=norm_email,
                html_content=sanitized_html,
                is_disabled=req.is_disabled,
                set_by_admin=req.set_by_admin,
            )
            db.add(override)

        _record_audit(
            db,
            actor_email=ctx.email,
            action="admin.override.save",
            target=norm_email,
            domain_name=email_domain,
            details={"is_disabled": req.is_disabled, "set_by_admin": req.set_by_admin},
        )
        db.commit()
        db.refresh(override)
        return serialize_override(override)

    @application.delete("/api/admin/overrides/{override_id}")
    def delete_admin_override(
        override_id: int,
        ctx: AccessContext = Depends(require_any_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        override = db.query(UserOverrideDB).filter(UserOverrideDB.id == override_id).first()
        if not override:
            raise HTTPException(status_code=404, detail="User override not found")
        target_email = override.user_email
        email_domain = target_email.rsplit("@", 1)[-1].lower()
        assert_domain_access(ctx, domain_name=email_domain)

        db.delete(override)
        _record_audit(
            db,
            actor_email=ctx.email,
            action="admin.override.delete",
            target=target_email,
            domain_name=email_domain,
        )
        db.commit()
        return {"status": "deleted"}

    # --- Admin Dry-Run Lookup (Domain-Scoped) ---
    @application.post("/api/admin/dry-run")
    async def admin_dry_run(
        req: DryRunRequest,
        ctx: AccessContext = Depends(require_any_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        try:
            norm_email = normalize_email(req.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        domain_part = norm_email.split("@")[-1]
        assert_domain_access(ctx, domain_name=domain_part)

        def _load():
            return _resolve_signature_target(db, norm_email)

        domain_obj, override_obj, lookup_email, display_email, plus_applied = await anyio.to_thread.run_sync(_load)
        custom_attrs = parse_custom_attributes(domain_obj)

        ak_client: AuthentikClient = application.state.authentik_client
        resolved_prof = await _resolve_profile_attributes(
            db,
            ak_client,
            lookup_email=lookup_email,
            display_email=display_email,
            custom_attrs=custom_attrs,
            bypass_cache=req.bypass_cache,
        )
        variables = resolved_prof["variables"]

        compiled = compile_signature_bundle(domain_obj, override_obj, variables, is_reply=req.is_reply)
        inline_images_count = 0
        skipped_cid_images: list[dict[str, Any]] = []
        if domain_obj and bool(getattr(domain_obj, "embed_inline_images", False)) and compiled.get("html"):
            _, cid_imgs = await anyio.to_thread.run_sync(
                lambda: extract_and_rewrite_cid_images(
                    compiled["html"],
                    settings.assets_dir,
                    app_base_url=settings.app_base_url,
                    skipped_out=skipped_cid_images,
                )
            )
            inline_images_count = len(cid_imgs)

        return {
            "email": norm_email,
            "lookup_email": lookup_email,
            "plus_address_applied": plus_applied,
            "domain_name": domain_part,
            "domain_found": domain_obj is not None,
            "authentik_status": resolved_prof["authentik_status"],
            "profile_source": resolved_prof["profile_source"],
            "has_local_profile": resolved_prof["has_local_profile"],
            "local_profile_inactive": resolved_prof["local_profile_inactive"],
            "resolved_variables": variables,
            "custom_attributes": custom_attrs,
            "inline_images_count": inline_images_count,
            "skipped_cid_images": skipped_cid_images,
            "policy": {
                "is_active": bool(domain_obj.is_active) if domain_obj else False,
                "allow_overrides": bool(domain_obj.allow_overrides) if domain_obj else False,
                "inject_on_replies": bool(domain_obj.inject_on_replies) if domain_obj else False,
                "trim_whitespace": bool(domain_obj.trim_whitespace) if domain_obj else True,
                "strip_device_signatures": bool(domain_obj.strip_device_signatures) if domain_obj else False,
                "footer_enabled": bool(domain_obj.footer_enabled) if domain_obj else False,
                "embed_inline_images": bool(getattr(domain_obj, "embed_inline_images", False)) if domain_obj else False,
                "user_is_disabled": bool(override_obj.is_disabled) if override_obj else False,
                "override_set_by_admin": bool(override_obj.set_by_admin) if override_obj else False,
            },
            **compiled,
        }

    # --- Admin Revision History & Audit Logs ---
    @application.get("/api/admin/domains/{domain_id}/revisions")
    def list_domain_revisions(
        domain_id: int,
        ctx: AccessContext = Depends(require_any_admin_ctx),
        db: Session = Depends(get_db),
    ):
        domain_obj = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
        if not domain_obj:
            raise HTTPException(status_code=404, detail="Domain not found")
        assert_domain_access(ctx, domain_id=domain_obj.id)

        revisions = (
            db.query(TemplateRevisionDB)
            .filter(TemplateRevisionDB.domain_id == domain_id)
            .order_by(TemplateRevisionDB.id.desc())
            .limit(50)
            .all()
        )
        return [
            {
                "id": rev.id,
                "domain_id": rev.domain_id,
                "domain_name": rev.domain_name,
                "template_html": rev.template_html,
                "footer_enabled": bool(rev.footer_enabled),
                "footer_html": rev.footer_html,
                "custom_attributes": json.loads(rev.custom_attributes_json or "[]"),
                "saved_by": rev.saved_by,
                "note": rev.note,
                "created_at": rev.created_at,
            }
            for rev in revisions
        ]

    @application.post("/api/admin/domains/{domain_id}/revisions/{revision_id}/restore")
    def restore_domain_revision(
        domain_id: int,
        revision_id: int,
        ctx: AccessContext = Depends(require_any_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        domain_obj = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
        if not domain_obj:
            raise HTTPException(status_code=404, detail="Domain not found")
        assert_domain_access(ctx, domain_id=domain_obj.id)

        rev = (
            db.query(TemplateRevisionDB)
            .filter(TemplateRevisionDB.id == revision_id, TemplateRevisionDB.domain_id == domain_id)
            .first()
        )
        if not rev:
            raise HTTPException(status_code=404, detail="Revision not found")

        domain_obj.template_html = sanitize_signature_html(rev.template_html)
        domain_obj.footer_enabled = bool(rev.footer_enabled)
        domain_obj.footer_html = sanitize_signature_html(rev.footer_html)
        domain_obj.custom_attributes_json = rev.custom_attributes_json or "[]"

        _record_revision(
            db,
            domain_obj=domain_obj,
            saved_by=ctx.email,
            note=f"Restored from revision #{revision_id}",
        )
        _record_audit(
            db,
            actor_email=ctx.email,
            action="domain.revision.restore",
            target=domain_obj.domain_name,
            domain_name=domain_obj.domain_name,
            details={"revision_id": revision_id},
        )
        db.commit()
        db.refresh(domain_obj)
        return serialize_domain(domain_obj)

    def _query_filtered_audit_logs(
        db: Session,
        ctx: AccessContext,
        *,
        limit: int,
        domain_name: Optional[str] = None,
        action: Optional[str] = None,
        actor: Optional[str] = None,
        q: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        query = db.query(AuditLogDB)
        if not ctx.is_global_admin:
            cfg = get_app_settings(db)
            if not setting_bool(cfg, "domain_admin_audit_log_enabled", True):
                raise HTTPException(
                    status_code=403,
                    detail="Audit log viewing for Domain Admins is disabled by Global Admin settings.",
                )
            if not ctx.admin_domain_names:
                return []
            if domain_name:
                try:
                    norm_dom = normalize_domain(domain_name)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc))
                assert_domain_access(ctx, domain_name=norm_dom)
                query = query.filter(AuditLogDB.domain_name == norm_dom)
            else:
                query = query.filter(AuditLogDB.domain_name.in_(ctx.admin_domain_names))
        elif domain_name:
            try:
                norm_dom = normalize_domain(domain_name)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            query = query.filter(AuditLogDB.domain_name == norm_dom)

        if action and action.strip():
            escaped_act = escape_like_pattern(action.strip())
            query = query.filter(AuditLogDB.action.like(f"%{escaped_act}%", escape="\\"))
        if actor and actor.strip():
            escaped_actor = escape_like_pattern(actor.strip().lower())
            query = query.filter(AuditLogDB.actor_email.like(f"%{escaped_actor}%", escape="\\"))
        if q and q.strip():
            escaped_q = escape_like_pattern(q.strip())
            like_val = f"%{escaped_q}%"
            query = query.filter(
                AuditLogDB.actor_email.like(like_val, escape="\\")
                | AuditLogDB.action.like(like_val, escape="\\")
                | AuditLogDB.target.like(like_val, escape="\\")
                | AuditLogDB.domain_name.like(like_val, escape="\\")
                | AuditLogDB.details_json.like(like_val, escape="\\")
            )

        rows = query.order_by(AuditLogDB.id.desc()).limit(limit).all()
        return [
            {
                "id": row.id,
                "timestamp": row.timestamp,
                "actor_email": row.actor_email,
                "action": row.action,
                "target": row.target,
                "domain_name": row.domain_name or "",
                "details": json.loads(row.details_json or "{}"),
            }
            for row in rows
        ]

    @application.get("/api/admin/audit-logs")
    def list_audit_logs(
        limit: int = Query(100, ge=1, le=500),
        domain_name: Optional[str] = Query(None),
        action: Optional[str] = Query(None),
        actor: Optional[str] = Query(None),
        q: Optional[str] = Query(None),
        ctx: AccessContext = Depends(require_any_admin_ctx),
        db: Session = Depends(get_db),
    ):
        return _query_filtered_audit_logs(
            db,
            ctx,
            limit=limit,
            domain_name=domain_name,
            action=action,
            actor=actor,
            q=q,
        )

    def _csv_safe_cell(val: Any) -> str:
        s = str(val if val is not None else "")
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + s
        return s

    @application.get("/api/admin/audit-logs/export")
    def export_audit_logs(
        format: str = Query("csv"),
        limit: int = Query(500, ge=1, le=2000),
        domain_name: Optional[str] = Query(None),
        action: Optional[str] = Query(None),
        actor: Optional[str] = Query(None),
        q: Optional[str] = Query(None),
        ctx: AccessContext = Depends(require_any_admin_ctx),
        db: Session = Depends(get_db),
    ):
        fmt = (format or "csv").strip().lower()
        if fmt not in {"csv", "json"}:
            raise HTTPException(status_code=400, detail="Export format must be 'csv' or 'json'.")

        rows = _query_filtered_audit_logs(
            db,
            ctx,
            limit=limit,
            domain_name=domain_name,
            action=action,
            actor=actor,
            q=q,
        )
        stamp = utc_now_iso().replace(":", "").replace("-", "")
        if fmt == "json":
            return Response(
                content=json.dumps(rows, indent=2),
                media_type="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="opensigweave-audit-{stamp}.json"',
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                },
            )

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["id", "timestamp", "actor_email", "action", "domain_name", "target", "details"])
        for entry in rows:
            writer.writerow(
                [
                    entry["id"],
                    _csv_safe_cell(entry["timestamp"]),
                    _csv_safe_cell(entry["actor_email"]),
                    _csv_safe_cell(entry["action"]),
                    _csv_safe_cell(entry["domain_name"]),
                    _csv_safe_cell(entry["target"]),
                    _csv_safe_cell(json.dumps(entry["details"], sort_keys=True)),
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="opensigweave-audit-{stamp}.csv"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    # --- Global Admin Only: Access Control (Delegated Domain Admins & Multi-Signature Users) ---
    def _serialize_delegated_user(db: Session, du: DelegatedUserDB) -> dict[str, Any]:
        domain_rows = (
            db.query(DomainDB.id, DomainDB.domain_name)
            .join(DelegatedUserDomainDB, DelegatedUserDomainDB.domain_id == DomainDB.id)
            .filter(DelegatedUserDomainDB.delegated_user_id == du.id)
            .order_by(DomainDB.domain_name.asc())
            .all()
        )
        sig_rows = (
            db.query(DelegatedUserSignatureDB.target_email)
            .filter(DelegatedUserSignatureDB.delegated_user_id == du.id)
            .order_by(DelegatedUserSignatureDB.target_email.asc())
            .all()
        )
        return {
            "id": du.id,
            "email": du.email,
            "notes": du.notes or "",
            "domains": [{"id": int(r[0]), "domain_name": str(r[1])} for r in domain_rows],
            "domain_ids": [int(r[0]) for r in domain_rows],
            "signature_emails": [str(r[0]) for r in sig_rows],
            "created_by": du.created_by or "",
            "created_at": du.created_at,
            "updated_at": du.updated_at or du.created_at,
        }

    async def _ensure_not_global_admin_email(target_email: str, actor_email: str) -> None:
        if target_email == actor_email:
            raise HTTPException(
                status_code=400,
                detail="Global Administrators cannot be added to the delegated access list.",
            )
        ak_client: AuthentikClient = application.state.authentik_client
        is_ak_admin = await ak_client.is_user_in_group(target_email, settings.admin_group, bypass_cache=True)
        if is_ak_admin is True:
            raise HTTPException(
                status_code=400,
                detail=f"'{target_email}' belongs to the Authentik '{settings.admin_group}' Global Admin group and cannot appear in this list.",
            )

    @application.get("/api/admin/access-control")
    async def list_access_control(
        ctx: AccessContext = Depends(require_global_admin_ctx),
        db: Session = Depends(get_db),
    ):
        def _load_delegated():
            users = db.query(DelegatedUserDB).order_by(DelegatedUserDB.email.asc()).all()
            non_self_list = [du for du in users if du.email.lower() != ctx.email]
            serialized_list = [_serialize_delegated_user(db, du) for du in non_self_list]
            return non_self_list, serialized_list

        non_self, serialized_items = await anyio.to_thread.run_sync(_load_delegated)
        ak_client: AuthentikClient = application.state.authentik_client

        if ak_client.is_configured and non_self:
            lookups = await asyncio.gather(*(ak_client.fetch_user(du.email) for du in non_self))
        else:
            lookups = [None] * len(non_self)

        results: list[dict[str, Any]] = []
        for item, lookup in zip(serialized_items, lookups):
            if not ak_client.is_configured:
                item["authentik_status"] = {
                    "configured": False,
                    "found": None,
                    "in_user_group": None,
                    "in_admin_group": None,
                    "disabled_by_admin_group": False,
                    "warning": "Authentik API token not configured; account verification skipped.",
                }
            else:
                found = bool(lookup and lookup.user_data)
                groups = lookup.user_data.get("groups") if found and lookup.user_data else None
                in_user_group = (settings.user_group in groups) if isinstance(groups, list) else None
                in_admin_group = (settings.admin_group in groups) if isinstance(groups, list) else None
                disabled_by_admin = in_admin_group is True
                warning = ""
                if not found:
                    warning = "Email not found in Authentik directory."
                elif disabled_by_admin:
                    warning = f"Belongs to Global Admin group '{settings.admin_group}' — delegated entry disabled/superseded."
                elif in_user_group is False:
                    warning = f"Missing '{settings.user_group}' group in Authentik — login will return 403."
                item["authentik_status"] = {
                    "configured": True,
                    "found": found,
                    "in_user_group": in_user_group,
                    "in_admin_group": in_admin_group,
                    "disabled_by_admin_group": disabled_by_admin,
                    "warning": warning,
                }
            results.append(item)
        return results

    @application.get("/api/admin/access-control/check-email")
    async def check_access_control_email(
        email: str = Query(...),
        ctx: AccessContext = Depends(require_global_admin_ctx),
    ):
        try:
            norm = normalize_email(email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        if norm == ctx.email:
            return {
                "email": norm,
                "authentik_configured": True,
                "found": True,
                "name": ctx.user.get("name", ""),
                "in_user_group": True,
                "in_admin_group": True,
                "status_level": "blocked",
                "message": "Your own Global Administrator account cannot be added to Delegated Access Control.",
            }

        ak_client: AuthentikClient = application.state.authentik_client
        if not ak_client.is_configured:
            return {
                "email": norm,
                "authentik_configured": False,
                "found": None,
                "name": "",
                "in_user_group": None,
                "in_admin_group": None,
                "status_level": "unknown",
                "message": "Authentik API token not configured; account could not be pre-verified.",
            }

        lookup = await ak_client.fetch_user(norm, bypass_cache=True)
        if not lookup.user_data:
            return {
                "email": norm,
                "authentik_configured": True,
                "found": False,
                "name": "",
                "in_user_group": False,
                "in_admin_group": False,
                "status_level": "warning",
                "message": "Email not found in Authentik directory. Verify the primary Authentik email address.",
            }

        groups = lookup.user_data.get("groups")
        name = str(lookup.user_data.get("name") or "")
        in_admin = (settings.admin_group in groups) if isinstance(groups, list) else None
        in_user = (settings.user_group in groups) if isinstance(groups, list) else None

        if in_admin is True:
            return {
                "email": norm,
                "authentik_configured": True,
                "found": True,
                "name": name,
                "in_user_group": in_user,
                "in_admin_group": True,
                "status_level": "blocked",
                "message": f"Blocked: '{norm}' is already in the '{settings.admin_group}' Global Admin group.",
            }
        if in_user is False:
            return {
                "email": norm,
                "authentik_configured": True,
                "found": True,
                "name": name,
                "in_user_group": False,
                "in_admin_group": False,
                "status_level": "warning",
                "message": f"Found in Authentik ({name or norm}), but missing '{settings.user_group}' group — portal login will fail (403).",
            }
        return {
            "email": norm,
            "authentik_configured": True,
            "found": True,
            "name": name,
            "in_user_group": in_user,
            "in_admin_group": in_admin,
            "status_level": "ok",
            "message": f"Verified in Authentik ({name or norm}) and ready for delegation.",
        }

    def _validate_access_control_inputs(
        db: Session,
        domain_ids: list[int],
        signature_emails: list[str],
    ) -> tuple[list[int], list[str]]:
        clean_domain_ids = sorted({int(d) for d in domain_ids})
        if clean_domain_ids:
            found_ids = {
                int(r[0]) for r in db.query(DomainDB.id).filter(DomainDB.id.in_(clean_domain_ids)).all()
            }
            if len(found_ids) != len(clean_domain_ids):
                raise HTTPException(status_code=400, detail="One or more selected domain IDs do not exist.")

        clean_sigs: list[str] = []
        seen: set[str] = set()
        for raw_sig in signature_emails:
            cleaned = (raw_sig or "").strip()
            if not cleaned:
                continue
            try:
                norm_sig = normalize_email(cleaned)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid signature email '{cleaned}': {exc}")
            if norm_sig not in seen:
                seen.add(norm_sig)
                clean_sigs.append(norm_sig)

        return clean_domain_ids, clean_sigs

    @application.post("/api/admin/access-control", status_code=status.HTTP_201_CREATED)
    async def create_delegated_user(
        payload: DelegatedUserPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        try:
            norm_email = normalize_email(payload.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        await _ensure_not_global_admin_email(norm_email, ctx.email)

        def _create():
            existing = db.query(DelegatedUserDB).filter(DelegatedUserDB.email == norm_email).first()
            if existing:
                raise HTTPException(status_code=409, detail=f"User '{norm_email}' is already in the Access Control list.")

            clean_dom_ids, clean_sigs = _validate_access_control_inputs(db, payload.domain_ids, payload.signature_emails)
            clean_sigs = [s for s in clean_sigs if s != norm_email]

            now = utc_now_iso()
            du = DelegatedUserDB(
                email=norm_email,
                notes=(payload.notes or "").strip()[:300],
                created_by=ctx.email,
                created_at=now,
                updated_at=now,
            )
            db.add(du)
            db.flush()
            for did in clean_dom_ids:
                db.add(DelegatedUserDomainDB(delegated_user_id=du.id, domain_id=did))
            for sig_email in clean_sigs:
                db.add(DelegatedUserSignatureDB(delegated_user_id=du.id, target_email=sig_email))

            _record_audit(
                db,
                actor_email=ctx.email,
                action="access.user.create",
                target=norm_email,
                details={"domain_ids": clean_dom_ids, "signature_count": len(clean_sigs)},
            )
            db.commit()
            db.refresh(du)
            return _serialize_delegated_user(db, du)

        return await anyio.to_thread.run_sync(_create)

    @application.put("/api/admin/access-control/{user_id}")
    async def update_delegated_user(
        user_id: int,
        payload: DelegatedUserPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        du_exists = await anyio.to_thread.run_sync(
            lambda: db.query(DelegatedUserDB.id).filter(DelegatedUserDB.id == user_id).first()
        )
        if not du_exists:
            raise HTTPException(status_code=404, detail="Delegated user entry not found.")

        try:
            norm_email = normalize_email(payload.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        await _ensure_not_global_admin_email(norm_email, ctx.email)

        def _update():
            du = db.query(DelegatedUserDB).filter(DelegatedUserDB.id == user_id).first()
            if not du:
                raise HTTPException(status_code=404, detail="Delegated user entry not found.")
            if norm_email != du.email:
                clash = db.query(DelegatedUserDB).filter(DelegatedUserDB.email == norm_email).first()
                if clash:
                    raise HTTPException(status_code=409, detail=f"User '{norm_email}' already exists in Access Control.")

            clean_dom_ids, clean_sigs = _validate_access_control_inputs(db, payload.domain_ids, payload.signature_emails)
            clean_sigs = [s for s in clean_sigs if s != norm_email]

            du.email = norm_email
            du.notes = (payload.notes or "").strip()[:300]
            du.updated_at = utc_now_iso()

            db.query(DelegatedUserDomainDB).filter(DelegatedUserDomainDB.delegated_user_id == du.id).delete()
            db.query(DelegatedUserSignatureDB).filter(DelegatedUserSignatureDB.delegated_user_id == du.id).delete()
            db.flush()

            for did in clean_dom_ids:
                db.add(DelegatedUserDomainDB(delegated_user_id=du.id, domain_id=did))
            for sig_email in clean_sigs:
                db.add(DelegatedUserSignatureDB(delegated_user_id=du.id, target_email=sig_email))

            _record_audit(
                db,
                actor_email=ctx.email,
                action="access.user.update",
                target=norm_email,
                details={"domain_ids": clean_dom_ids, "signature_count": len(clean_sigs)},
            )
            db.commit()
            db.refresh(du)
            return _serialize_delegated_user(db, du)

        return await anyio.to_thread.run_sync(_update)

    @application.delete("/api/admin/access-control/{user_id}")
    def delete_delegated_user(
        user_id: int,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        du = db.query(DelegatedUserDB).filter(DelegatedUserDB.id == user_id).first()
        if not du:
            raise HTTPException(status_code=404, detail="Delegated user entry not found.")
        target_email = du.email
        db.delete(du)
        _record_audit(db, actor_email=ctx.email, action="access.user.delete", target=target_email)
        db.commit()
        return {"status": "deleted"}

    # --- Global Admin Only: Branding & System Settings ---
    def _write_branding_settings(app_name: str, app_color: str) -> None:
        settings_path = settings.branding_dir / "settings.json"
        atomic_write_bytes(
            settings_path,
            json.dumps({"app_name": app_name, "app_color": app_color}, indent=2).encode("utf-8"),
        )
        os.chmod(settings_path, 0o644)
        branding_cache.invalidate()

    @application.get("/api/admin/branding")
    def get_admin_branding(
        _ctx: AccessContext = Depends(require_global_admin_ctx),
    ):
        branding = branding_cache.get()
        writable = is_branding_dir_writable(settings.branding_dir)
        return {
            **branding,
            "branding_dir": str(settings.branding_dir),
            "writable": writable,
        }

    @application.put("/api/admin/branding")
    def update_admin_branding(
        payload: BrandingSettingsPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if not is_branding_dir_writable(settings.branding_dir):
            raise HTTPException(
                status_code=400,
                detail=f"Branding directory '{settings.branding_dir}' is mounted read-only. Make the volume/directory read-write to save branding changes.",
            )
        cleaned_name = (payload.app_name or "").strip()[:80]
        if not cleaned_name:
            raise HTTPException(status_code=400, detail="Application name cannot be empty.")
        if not re.match(r"^#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?(?:[0-9a-fA-F]{2})?$", (payload.app_color or "").strip()):
            raise HTTPException(status_code=400, detail="Invalid hex color format (e.g. #60a5fa).")
        cleaned_color = validate_hex_color(payload.app_color)
        _write_branding_settings(cleaned_name, cleaned_color)
        _record_audit(
            db,
            actor_email=ctx.email,
            action="branding.settings.update",
            target="branding/settings.json",
            details={"app_name": cleaned_name, "app_color": cleaned_color},
        )
        db.commit()
        return {**branding_cache.get(), "writable": True}

    @application.post("/api/admin/branding/logo")
    async def upload_branding_logo(
        file: UploadFile = File(...),
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        writable = await anyio.to_thread.run_sync(is_branding_dir_writable, settings.branding_dir)
        if not writable:
            raise HTTPException(
                status_code=400,
                detail=f"Branding directory '{settings.branding_dir}' is mounted read-only.",
            )
        raw_bytes = await file.read(settings.max_asset_bytes + 1)
        if len(raw_bytes) > settings.max_asset_bytes:
            raise HTTPException(status_code=413, detail="Branding logo exceeds maximum size limit.")
        try:
            png_bytes = await anyio.to_thread.run_sync(convert_branding_logo, raw_bytes, settings.max_asset_bytes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        dest = settings.branding_dir / "logo.png"

        def _write_and_audit():
            atomic_write_bytes(dest, png_bytes)
            os.chmod(dest, 0o644)
            branding_cache.invalidate()
            _record_audit(db, actor_email=ctx.email, action="branding.logo.upload", target="branding/logo.png")
            db.commit()

        await anyio.to_thread.run_sync(_write_and_audit)
        return {**branding_cache.get(), "writable": True}

    @application.delete("/api/admin/branding/logo")
    def delete_branding_logo(
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if not is_branding_dir_writable(settings.branding_dir):
            raise HTTPException(
                status_code=400,
                detail=f"Branding directory '{settings.branding_dir}' is mounted read-only.",
            )
        dest = settings.branding_dir / "logo.png"
        if dest.is_file():
            dest.unlink(missing_ok=True)
        branding_cache.invalidate()
        _record_audit(db, actor_email=ctx.email, action="branding.logo.reset", target="branding/logo.png")
        db.commit()
        return {**branding_cache.get(), "writable": True}

    @application.post("/api/admin/branding/favicon")
    async def upload_branding_favicon(
        file: UploadFile = File(...),
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        writable = await anyio.to_thread.run_sync(is_branding_dir_writable, settings.branding_dir)
        if not writable:
            raise HTTPException(
                status_code=400,
                detail=f"Branding directory '{settings.branding_dir}' is mounted read-only.",
            )
        raw_bytes = await file.read(settings.max_asset_bytes + 1)
        if len(raw_bytes) > settings.max_asset_bytes:
            raise HTTPException(status_code=413, detail="Favicon exceeds maximum size limit.")
        try:
            ico_bytes = await anyio.to_thread.run_sync(convert_branding_favicon, raw_bytes, settings.max_asset_bytes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        dest = settings.branding_dir / "favicon.ico"

        def _write_and_audit():
            atomic_write_bytes(dest, ico_bytes)
            os.chmod(dest, 0o644)
            branding_cache.invalidate()
            _record_audit(db, actor_email=ctx.email, action="branding.favicon.upload", target="branding/favicon.ico")
            db.commit()

        await anyio.to_thread.run_sync(_write_and_audit)
        return {**branding_cache.get(), "writable": True}

    @application.delete("/api/admin/branding/favicon")
    def delete_branding_favicon(
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if not is_branding_dir_writable(settings.branding_dir):
            raise HTTPException(
                status_code=400,
                detail=f"Branding directory '{settings.branding_dir}' is mounted read-only.",
            )
        dest = settings.branding_dir / "favicon.ico"
        if dest.is_file():
            dest.unlink(missing_ok=True)
        branding_cache.invalidate()
        _record_audit(db, actor_email=ctx.email, action="branding.favicon.reset", target="branding/favicon.ico")
        db.commit()
        return {**branding_cache.get(), "writable": True}

    @application.get("/api/admin/settings")
    def get_global_admin_settings(
        request: Request,
        _ctx: AccessContext = Depends(require_global_admin_ctx),
        db: Session = Depends(get_db),
    ):
        cfg = get_app_settings(db)
        ak_client: AuthentikClient = application.state.authentik_client
        has_env_token = bool(settings.authentik_api_token)
        has_ui_token = bool(decrypt_app_secret(cfg.get("authentik_api_token_enc", ""), settings.secret_key))
        token_source = "env" if has_env_token else ("ui" if has_ui_token else "none")
        has_env_wh = bool(settings.authentik_webhook_secret)
        has_ui_wh = bool(decrypt_app_secret(cfg.get("authentik_webhook_secret_enc", ""), settings.secret_key))
        wh_source = "env" if has_env_wh else ("ui" if has_ui_wh else "none")
        return {
            "domain_admin_audit_log_enabled": setting_bool(cfg, "domain_admin_audit_log_enabled", True),
            "upload_max_file_bytes": setting_int(cfg, "upload_max_file_bytes", 1_048_576, minimum=65536),
            "upload_max_count_per_user": setting_int(cfg, "upload_max_count_per_user", 0, minimum=0),
            "upload_max_user_total_bytes": setting_int(cfg, "upload_max_user_total_bytes", 10_485_760, minimum=65536),
            "upload_max_domain_total_bytes": setting_int(cfg, "upload_max_domain_total_bytes", 52_428_800, minimum=65536),
            "plus_address_handling_enabled": setting_bool(cfg, "plus_address_handling_enabled", False),
            "plus_address_fallback_override": setting_bool(cfg, "plus_address_fallback_override", True),
            "plus_address_preserve_tag_in_email_var": setting_bool(cfg, "plus_address_preserve_tag_in_email_var", False),
            "audit_log_retention_days": setting_int(cfg, "audit_log_retention_days", 0, minimum=0),
            "authentik_url_configured": bool(settings.authentik_url),
            "authentik_token_configured": ak_client.is_configured,
            "authentik_token_source": token_source,
            "authentik_webhook_configured": bool(settings.authentik_webhook_secret or application.state.runtime_webhook_secret),
            "authentik_webhook_source": wh_source,
            "reverse_proxy": _build_reverse_proxy_diagnostics(request, settings),
        }

    @application.put("/api/admin/settings/authentik-token")
    def update_ui_authentik_token(
        payload: AuthentikTokenPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if settings.authentik_api_token:
            raise HTTPException(
                status_code=400,
                detail="AUTHENTIK_API_TOKEN is already managed via environment variables/.env.",
            )
        cleaned_token = (payload.token or "").strip()
        if len(cleaned_token) > 2048:
            raise HTTPException(status_code=400, detail="Token exceeds maximum length.")

        ak_client: AuthentikClient = application.state.authentik_client
        if cleaned_token:
            encrypted = encrypt_app_secret(cleaned_token, settings.secret_key)
            set_app_settings(db, {"authentik_api_token_enc": encrypted})
            ak_client.set_runtime_token(cleaned_token)
            action = "settings.authentik_token.set"
        else:
            set_app_settings(db, {"authentik_api_token_enc": ""})
            ak_client.set_runtime_token("")
            action = "settings.authentik_token.clear"

        _record_audit(db, actor_email=ctx.email, action=action, target="app_settings")
        db.commit()
        return {
            "authentik_token_configured": ak_client.is_configured,
            "authentik_token_source": "ui" if cleaned_token else "none",
        }

    @application.put("/api/admin/settings/authentik-webhook-secret")
    def update_ui_authentik_webhook_secret(
        payload: AuthentikWebhookSecretPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if settings.authentik_webhook_secret:
            raise HTTPException(
                status_code=400,
                detail="AUTHENTIK_WEBHOOK_SECRET is already managed via environment variables/.env.",
            )
        cleaned_secret = (payload.secret or "").strip()
        if len(cleaned_secret) > 2048:
            raise HTTPException(status_code=400, detail="Webhook secret exceeds maximum length.")
        if cleaned_secret and len(cleaned_secret) < 16:
            raise HTTPException(status_code=400, detail="Webhook secret must be at least 16 characters long.")

        if cleaned_secret:
            encrypted = encrypt_app_secret(cleaned_secret, settings.secret_key)
            set_app_settings(db, {"authentik_webhook_secret_enc": encrypted})
            application.state.runtime_webhook_secret = cleaned_secret
            action = "settings.authentik_webhook_secret.set"
        else:
            set_app_settings(db, {"authentik_webhook_secret_enc": ""})
            application.state.runtime_webhook_secret = ""
            action = "settings.authentik_webhook_secret.clear"

        _record_audit(db, actor_email=ctx.email, action=action, target="app_settings")
        db.commit()
        return {
            "authentik_webhook_configured": bool(application.state.runtime_webhook_secret),
            "authentik_webhook_source": "ui" if cleaned_secret else "none",
        }

    @application.post("/api/admin/settings/test-authentik")
    async def test_authentik_api_connection(
        payload: Optional[AuthentikTestPayload] = Body(default=None),
        _ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
    ):
        ak_client: AuthentikClient = application.state.authentik_client
        token_override = payload.token.strip() if payload and payload.token and payload.token.strip() else None
        return await ak_client.test_connection(token_override=token_override)

    @application.put("/api/admin/settings")
    def update_global_admin_settings(
        payload: GlobalSettingsPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if payload.upload_max_file_bytes < 65536 or payload.upload_max_file_bytes > settings.max_asset_bytes:
            raise HTTPException(
                status_code=400,
                detail=f"Max upload file size must be between 64 KB and {settings.max_asset_bytes // (1024 * 1024)} MB.",
            )
        if payload.upload_max_count_per_user < 0 or payload.upload_max_count_per_user > 10000:
            raise HTTPException(status_code=400, detail="Max upload count per user must be 0 (unlimited) to 10000.")
        if payload.upload_max_user_total_bytes < 65536 or payload.upload_max_user_total_bytes > MAX_GLOBAL_QUOTA_BYTES:
            raise HTTPException(status_code=400, detail="Per-user storage quota must be between 64 KB and 1024 MB.")
        if payload.upload_max_domain_total_bytes < 65536 or payload.upload_max_domain_total_bytes > MAX_GLOBAL_QUOTA_BYTES:
            raise HTTPException(status_code=400, detail="Per-domain storage quota must be between 64 KB and 1024 MB.")
        if payload.audit_log_retention_days < 0 or payload.audit_log_retention_days > 3650:
            raise HTTPException(status_code=400, detail="Audit log retention must be between 0 and 3650 days.")

        updates = {
            "domain_admin_audit_log_enabled": "true" if payload.domain_admin_audit_log_enabled else "false",
            "upload_max_file_bytes": str(payload.upload_max_file_bytes),
            "upload_max_count_per_user": str(payload.upload_max_count_per_user),
            "upload_max_user_total_bytes": str(payload.upload_max_user_total_bytes),
            "upload_max_domain_total_bytes": str(payload.upload_max_domain_total_bytes),
            "plus_address_handling_enabled": "true" if payload.plus_address_handling_enabled else "false",
            "plus_address_fallback_override": "true" if payload.plus_address_fallback_override else "false",
            "plus_address_preserve_tag_in_email_var": "true" if payload.plus_address_preserve_tag_in_email_var else "false",
            "audit_log_retention_days": str(payload.audit_log_retention_days),
        }
        set_app_settings(db, updates)
        _record_audit(
            db,
            actor_email=ctx.email,
            action="settings.global.update",
            target="app_settings",
            details=updates,
        )
        db.commit()
        return {
            "domain_admin_audit_log_enabled": payload.domain_admin_audit_log_enabled,
            "upload_max_file_bytes": payload.upload_max_file_bytes,
            "upload_max_count_per_user": payload.upload_max_count_per_user,
            "upload_max_user_total_bytes": payload.upload_max_user_total_bytes,
            "upload_max_domain_total_bytes": payload.upload_max_domain_total_bytes,
            "plus_address_handling_enabled": payload.plus_address_handling_enabled,
            "plus_address_fallback_override": payload.plus_address_fallback_override,
            "plus_address_preserve_tag_in_email_var": payload.plus_address_preserve_tag_in_email_var,
            "audit_log_retention_days": payload.audit_log_retention_days,
        }

    # --- Global Admin Only: Backups, Encrypted Export, Schedule & Restore ---
    @application.get("/api/admin/backups")
    def get_backups_overview(
        _ctx: AccessContext = Depends(require_global_admin_ctx),
        db: Session = Depends(get_db),
    ):
        cfg = get_app_settings(db)
        backups = list_stored_backups(settings)
        return {
            "backups": backups,
            "schedule": {
                "enabled": setting_bool(cfg, "backup_schedule_enabled", False),
                "frequency": cfg.get("backup_schedule_frequency", "daily"),
                "hour_utc": setting_int(cfg, "backup_schedule_hour_utc", 3, minimum=0),
                "weekday": setting_int(cfg, "backup_schedule_weekday", 0, minimum=0),
                "interval_hours": setting_int(cfg, "backup_schedule_interval_hours", 24, minimum=1),
                "retention_count": setting_int(cfg, "backup_retention_count", 7, minimum=1),
                "last_run_at": cfg.get("backup_last_run_at", ""),
            },
            "branding_writable": is_branding_dir_writable(settings.branding_dir),
            "env_file_exists": settings.env_file_path.is_file(),
            "env_file_path": str(settings.env_file_path),
            "deploy_mode": settings.deploy_mode,
        }

    @application.post("/api/admin/backups", status_code=status.HTTP_201_CREATED)
    async def create_manual_backup(
        payload: Optional[BackupCreatePayload] = Body(default=None),
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        trigger = payload.trigger if payload and payload.trigger in {"manual"} else "manual"

        def _create_and_audit():
            m = save_backup_to_disk(settings, db_engine, trigger=trigger)
            _record_audit(
                db,
                actor_email=ctx.email,
                action="backup.create",
                target=m["filename"],
                details={"size_bytes": m["size_bytes"], "asset_count": m["asset_count"]},
            )
            db.commit()
            return m

        return await anyio.to_thread.run_sync(_create_and_audit)

    @application.post("/api/admin/backups/export-encrypted")
    async def export_encrypted_backup(
        payload: BackupEncryptedExportPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(payload.passphrase or "") < MIN_PASSPHRASE_LENGTH:
            raise HTTPException(
                status_code=400,
                detail=f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long.",
            )

        tmp_dir = Path(tempfile.mkdtemp(prefix="osw-exp-"))
        tar_path = tmp_dir / "payload.tar.gz"
        enc_path = tmp_dir / "export.oswbak.enc"

        def _build():
            manifest = create_backup_archive_to_file(
                settings,
                db_engine,
                tar_path,
                trigger="encrypted-export",
                include_env=payload.include_env,
            )
            enc_size = encrypt_backup_file(
                tar_path,
                enc_path,
                payload.passphrase,
                includes_env=bool(manifest.get("includes_env")),
            )
            tar_path.unlink(missing_ok=True)
            return enc_size, manifest

        try:
            enc_size, manifest = await anyio.to_thread.run_sync(_build)
        except ValueError as exc:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise

        stamp = manifest["created_at"].replace(":", "").replace("-", "")
        dl_name = f"opensigweave-full-{stamp}.oswbak.enc"

        def _audit_export():
            _record_audit(
                db,
                actor_email=ctx.email,
                action="backup.export_encrypted",
                target=dl_name,
                details={"includes_env": bool(manifest.get("includes_env")), "size_bytes": enc_size},
            )
            db.commit()

        await anyio.to_thread.run_sync(_audit_export)
        return FileResponse(
            enc_path,
            media_type="application/octet-stream",
            filename=dl_name,
            headers={
                "Content-Disposition": f'attachment; filename="{dl_name}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
            background=BackgroundTask(shutil.rmtree, str(tmp_dir), ignore_errors=True),
        )

    @application.get("/api/admin/backups/{filename}/download")
    def download_stored_backup(
        filename: str,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        db: Session = Depends(get_db),
    ):
        if not is_safe_backup_filename(filename):
            raise HTTPException(status_code=404, detail="Backup not found")
        backups_root = settings.backups_dir.resolve()
        target_path = (backups_root / filename).resolve()
        if backups_root not in target_path.parents or not target_path.is_file():
            raise HTTPException(status_code=404, detail="Backup not found")
        _record_audit(db, actor_email=ctx.email, action="backup.download", target=filename)
        db.commit()
        return FileResponse(
            target_path,
            media_type="application/gzip",
            filename=filename,
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @application.delete("/api/admin/backups/{filename}")
    def delete_stored_backup(
        filename: str,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if not is_safe_backup_filename(filename):
            raise HTTPException(status_code=404, detail="Backup not found")
        backups_root = settings.backups_dir.resolve()
        target_path = (backups_root / filename).resolve()
        if backups_root not in target_path.parents or not target_path.is_file():
            raise HTTPException(status_code=404, detail="Backup not found")
        target_path.unlink(missing_ok=True)
        _record_audit(db, actor_email=ctx.email, action="backup.delete", target=filename)
        db.commit()
        return {"status": "deleted"}

    @application.put("/api/admin/backups/schedule")
    def update_backup_schedule(
        payload: BackupSchedulePayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        freq = (payload.frequency or "daily").strip().lower()
        if freq not in {"daily", "weekly", "interval_hours"}:
            raise HTTPException(status_code=400, detail="Frequency must be 'daily', 'weekly', or 'interval_hours'.")
        if not (0 <= payload.hour_utc <= 23):
            raise HTTPException(status_code=400, detail="Scheduled UTC hour must be between 0 and 23.")
        if not (0 <= payload.weekday <= 6):
            raise HTTPException(status_code=400, detail="Weekday must be between 0 (Mon) and 6 (Sun).")
        if not (1 <= payload.interval_hours <= 720):
            raise HTTPException(status_code=400, detail="Interval hours must be between 1 and 720.")
        if not (1 <= payload.retention_count <= 365):
            raise HTTPException(status_code=400, detail="Retention count must be between 1 and 365.")

        updates = {
            "backup_schedule_enabled": "true" if payload.enabled else "false",
            "backup_schedule_frequency": freq,
            "backup_schedule_hour_utc": str(payload.hour_utc),
            "backup_schedule_weekday": str(payload.weekday),
            "backup_schedule_interval_hours": str(payload.interval_hours),
            "backup_retention_count": str(payload.retention_count),
        }
        set_app_settings(db, updates)
        _record_audit(
            db,
            actor_email=ctx.email,
            action="backup.schedule.update",
            target="app_settings",
            details=updates,
        )
        db.commit()
        return {
            "enabled": payload.enabled,
            "frequency": freq,
            "hour_utc": payload.hour_utc,
            "weekday": payload.weekday,
            "interval_hours": payload.interval_hours,
            "retention_count": payload.retention_count,
        }

    async def _load_backup_input_path(
        file: Optional[UploadFile],
        stored_filename: Optional[str],
    ) -> tuple[Path, str, Optional[Path]]:
        if file is not None and file.filename:
            fd, tmp_name = tempfile.mkstemp(prefix="osw-upload-", suffix=".bak")
            os.close(fd)
            tmp_path = Path(tmp_name)
            total = 0
            try:
                with tmp_path.open("wb") as out_f:
                    while True:
                        chunk = await file.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > settings.max_backup_upload_bytes:
                            raise HTTPException(
                                status_code=413,
                                detail="Uploaded backup archive exceeds maximum size limit.",
                            )
                        await anyio.to_thread.run_sync(out_f.write, chunk)
                return tmp_path, Path(file.filename).name[:120], tmp_path
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
        if stored_filename:
            if not is_safe_backup_filename(stored_filename):
                raise HTTPException(status_code=404, detail="Stored backup not found.")
            backups_root = settings.backups_dir.resolve()
            target_path = (backups_root / stored_filename).resolve()
            exists = await anyio.to_thread.run_sync(target_path.is_file)
            if backups_root not in target_path.parents or not exists:
                raise HTTPException(status_code=404, detail="Stored backup not found.")
            return target_path, stored_filename, None
        raise HTTPException(status_code=400, detail="Provide either an uploaded backup archive or a stored_filename.")

    @application.post("/api/admin/backups/inspect")
    async def inspect_backup_endpoint(
        request: Request,
        file: Optional[UploadFile] = File(None),
        stored_filename: Optional[str] = Form(None),
        passphrase: Optional[str] = Form(None),
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
    ):
        _enforce_rate_limit(request, "backup_restore", ctx.email, 10, 300)
        archive_path, _source_label, cleanup_path = await _load_backup_input_path(file, stored_filename)
        try:
            info = await anyio.to_thread.run_sync(
                lambda: inspect_backup_archive(settings, archive_path, passphrase=passphrase)
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            if cleanup_path is not None:
                cleanup_path.unlink(missing_ok=True)
        return JSONResponse(content=info, headers={"Cache-Control": "no-store"})

    @application.post("/api/admin/backups/restore")
    async def restore_backup_endpoint(
        request: Request,
        file: Optional[UploadFile] = File(None),
        stored_filename: Optional[str] = Form(None),
        passphrase: Optional[str] = Form(None),
        restore_branding: bool = Form(True),
        restore_env: bool = Form(False),
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        _enforce_rate_limit(request, "backup_restore", ctx.email, 10, 300)
        archive_path, source_label, cleanup_path = await _load_backup_input_path(file, stored_filename)

        # Close the request-scoped session BEFORE replacing the SQLite DB file so
        # post-restore hydration and audit logging never touch an unlinked pre-restore inode.
        await anyio.to_thread.run_sync(db.close)

        try:
            try:
                result = await anyio.to_thread.run_sync(
                    lambda: restore_backup_archive(
                        settings,
                        db_engine,
                        archive_path,
                        passphrase=passphrase,
                        restore_branding=restore_branding,
                        restore_env=restore_env,
                    )
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        finally:
            if cleanup_path is not None:
                cleanup_path.unlink(missing_ok=True)

        branding_cache.invalidate()
        invalidate_app_settings_cache(db_engine)
        ak_client: AuthentikClient = application.state.authentik_client
        ak_client.invalidate_all(mark_roles=False)
        ak_client._stale_cache.clear()

        def _post_restore_sync():
            with session_local() as fresh_db:
                _hydrate_runtime_secrets(fresh_db, ak_client, application.state)
                _record_audit(
                    fresh_db,
                    actor_email=ctx.email,
                    action="backup.restore",
                    target=source_label,
                    details={
                        "pre_restore_backup": result["pre_restore_backup"],
                        "branding_restored": result["branding_restored"],
                        "env_restored": result["env_restored"],
                    },
                )
                fresh_db.commit()

        await anyio.to_thread.run_sync(_post_restore_sync)
        return JSONResponse(content=result, headers={"Cache-Control": "no-store"})

    # --- Global Admin Only: Self-Updates ---
    @application.get("/api/admin/updates/status")
    async def get_update_status(
        channel: Optional[str] = Query(None),
        _ctx: AccessContext = Depends(require_global_admin_ctx),
        db: Session = Depends(get_db),
    ):
        cfg = await anyio.to_thread.run_sync(get_app_settings, db)
        configured_channel = cfg.get("update_channel", "stable")
        effective = channel or configured_channel
        if settings.deploy_mode == "docker":
            effective = "stable"
        status_data = await updater_cache.check_updates(settings, channel=effective, force=False, repo_dir=BASE_DIR)
        status_data["saved_channel"] = "stable" if settings.deploy_mode == "docker" else configured_channel
        return status_data

    @application.post("/api/admin/updates/check")
    async def force_check_updates(
        request: Request,
        channel: Optional[str] = Query(None),
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        _enforce_rate_limit(request, "update_check", ctx.email, 15, 300)
        cfg = await anyio.to_thread.run_sync(get_app_settings, db)
        configured_channel = cfg.get("update_channel", "stable")
        effective = channel or configured_channel
        if settings.deploy_mode == "docker":
            effective = "stable"
        status_data = await updater_cache.check_updates(settings, channel=effective, force=True, repo_dir=BASE_DIR)
        status_data["saved_channel"] = "stable" if settings.deploy_mode == "docker" else configured_channel
        return status_data

    @application.put("/api/admin/updates/settings")
    def update_channel_settings(
        payload: UpdateSettingsPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        chan = (payload.channel or "").strip().lower()
        if chan not in {"stable", "alpha"}:
            raise HTTPException(status_code=400, detail="Update channel must be 'stable' or 'alpha'.")
        if settings.deploy_mode == "docker" and chan != "stable":
            raise HTTPException(
                status_code=400,
                detail="Docker deployments are restricted to the stable release channel.",
            )
        set_app_settings(db, {"update_channel": chan})
        _record_audit(db, actor_email=ctx.email, action="updates.channel.update", target=chan)
        db.commit()
        updater_cache.invalidate()
        return {"channel": chan}

    @application.post("/api/admin/updates/apply")
    async def apply_self_update(
        payload: UpdateApplyPayload,
        ctx: AccessContext = Depends(require_global_admin_ctx),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        chan = (payload.channel or "").strip().lower()
        if chan not in {"stable", "alpha"}:
            raise HTTPException(status_code=400, detail="Invalid update channel.")

        if settings.deploy_mode == "docker":
            if not settings.update_webhook_url:
                raise HTTPException(
                    status_code=400,
                    detail="Self-update execution is disabled inside Docker containers. Pull the updated stable Docker image on the host using Docker Compose.",
                )
            if chan != "stable":
                raise HTTPException(status_code=400, detail="Docker deployments only accept stable release updates.")
            try:
                clean_ref = validate_git_ref("stable", payload.target_ref)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

            pre_bak = await anyio.to_thread.run_sync(lambda: save_backup_to_disk(settings, db_engine, trigger="pre-update"))
            try:
                hook_res = await trigger_docker_update_webhook(settings, target_ref=clean_ref)
            except Exception as exc:
                raise HTTPException(status_code=502, detail=str(exc))

            def _audit_webhook():
                _record_audit(
                    db,
                    actor_email=ctx.email,
                    action="updates.webhook.trigger",
                    target=clean_ref,
                    details={"pre_update_backup": pre_bak["filename"]},
                )
                db.commit()

            await anyio.to_thread.run_sync(_audit_webhook)
            return {"status": "webhook_triggered", "pre_update_backup": pre_bak["filename"], **hook_res}

        # Bare-metal systemd updater flow
        try:
            clean_ref = validate_git_ref(chan, payload.target_ref)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        pre_bak = await anyio.to_thread.run_sync(lambda: save_backup_to_disk(settings, db_engine, trigger="pre-update"))
        req_payload = await anyio.to_thread.run_sync(
            lambda: queue_bare_metal_update(
                settings,
                channel=chan,
                target_ref=clean_ref,
                actor_email=ctx.email,
                pre_update_backup=pre_bak["filename"],
            )
        )

        def _audit_queue():
            _record_audit(
                db,
                actor_email=ctx.email,
                action="updates.apply.queue",
                target=clean_ref,
                details={"channel": chan, "pre_update_backup": pre_bak["filename"]},
            )
            db.commit()

        await anyio.to_thread.run_sync(_audit_queue)
        return {"status": "queued", "pre_update_backup": pre_bak["filename"], "request": req_payload}

    # --- Authentik Webhook Cache Invalidation ---
    def _extract_emails_from_webhook_payload(payload: Any) -> list[str]:
        candidates: list[str] = []

        def _collect(obj: Any, depth: int = 0) -> None:
            if depth > 6:
                return
            if isinstance(obj, str):
                if "@" in obj and len(obj) <= 254:
                    candidates.append(obj)
            elif isinstance(obj, list):
                for item in obj[:100]:
                    _collect(item, depth + 1)
            elif isinstance(obj, dict):
                for key in ("email", "user_email", "event_user_email", "target_email", "emails"):
                    if key in obj:
                        _collect(obj[key], depth + 1)
                for nested_key in ("user", "model", "context", "event", "target", "data"):
                    if nested_key in obj:
                        _collect(obj[nested_key], depth + 1)

        _collect(payload)
        normalized: list[str] = []
        seen: set[str] = set()
        for raw in candidates:
            try:
                em = normalize_email(raw)
            except ValueError:
                continue
            if em not in seen:
                seen.add(em)
                normalized.append(em)
        return normalized

    @application.post("/api/webhooks/authentik")
    async def authentik_cache_webhook(
        request: Request,
        db: Session = Depends(get_db),
    ):
        client_ip = request.client.host if request.client else "unknown"
        _enforce_rate_limit(request, "authentik_webhook", client_ip, 120, 60)

        expected_secret = settings.authentik_webhook_secret or getattr(application.state, "runtime_webhook_secret", "")
        if not expected_secret:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentik webhook secret is not configured.",
            )

        provided_secret = ""
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            provided_secret = auth_header[7:].strip()
        if not provided_secret:
            provided_secret = request.headers.get("x-webhook-secret", "").strip()

        if not provided_secret or not hmac.compare_digest(provided_secret, expected_secret):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook secret")

        raw_body = await request.body()
        if len(raw_body) > 65536:
            raise HTTPException(status_code=413, detail="Webhook payload exceeds maximum size.")
        try:
            payload = json.loads(raw_body.decode("utf-8") or "{}")
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON webhook payload.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object.")

        emails = _extract_emails_from_webhook_payload(payload)
        ctx_raw = payload.get("context")
        ctx_model = ctx_raw.get("model") if isinstance(ctx_raw, dict) else None
        raw_model_name = payload.get("model_name") or (
            ctx_model.get("model_name", "") if isinstance(ctx_model, dict) else ""
        )
        model_name = str(raw_model_name or "").strip().lower()
        clear_all = bool(payload.get("clear_all")) or ("group" in model_name) or (not emails)

        ak_client: AuthentikClient = application.state.authentik_client
        if clear_all:
            ak_client.invalidate_all(mark_roles=True)
        for em in emails:
            ak_client.invalidate(em, mark_role=True)

        def _audit_webhook_event():
            if clear_all:
                set_app_settings(db, {"roles_invalidated_at": f"{time.time():.6f}"})
            _record_audit(
                db,
                actor_email="authentik-webhook",
                action="authentik.webhook.invalidate",
                target="*" if clear_all else (emails[0] if emails else "*"),
                details={"cleared_all": clear_all, "email_count": len(emails), "emails": emails[:20]},
            )
            db.commit()

        await anyio.to_thread.run_sync(_audit_webhook_event)
        return {"status": "ok", "invalidated_emails": emails, "cleared_all": clear_all}

    # ==========================================
    # THE RSPAMD COMPILATION ENGINE
    # ==========================================
    def _resolve_signature_target(
        db: Session,
        norm_email: str,
    ) -> tuple[Optional[DomainDB], Optional[UserOverrideDB], str, str, bool]:
        """Resolve DomainDB, effective UserOverrideDB, Authentik lookup email, and display email."""
        domain_part = norm_email.split("@")[-1]
        domain_obj = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        override_obj = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == norm_email).first()

        cfg = get_app_settings(db)
        plus_enabled = setting_bool(cfg, "plus_address_handling_enabled", False)
        fallback_override = setting_bool(cfg, "plus_address_fallback_override", True)
        preserve_tag = setting_bool(cfg, "plus_address_preserve_tag_in_email_var", False)

        base_email, stripped = strip_plus_address(norm_email)
        if plus_enabled and stripped:
            if override_obj is None and fallback_override:
                override_obj = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == base_email).first()
            lookup_email = base_email
            display_email = norm_email if preserve_tag else base_email
            return domain_obj, override_obj, lookup_email, display_email, True

        return domain_obj, override_obj, norm_email, norm_email, False

    @application.get("/api/signature/{email}")
    async def get_rspamd_signature(
        email: str,
        is_reply: bool = Query(False),
        cid: bool = Query(False),
        _key_ok: None = Depends(verify_engine_key),
        db: Session = Depends(get_db),
    ):
        try:
            norm_email = normalize_email(email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        def _query_policy():
            return _resolve_signature_target(db, norm_email)

        domain_obj, override_obj, lookup_email, display_email, _plus_applied = await anyio.to_thread.run_sync(_query_policy)

        should_compile, source, main_raw, footer_raw, footer_enabled = select_delivery_templates(
            domain_obj,
            override_obj,
            is_reply=is_reply,
        )
        embed_inline = bool(getattr(domain_obj, "embed_inline_images", False)) if domain_obj else False
        if not should_compile:
            return {
                "html": "",
                "text": "",
                "inject_on_replies": bool(domain_obj.inject_on_replies) if domain_obj else False,
                "trim_whitespace": bool(domain_obj.trim_whitespace) if domain_obj else True,
                "strip_device_signatures": bool(domain_obj.strip_device_signatures) if domain_obj else False,
                "embed_inline_images": embed_inline,
                "inline_images": [],
            }

        custom_attrs = parse_custom_attributes(domain_obj)
        ak_client: AuthentikClient = application.state.authentik_client
        resolved_prof = await _resolve_profile_attributes(
            db,
            ak_client,
            lookup_email=lookup_email,
            display_email=display_email,
            custom_attrs=custom_attrs,
        )
        variables = resolved_prof["variables"]

        compiled = render_combined_parts(
            main_raw=main_raw,
            footer_raw=footer_raw,
            footer_enabled=footer_enabled,
            variables=variables,
            base_source=source,
        )

        out_html = compiled["html"]
        inline_images: list[dict[str, str]] = []
        if embed_inline and cid and out_html:
            out_html, inline_images = await anyio.to_thread.run_sync(
                lambda: extract_and_rewrite_cid_images(
                    out_html,
                    settings.assets_dir,
                    app_base_url=settings.app_base_url,
                )
            )

        return {
            "html": out_html,
            "text": compiled["text"],
            "inject_on_replies": bool(domain_obj.inject_on_replies),
            "trim_whitespace": bool(domain_obj.trim_whitespace),
            "strip_device_signatures": bool(domain_obj.strip_device_signatures),
            "embed_inline_images": embed_inline,
            "inline_images": inline_images,
        }

    return application


app = create_app()
