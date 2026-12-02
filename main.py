"""OpenSigWeave FastAPI application."""

from __future__ import annotations

import json
import logging
import os
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import anyio
from authlib.integrations.starlette_client import OAuth
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from authentik import AuthentikClient, extract_template_variables
from config import Settings, get_settings
from database import (
    AssetDB,
    AuditLogDB,
    DomainDB,
    TemplateRevisionDB,
    UserOverrideDB,
    create_db_engine,
    create_session_factory,
    parse_custom_attributes,
    serialize_domain,
    serialize_override,
    utc_now_iso,
)
from migrations import run_migrations
from security import (
    ensure_csrf_token,
    escape_like_pattern,
    get_session_user,
    is_effectively_empty_html,
    is_safe_asset_filename,
    normalize_domain,
    normalize_email,
    require_admin,
    require_portal_user,
    sanitize_signature_html,
    validate_custom_attributes,
    validate_hex_color,
    validate_image_bytes,
    verify_csrf,
    verify_engine_key,
    verify_origin_and_csrf_value,
)
from templating import compile_signature_bundle, render_combined_parts, select_delivery_templates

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


class OverrideUpdate(BaseModel):
    html_content: str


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


class BrandingCache:
    """In-memory branding cache keyed by file mtimes."""

    def __init__(self, branding_dir: Path) -> None:
        self._dir = branding_dir
        self._stamp: Optional[tuple[Any, ...]] = None
        self._cached: dict[str, Any] = {
            "has_logo": False,
            "has_favicon": False,
            "app_name": "OpenSigWeave",
            "app_color": "#60a5fa",
        }

    def _file_stat(self, path: Path) -> tuple[bool, int]:
        try:
            st = path.stat()
            return path.is_file(), st.st_mtime_ns
        except OSError:
            return False, 0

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

        has_logo = stamp[0][0]
        has_favicon = stamp[1][0]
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
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditLogDB(
            timestamp=utc_now_iso(),
            actor_email=actor_email,
            action=action,
            target=target,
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
        return False, "Your signature has been explicitly disabled by an administrator."
    if override_obj and override_obj.set_by_admin:
        return False, "Your custom signature override is currently managed by an administrator."
    if not domain_obj:
        return False, "Your email domain is not registered in this system."
    if not domain_obj.is_active:
        return False, "Signatures for your domain are currently disabled by the administrator."
    if not domain_obj.allow_overrides:
        return False, "Custom overrides have been disabled for your domain. The master template will be used."
    return True, ""


def _build_asset_urls(request: Request, settings: Settings, filename: str) -> dict[str, str]:
    rel_url = f"/assets/{filename}"
    if settings.app_base_url:
        public_url = f"{settings.app_base_url}{rel_url}"
    else:
        base = str(request.base_url).rstrip("/")
        if settings.session_https_only and base.startswith("http://"):
            base = "https://" + base[len("http://") :]
        public_url = f"{base}{rel_url}"
    return {"url": rel_url, "public_url": public_url}


def _external_url(request: Request, settings: Settings, route_name: str) -> str:
    path = request.app.url_path_for(route_name)
    if settings.app_base_url:
        return f"{settings.app_base_url}{path}"
    url = str(request.url_for(route_name))
    if settings.session_https_only and url.startswith("http://"):
        url = "https://" + url[len("http://") :]
    return url


def create_app(custom_settings: Optional[Settings] = None) -> FastAPI:
    """Create and configure the OpenSigWeave FastAPI application."""
    settings = custom_settings or get_settings(validate_secret=True)
    db_engine = create_db_engine(settings.database_url)
    session_local = create_session_factory(db_engine)
    branding_cache = BrandingCache(settings.branding_dir)

    oauth = OAuth()
    if settings.oidc_configured:
        oauth.register(
            name="authentik",
            server_metadata_url=f"{settings.authentik_url}/application/o/{settings.authentik_slug}/.well-known/openid-configuration",
            client_id=settings.client_id,
            client_secret=settings.client_secret,
            client_kwargs={"scope": "openid email profile attributes"},
        )

    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        settings.assets_dir.mkdir(parents=True, exist_ok=True)
        run_migrations(db_engine)
        application.state.authentik_client = AuthentikClient(settings)
        logger.info("OpenSigWeave started (data_dir=%s)", settings.data_dir)
        try:
            yield
        finally:
            await application.state.authentik_client.close()
            db_engine.dispose()

    application = FastAPI(
        title="OpenSigWeave API",
        version="3.0.0",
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
    application.state.templates = templates

    # Note: SessionMiddleware is registered first so SecurityHeadersMiddleware wraps outside it.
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
        "script-src 'self' 'unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' https: data:; "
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

    # --- Safe Branding & Public Asset Serving ---
    @application.get("/branding/logo.png")
    def get_branding_logo():
        path = settings.branding_dir / "logo.png"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Logo not found")
        return FileResponse(path, media_type="image/png")

    @application.get("/branding/favicon.ico")
    def get_branding_favicon():
        path = settings.branding_dir / "favicon.ico"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Favicon not found")
        return FileResponse(path, media_type="image/x-icon")

    @application.get("/assets/{filename}")
    def get_hosted_asset(filename: str):
        if not is_safe_asset_filename(filename):
            raise HTTPException(status_code=404, detail="Asset not found")
        file_path = (settings.assets_dir / filename).resolve()
        if not str(file_path).startswith(str(settings.assets_dir.resolve())) or not file_path.is_file():
            raise HTTPException(status_code=404, detail="Asset not found")
        ext = filename.rsplit(".", 1)[-1].lower()
        media_type = ASSET_MEDIA_TYPES.get(ext, "application/octet-stream")
        return FileResponse(
            file_path,
            media_type=media_type,
            headers={
                "Cache-Control": "public, max-age=31536000, immutable",
                "X-Content-Type-Options": "nosniff",
            },
        )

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
            "authentik_configured": settings.authentik_api_configured,
            "cache_entries": ak_client.cache_size,
            "version": "3.0.0",
        }

    # --- OIDC Auth Routes ---
    @application.get("/login")
    async def login(request: Request):
        if not settings.oidc_configured:
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "message": "SSO is not configured. Check AUTHENTIK_URL, AUTHENTIK_SLUG, CLIENT_ID, and CLIENT_SECRET.",
                    "csrf_token": ensure_csrf_token(request),
                    "authenticated": False,
                },
                status_code=503,
            )
        redirect_uri = _external_url(request, settings, "auth")
        return await oauth.authentik.authorize_redirect(request, redirect_uri)

    @application.get("/auth")
    async def auth(request: Request):
        if not settings.oidc_configured:
            return templates.TemplateResponse(
                request,
                "error.html",
                {"message": "SSO is not configured.", "csrf_token": "", "authenticated": False},
                status_code=503,
            )
        try:
            token = await oauth.authentik.authorize_access_token(request)
            userinfo = token.get("userinfo")
            if not isinstance(userinfo, dict) or not userinfo.get("email"):
                raise ValueError("Missing userinfo or email claim in OIDC token")
        except Exception as exc:
            logger.warning("OIDC login failed: %s", exc.__class__.__name__)
            request.session.pop("user", None)
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "message": "Single Sign-On authentication failed. Please try signing in again.",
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
        user = get_session_user(request)
        if not user:
            return RedirectResponse(url="/login")

        is_admin = bool(user.get("is_admin"))
        is_user = bool(user.get("is_user"))
        csrf_token = ensure_csrf_token(request)

        if not is_admin and not is_user:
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
            email = normalize_email(str(user.get("email", "")))
        except ValueError:
            request.session.pop("user", None)
            return RedirectResponse(url="/login")

        domain_part = email.split("@")[-1]

        def _load_domain_and_override():
            d = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
            o = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == email).first()
            return d, o

        domain_obj, override_obj = await anyio.to_thread.run_sync(_load_domain_and_override)
        custom_attrs = parse_custom_attributes(domain_obj)

        ak_client: AuthentikClient = application.state.authentik_client
        effective_record: dict[str, Any] = dict(user)
        if settings.authentik_api_configured:
            lookup = await ak_client.fetch_user(email)
            if lookup.user_data:
                merged_attrs = dict(user.get("attributes") or {})
                merged_attrs.update(lookup.user_data.get("attributes") or {})
                effective_record["attributes"] = merged_attrs
                if lookup.user_data.get("name"):
                    effective_record["name"] = lookup.user_data["name"]

        variables = extract_template_variables(email, effective_record, custom_attrs, fallback_first_name=True)
        can_edit, lock_reason = _compute_edit_lock(domain_obj, override_obj)

        footer_active = bool(domain_obj and domain_obj.is_active and domain_obj.footer_enabled and not (override_obj and override_obj.is_disabled))
        if domain_obj:
            domain_preview = render_combined_parts(
                main_raw=domain_obj.template_html or "",
                footer_raw=domain_obj.footer_html or "",
                footer_enabled=footer_active,
                variables=variables,
                base_source="domain_master",
            )
            domain_template_html = domain_preview["html"] or "<p style='color:#6b7280'>No domain signature or footer configured.</p>"
            domain_includes_footer = bool(domain_preview["includes_footer"])
        else:
            domain_template_html = "<p style='color:#dc2626'>No active domain template found for your email domain.</p>"
            domain_includes_footer = False

        branding = branding_cache.get()
        custom_var_items = [
            {
                "key": entry["key"],
                "label": entry.get("label") or entry["key"],
                "value": variables.get(entry["key"], ""),
            }
            for entry in custom_attrs
        ]

        bootstrap_data = {
            "csrfToken": csrf_token,
            "isAdmin": is_admin,
            "canEdit": can_edit,
            "userData": variables,
            "customAttrs": custom_var_items,
            "domainRegistered": domain_obj is not None,
            "domainActive": bool(domain_obj and domain_obj.is_active),
            "footerEnabled": footer_active,
            "defaultTemplateHtml": domain_template_html,
            "defaultIncludesFooter": domain_includes_footer,
        }

        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "has_logo": branding["has_logo"],
                "has_favicon": branding["has_favicon"],
                "app_name": branding["app_name"],
                "app_color": branding["app_color"],
                "user": user,
                "is_admin": is_admin,
                "authentik_settings_url": f"{settings.authentik_url}/if/user/#/settings" if settings.authentik_url else "#",
                "variables": variables,
                "custom_var_items": custom_var_items,
                "can_edit": can_edit,
                "lock_reason": lock_reason,
                "csrf_token": csrf_token,
                "domain_includes_footer": domain_includes_footer,
                "bootstrap_data": bootstrap_data,
            },
        )

    # --- User Self-Service Endpoints ---
    @application.get("/api/my-signature")
    def get_my_signature(
        user: dict[str, Any] = Depends(require_portal_user),
        db: Session = Depends(get_db),
    ):
        email = normalize_email(user["email"])
        domain_part = email.split("@")[-1]
        domain_obj = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        override = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == email).first()
        can_edit, lock_reason = _compute_edit_lock(domain_obj, override)
        return {
            "html_content": override.html_content if override else "",
            "can_edit": can_edit,
            "lock_reason": lock_reason,
            "is_disabled": bool(override and override.is_disabled),
            "set_by_admin": bool(override and override.set_by_admin),
        }

    @application.post("/api/my-signature")
    def save_my_signature(
        req: OverrideUpdate,
        user: dict[str, Any] = Depends(require_portal_user),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(req.html_content.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Signature HTML exceeds maximum size limit.")

        email = normalize_email(user["email"])
        domain_part = email.split("@")[-1]
        domain_obj = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        override = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == email).first()

        can_edit, lock_reason = _compute_edit_lock(domain_obj, override)
        if not can_edit:
            raise HTTPException(status_code=403, detail=lock_reason)

        sanitized_html = sanitize_signature_html(req.html_content)
        if is_effectively_empty_html(sanitized_html):
            if override:
                db.delete(override)
                _record_audit(db, actor_email=email, action="user.override.clear", target=email, details={"reason": "empty_save"})
                db.commit()
            return {"status": "cleared", "html_content": ""}

        if override:
            override.html_content = sanitized_html
            override.set_by_admin = False
        else:
            db.add(UserOverrideDB(user_email=email, html_content=sanitized_html, is_disabled=False, set_by_admin=False))

        _record_audit(db, actor_email=email, action="user.override.save", target=email)
        db.commit()
        return {"status": "success", "html_content": sanitized_html}

    @application.delete("/api/my-signature")
    def delete_my_signature(
        user: dict[str, Any] = Depends(require_portal_user),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        email = normalize_email(user["email"])
        domain_part = email.split("@")[-1]
        domain_obj = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        override = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == email).first()

        if override and override.is_disabled:
            raise HTTPException(
                status_code=403,
                detail="Your signature has been explicitly disabled by an administrator and cannot be reset.",
            )
        if override and override.set_by_admin:
            raise HTTPException(
                status_code=403,
                detail="Your signature override is managed by an administrator.",
            )
        if not domain_obj or not domain_obj.is_active or not domain_obj.allow_overrides:
            raise HTTPException(status_code=403, detail="Custom overrides are disabled for your domain.")

        if override:
            db.delete(override)
            _record_audit(db, actor_email=email, action="user.override.clear", target=email)
            db.commit()
            return {"status": "deleted"}
        return {"status": "not_found"}

    @application.post("/api/refresh-profile")
    async def refresh_profile(
        request: Request,
        user: dict[str, Any] = Depends(require_portal_user),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        email = normalize_email(user["email"])
        domain_part = email.split("@")[-1]
        domain_obj = await anyio.to_thread.run_sync(
            lambda: db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
        )
        custom_attrs = parse_custom_attributes(domain_obj)

        ak_client: AuthentikClient = application.state.authentik_client
        ak_client.invalidate(email)
        lookup = await ak_client.fetch_user(email, bypass_cache=True)

        effective_record = dict(user)
        if lookup.user_data:
            merged_attrs = dict(user.get("attributes") or {})
            merged_attrs.update(lookup.user_data.get("attributes") or {})
            effective_record["attributes"] = merged_attrs
            if lookup.user_data.get("name"):
                effective_record["name"] = lookup.user_data["name"]
            session_user = dict(user)
            session_user["name"] = effective_record["name"]
            session_user["attributes"] = _trim_session_attributes(merged_attrs)
            request.session["user"] = session_user

        variables = extract_template_variables(email, effective_record, custom_attrs, fallback_first_name=True)
        return {
            "status": lookup.status,
            "variables": variables,
            "custom_attributes": [
                {"key": item["key"], "label": item["label"], "value": variables.get(item["key"], "")}
                for item in custom_attrs
            ],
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

    @application.post("/api/preview")
    async def preview_signature(
        req: PreviewRequest,
        user: dict[str, Any] = Depends(require_portal_user),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(req.html_content.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="HTML input exceeds maximum size limit.")
        if req.footer_html and len(req.footer_html.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Footer HTML exceeds maximum size limit.")

        mode = req.mode
        if mode in {"domain", "footer", "admin_user"} and not user.get("is_admin"):
            raise HTTPException(status_code=403, detail="Admins only")
        if mode not in {"personal", "domain", "footer", "admin_user"}:
            raise HTTPException(status_code=400, detail="Unsupported preview mode.")

        actor_email = normalize_email(user["email"])
        target_email = actor_email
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

        def _load_preview_records():
            d = db.query(DomainDB).filter(DomainDB.domain_name == target_domain_name).first()
            o = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == target_email).first()
            return d, o

        domain_obj, override_obj = await anyio.to_thread.run_sync(_load_preview_records)

        if req.custom_attributes is not None and user.get("is_admin"):
            try:
                custom_attrs = validate_custom_attributes([c.model_dump() for c in req.custom_attributes])
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        else:
            custom_attrs = parse_custom_attributes(domain_obj)

        ak_client: AuthentikClient = application.state.authentik_client
        lookup = await ak_client.fetch_user(target_email) if settings.authentik_api_configured else None
        user_record: dict[str, Any] = dict(user) if target_email == actor_email else {}
        if lookup and lookup.user_data:
            merged = dict(user_record.get("attributes") or {})
            merged.update(lookup.user_data.get("attributes") or {})
            user_record = {
                "name": lookup.user_data.get("name") or user_record.get("name", ""),
                "email": target_email,
                "attributes": merged,
            }

        variables = extract_template_variables(target_email, user_record, custom_attrs, fallback_first_name=True)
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
            main_raw = sanitized_draft if not is_effectively_empty_html(sanitized_draft) else (domain_obj.template_html if domain_obj else "")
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
            main_raw = sanitized_draft if not is_effectively_empty_html(sanitized_draft) else (domain_obj.template_html if domain_obj else "")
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

    @application.get("/api/assets")
    def list_assets(
        request: Request,
        _user: dict[str, Any] = Depends(require_portal_user),
        db: Session = Depends(get_db),
    ):
        assets = db.query(AssetDB).order_by(AssetDB.id.desc()).all()
        return [
            {
                "id": a.id,
                "filename": a.filename,
                "original_name": a.original_name,
                "content_type": a.content_type,
                "size_bytes": a.size_bytes,
                "uploaded_by": a.uploaded_by,
                "created_at": a.created_at,
                **_build_asset_urls(request, settings, a.filename),
            }
            for a in assets
        ]

    # --- Admin Domain Routes (Strictly Admin Protected) ---
    @application.get("/domains/")
    def read_domains(
        _admin: dict[str, Any] = Depends(require_admin),
        db: Session = Depends(get_db),
    ):
        domains = db.query(DomainDB).order_by(DomainDB.domain_name.asc()).all()
        return [serialize_domain(d) for d in domains]

    @application.post("/domains/", status_code=status.HTTP_201_CREATED)
    def create_domain(
        domain: DomainCreate,
        admin: dict[str, Any] = Depends(require_admin),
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
        _record_audit(db, actor_email=admin["email"], action="domain.create", target=norm_domain)
        db.commit()
        db.refresh(db_domain)
        return serialize_domain(db_domain)

    @application.put("/domains/{domain_id}")
    def update_domain(
        domain_id: int,
        domain_update: DomainUpdate,
        admin: dict[str, Any] = Depends(require_admin),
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

        if content_changed:
            _record_revision(db, domain_obj=db_domain, saved_by=admin["email"], note="Settings update")

        _record_audit(
            db,
            actor_email=admin["email"],
            action="domain.update",
            target=db_domain.domain_name,
            details={
                "is_active": db_domain.is_active,
                "allow_overrides": db_domain.allow_overrides,
                "inject_on_replies": db_domain.inject_on_replies,
                "footer_enabled": db_domain.footer_enabled,
                "custom_attr_count": len(validated_attrs),
            },
        )
        db.commit()
        db.refresh(db_domain)
        return serialize_domain(db_domain)

    @application.delete("/domains/{domain_id}")
    def delete_domain(
        domain_id: int,
        admin: dict[str, Any] = Depends(require_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        db_domain = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
        if not db_domain:
            raise HTTPException(status_code=404, detail="Domain not found")

        domain_name = db_domain.domain_name
        escaped_domain = escape_like_pattern(domain_name)
        matching_overrides = (
            db.query(UserOverrideDB)
            .filter(UserOverrideDB.user_email.like(f"%@{escaped_domain}", escape="\\"))
            .all()
        )
        deleted_overrides = 0
        for ov in matching_overrides:
            if ov.user_email.rsplit("@", 1)[-1].lower() == domain_name.lower():
                db.delete(ov)
                deleted_overrides += 1

        db.delete(db_domain)
        _record_audit(
            db,
            actor_email=admin["email"],
            action="domain.delete",
            target=domain_name,
            details={"deleted_overrides": deleted_overrides},
        )
        db.commit()
        return {"status": "deleted", "deleted_overrides": deleted_overrides}

    # --- Admin Overrides ---
    @application.get("/api/admin/overrides/{domain_name}")
    def get_domain_overrides(
        domain_name: str,
        _admin: dict[str, Any] = Depends(require_admin),
        db: Session = Depends(get_db),
    ):
        try:
            norm_domain = normalize_domain(domain_name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        escaped = escape_like_pattern(norm_domain)
        candidates = (
            db.query(UserOverrideDB)
            .filter(UserOverrideDB.user_email.like(f"%@{escaped}", escape="\\"))
            .order_by(UserOverrideDB.user_email.asc())
            .all()
        )
        return [
            serialize_override(ov)
            for ov in candidates
            if ov.user_email.rsplit("@", 1)[-1].lower() == norm_domain
        ]

    @application.post("/api/admin/overrides")
    def save_admin_override(
        req: AdminOverrideSave,
        admin: dict[str, Any] = Depends(require_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        if len(req.html_content.encode("utf-8")) > settings.max_html_bytes:
            raise HTTPException(status_code=413, detail="Override HTML exceeds maximum size limit.")

        try:
            norm_email = normalize_email(req.user_email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        if req.domain_name:
            try:
                expected_domain = normalize_domain(req.domain_name)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            if norm_email.rsplit("@", 1)[-1] != expected_domain:
                raise HTTPException(
                    status_code=400,
                    detail=f"Email '{norm_email}' does not belong to domain '{expected_domain}'.",
                )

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
            actor_email=admin["email"],
            action="admin.override.save",
            target=norm_email,
            details={"is_disabled": req.is_disabled, "set_by_admin": req.set_by_admin},
        )
        db.commit()
        db.refresh(override)
        return serialize_override(override)

    @application.delete("/api/admin/overrides/{override_id}")
    def delete_admin_override(
        override_id: int,
        admin: dict[str, Any] = Depends(require_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        override = db.query(UserOverrideDB).filter(UserOverrideDB.id == override_id).first()
        if not override:
            raise HTTPException(status_code=404, detail="User override not found")
        target_email = override.user_email
        db.delete(override)
        _record_audit(db, actor_email=admin["email"], action="admin.override.delete", target=target_email)
        db.commit()
        return {"status": "deleted"}

    # --- Admin Dry-Run Lookup ---
    @application.post("/api/admin/dry-run")
    async def admin_dry_run(
        req: DryRunRequest,
        _admin: dict[str, Any] = Depends(require_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        try:
            norm_email = normalize_email(req.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        domain_part = norm_email.split("@")[-1]

        def _load():
            d = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
            o = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == norm_email).first()
            return d, o

        domain_obj, override_obj = await anyio.to_thread.run_sync(_load)
        custom_attrs = parse_custom_attributes(domain_obj)

        ak_client: AuthentikClient = application.state.authentik_client
        lookup = await ak_client.fetch_user(norm_email, bypass_cache=req.bypass_cache)
        variables = extract_template_variables(norm_email, lookup.user_data, custom_attrs, fallback_first_name=True)

        compiled = compile_signature_bundle(domain_obj, override_obj, variables, is_reply=req.is_reply)
        return {
            "email": norm_email,
            "domain_name": domain_part,
            "domain_found": domain_obj is not None,
            "authentik_status": lookup.status,
            "resolved_variables": variables,
            "custom_attributes": custom_attrs,
            "policy": {
                "is_active": bool(domain_obj.is_active) if domain_obj else False,
                "allow_overrides": bool(domain_obj.allow_overrides) if domain_obj else False,
                "inject_on_replies": bool(domain_obj.inject_on_replies) if domain_obj else False,
                "trim_whitespace": bool(domain_obj.trim_whitespace) if domain_obj else True,
                "strip_device_signatures": bool(domain_obj.strip_device_signatures) if domain_obj else False,
                "footer_enabled": bool(domain_obj.footer_enabled) if domain_obj else False,
                "user_is_disabled": bool(override_obj.is_disabled) if override_obj else False,
                "override_set_by_admin": bool(override_obj.set_by_admin) if override_obj else False,
            },
            **compiled,
        }

    # --- Admin Image Assets ---
    @application.post("/api/admin/assets", status_code=status.HTTP_201_CREATED)
    async def upload_asset(
        request: Request,
        file: UploadFile = File(...),
        admin: dict[str, Any] = Depends(require_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        raw_bytes = await file.read(settings.max_asset_bytes + 1)
        if len(raw_bytes) > settings.max_asset_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {settings.max_asset_bytes // (1024 * 1024)} MB.",
            )

        try:
            ext, mime_type = validate_image_bytes(raw_bytes, settings.max_asset_bytes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        stored_name = f"{uuid.uuid4().hex}.{ext}"
        dest_path = settings.assets_dir / stored_name
        settings.assets_dir.mkdir(parents=True, exist_ok=True)
        await anyio.to_thread.run_sync(dest_path.write_bytes, raw_bytes)

        orig_name = Path(file.filename or f"upload.{ext}").name[:120]
        asset = AssetDB(
            filename=stored_name,
            original_name=orig_name,
            content_type=mime_type,
            size_bytes=len(raw_bytes),
            uploaded_by=admin["email"],
            created_at=utc_now_iso(),
        )
        db.add(asset)
        _record_audit(
            db,
            actor_email=admin["email"],
            action="asset.upload",
            target=stored_name,
            details={"original_name": orig_name, "size_bytes": len(raw_bytes)},
        )
        db.commit()
        db.refresh(asset)

        return {
            "id": asset.id,
            "filename": asset.filename,
            "original_name": asset.original_name,
            "content_type": asset.content_type,
            "size_bytes": asset.size_bytes,
            "uploaded_by": asset.uploaded_by,
            "created_at": asset.created_at,
            **_build_asset_urls(request, settings, asset.filename),
        }

    @application.delete("/api/admin/assets/{asset_id}")
    def delete_asset(
        asset_id: int,
        admin: dict[str, Any] = Depends(require_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        asset = db.query(AssetDB).filter(AssetDB.id == asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")

        filename = asset.filename
        if is_safe_asset_filename(filename):
            file_path = settings.assets_dir / filename
            if file_path.is_file():
                try:
                    file_path.unlink()
                except OSError as exc:
                    logger.warning("Failed to remove asset file %s: %s", filename, exc)

        db.delete(asset)
        _record_audit(
            db,
            actor_email=admin["email"],
            action="asset.delete",
            target=filename,
            details={"original_name": asset.original_name},
        )
        db.commit()
        return {"status": "deleted"}

    # --- Admin Revision History & Audit Logs ---
    @application.get("/api/admin/domains/{domain_id}/revisions")
    def list_domain_revisions(
        domain_id: int,
        _admin: dict[str, Any] = Depends(require_admin),
        db: Session = Depends(get_db),
    ):
        domain_obj = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
        if not domain_obj:
            raise HTTPException(status_code=404, detail="Domain not found")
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
        admin: dict[str, Any] = Depends(require_admin),
        _csrf: None = Depends(verify_csrf),
        db: Session = Depends(get_db),
    ):
        domain_obj = db.query(DomainDB).filter(DomainDB.id == domain_id).first()
        if not domain_obj:
            raise HTTPException(status_code=404, detail="Domain not found")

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
            saved_by=admin["email"],
            note=f"Restored from revision #{revision_id}",
        )
        _record_audit(
            db,
            actor_email=admin["email"],
            action="domain.revision.restore",
            target=domain_obj.domain_name,
            details={"revision_id": revision_id},
        )
        db.commit()
        db.refresh(domain_obj)
        return serialize_domain(domain_obj)

    @application.get("/api/admin/audit-logs")
    def list_audit_logs(
        limit: int = Query(100, ge=1, le=500),
        _admin: dict[str, Any] = Depends(require_admin),
        db: Session = Depends(get_db),
    ):
        rows = db.query(AuditLogDB).order_by(AuditLogDB.id.desc()).limit(limit).all()
        return [
            {
                "id": row.id,
                "timestamp": row.timestamp,
                "actor_email": row.actor_email,
                "action": row.action,
                "target": row.target,
                "details": json.loads(row.details_json or "{}"),
            }
            for row in rows
        ]

    # ==========================================
    # THE RSPAMD COMPILATION ENGINE
    # ==========================================
    @application.get("/api/signature/{email}")
    async def get_rspamd_signature(
        email: str,
        is_reply: bool = Query(False),
        _key_ok: None = Depends(verify_engine_key),
        db: Session = Depends(get_db),
    ):
        try:
            norm_email = normalize_email(email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        domain_part = norm_email.split("@")[-1]

        def _query_policy():
            d = db.query(DomainDB).filter(DomainDB.domain_name == domain_part).first()
            o = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == norm_email).first()
            return d, o

        domain_obj, override_obj = await anyio.to_thread.run_sync(_query_policy)

        should_compile, source, main_raw, footer_raw, footer_enabled = select_delivery_templates(
            domain_obj,
            override_obj,
            is_reply=is_reply,
        )
        if not should_compile:
            return {
                "html": "",
                "text": "",
                "inject_on_replies": bool(domain_obj.inject_on_replies) if domain_obj else False,
                "trim_whitespace": bool(domain_obj.trim_whitespace) if domain_obj else True,
                "strip_device_signatures": bool(domain_obj.strip_device_signatures) if domain_obj else False,
            }

        custom_attrs = parse_custom_attributes(domain_obj)
        ak_client: AuthentikClient = application.state.authentik_client
        lookup = await ak_client.fetch_user(norm_email)
        variables = extract_template_variables(norm_email, lookup.user_data, custom_attrs, fallback_first_name=True)

        compiled = render_combined_parts(
            main_raw=main_raw,
            footer_raw=footer_raw,
            footer_enabled=footer_enabled,
            variables=variables,
            base_source=source,
        )

        return {
            "html": compiled["html"],
            "text": compiled["text"],
            "inject_on_replies": bool(domain_obj.inject_on_replies),
            "trim_whitespace": bool(domain_obj.trim_whitespace),
            "strip_device_signatures": bool(domain_obj.strip_device_signatures),
        }

    return application


app = create_app()
