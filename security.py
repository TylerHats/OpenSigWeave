"""Security helpers: HTML sanitization, validators, CSRF protection, and RBAC dependencies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

import anyio
import nh3
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, Header, Request, status
from sqlalchemy.orm import Session

from database import (
    DelegatedUserDB,
    DelegatedUserDomainDB,
    DelegatedUserSignatureDB,
    DomainDB,
    get_app_settings,
    get_cached_app_setting_fast,
)

ALLOWED_TAGS: set[str] = {
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "caption",
    "center",
    "code",
    "col",
    "colgroup",
    "div",
    "em",
    "font",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "img",
    "li",
    "ol",
    "p",
    "pre",
    "s",
    "small",
    "span",
    "strike",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "u",
    "ul",
}

STRIP_CONTENT_TAGS: set[str] = {
    "button",
    "embed",
    "form",
    "head",
    "iframe",
    "input",
    "math",
    "noscript",
    "object",
    "script",
    "select",
    "style",
    "svg",
    "template",
    "textarea",
    "title",
}

ALLOWED_ATTRIBUTES: dict[str, set[str]] = {
    "*": {"style", "class", "dir", "lang", "title"},
    "a": {"href", "target"},
    "br": {"clear"},
    "col": {"span", "width"},
    "colgroup": {"span", "width"},
    "div": {"align"},
    "font": {"color", "face", "size"},
    "h1": {"align"},
    "h2": {"align"},
    "h3": {"align"},
    "h4": {"align"},
    "h5": {"align"},
    "h6": {"align"},
    "hr": {"align", "clear", "color", "noshade", "size", "width"},
    "img": {"src", "alt", "width", "height", "border", "align"},
    "li": {"data-list", "value"},
    "ol": {"start", "type"},
    "p": {"align"},
    "table": {"align", "bgcolor", "border", "cellpadding", "cellspacing", "width", "height", "summary"},
    "tbody": {"align", "valign"},
    "td": {"align", "bgcolor", "colspan", "height", "nowrap", "rowspan", "valign", "width"},
    "tfoot": {"align", "valign"},
    "th": {"align", "bgcolor", "colspan", "height", "nowrap", "rowspan", "scope", "valign", "width"},
    "thead": {"align", "valign"},
    "tr": {"align", "bgcolor", "valign"},
}

ALLOWED_URL_SCHEMES: set[str] = {"http", "https", "mailto", "tel"}

RESERVED_TEMPLATE_KEYS: set[str] = {
    "first_name",
    "last_name",
    "title",
    "phone",
    "email",
    "domain_name",
}

_BODY_OPEN_RE = re.compile(r"<body", re.IGNORECASE)
_BODY_CLOSE_RE = re.compile(r"</body>", re.IGNORECASE)
_TAG_ATTRS_RE_PART = r'(?:"[^"]*"|\'[^\']*\'|[^>"\'])*'
_OPEN_TAG_RE = re.compile(rf"<[a-zA-Z][a-zA-Z0-9:-]*(?:\s+{_TAG_ATTRS_RE_PART})?/?>")
TEMPLATE_TOKEN_WS = r"(?:\s|&[nN][bB][sS][pP];|&#0*160;|&#[xX]0*[aA]0;)"
_TEMPLATE_TOKEN_WS_ENTITY_RE = re.compile(r"(?:&[nN][bB][sS][pP];|&#0*160;|&#[xX]0*[aA]0;|\u00a0)")
_TEMPLATE_TOKEN_RE = re.compile(
    rf"\{{\{{{TEMPLATE_TOKEN_WS}*(?:#(?:if|unless){TEMPLATE_TOKEN_WS}+(?:attr\.)?[a-zA-Z0-9_]+|else|/(?:if|unless)|(?:attr\.)?[a-zA-Z0-9_]+){TEMPLATE_TOKEN_WS}*\}}\}}"
)
_BLOCK_DIRECTIVE_RE = re.compile(
    rf"\{{\{{{TEMPLATE_TOKEN_WS}*(?:#(?:if|unless){TEMPLATE_TOKEN_WS}+(?:attr\.)?[a-zA-Z0-9_]+|else|/(?:if|unless)){TEMPLATE_TOKEN_WS}*\}}\}}"
)

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_DANGEROUS_RE = re.compile(r"(?:expression\s*\(|javascript\s*:|vbscript\s*:|data\s*:|@import|behavior\s*:|-moz-binding\s*:)", re.IGNORECASE)
_CSS_URL_RE = re.compile(r"url\(\s*(['\"]?)(.*?)\1\s*\)", re.IGNORECASE | re.DOTALL)
_CSS_FORBIDDEN_PROPS: set[str] = {"position", "behavior", "-moz-binding"}

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_EMAIL_RE = re.compile(
    r"^[a-z0-9.!#$'*+_~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?(?:[0-9a-fA-F]{2})?$")
_ATTR_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_AUTHENTIK_ATTR_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_SAFE_ASSET_FILENAME_RE = re.compile(r"^[a-f0-9]{32}\.(?:png|jpg|jpeg|gif|webp)$")
_SAFE_ORIG_ASSET_FILENAME_RE = re.compile(r"^orig_[a-f0-9]{32}\.(?:png|jpg|jpeg|gif|webp)$")
_SAFE_BACKUP_FILENAME_RE = re.compile(r"^osw-backup-[0-9]{8}-[0-9]{6}-[a-z0-9-]+\.tar\.gz$")
_STABLE_GIT_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.]+)?$")
_HEX_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_EMPTY_WS = r"(?:\s|&nbsp;|&#0*160;|&#x0*a0;|\u00a0)"
_EMPTY_HTML_RE = re.compile(
    rf"^(?:<p(?:\s+{_TAG_ATTRS_RE_PART})?>(?:{_EMPTY_WS}|<br(?:\s+{_TAG_ATTRS_RE_PART})?/?>)*</p>"
    rf"|<div(?:\s+{_TAG_ATTRS_RE_PART})?>(?:{_EMPTY_WS}|<br(?:\s+{_TAG_ATTRS_RE_PART})?/?>)*</div>"
    rf"|<br(?:\s+{_TAG_ATTRS_RE_PART})?/?>|{_EMPTY_WS})*$",
    re.IGNORECASE,
)


def _sanitize_style_value(value: str) -> Optional[str]:
    """Filter CSS declarations to prevent expression/url/positioning XSS."""
    # Reject CSS backslash escapes used to bypass keyword filters.
    if "\\" in value:
        return None
    cleaned = _CSS_COMMENT_RE.sub("", value)
    safe_declarations: list[str] = []

    for decl in cleaned.split(";"):
        decl = decl.strip()
        if not decl or ":" not in decl:
            continue
        prop, prop_val = decl.split(":", 1)
        prop_name = prop.strip().lower()
        prop_value = prop_val.strip()
        if not prop_name or not prop_value:
            continue
        if prop_name in _CSS_FORBIDDEN_PROPS:
            continue
        if _CSS_DANGEROUS_RE.search(prop_value):
            continue

        unsafe_url = False
        for match in _CSS_URL_RE.finditer(prop_value):
            target = match.group(2).strip()
            if not (target.lower().startswith("https://") or target.startswith("/assets/") or target.startswith("__OSW_ATTR_")):
                unsafe_url = True
                break
        if unsafe_url:
            continue

        safe_declarations.append(f"{prop_name}: {prop_value}")

    return "; ".join(safe_declarations) if safe_declarations else None


def _filter_attribute(_tag: str, attr: str, value: str) -> Optional[str]:
    if attr == "style":
        return _sanitize_style_value(value)
    if attr == "target":
        val = value.strip().lower()
        return val if val in {"_blank", "_self"} else None
    if attr in {"href", "src"}:
        trimmed = value.strip()
        if trimmed.startswith("//"):
            return None
    return value


def normalize_template_tokens(raw_html: str) -> str:
    """Normalize HTML non-breaking space entities inside {{ ... }} template tokens to plain spaces."""
    if not raw_html or "{{" not in raw_html:
        return raw_html
    return _TEMPLATE_TOKEN_RE.sub(
        lambda m: _TEMPLATE_TOKEN_WS_ENTITY_RE.sub(" ", m.group(0)),
        raw_html,
    )


def _extract_body_inner(html: str) -> Optional[str]:
    """Return the content between the first <body ...> and the next </body>, or None.

    Same result as ``<body[^>]*>(.*?)</body>`` but linear-time; the regex
    backtracked polynomially on inputs with many unclosed tags (CodeQL
    py/polynomial-redos).
    """
    open_match = _BODY_OPEN_RE.search(html)
    if not open_match:
        return None
    gt = html.find(">", open_match.end())
    if gt == -1:
        return None
    close_match = _BODY_CLOSE_RE.search(html, gt + 1)
    if not close_match:
        return None
    return html[gt + 1:close_match.start()]


def _strip_html_comments(html: str) -> str:
    """Remove ``<!-- ... -->`` comments in linear time (same result as ``<!--.*?-->``)."""
    parts: list[str] = []
    pos = 0
    while True:
        start = html.find("<!--", pos)
        if start == -1:
            break
        end = html.find("-->", start + 4)
        if end == -1:
            break
        parts.append(html[pos:start])
        pos = end + 3
    parts.append(html[pos:])
    return "".join(parts)


def sanitize_signature_html(raw_html: str, *, preserve_templates: bool = True) -> str:
    """Sanitize email signature HTML using an allowlist and optional template-token protection."""
    if not raw_html:
        return ""

    working = raw_html
    body_inner = _extract_body_inner(working)
    if body_inner is not None:
        working = body_inner

    working = _strip_html_comments(working)

    attr_tokens: list[str] = []
    block_tokens: list[str] = []

    if preserve_templates:
        working = normalize_template_tokens(working)

        def _protect_in_tag(tag_match: re.Match[str]) -> str:
            tag_str = tag_match.group(0)

            def _repl_tok(tok_match: re.Match[str]) -> str:
                idx = len(attr_tokens)
                attr_tokens.append(tok_match.group(0))
                return f"__OSW_ATTR_{idx}__"

            return _TEMPLATE_TOKEN_RE.sub(_repl_tok, tag_str)

        working = _OPEN_TAG_RE.sub(_protect_in_tag, working)

        def _protect_block(blk_match: re.Match[str]) -> str:
            idx = len(block_tokens)
            block_tokens.append(blk_match.group(0))
            return f"<!--OSW_BLK_{idx}-->"

        working = _BLOCK_DIRECTIVE_RE.sub(_protect_block, working)

    cleaned = nh3.clean(
        working,
        tags=ALLOWED_TAGS,
        clean_content_tags=STRIP_CONTENT_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        attribute_filter=_filter_attribute,
        strip_comments=not preserve_templates,
        link_rel="noopener noreferrer",
        url_schemes=ALLOWED_URL_SCHEMES,
    )

    if preserve_templates:
        for idx, orig in enumerate(block_tokens):
            cleaned = cleaned.replace(f"<!--OSW_BLK_{idx}-->", orig)
        for idx, orig in enumerate(attr_tokens):
            cleaned = cleaned.replace(f"__OSW_ATTR_{idx}__", orig)
        cleaned = _strip_html_comments(cleaned)

    return cleaned.strip()


def is_effectively_empty_html(html_str: Optional[str]) -> bool:
    """Return True if HTML contains no visible content or media."""
    if not html_str:
        return True
    if "<img" in html_str.lower() or "<hr" in html_str.lower() or "<table" in html_str.lower():
        return False
    return bool(_EMPTY_HTML_RE.match(html_str.strip()))


def normalize_domain(domain: str) -> str:
    """Validate and normalize a mail domain to lowercase."""
    cleaned = (domain or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(cleaned):
        raise ValueError("Invalid domain name format.")
    return cleaned


def normalize_email(email: str) -> str:
    """Validate and normalize an email address to lowercase."""
    cleaned = (email or "").strip().lower()
    if len(cleaned) > 254 or not _EMAIL_RE.match(cleaned):
        raise ValueError("Invalid email address format.")
    return cleaned


def strip_plus_address(email: str) -> tuple[str, bool]:
    """Return (base_email, was_stripped) by stripping a +tag subaddress from local-part."""
    cleaned = (email or "").strip().lower()
    if "@" not in cleaned:
        return cleaned, False
    local, domain = cleaned.rsplit("@", 1)
    if "+" not in local:
        return cleaned, False
    base_local = local.split("+", 1)[0]
    if not base_local or not domain:
        return cleaned, False
    return f"{base_local}@{domain}", True


def validate_hex_color(color: Optional[str], default: str = "#60a5fa") -> str:
    """Validate CSS hex color string."""
    if not color or not isinstance(color, str):
        return default
    candidate = color.strip()
    return candidate if _HEX_COLOR_RE.match(candidate) else default


def validate_custom_attributes(items: Any) -> list[dict[str, str]]:
    """Validate per-domain custom Authentik attribute mappings."""
    if items is None:
        return []
    if not isinstance(items, list):
        raise ValueError("custom_attributes must be a list.")
    if len(items) > 20:
        raise ValueError("A maximum of 20 custom attributes per domain is allowed.")

    seen_keys: set[str] = set()
    validated: list[dict[str, str]] = []
    for raw_item in items:
        if not isinstance(raw_item, dict):
            raise ValueError("Each custom attribute entry must be an object.")
        key = str(raw_item.get("key", "")).strip()
        authentik_attr = str(raw_item.get("authentik_attr", "")).strip()
        label = str(raw_item.get("label", "")).strip() or key

        if not _ATTR_KEY_RE.match(key):
            raise ValueError(
                f"Invalid attribute key '{key}'. Use lowercase letters, numbers, and underscores starting with a letter."
            )
        if key in RESERVED_TEMPLATE_KEYS:
            raise ValueError(f"Attribute key '{key}' is reserved as a built-in variable.")
        if key in seen_keys:
            raise ValueError(f"Duplicate custom attribute key '{key}'.")
        if not _AUTHENTIK_ATTR_RE.match(authentik_attr):
            raise ValueError(
                f"Invalid Authentik attribute path '{authentik_attr}'. Allowed characters: letters, digits, '.', '_', '-'."
            )
        seen_keys.add(key)
        validated.append(
            {
                "key": key,
                "authentik_attr": authentik_attr,
                "label": label[:40],
            }
        )
    return validated


def format_byte_limit(max_bytes: int) -> str:
    """Format byte size limits clearly as MB (when exact >= 1 MB) or KB."""
    if max_bytes >= 1024 * 1024 and max_bytes % (1024 * 1024) == 0:
        return f"{max_bytes // (1024 * 1024)} MB"
    return f"{max(1, max_bytes // 1024)} KB"


def validate_image_bytes(data: bytes, max_bytes: int) -> tuple[str, str]:
    """Validate uploaded image bytes via magic bytes; explicitly block SVG/HTML."""
    if not data:
        raise ValueError("Uploaded file is empty.")
    if len(data) > max_bytes:
        raise ValueError(f"Uploaded file exceeds maximum allowed size of {format_byte_limit(max_bytes)}.")

    head_lower = data[:512].lstrip().lower()
    if b"<svg" in head_lower or b"<?xml" in head_lower or b"<html" in head_lower or b"<!doctype" in head_lower:
        raise ValueError("SVG and HTML files are not permitted for hosted assets.")

    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif", "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", "image/webp"

    raise ValueError("Unsupported image type. Allowed formats: PNG, JPEG, GIF, WebP.")


def is_safe_asset_filename(filename: str) -> bool:
    """Verify stored active asset filename strictly matches generated UUID hex pattern."""
    return bool(_SAFE_ASSET_FILENAME_RE.match(filename or ""))


def is_safe_original_asset_filename(filename: str) -> bool:
    """Verify immutable original asset filename strictly matches orig_<uuid>.<ext>."""
    return bool(_SAFE_ORIG_ASSET_FILENAME_RE.match(filename or ""))


def is_safe_backup_filename(filename: str) -> bool:
    """Verify stored backup archive filename matches strict safe naming pattern."""
    return bool(_SAFE_BACKUP_FILENAME_RE.match(filename or ""))


def validate_git_ref(channel: str, ref: str) -> str:
    """Strictly allowlist git tag or 40-char commit SHA before queuing an update."""
    cleaned = (ref or "").strip()
    if channel == "stable":
        if not _STABLE_GIT_TAG_RE.match(cleaned):
            raise ValueError("Invalid stable release tag format.")
        return cleaned
    if channel == "alpha":
        lowered = cleaned.lower()
        if not _HEX_COMMIT_SHA_RE.match(lowered):
            raise ValueError("Invalid alpha commit SHA format.")
        return lowered
    raise ValueError("Unsupported update channel.")


def escape_like_pattern(value: str) -> str:
    """Escape SQL LIKE wildcards for literal matching."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def ensure_csrf_token(request: Request) -> str:
    """Retrieve or generate per-session CSRF token."""
    token = request.session.get("csrf_token")
    if not token or not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def normalize_url_host(raw_url: str) -> str:
    """Return lowercased host[:port] from a URL, omitting standard HTTP(S) ports."""
    value = (raw_url or "").strip()
    if not value:
        return ""
    parsed = urlparse(value)
    if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        return ""
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return ""
    if not hostname:
        return ""
    host = hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    scheme = parsed.scheme.lower()
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        return f"{host}:{port}"
    return host


def verify_origin_and_csrf_value(request: Request, submitted_token: Optional[str]) -> None:
    """Verify request Origin/Referer matches host and CSRF token matches session."""
    settings = request.app.state.settings
    expected_host = normalize_url_host(settings.app_base_url) or normalize_url_host(str(request.url))

    origin = request.headers.get("origin")
    if origin:
        origin_host = normalize_url_host(origin)
        if not origin_host or origin_host != expected_host:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Origin header")
    else:
        referer = request.headers.get("referer")
        if referer:
            parsed_ref = urlparse(referer.strip())
            if parsed_ref.netloc or parsed_ref.scheme:
                referer_host = normalize_url_host(referer)
                if not referer_host or referer_host != expected_host:
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Referer header")

    session_token = request.session.get("csrf_token")
    if not session_token or not submitted_token or not hmac.compare_digest(submitted_token, session_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token")


def verify_csrf(request: Request, x_csrf_token: Optional[str] = Header(None, alias="X-CSRF-Token")) -> None:
    """FastAPI dependency enforcing Origin and X-CSRF-Token validation."""
    verify_origin_and_csrf_value(request, x_csrf_token)


def get_session_user(request: Request) -> Optional[dict[str, Any]]:
    user = request.session.get("user")
    return user if isinstance(user, dict) else None


async def revalidate_session_user(request: Request) -> Optional[dict[str, Any]]:
    """Revalidate session Authentik roles periodically or after webhook invalidation."""
    user = get_session_user(request)
    if not user:
        return None

    settings = getattr(request.app.state, "settings", None)
    ak_client = getattr(request.app.state, "authentik_client", None)
    if settings is None or ak_client is None or not ak_client.is_configured:
        return user

    try:
        email = normalize_email(str(user.get("email", "")))
    except ValueError:
        return user

    now = time.time()
    verified_at = float(user.get("roles_verified_at") or 0)
    engine = getattr(request.app.state, "engine", None)
    raw_epoch = get_cached_app_setting_fast(engine, "roles_invalidated_at")
    if raw_epoch is None:
        session_local = getattr(request.app.state, "session_local", None)
        if session_local is not None:
            def _load_epoch() -> str:
                with session_local() as tmp_db:
                    return get_app_settings(tmp_db).get("roles_invalidated_at", "0")

            raw_epoch = await anyio.to_thread.run_sync(_load_epoch)
    try:
        persisted_global_epoch = float(raw_epoch or 0.0)
    except (TypeError, ValueError):
        persisted_global_epoch = 0.0

    invalidated_at = ak_client.get_role_invalidated_at(email, persisted_global_epoch=persisted_global_epoch)
    force_invalidated = invalidated_at > 0 and verified_at <= invalidated_at
    revalidate_secs = float(settings.session_role_revalidate_seconds)
    stale = revalidate_secs > 0 and (now - verified_at) >= revalidate_secs

    if not force_invalidated and not stale:
        return user

    lookup = await ak_client.fetch_user(email, bypass_cache=True)
    if lookup.status == "not_found":
        request.session.pop("user", None)
        return None

    if lookup.status == "live" and isinstance(lookup.user_data, dict):
        if lookup.user_data.get("is_active", True) is False:
            request.session.pop("user", None)
            return None
        groups = lookup.user_data.get("groups")
        updated = dict(user)
        updated["roles_verified_at"] = now
        if isinstance(groups, list):
            updated["is_admin"] = settings.admin_group in groups
            updated["is_user"] = settings.user_group in groups
        request.session["user"] = updated
        return updated

    # Transient Authentik failure: allow short grace period unless explicitly invalidated by webhook,
    # then fail closed on elevated global-admin role.
    if force_invalidated or (now - verified_at) > float(settings.session_role_grace_seconds):
        if user.get("is_admin"):
            return {**user, "is_admin": False}
    return user


async def require_portal_user(request: Request) -> dict[str, Any]:
    """Require authenticated session with signature-users or signature-admins role."""
    user = await revalidate_session_user(request)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    if not (user.get("is_admin") or user.get("is_user")):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Portal access denied")
    return user


async def require_global_admin(request: Request) -> dict[str, Any]:
    """Require authenticated session with Authentik global admin role."""
    user = await require_portal_user(request)
    if not user.get("is_admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Global admins only")
    return user


# Preserve existing import name as strict global-admin check.
require_admin = require_global_admin


@dataclass
class AccessContext:
    """Live per-request RBAC authorization context across all three tiers."""

    user: dict[str, Any]
    email: str
    is_global_admin: bool
    admin_domain_ids: set[int] = field(default_factory=set)
    admin_domain_names: set[str] = field(default_factory=set)
    delegated_signature_emails: list[str] = field(default_factory=list)
    manageable_signature_emails: list[str] = field(default_factory=list)

    @property
    def is_any_admin(self) -> bool:
        return self.is_global_admin or bool(self.admin_domain_ids)

    @property
    def is_scoped_domain_admin(self) -> bool:
        return (not self.is_global_admin) and bool(self.admin_domain_ids)


def build_access_context(user: dict[str, Any], db: Session) -> AccessContext:
    """Resolve live RBAC grants from SQLite on every request."""
    try:
        email = normalize_email(str(user.get("email", "")))
    except ValueError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session email")

    is_global_admin = bool(user.get("is_admin"))
    if is_global_admin:
        all_domains = db.query(DomainDB.id, DomainDB.domain_name).all()
        return AccessContext(
            user=user,
            email=email,
            is_global_admin=True,
            admin_domain_ids={int(row[0]) for row in all_domains},
            admin_domain_names={str(row[1]).lower() for row in all_domains},
            delegated_signature_emails=[],
            manageable_signature_emails=[email],
        )

    admin_domain_ids: set[int] = set()
    admin_domain_names: set[str] = set()
    delegated_sig_emails: list[str] = []

    delegated = db.query(DelegatedUserDB).filter(DelegatedUserDB.email == email).first()
    if delegated:
        domain_rows = (
            db.query(DomainDB.id, DomainDB.domain_name)
            .join(DelegatedUserDomainDB, DelegatedUserDomainDB.domain_id == DomainDB.id)
            .filter(DelegatedUserDomainDB.delegated_user_id == delegated.id)
            .all()
        )
        for did, dname in domain_rows:
            admin_domain_ids.add(int(did))
            admin_domain_names.add(str(dname).lower())

        sig_rows = (
            db.query(DelegatedUserSignatureDB.target_email)
            .filter(DelegatedUserSignatureDB.delegated_user_id == delegated.id)
            .order_by(DelegatedUserSignatureDB.target_email.asc())
            .all()
        )
        seen: set[str] = {email}
        for (raw_sig,) in sig_rows:
            try:
                norm_sig = normalize_email(str(raw_sig))
            except ValueError:
                continue
            if norm_sig not in seen:
                seen.add(norm_sig)
                delegated_sig_emails.append(norm_sig)

    return AccessContext(
        user=user,
        email=email,
        is_global_admin=False,
        admin_domain_ids=admin_domain_ids,
        admin_domain_names=admin_domain_names,
        delegated_signature_emails=delegated_sig_emails,
        manageable_signature_emails=[email, *delegated_sig_emails],
    )


def assert_domain_access(
    ctx: AccessContext,
    *,
    domain_id: Optional[int] = None,
    domain_name: Optional[str] = None,
) -> None:
    """Enforce that caller holds Global Admin or Scoped Domain Admin permission for target domain."""
    if ctx.is_global_admin:
        return
    if domain_id is not None and int(domain_id) in ctx.admin_domain_ids:
        return
    if domain_name is not None:
        if domain_name.strip().lower() in ctx.admin_domain_names:
            return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="You do not have administrative permission for this domain.",
    )


def assert_signature_access(ctx: AccessContext, target_email: str) -> str:
    """Validate and authorize user portal access to a target signature email."""
    try:
        norm = normalize_email(target_email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if norm not in ctx.manageable_signature_emails:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to manage signatures for that email address.",
        )
    return norm


def verify_engine_key(
    request: Request,
    x_engine_key: Optional[str] = Header(None, alias="X-Engine-Key"),
) -> None:
    """Constant-time verification of X-Engine-Key for Rspamd calls."""
    expected_key = request.app.state.settings.engine_api_key
    if not expected_key or not x_engine_key or not hmac.compare_digest(x_engine_key, expected_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized Engine Request")


_APP_SECRET_PREFIX = "enc:v1:"
_APP_SECRET_AAD = b"osw-secret-v1"


def _derive_app_secret_key(secret_key: str) -> bytes:
    return hashlib.sha256(b"opensigweave:app-secret:v1:" + secret_key.encode("utf-8")).digest()


def encrypt_app_secret(plaintext: str, secret_key: str) -> str:
    """Encrypt sensitive UI-stored secrets using AES-256-GCM keyed from SECRET_KEY."""
    cleaned = (plaintext or "").strip()
    if not cleaned:
        return ""
    key = _derive_app_secret_key(secret_key)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, cleaned.encode("utf-8"), _APP_SECRET_AAD)
    return _APP_SECRET_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_app_secret(encoded: str, secret_key: str) -> str:
    """Decrypt UI-stored AES-256-GCM secret; returns empty string cleanly if blank or invalid."""
    raw = (encoded or "").strip()
    if not raw or not raw.startswith(_APP_SECRET_PREFIX):
        return ""
    try:
        blob = base64.b64decode(raw[len(_APP_SECRET_PREFIX) :])
        if len(blob) < 28:
            return ""
        nonce, ciphertext = blob[:12], blob[12:]
        key = _derive_app_secret_key(secret_key)
        plain = AESGCM(key).decrypt(nonce, ciphertext, _APP_SECRET_AAD)
        return plain.decode("utf-8")
    except (InvalidTag, ValueError):
        return ""


class SlidingWindowRateLimiter:
    """Bounded thread-safe in-memory sliding-window rate limiter with stale-key eviction."""

    def __init__(self, *, max_keys: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._max_keys = max(1, int(max_keys))
        self._events: dict[str, tuple[deque[float], float]] = {}
        self._last_sweep = time.monotonic()

    def _sweep_locked(self, now: float) -> None:
        expired_keys: list[str] = []
        for k, (dq, win_secs) in self._events.items():
            cutoff = now - win_secs
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                expired_keys.append(k)
        for k in expired_keys:
            self._events.pop(k, None)
        self._last_sweep = now

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Record an attempt if allowed; return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        win_secs = float(max(window_seconds, 1))
        cutoff = now - win_secs
        with self._lock:
            if (now - self._last_sweep) >= 60.0 and len(self._events) > 256:
                self._sweep_locked(now)

            entry = self._events.get(key)
            if entry is None:
                if len(self._events) >= self._max_keys:
                    self._sweep_locked(now)
                    while len(self._events) >= self._max_keys:
                        oldest_key = min(
                            self._events.keys(),
                            key=lambda k: self._events[k][0][-1] if self._events[k][0] else 0.0,
                        )
                        self._events.pop(oldest_key, None)
                dq: deque[float] = deque()
                self._events[key] = (dq, win_secs)
            else:
                dq = entry[0]
                if entry[1] != win_secs:
                    self._events[key] = (dq, win_secs)

            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(dq[0] + win_secs - now) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self._last_sweep = time.monotonic()
