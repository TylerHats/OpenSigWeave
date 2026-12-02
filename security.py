"""Security helpers: HTML sanitization, validators, CSRF protection, and RBAC dependencies."""

from __future__ import annotations

import hmac
import re
import secrets
from typing import Any, Optional
from urllib.parse import urlparse

import nh3
from fastapi import HTTPException, Header, Request, status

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

_BODY_EXTRACT_RE = re.compile(r"<body[^>]*>(.*?)</body>", re.IGNORECASE | re.DOTALL)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_OPEN_TAG_RE = re.compile(r"<[a-zA-Z][^>]*>")
_TEMPLATE_TOKEN_RE = re.compile(
    r"\{\{\s*(?:#(?:if|unless)\s+(?:attr\.)?[a-zA-Z0-9_]+|else|/(?:if|unless)|(?:attr\.)?[a-zA-Z0-9_]+)\s*\}\}"
)
_BLOCK_DIRECTIVE_RE = re.compile(
    r"\{\{\s*(?:#(?:if|unless)\s+(?:attr\.)?[a-zA-Z0-9_]+|else|/(?:if|unless))\s*\}\}"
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
_EMPTY_HTML_RE = re.compile(r"^(?:<p[^>]*>\s*(?:<br\s*/?>|&nbsp;|\u00a0)?\s*</p>|<div[^>]*>\s*(?:<br\s*/?>|&nbsp;|\u00a0)?\s*</div>|<br\s*/?>|&nbsp;|\s)*$", re.IGNORECASE)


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


def sanitize_signature_html(raw_html: str, *, preserve_templates: bool = True) -> str:
    """Sanitize email signature HTML using an allowlist and optional template-token protection."""
    if not raw_html:
        return ""

    working = raw_html
    body_match = _BODY_EXTRACT_RE.search(working)
    if body_match:
        working = body_match.group(1)

    working = _COMMENT_RE.sub("", working)

    attr_tokens: list[str] = []
    block_tokens: list[str] = []

    if preserve_templates:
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
        cleaned = _COMMENT_RE.sub("", cleaned)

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


def validate_image_bytes(data: bytes, max_bytes: int) -> tuple[str, str]:
    """Validate uploaded image bytes via magic bytes; explicitly block SVG/HTML."""
    if not data:
        raise ValueError("Uploaded file is empty.")
    if len(data) > max_bytes:
        raise ValueError(f"Uploaded file exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.")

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
    """Verify stored asset filename strictly matches generated UUID hex pattern."""
    return bool(_SAFE_ASSET_FILENAME_RE.match(filename or ""))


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


def verify_origin_and_csrf_value(request: Request, submitted_token: Optional[str]) -> None:
    """Verify request Origin/Referer matches host and CSRF token matches session."""
    settings = request.app.state.settings
    expected_host = urlparse(settings.app_base_url).netloc if settings.app_base_url else request.url.netloc

    origin = request.headers.get("origin")
    if origin:
        origin_host = urlparse(origin).netloc
        if origin_host != expected_host:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Origin header")
    else:
        referer = request.headers.get("referer")
        if referer:
            referer_host = urlparse(referer).netloc
            if referer_host and referer_host != expected_host:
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


def require_portal_user(request: Request) -> dict[str, Any]:
    """Require authenticated session with signature-users or signature-admins role."""
    user = get_session_user(request)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    if not (user.get("is_admin") or user.get("is_user")):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Portal access denied")
    return user


def require_admin(request: Request) -> dict[str, Any]:
    """Require authenticated session with signature-admins role."""
    user = require_portal_user(request)
    if not user.get("is_admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admins only")
    return user


def verify_engine_key(
    request: Request,
    x_engine_key: Optional[str] = Header(None, alias="X-Engine-Key"),
) -> None:
    """Constant-time verification of X-Engine-Key for Rspamd calls."""
    expected_key = request.app.state.settings.engine_api_key
    if not expected_key or not x_engine_key or not hmac.compare_digest(x_engine_key, expected_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized Engine Request")
