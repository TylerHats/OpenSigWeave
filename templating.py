"""Safe conditional template engine, HTML-to-plain-text converter, and signature compiler."""

from __future__ import annotations

import base64
import html
import re
import threading
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable, Optional, Union
from urllib.parse import urlparse

from cachetools import LRUCache

from database import DomainDB, UserOverrideDB
from security import (
    RESERVED_TEMPLATE_KEYS,
    TEMPLATE_TOKEN_WS,
    is_effectively_empty_html,
    is_safe_asset_filename,
    normalize_template_tokens,
    normalize_url_host,
    sanitize_signature_html,
)

_TOKEN_RE = re.compile(
    rf"\{{\{{{TEMPLATE_TOKEN_WS}*(?:#(if|unless){TEMPLATE_TOKEN_WS}+((?:attr\.)?[a-zA-Z0-9_]+)|(else)|/(if|unless)|((?:attr\.)?[a-zA-Z0-9_]+)){TEMPLATE_TOKEN_WS}*\}}\}}"
)
_ANY_MUSTACHE_RE = re.compile(r"\{\{[^{}]*\}\}|\{\{|\}\}", re.DOTALL)
_CID_B64_LOCK = threading.Lock()
_CID_B64_CACHE: LRUCache[tuple[str, int, int], str] = LRUCache(maxsize=128)
_IMG_TAG_RE = re.compile(r"""<img\b(?P<attrs>(?:"[^"]*"|'[^']*'|[^>"'])*)/?>""", re.IGNORECASE)
_IMG_SRC_ATTR_RE = re.compile(r"""(?P<prefix>\bsrc\s*=\s*)(?P<q>["'])(?P<val>[^"']*)(?P=q)""", re.IGNORECASE)
_ASSET_PATH_RE = re.compile(r"^/assets/([a-f0-9]{32}\.(?:png|jpg|jpeg|gif|webp))(?:[?#].*)?$", re.IGNORECASE)

_CID_MEDIA_TYPES: dict[str, str] = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
}


@dataclass
class _TextNode:
    text: str


@dataclass
class _VarNode:
    key: str


@dataclass
class _BlockNode:
    kind: str  # "if" or "unless"
    key: str
    true_branch: list[Any]
    false_branch: list[Any]


_AstNode = Union[_TextNode, _VarNode, _BlockNode]


def _lookup_variable(key: str, variables: dict[str, str]) -> str:
    if key in variables:
        return str(variables[key] or "")
    if key.startswith("attr."):
        stripped = key[5:]
        if stripped in variables:
            return str(variables[stripped] or "")
    return ""


def _parse_template_ast(template: str) -> list[_AstNode]:
    """Parse template string into a nested AST; degrades gracefully on malformed blocks."""
    tokens = list(_TOKEN_RE.finditer(template))
    if not tokens:
        return [_TextNode(template)]

    root: list[_AstNode] = []
    # Stack entries: (kind, key, raw_open_token, true_list, false_list, in_else)
    stack: list[dict[str, Any]] = []

    def current_target() -> list[_AstNode]:
        if not stack:
            return root
        frame = stack[-1]
        return frame["false"] if frame["in_else"] else frame["true"]

    pos = 0
    for match in tokens:
        if match.start() > pos:
            current_target().append(_TextNode(template[pos : match.start()]))
        pos = match.end()

        block_open_kind = match.group(1)
        block_open_key = match.group(2)
        else_kw = match.group(3)
        block_close_kind = match.group(4)
        var_key = match.group(5)

        if block_open_kind and block_open_key:
            stack.append(
                {
                    "kind": block_open_kind,
                    "key": block_open_key,
                    "open_raw": match.group(0),
                    "true": [],
                    "false": [],
                    "in_else": False,
                }
            )
        elif else_kw:
            if stack and not stack[-1]["in_else"]:
                stack[-1]["in_else"] = True
            else:
                current_target().append(_TextNode(match.group(0)))
        elif block_close_kind:
            if stack and stack[-1]["kind"] == block_close_kind:
                frame = stack.pop()
                current_target().append(
                    _BlockNode(
                        kind=frame["kind"],
                        key=frame["key"],
                        true_branch=frame["true"],
                        false_branch=frame["false"],
                    )
                )
            else:
                current_target().append(_TextNode(match.group(0)))
        elif var_key:
            current_target().append(_VarNode(var_key))

    if pos < len(template):
        current_target().append(_TextNode(template[pos:]))

    # Unclosed blocks degrade gracefully to literal text around their parsed content.
    while stack:
        frame = stack.pop()
        target = current_target()
        target.append(_TextNode(frame["open_raw"]))
        target.extend(frame["true"])
        if frame["in_else"]:
            target.append(_TextNode("{{else}}"))
            target.extend(frame["false"])

    return root


def _eval_ast(nodes: list[_AstNode], variables: dict[str, str]) -> str:
    parts: list[str] = []
    for node in nodes:
        if isinstance(node, _TextNode):
            parts.append(node.text)
        elif isinstance(node, _VarNode):
            val = _lookup_variable(node.key, variables)
            parts.append(html.escape(val, quote=True))
        elif isinstance(node, _BlockNode):
            raw_val = _lookup_variable(node.key, variables)
            cond = bool(raw_val.strip())
            if node.kind == "unless":
                cond = not cond
            branch = node.true_branch if cond else node.false_branch
            parts.append(_eval_ast(branch, variables))
    return "".join(parts)


def render_template(raw_html: str, variables: dict[str, str], *, sanitize_output: bool = True) -> str:
    """Render conditional blocks and HTML-escaped variables safely."""
    if not raw_html:
        return ""
    ast = _parse_template_ast(raw_html)
    rendered = _eval_ast(ast, variables)
    if sanitize_output:
        rendered = sanitize_signature_html(rendered, preserve_templates=False)
    return rendered


class _PlainTextExtractor(HTMLParser):
    """Lightweight HTML-to-plain-text converter suitable for email multipart/alternative."""

    _LINE_BLOCK_TAGS = {"div", "tr", "pre", "hr", "ul", "ol"}
    _PARA_BLOCK_TAGS = {"p", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._in_ignored = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in {"script", "style"}:
            self._in_ignored += 1
            return
        if self._in_ignored:
            return
        if t == "br":
            self._chunks.append("\n")
        elif t == "li":
            self._chunks.append("\n- ")
        elif t == "hr":
            self._chunks.append("\n---\n")
        elif t in self._PARA_BLOCK_TAGS or t in {"div", "pre"}:
            if self._chunks and not self._chunks[-1].endswith("\n"):
                self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in {"script", "style"}:
            if self._in_ignored > 0:
                self._in_ignored -= 1
            return
        if self._in_ignored:
            return
        if t in {"td", "th"}:
            self._chunks.append(" ")
        elif t in self._PARA_BLOCK_TAGS:
            self._chunks.append("\n\n")
        elif t in self._LINE_BLOCK_TAGS:
            if not self._chunks or not self._chunks[-1].endswith("\n"):
                self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_ignored:
            return
        normalized = data.replace("\u00a0", " ")
        normalized = re.sub(r"[ \t\r\n]+", " ", normalized)
        self._chunks.append(normalized)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [line.strip() for line in raw.splitlines()]
        collapsed: list[str] = []
        blank_run = 0
        for line in lines:
            if not line:
                blank_run += 1
                if blank_run <= 1 and collapsed:
                    collapsed.append("")
            else:
                blank_run = 0
                collapsed.append(line)
        return "\n".join(collapsed).strip()


def html_to_plain_text(html_str: str) -> str:
    """Convert signature HTML to clean plain text."""
    if not html_str:
        return ""
    extractor = _PlainTextExtractor()
    extractor.feed(html_str)
    extractor.close()
    return extractor.get_text()


def render_combined_parts(
    *,
    main_raw: str,
    footer_raw: str,
    footer_enabled: bool,
    variables: dict[str, str],
    base_source: str,
) -> dict[str, Any]:
    """Render main template + optional domain-wide footer into HTML and plain text."""
    rendered_main = render_template(main_raw, variables) if not is_effectively_empty_html(main_raw) else ""
    rendered_footer = (
        render_template(footer_raw, variables)
        if footer_enabled and not is_effectively_empty_html(footer_raw)
        else ""
    )

    has_main = not is_effectively_empty_html(rendered_main)
    has_footer = not is_effectively_empty_html(rendered_footer)

    if has_main and has_footer:
        combined_html = f'{rendered_main}<div style="margin-top: 12px;">{rendered_footer}</div>'
        main_txt = html_to_plain_text(rendered_main)
        footer_txt = html_to_plain_text(rendered_footer)
        combined_text = "\n\n".join(part for part in (main_txt, footer_txt) if part)
        return {
            "would_inject": True,
            "effective_source": base_source,
            "html": combined_html,
            "text": combined_text,
            "includes_footer": True,
            "footer_only": False,
        }
    if has_main:
        return {
            "would_inject": True,
            "effective_source": base_source,
            "html": rendered_main,
            "text": html_to_plain_text(rendered_main),
            "includes_footer": False,
            "footer_only": False,
        }
    if has_footer:
        return {
            "would_inject": True,
            "effective_source": "footer_only",
            "html": rendered_footer,
            "text": html_to_plain_text(rendered_footer),
            "includes_footer": True,
            "footer_only": True,
        }
    return {
        "would_inject": False,
        "effective_source": "empty",
        "html": "",
        "text": "",
        "includes_footer": False,
        "footer_only": False,
    }


def select_delivery_templates(
    domain_obj: Optional[DomainDB],
    override_obj: Optional[UserOverrideDB],
    *,
    is_reply: bool = False,
) -> tuple[bool, str, str, str, bool]:
    """Determine policy decision and raw templates BEFORE calling Authentik.

    Returns:
        (should_fetch_authentik, effective_source, main_raw, footer_raw, footer_enabled)
    """
    if not domain_obj or not domain_obj.is_active:
        return False, "disabled_domain", "", "", False

    if override_obj and override_obj.is_disabled:
        return False, "kill_switch", "", "", False

    if is_reply and not domain_obj.inject_on_replies:
        return False, "reply_skipped", "", "", False

    has_override_html = bool(override_obj and not is_effectively_empty_html(override_obj.html_content))
    if has_override_html and (domain_obj.allow_overrides or override_obj.set_by_admin):
        main_raw = override_obj.html_content
        source = "admin_override" if override_obj.set_by_admin else "user_override"
    else:
        main_raw = domain_obj.template_html or ""
        source = "domain_master"

    footer_enabled = bool(domain_obj.footer_enabled)
    footer_raw = (domain_obj.footer_html or "") if footer_enabled else ""

    if is_effectively_empty_html(main_raw) and (not footer_enabled or is_effectively_empty_html(footer_raw)):
        return False, "empty", "", "", False

    return True, source, main_raw, footer_raw, footer_enabled


def compile_signature_bundle(
    domain_obj: Optional[DomainDB],
    override_obj: Optional[UserOverrideDB],
    variables: dict[str, str],
    *,
    is_reply: bool = False,
) -> dict[str, Any]:
    """Full delivery compilation for Rspamd and Admin Dry-Run."""
    should_compile, source, main_raw, footer_raw, footer_enabled = select_delivery_templates(
        domain_obj,
        override_obj,
        is_reply=is_reply,
    )
    if not should_compile:
        return {
            "would_inject": False,
            "effective_source": source,
            "html": "",
            "text": "",
            "includes_footer": False,
            "footer_only": False,
        }

    return render_combined_parts(
        main_raw=main_raw,
        footer_raw=footer_raw,
        footer_enabled=footer_enabled,
        variables=variables,
        base_source=source,
    )


def lint_template_html(
    raw_html: str,
    *,
    allowed_custom_keys: Iterable[str] = (),
) -> dict[str, Any]:
    """Validate template syntax (balanced conditionals, valid directives) and check attribute keys."""
    if not raw_html:
        return {"ok": True, "has_errors": False, "has_warnings": False, "errors": [], "warnings": []}

    normalized = normalize_template_tokens(raw_html)
    known_keys = set(RESERVED_TEMPLATE_KEYS) | {str(k).strip() for k in allowed_custom_keys if str(k).strip()}

    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    warned_keys: set[str] = set()
    stack: list[dict[str, Any]] = []

    def _check_attr_key(raw_key: str, token_text: str) -> None:
        base_key = raw_key[5:] if raw_key.startswith("attr.") else raw_key
        if base_key not in known_keys and base_key not in warned_keys:
            warned_keys.add(base_key)
            warnings.append(
                {
                    "code": "unknown_attribute",
                    "key": base_key,
                    "token": token_text,
                    "message": f"Unknown attribute '{raw_key}' in {token_text} (not a built-in variable or configured custom attribute).",
                }
            )

    for m in _ANY_MUSTACHE_RE.finditer(normalized):
        chunk = m.group(0)
        if chunk in {"{{", "}}"}:
            errors.append(
                {
                    "code": "malformed_tag",
                    "token": chunk,
                    "message": f"Unmatched '{chunk}' delimiter near character {m.start() + 1}.",
                }
            )
            continue

        tok_match = _TOKEN_RE.fullmatch(chunk)
        if not tok_match:
            errors.append(
                {
                    "code": "malformed_tag",
                    "token": chunk,
                    "message": f"Malformed template directive {chunk}.",
                }
            )
            continue

        open_kind, open_key, else_kw, close_kind, var_key = tok_match.groups()
        if open_kind and open_key:
            _check_attr_key(open_key, chunk)
            stack.append({"kind": open_kind, "key": open_key, "raw": chunk, "in_else": False})
        elif else_kw:
            if not stack:
                errors.append(
                    {
                        "code": "unexpected_else",
                        "token": chunk,
                        "message": f"Unexpected {chunk} without an open {{#if}} or {{#unless}} block.",
                    }
                )
            elif stack[-1]["in_else"]:
                errors.append(
                    {
                        "code": "duplicate_else",
                        "token": chunk,
                        "message": f"Duplicate {chunk} inside {stack[-1]['raw']}.",
                    }
                )
            else:
                stack[-1]["in_else"] = True
        elif close_kind:
            if not stack:
                errors.append(
                    {
                        "code": "unexpected_close",
                        "token": chunk,
                        "message": f"Closing tag {chunk} has no matching opening block.",
                    }
                )
            elif stack[-1]["kind"] != close_kind:
                top = stack[-1]
                errors.append(
                    {
                        "code": "mismatched_close",
                        "token": chunk,
                        "message": f"Mismatched closing tag {chunk} for opening {top['raw']} (expected {{{{/{top['kind']}}}}}),",
                    }
                )
                # Keep checking without corrupting outer stack when possible
                if any(f["kind"] == close_kind for f in stack):
                    while stack and stack[-1]["kind"] != close_kind:
                        unclosed = stack.pop()
                        errors.append(
                            {
                                "code": "unclosed_block",
                                "token": unclosed["raw"],
                                "message": f"Unclosed {unclosed['raw']} block (missing {{{{/{unclosed['kind']}}}}}),",
                            }
                        )
                    if stack:
                        stack.pop()
            else:
                stack.pop()
        elif var_key:
            _check_attr_key(var_key, chunk)

    for unclosed in stack:
        errors.append(
            {
                "code": "unclosed_block",
                "token": unclosed["raw"],
                "message": f"Unclosed {unclosed['raw']} block (missing {{{{/{unclosed['kind']}}}}}),",
            }
        )

    for item in errors:
        item["message"] = item["message"].rstrip(",") + ("." if not item["message"].endswith(".") else "")

    return {
        "ok": not errors and not warnings,
        "has_errors": bool(errors),
        "has_warnings": bool(warnings),
        "errors": errors,
        "warnings": warnings,
    }


def extract_and_rewrite_cid_images(
    html_str: str,
    assets_dir: Path,
    *,
    app_base_url: str = "",
    max_image_bytes: int = 512 * 1024,
    max_total_bytes: int = 1024 * 1024,
    skipped_out: Optional[list[dict[str, Any]]] = None,
) -> tuple[str, list[dict[str, str]]]:
    """Rewrite hosted OpenSigWeave asset <img> URLs to cid: references and return base64 attachments."""
    if not html_str or "<img" not in html_str.lower():
        return html_str, []

    assets_root = assets_dir.resolve()
    expected_host = normalize_url_host(app_base_url) if app_base_url else ""
    cid_by_filename: dict[str, dict[str, str]] = {}
    ordered_images: list[dict[str, str]] = []
    skipped_seen: set[str] = set()
    total_bytes = 0

    def _record_skip(fname: str, reason: str, size_bytes: int = 0) -> None:
        if skipped_out is None or fname in skipped_seen:
            return
        skipped_seen.add(fname)
        skipped_out.append({"filename": fname, "reason": reason, "size_bytes": int(size_bytes)})

    def _extract_local_asset_filename(raw_src: str) -> Optional[str]:
        candidate = html.unescape((raw_src or "").strip())
        if not candidate:
            return None
        if candidate.startswith("/assets/"):
            m = _ASSET_PATH_RE.match(candidate)
            return m.group(1).lower() if m else None
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in {"http", "https"}:
            return None
        if not expected_host or normalize_url_host(candidate) != expected_host:
            return None
        m = _ASSET_PATH_RE.match(parsed.path or "")
        return m.group(1).lower() if m else None

    def _rewrite_img_tag(tag_match: re.Match[str]) -> str:
        nonlocal total_bytes
        attrs = tag_match.group("attrs") or ""
        src_match = _IMG_SRC_ATTR_RE.search(attrs)
        if not src_match:
            return tag_match.group(0)

        fname = _extract_local_asset_filename(src_match.group("val"))
        if not fname or not is_safe_asset_filename(fname):
            return tag_match.group(0)

        entry = cid_by_filename.get(fname)
        if entry is None:
            file_path = (assets_root / fname).resolve()
            if assets_root not in file_path.parents or not file_path.is_file():
                _record_skip(fname, "missing", 0)
                return tag_match.group(0)
            try:
                st = file_path.stat()
            except OSError:
                _record_skip(fname, "read_error", 0)
                return tag_match.group(0)

            file_size = int(st.st_size)
            if file_size <= 0:
                _record_skip(fname, "empty", file_size)
                return tag_match.group(0)
            if file_size > max_image_bytes:
                _record_skip(fname, "exceeds_per_image_limit", file_size)
                return tag_match.group(0)
            if (total_bytes + file_size) > max_total_bytes:
                _record_skip(fname, "exceeds_total_limit", file_size)
                return tag_match.group(0)

            cache_key = (str(file_path), int(st.st_mtime_ns), file_size)
            with _CID_B64_LOCK:
                b64_data = _CID_B64_CACHE.get(cache_key)
            if b64_data is None:
                try:
                    raw_bytes = file_path.read_bytes()
                except OSError:
                    _record_skip(fname, "read_error", file_size)
                    return tag_match.group(0)
                if not raw_bytes or len(raw_bytes) > max_image_bytes or (total_bytes + len(raw_bytes)) > max_total_bytes:
                    _record_skip(fname, "exceeds_total_limit", len(raw_bytes))
                    return tag_match.group(0)
                b64_data = base64.b64encode(raw_bytes).decode("ascii")
                with _CID_B64_LOCK:
                    _CID_B64_CACHE[cache_key] = b64_data

            ext = fname.rsplit(".", 1)[-1].lower()
            stem = fname.rsplit(".", 1)[0]
            content_type = _CID_MEDIA_TYPES.get(ext, "application/octet-stream")
            entry = {
                "cid": f"osw-{stem}@opensigweave.cid",
                "filename": fname,
                "content_type": content_type,
                "data_base64": b64_data,
            }
            cid_by_filename[fname] = entry
            ordered_images.append(entry)
            total_bytes += file_size

        new_attrs = (
            attrs[: src_match.start("val")]
            + f"cid:{entry['cid']}"
            + attrs[src_match.end("val") :]
        )
        return f"<img{new_attrs}>"

    rewritten = _IMG_TAG_RE.sub(_rewrite_img_tag, html_str)
    return rewritten, ordered_images
