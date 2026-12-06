"""Safe conditional template engine, HTML-to-plain-text converter, and signature compiler."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Optional, Union

from database import DomainDB, UserOverrideDB
from security import TEMPLATE_TOKEN_WS, is_effectively_empty_html, sanitize_signature_html

_TOKEN_RE = re.compile(
    rf"\{{\{{{TEMPLATE_TOKEN_WS}*(?:#(if|unless){TEMPLATE_TOKEN_WS}+((?:attr\.)?[a-zA-Z0-9_]+)|(else)|/(if|unless)|((?:attr\.)?[a-zA-Z0-9_]+)){TEMPLATE_TOKEN_WS}*\}}\}}"
)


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
