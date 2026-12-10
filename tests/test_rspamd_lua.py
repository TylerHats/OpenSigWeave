"""Unit and MIME-processing tests for rspamd/opensigweave.lua executed via lupa (Lua 5.1)."""

from __future__ import annotations

import base64
import email
import json
import os
import quopri
import re
import time
from pathlib import Path
from typing import Any

import pytest
from lupa.lua51 import LuaRuntime

LUA_PATH = Path(__file__).resolve().parent.parent / "rspamd" / "opensigweave.lua"


def _qp_encode_bytes(raw: bytes) -> bytes:
    """RFC 2045 quoted-printable encoder preserving explicit CRLF and wrapping at 76 chars."""
    enc = quopri.encodestring(raw, quotetabs=False)
    return enc


def _qp_decode_bytes(raw: bytes) -> bytes | None:
    """Strict QP decoder returning None on invalid hex escapes (matching strict decoder behavior)."""
    if re.search(rb"=(?![0-9A-Fa-f]{2}|\r?\n|$)", raw):
        return None
    try:
        return quopri.decodestring(raw)
    except Exception:
        return None


def _b64_decode_bytes(raw: bytes) -> bytes | None:
    cleaned = re.sub(rb"\s+", b"", raw)
    if not cleaned:
        return b""
    try:
        return base64.b64decode(cleaned, validate=True)
    except Exception:
        return None


def _has_bare_lf(data: bytes) -> bool:
    for i, b in enumerate(data):
        if b == 0x0A and (i == 0 or data[i - 1] != 0x0D):
            return True
    return False


class _MockPart:
    def __init__(self, ptype: str, subtype: str) -> None:
        self._t1 = ptype.encode("ascii")
        self._t2 = subtype.encode("ascii")

    def get_type(self):
        return self._t1, self._t2


class _MockTask:
    def __init__(
        self,
        lua: LuaRuntime,
        *,
        user: str | None = "alice@example.com",
        envfrom: str | None = "alice@example.com",
        headers: dict[str, bytes] | None = None,
        raw_headers: bytes = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hi\r\n",
        raw_body: bytes = b"Hello world\r\n",
        parts: list[_MockPart] | None = None,
        size: int | None = None,
    ) -> None:
        self._lua = lua
        self._user = user.encode("utf-8") if user is not None else None
        self._envfrom = envfrom.encode("utf-8") if envfrom is not None else None
        self._headers = {k.lower(): v for k, v in (headers or {}).items()}
        self._raw_headers = raw_headers
        self._raw_body = raw_body
        self._parts = parts or []
        self._size = size if size is not None else (len(raw_headers) + len(raw_body))
        self.updated_message: bytes | None = None
        self.milter_reply: Any = None

    def get_user(self):
        return self._user

    def get_from(self, _which: int = 1):
        if not self._envfrom:
            return None
        return self._lua.table_from([self._lua.table_from({b"addr": self._envfrom})])

    def get_size(self) -> int:
        return self._size

    def get_header_raw(self, name: bytes):
        key = name.decode("ascii", errors="ignore").lower()
        return self._headers.get(key)

    def get_rawbody(self) -> bytes:
        return self._raw_body

    def get_raw_headers(self) -> bytes:
        return self._raw_headers

    def get_parts(self):
        return self._lua.table_from(self._parts)

    def set_message(self, msg: bytes) -> None:
        self.updated_message = msg

    def set_milter_reply(self, reply: Any) -> None:
        self.milter_reply = reply


def load_opensigweave_lua(
    *,
    api_response: dict[str, Any] | None = None,
    with_to_utf8: Any = None,
    cache_ttl: int = 0,
    extra_opts: dict[bytes, Any] | None = None,
) -> tuple[LuaRuntime, Any, list[dict[str, Any]], list[bytes]]:
    lua = LuaRuntime(encoding=None, unpack_returned_tuples=True)
    logs: list[bytes] = []
    http_calls: list[dict[str, Any]] = []

    def _log_fn(_task_or_cfg, fmt, *args):
        text = fmt.decode("utf-8", errors="replace")
        for arg in args:
            val = arg.decode("utf-8", errors="replace") if isinstance(arg, bytes) else str(arg)
            text = text.replace("%s", val, 1)
        logs.append(text.encode("utf-8"))

    def _convert_obj_for_lua(obj: Any):
        if isinstance(obj, dict):
            return lua.table_from({k.encode("utf-8"): _convert_obj_for_lua(v) for k, v in obj.items()})
        if isinstance(obj, list):
            return lua.table_from([_convert_obj_for_lua(v) for v in obj])
        if isinstance(obj, str):
            return obj.encode("utf-8")
        return obj

    def _ucl_parser():
        state = {"obj": None}

        def parse_string(_self, raw_json: bytes):
            try:
                state["obj"] = json.loads(raw_json.decode("utf-8"))
                return True, None
            except Exception as exc:
                return False, str(exc).encode("utf-8")

        def get_object(_self):
            return _convert_obj_for_lua(state["obj"])

        return lua.table_from({b"parse_string": parse_string, b"get_object": get_object})

    ucl_mod = lua.table_from({b"parser": _ucl_parser})

    payload_dict = api_response or {
        "html": "<p><strong>Alice</strong></p>",
        "text": "Alice",
        "inject_on_replies": True,
        "trim_whitespace": True,
        "strip_device_signatures": True,
    }

    def _http_request(cfg):
        http_calls.append({"url": cfg[b"url"], "method": cfg[b"method"]})
        cb = cfg[b"callback"]
        cb(None, 200, json.dumps(payload_dict).encode("utf-8"), lua.table_from({}))

    rspamd_http = lua.table_from({b"request": _http_request})

    def _encode_qp(s: bytes, _line_len: int = 76) -> bytes:
        return _qp_encode_bytes(s)

    def _decode_qp(s: bytes):
        return _qp_decode_bytes(s)

    def _decode_base64(s: bytes):
        return _b64_decode_bytes(s)

    def _random_hex(n: int) -> bytes:
        return os.urandom(max(1, (int(n) + 1) // 2)).hex()[: int(n)].encode("ascii")

    util_dict: dict[str, Any] = {
        "encode_qp": _encode_qp,
        "decode_qp": _decode_qp,
        "decode_base64": _decode_base64,
        "random_hex": _random_hex,
    }
    if with_to_utf8 is not None:
        util_dict["to_utf8"] = with_to_utf8

    rspamd_logger = lua.table_from({b"infox": _log_fn, b"warnx": _log_fn, b"errx": _log_fn})
    rspamd_util = lua.table_from({k.encode("ascii"): v for k, v in util_dict.items()})
    rspamd_cfg = lua.table_from(
        {
            b"get_all_opt": lambda _self, _sec: lua.table_from(
                {
                    b"api_url": b"http://opensigweave.local:8085/api/signature",
                    b"api_key": b"test-engine-key-secret",
                    b"cache_ttl": int(cache_ttl),
                    **(extra_opts or {}),
                }
            ),
            b"register_symbol": lambda _self, _def: None,
        }
    )

    register_env = lua.eval(
        """
        function(mods, cfg)
            for name, m in pairs(mods) do
                package.loaded[name] = m
                package.preload[name] = function() return m end
            end
            rspamd_config = cfg
        end
        """
    )
    register_env(
        lua.table_from(
            {
                b"rspamd_logger": rspamd_logger,
                b"rspamd_util": rspamd_util,
                b"ucl": ucl_mod,
                b"rspamd_http": rspamd_http,
            }
        ),
        rspamd_cfg,
    )

    lua_src = LUA_PATH.read_bytes()
    loader = lua.eval("function(src) local fn, err = loadstring(src, 'opensigweave.lua'); assert(fn, err); return fn() end")
    mod = loader(lua_src)
    return lua, mod, http_calls, logs


@pytest.mark.parametrize(
    "client_name,body_html,expected_before_marker",
    [
        (
            "gmail_div",
            '<DIV dir="ltr" CLASS="gmail_quote gmail_quote_container"><div class="gmail_attr">On Mon wrote:</div><blockquote>hi</blockquote></div>',
            'class="gmail_quote',
        ),
        (
            "outlook_owa",
            '<div id="divRplyFwdMsg" dir="ltr"><hr><b>From:</b> Bob</div><div>old</div>',
            'id="divRplyFwdMsg"',
        ),
        (
            "outlook_x_prefix",
            '<div id="x_divRplyFwdMsg"><p>From: Bob</p></div>',
            'id="x_divrplyfwdmsg"',
        ),
        (
            "outlook_appendonsend",
            '<div id="appendonsend"></div><hr tabindex="-1"><p>From: Bob</p>',
            'id="appendonsend"',
        ),
        (
            "outlook_mac_olk",
            '<span id="OLK_SRC_BODY_SECTION"><div>From: Bob</div></span>',
            'id="olk_src_body_section"',
        ),
        (
            "thunderbird",
            '<div class="moz-cite-prefix">On 12/6/26, Bob wrote:</div><blockquote type="cite">old</blockquote>',
            'class="moz-cite-prefix"',
        ),
        (
            "k9mail",
            '<div class="k9mail-quote">old</div>',
            'class="k9mail-quote"',
        ),
        (
            "protonmail",
            '<div class="protonmail_quote"><blockquote class="protonmail_quote">old</blockquote></div>',
            'class="protonmail_quote"',
        ),
        (
            "yahoo",
            '<div class="yahoo_quoted"><div>old</div></div>',
            'class="yahoo_quoted"',
        ),
        (
            "zoho",
            '<div class="zm_quote"><div class="zmail_extra">old</div></div>',
            'class="zm_quote"',
        ),
        (
            "zimbra",
            '<hr id="zwchr"><p><b>From:</b> Bob</p>',
            'id="zwchr"',
        ),
        (
            "open_xchange",
            '<div class="ox-1a2b3c-quote">old</div>',
            'class="ox-1a2b3c-quote"',
        ),
    ],
)
def test_lua_html_reply_client_markers(client_name: str, body_html: str, expected_before_marker: str) -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})
    msg = f"<p>My reply ({client_name})</p>{body_html}".encode("utf-8")
    out, ok = mod[b"splice_body_logic"](msg, mod[b"html_splitters"], b"<p>SIG</p>", True, True, flags, None)
    assert ok is True
    out_str = out.decode("utf-8")
    sig_pos = out_str.find("<p>SIG</p>")
    marker_pos = out_str.lower().find(expected_before_marker.lower())
    assert sig_pos != -1 and marker_pos != -1
    assert out_str.find(f"My reply ({client_name})") < sig_pos < marker_pos


def test_lua_apple_mail_backtracks_above_attribution() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})
    html = (
        '<p>Sounds great!</p><div><br></div>'
        '<div dir="ltr">On Dec 6, 2026 at 10:15 AM, Jane &lt;<a href="mailto:j@x.com">j@x.com</a>&gt; wrote:</div>'
        '<blockquote type="cite"><div>Original message</div></blockquote>'
    ).encode("utf-8")
    out, _ = mod[b"splice_body_logic"](html, mod[b"html_splitters"], b"<p>SIG</p>", True, True, flags, None)
    out_s = out.decode("utf-8")
    assert out_s.find("Sounds great!") < out_s.find("<p>SIG</p>") < out_s.find("On Dec 6, 2026") < out_s.find("<blockquote")


def test_lua_false_positive_prose_and_multilang_attributions() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})

    # Must NOT split at "On Tuesday" across paragraph/line breaks
    prose_html = b"<html><body><p>On Tuesday I will send the quote.</p><p>Alice &lt;a@b.com&gt; wrote:</p><p>Done</p></body></html>"
    out, _ = mod[b"splice_body_logic"](prose_html, mod[b"html_splitters"], b"<p>SIG</p>", True, True, flags, None)
    out_s = out.decode("utf-8")
    assert out_s.find("On Tuesday I will send the quote.") < out_s.find("Done") < out_s.find("<p>SIG</p>")

    # Multi-language attributions without structural wrappers must inject cleanly above attribution
    for attr in [
        "Am 06.12.2026 um 10:00 schrieb Max Mustermann:",
        "Le 6 déc. 2026 à 10:00, Jean Dupont a écrit :",
        "El 6 dic 2026 a las 10:00, Carlos escribió:",
        "Il 6 dic 2026 10:00, Luca ha scritto:",
        "Op 6 dec 2026 om 10:00 schreef Jan:",
        "Em 6 de dez de 2026, Ana escreveu:",
    ]:
        html = f"<html><body><p>Danke</p><p>{attr}</p><p>Quoted</p></body></html>".encode("utf-8")
        res, _ = mod[b"splice_body_logic"](html, mod[b"html_splitters"], b"<p>SIG</p>", True, True, flags, None)
        res_s = res.decode("utf-8")
        assert res_s.find("Danke") < res_s.find("<p>SIG</p>") < res_s.find(attr), f"Failed attribution split for: {attr}"


def test_lua_plain_text_reply_and_outlook_underscore() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})

    # Fixed Outlook underscore splitter + From header
    outlook_plain = b"Sounds good!\r\n________________________________\r\nFrom: Bob <bob@example.com>\r\nSent: Sunday\r\n"
    out, _ = mod[b"splice_body_logic"](outlook_plain, mod[b"plain_splitters"], b"-- \r\nSIG", False, True, flags, None)
    out_s = out.decode("utf-8")
    assert out_s.find("Sounds good!") < out_s.find("SIG") < out_s.find("________________________________")

    # Plain prose with period must NOT trigger cross-line false positive
    prose_plain = b"On Tuesday I will send the update.\r\nBob wrote earlier about it."
    out_prose, _ = mod[b"splice_body_logic"](prose_plain, mod[b"plain_splitters"], b"-- SIG", False, True, flags, None)
    assert out_prose.decode("utf-8").endswith("-- SIG\r\n")

    # Fallback `>` quote still works when no attribution header present
    quoted_plain = b"I agree.\r\n> Earlier quoted text"
    out_q, _ = mod[b"splice_body_logic"](quoted_plain, mod[b"plain_splitters"], b"-- SIG", False, True, flags, None)
    q_s = out_q.decode("utf-8")
    assert q_s.find("I agree.") < q_s.find("-- SIG") < q_s.find("> Earlier quoted text")


def test_lua_charset_transcoding_and_unsupported_skip() -> None:
    lua, mod, _, logs = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})
    ctx = lua.table_from(
        {
            b"html_sig": b"<p>SIG</p>",
            b"plain_sig": b"SIG",
            b"is_reply": False,
            b"flags": flags,
            b"task": None,
        }
    )

    # windows-1252 flat HTML with café + smart apostrophe + euro sign
    cp1252_body = b"<p>Caf\xe9 \x92\x80</p>"
    modified, full_msg, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: text/html; charset="windows-1252"\r\nContent-Transfer-Encoding: 8bit\r\n',
        cp1252_body,
        b'text/html; charset="windows-1252"',
        b"8bit",
        ctx,
    )
    assert modified is True
    assert not _has_bare_lf(full_msg)
    hdrs, qp_body = full_msg.split(b"\r\n\r\n", 1)
    assert b'charset="utf-8"' in hdrs.lower()
    assert b"X-OpenSigWeave-Injected: 1" in hdrs
    decoded_utf8 = _qp_decode_bytes(qp_body)
    assert decoded_utf8 is not None
    assert "Café ’€".encode("utf-8") in decoded_utf8

    # iso-8859-1 multipart text/plain
    boundary = b"bnd123"
    mp_body = (
        b"--bnd123\r\n"
        b'Content-Type: text/plain; charset="iso-8859-1"\r\n'
        b"Content-Transfer-Encoding: 8bit\r\n\r\n"
        b"Caf\xe9 cr\xe8me\r\n"
        b"--bnd123--\r\n"
    )
    mp_mod, mp_msg, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/mixed; boundary="bnd123"\r\n',
        mp_body,
        b'multipart/mixed; boundary="bnd123"',
        b"7bit",
        ctx,
    )
    assert mp_mod is True
    assert not _has_bare_lf(mp_msg)
    assert b'charset="utf-8"' in mp_msg
    parsed_mp = email.message_from_bytes(mp_msg)
    sub_types = {part.get_content_type(): part.get_payload(decode=True) for part in parsed_mp.walk() if not part.is_multipart()}
    assert "text/plain" in sub_types and "text/html" in sub_types
    assert "Café crème".encode("utf-8") in sub_types["text/plain"]
    assert "Café crème".encode("utf-8") in sub_types["text/html"]

    # Unknown charset must NOT be relabeled as UTF-8
    unk_mod, unk_msg, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: text/plain; charset="iso-2022-jp"\r\n',
        b"\x1b$B$3$s$K$A$O\x1b(B",
        b'text/plain; charset="iso-2022-jp"',
        b"7bit",
        ctx,
    )
    assert unk_mod is False
    assert unk_msg is None


def test_lua_decode_failure_preserves_original_part() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})
    ctx = lua.table_from(
        {
            b"html_sig": b"<p>SIG</p>",
            b"plain_sig": b"SIG",
            b"is_reply": False,
            b"flags": flags,
            b"task": None,
        }
    )

    bad_b64_mod, bad_b64_msg, _ = mod[b"transform_message"](
        b"From: a@example.com\r\n",
        b"!!!not-valid-base64!!!",
        b"text/plain",
        b"base64",
        ctx,
    )
    assert bad_b64_mod is False
    assert bad_b64_msg is None

    # Multipart with corrupt QP in plain part, valid HTML in alt part: plain untouched, HTML still updated cleanly
    mp_body = (
        b"--b1\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
        b"Broken =ZZ escape\r\n"
        b"--b1\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: 7bit\r\n\r\n"
        b"<p>Valid HTML</p>\r\n"
        b"--b1--\r\n"
    )
    ok_mod, ok_msg, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/alternative; boundary="b1"\r\n',
        mp_body,
        b'multipart/alternative; boundary="b1"',
        b"7bit",
        ctx,
    )
    assert ok_mod is True
    assert b"Broken =ZZ escape" in ok_msg
    assert b"<p>SIG</p>" in (_qp_decode_bytes(ok_msg) or ok_msg)


def test_lua_crlf_output_for_flat_plain_upgrade() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})
    ctx = lua.table_from(
        {
            b"html_sig": b"<p><b>Alice</b></p>",
            b"plain_sig": b"Alice",
            b"is_reply": False,
            b"flags": flags,
            b"task": None,
        }
    )

    # Deliberately feed bare LFs in input and signature
    mod_flag, full_msg, reply = mod[b"transform_message"](
        b"From: alice@example.com\r\nContent-Length: 12\r\n",
        b"Line one\nLine two\n",
        b"text/plain",
        b"7bit",
        ctx,
    )
    assert mod_flag is True
    assert not _has_bare_lf(full_msg)
    assert b"Content-Length" not in full_msg.split(b"\r\n\r\n", 1)[0]
    assert b"X-OpenSigWeave-Injected: 1" in full_msg.split(b"\r\n\r\n", 1)[0]
    assert int(reply[b"remove_headers"][b"Content-Length"]) == 0
    assert reply[b"add_headers"][b"X-OpenSigWeave-Injected"][b"value"] == b"1"


def test_lua_attachment_digest_calendar_bulk_and_duplicate_guards() -> None:
    lua, mod, http_calls, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})
    ctx = lua.table_from(
        {
            b"html_sig": b"<p>SIG</p>",
            b"plain_sig": b"SIG",
            b"is_reply": False,
            b"flags": flags,
            b"task": None,
        }
    )

    # Inline .txt / name=.html attachment MUST NOT receive signatures!
    mp_inline_attach = (
        b"--mix\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b'Content-Disposition: inline; filename="server-log.txt"\r\n\r\n'
        b"LOG_LINE_1\r\n"
        b"--mix\r\n"
        b'Content-Type: text/html; name="report.html"\r\n\r\n'
        b"<p>Report</p>\r\n"
        b"--mix--\r\n"
    )
    att_mod, _, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/mixed; boundary="mix"\r\n',
        mp_inline_attach,
        b'multipart/mixed; boundary="mix"',
        b"7bit",
        ctx,
    )
    assert att_mod is False

    # multipart/digest untyped child defaults to message/rfc822 -> untouched
    digest_body = b"--dig\r\n\r\nFrom: x@y.com\r\nSubject: Digest item\r\n\r\nBody\r\n--dig--\r\n"
    dig_mod, _, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/digest; boundary="dig"\r\n',
        digest_body,
        b'multipart/digest; boundary="dig"',
        b"7bit",
        ctx,
    )
    assert dig_mod is False

    # Nested text/calendar invite skips API call cleanly
    cal_task = _MockTask(
        lua,
        headers={"Content-Type": b'multipart/mixed; boundary="mix"'},
        parts=[_MockPart("multipart", "mixed"), _MockPart("text", "plain"), _MockPart("text", "calendar")],
    )
    assert mod[b"inject_signature"](cal_task) is False
    assert len(http_calls) == 0

    # List-Id, Precedence: bulk, Auto-Submitted, X-Auto-Response-Suppress, and Duplicate Guard skip before HTTP
    for suppress_hdrs in [
        {"List-Id": b"<news.example.com>"},
        {"Precedence": b"bulk"},
        {"Auto-Submitted": b"auto-generated"},
        {"X-Auto-Response-Suppress": b"OOF, AutoReply"},
        {"X-OpenSigWeave-Injected": b"1"},
    ]:
        t = _MockTask(lua, headers={"Content-Type": b"text/plain", **suppress_hdrs})
        assert mod[b"inject_signature"](t) is False
        assert len(http_calls) == 0

    # Valid normal message runs end-to-end and sets X-OpenSigWeave-Injected
    normal_task = _MockTask(lua, headers={"Content-Type": b"text/plain"}, raw_body=b"Hello Bob\r\n")
    assert mod[b"inject_signature"](normal_task) is True
    assert len(http_calls) == 1
    assert normal_task.updated_message is not None
    assert b"X-OpenSigWeave-Injected: 1" in normal_task.updated_message
    assert not _has_bare_lf(normal_task.updated_message)


def test_lua_strip_device_signatures_preserves_quoted_history() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": True})

    html = (
        '<html><body><p>Quick reply</p>'
        '<div dir="ltr">Sent from my iPhone</div>'
        '<div id="ms-outlook-mobile-signature"><p>Get Outlook for iOS</p></div>'
        '<div class="gmail_quote">'
        '<div class="gmail_attr">On Mon wrote:</div>'
        '<blockquote><p>Quoted line</p><div>Sent from my iPad</div></blockquote>'
        '</div></body></html>'
    ).encode("utf-8")

    out, _ = mod[b"splice_body_logic"](html, mod[b"html_splitters"], b"<p>SIG</p>", True, True, flags, None)
    out_s = out.decode("utf-8")
    assert "Sent from my iPhone" not in out_s
    assert "Get Outlook for iOS" not in out_s
    assert "Sent from my iPad" in out_s


def test_lua_clean_trailing_html_large_thread_performance() -> None:
    _lua, mod, _, _ = load_opensigweave_lua()
    big_thread = (b"<p>History line 1234567890</p>" * 9000) + b"<p>&nbsp;</p><br><div><br></div>"
    assert len(big_thread) > 250_000
    t0 = time.monotonic()
    cleaned = mod[b"clean_trailing_html"](big_thread, True)
    elapsed = time.monotonic() - t0
    assert elapsed < 0.25
    assert cleaned.endswith(b"History line 1234567890</p>")


def test_lua_quoted_history_protection_in_forwards_and_plain_replies() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": True})

    # Forwarded plain email (not flagged as reply, yet contains forwarded history with iPad signoff)
    fwd_plain = (
        b"Please review below\r\n"
        b"Sent from my iPhone\r\n"
        b"---------- Forwarded message ---------\r\n"
        b"From: bob@example.com\r\n"
        b"Sent from my iPad\r\n"
    )
    ctx = lua.table_from(
        {
            b"html_sig": b"<p>CORP SIG</p>",
            b"plain_sig": b"CORP SIG",
            b"is_reply": False,
            b"flags": flags,
        }
    )
    ok_fwd, msg_fwd, _ = mod[b"transform_message"](
        b"From: alice@example.com\r\nContent-Type: text/plain; charset=utf-8\r\n",
        fwd_plain,
        b"text/plain; charset=utf-8",
        b"7bit",
        ctx,
    )
    assert ok_fwd is True
    assert msg_fwd is not None
    parsed_fwd = email.message_from_bytes(msg_fwd)
    fwd_parts = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in parsed_fwd.walk() if not p.is_multipart()}
    assert "Sent from my iPad" in fwd_parts["text/plain"]
    assert "Sent from my iPad" in fwd_parts["text/html"]

    # Flat plain reply with quoted > Sent from my iPad preserved in both parts while top-level iPhone is stripped
    plain_reply = (
        b"Sounds good.\r\n\r\nSent from my iPhone\r\n\r\n"
        b"On Mon wrote:\r\n> Prior text\r\n> Sent from my iPad\r\n"
    )
    reply_ctx = lua.table_from(
        {
            b"html_sig": b"<p>CORP SIG</p>",
            b"plain_sig": b"CORP SIG",
            b"is_reply": True,
            b"flags": flags,
        }
    )
    ok_rep, msg_rep, _ = mod[b"transform_message"](
        b"From: alice@example.com\r\nIn-Reply-To: <m1@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n",
        plain_reply,
        b"text/plain; charset=utf-8",
        b"7bit",
        reply_ctx,
    )
    assert ok_rep is True
    parsed_rep = email.message_from_bytes(msg_rep)
    rep_parts = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in parsed_rep.walk() if not p.is_multipart()}
    assert "Sent from my iPhone" not in rep_parts["text/plain"]
    assert "Sent from my iPhone" not in rep_parts["text/html"]
    assert "Sent from my iPad" in rep_parts["text/plain"]
    assert "Sent from my iPad" in rep_parts["text/html"]

    # Nested Outlook mobile div must be cleanly balanced-removed without stripping sibling wrapper
    nested_outlook = (
        b'<div id="outer"><p>Hello</p>'
        b'<div id="ms-outlook-mobile-signature"><div><span>Get Outlook for iOS</span></div></div>'
        b'<div class="gmail_quote"><blockquote>Keep quoted</blockquote></div></div>'
    )
    out_nested, _ = mod[b"splice_body_logic"](nested_outlook, mod[b"html_splitters"], b"<p>SIG</p>", True, True, flags, None)
    out_nested_s = out_nested.decode("utf-8")
    assert "Get Outlook for iOS" not in out_nested_s
    assert "ms-outlook-mobile-signature" not in out_nested_s
    assert "Keep quoted" in out_nested_s

    # strip_leading_empty_html must preserve attributed containers like zmail_extra
    preserved = mod[b"strip_leading_empty_html"](b'<div class="zmail_extra"><hr><p>Quoted</p></div>', True)
    assert b'class="zmail_extra"' in preserved


def test_lua_mobile_strip_trailing_window_performance() -> None:
    _lua, mod, _, _ = load_opensigweave_lua()
    middle_block = b"<p>Line data 1234567890</p>" * 5000
    large_html = (
        middle_block
        + b"<p>Mid-thread reference: Sent from my iPhone inside body</p>"
        + middle_block
        + b"<div>Sent from my iPhone</div>"
    )
    assert len(large_html) > 250_000
    t0 = time.monotonic()
    stripped = mod[b"strip_mobile_signoffs"](large_html, True)
    elapsed = time.monotonic() - t0
    assert elapsed < 0.15
    assert b"Mid-thread reference: Sent from my iPhone inside body" in stripped
    assert not stripped.rstrip().endswith(b"<div>Sent from my iPhone</div>")


def test_lua_multipart_mixed_plain_upgrade_to_nested_alternative() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})
    ctx = lua.table_from(
        {
            b"html_sig": b"<p><strong>Alice</strong><br>ACME Corp</p>",
            b"plain_sig": b"Alice\nACME Corp",
            b"is_reply": False,
            b"flags": flags,
        }
    )

    attachment_bytes = b"col1,col2\n1,2\n"
    attachment_b64 = base64.b64encode(attachment_bytes).decode("ascii")
    mixed_plain_body = (
        "--mixbnd\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "Content-Transfer-Encoding: 7bit\r\n\r\n"
        "Please find report attached.\r\n"
        "--mixbnd\r\n"
        'Content-Type: text/csv; name="report.csv"\r\n'
        'Content-Disposition: attachment; filename="report.csv"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\n"
        f"{attachment_b64}\r\n"
        "--mixbnd--\r\n"
    ).encode("utf-8")

    ok, raw_out, _ = mod[b"transform_message"](
        b'From: alice@example.com\r\nContent-Type: multipart/mixed; boundary="mixbnd"\r\n',
        mixed_plain_body,
        b'multipart/mixed; boundary="mixbnd"',
        b"7bit",
        ctx,
    )
    assert ok is True
    assert raw_out is not None
    assert not _has_bare_lf(raw_out)

    parsed = email.message_from_bytes(raw_out)
    assert parsed.get_content_type() == "multipart/mixed"
    children = parsed.get_payload()
    assert len(children) == 2
    assert children[0].get_content_type() == "multipart/alternative"
    alt_types = {p.get_content_type(): p.get_payload(decode=True).decode("utf-8") for p in children[0].get_payload()}
    assert "Please find report attached." in alt_types["text/plain"]
    assert "ACME Corp" in alt_types["text/plain"]
    assert "<strong>Alice</strong>" in alt_types["text/html"]
    assert children[1].get_filename() == "report.csv"
    assert children[1].get_payload(decode=True) == attachment_bytes

    # If a text/html sibling already exists in multipart/mixed, do NOT nest text/plain into multipart/alternative
    mixed_with_html = (
        "--mixboth\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n\r\nPlain part\r\n'
        "--mixboth\r\n"
        'Content-Type: text/html; charset="utf-8"\r\n\r\n<p>HTML part</p>\r\n'
        "--mixboth\r\n"
        'Content-Type: application/pdf; name="doc.pdf"\r\n'
        'Content-Disposition: attachment; filename="doc.pdf"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n"
        "--mixboth--\r\n"
    ).encode("utf-8")
    ok_both, raw_both, _ = mod[b"transform_message"](
        b'From: alice@example.com\r\nContent-Type: multipart/mixed; boundary="mixboth"\r\n',
        mixed_with_html,
        b'multipart/mixed; boundary="mixboth"',
        b"7bit",
        ctx,
    )
    assert ok_both is True
    parsed_both = email.message_from_bytes(raw_both)
    assert [c.get_content_type() for c in parsed_both.get_payload()] == ["text/plain", "text/html", "application/pdf"]


def test_lua_inline_cid_embedding_across_mime_structures() -> None:
    lua, mod, _, _ = load_opensigweave_lua()
    flags = lua.table_from({b"trim_whitespace": True, b"strip_device_signatures": False})
    img_bytes = b"\x89PNG\r\n\x1a\nFAKEPNGDATA123456"
    img_b64 = base64.b64encode(img_bytes).decode("ascii")
    cid_val = b"osw-logo-1@opensigweave.local"
    inline_images = lua.table_from(
        [
            lua.table_from(
                {
                    b"cid": cid_val,
                    b"filename": b"logo.png",
                    b"content_type": b"image/png",
                    b"data_base64": img_b64.encode("ascii"),
                }
            )
        ]
    )
    ctx = lua.table_from(
        {
            b"html_sig": b'<p><img src="cid:osw-logo-1@opensigweave.local" alt="Logo"></p>',
            b"plain_sig": b"Plain Sig",
            b"is_reply": False,
            b"flags": flags,
            b"inline_images": inline_images,
        }
    )

    # 1. Flat HTML -> multipart/related
    ok_flat_html, out_flat_html, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: text/html; charset="utf-8"\r\n',
        b"<p>Hello</p>",
        b'text/html; charset="utf-8"',
        b"7bit",
        ctx,
    )
    assert ok_flat_html is True
    assert not _has_bare_lf(out_flat_html)
    msg_fh = email.message_from_bytes(out_flat_html)
    assert msg_fh.get_content_type() == "multipart/related"
    fh_parts = msg_fh.get_payload()
    assert len(fh_parts) == 2
    assert fh_parts[0].get_content_type() == "text/html"
    assert fh_parts[1].get_content_type() == "image/png"
    assert fh_parts[1]["Content-ID"] == "<osw-logo-1@opensigweave.local>"
    assert fh_parts[1].get_payload(decode=True) == img_bytes

    # 2. Flat plain -> multipart/alternative -> multipart/related
    ok_flat_plain, out_flat_plain, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: text/plain; charset="utf-8"\r\n',
        b"Hello flat plain\r\n",
        b'text/plain; charset="utf-8"',
        b"7bit",
        ctx,
    )
    assert ok_flat_plain is True
    assert not _has_bare_lf(out_flat_plain)
    msg_fp = email.message_from_bytes(out_flat_plain)
    assert msg_fp.get_content_type() == "multipart/alternative"
    fp_children = msg_fp.get_payload()
    assert fp_children[0].get_content_type() == "text/plain"
    assert fp_children[1].get_content_type() == "multipart/related"
    assert [p.get_content_type() for p in fp_children[1].get_payload()] == ["text/html", "image/png"]

    # 3. Existing multipart/alternative -> text/html wrapped into multipart/related
    alt_body = (
        b"--altb\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHi\r\n"
        b"--altb\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hi</p>\r\n"
        b"--altb--\r\n"
    )
    ok_alt, out_alt, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/alternative; boundary="altb"\r\n',
        alt_body,
        b'multipart/alternative; boundary="altb"',
        b"7bit",
        ctx,
    )
    assert ok_alt is True
    msg_alt = email.message_from_bytes(out_alt)
    assert msg_alt.get_content_type() == "multipart/alternative"
    assert [p.get_content_type() for p in msg_alt.get_payload()] == ["text/plain", "multipart/related"]

    # 4. Existing flat multipart/related -> append CID without nesting AND deduplicate existing Content-ID
    rel_existing_body = (
        b"--relb\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hi</p>\r\n"
        b"--relb\r\nContent-Type: image/png\r\nContent-ID: <osw-logo-1@opensigweave.local>\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD\r\n"
        b"--relb--\r\n"
    )
    ok_rel_dedup, out_rel_dedup, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/related; type="text/html"; boundary="relb"\r\n',
        rel_existing_body,
        b'multipart/related; type="text/html"; boundary="relb"',
        b"7bit",
        ctx,
    )
    assert ok_rel_dedup is True
    msg_rel_dedup = email.message_from_bytes(out_rel_dedup)
    cids_dedup = [p["Content-ID"] for p in msg_rel_dedup.walk() if p["Content-ID"]]
    assert cids_dedup == ["<osw-logo-1@opensigweave.local>"]

    rel_no_logo_body = (
        b"--relnew\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hi</p>\r\n"
        b"--relnew\r\nContent-Type: image/gif\r\nContent-ID: <user-inline@mail>\r\nContent-Transfer-Encoding: base64\r\n\r\nR0lGODlh\r\n"
        b"--relnew--\r\n"
    )
    ok_rel_add, out_rel_add, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/related; type="text/html"; boundary="relnew"\r\n',
        rel_no_logo_body,
        b'multipart/related; type="text/html"; boundary="relnew"',
        b"7bit",
        ctx,
    )
    assert ok_rel_add is True
    msg_rel_add = email.message_from_bytes(out_rel_add)
    assert msg_rel_add.get_content_type() == "multipart/related"
    assert [p.get_content_type() for p in msg_rel_add.get_payload()] == ["text/html", "image/gif", "image/png"]

    # 5. Nested multipart/related -> multipart/alternative -> text/html must attach CID part exactly once
    nested_rel_body = (
        b"--toprel\r\n"
        b'Content-Type: multipart/alternative; boundary="inalt"\r\n\r\n'
        b"--inalt\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHi\r\n"
        b"--inalt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hi</p>\r\n"
        b"--inalt--\r\n"
        b"--toprel--\r\n"
    )
    ok_nrel, out_nrel, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/related; boundary="toprel"\r\n',
        nested_rel_body,
        b'multipart/related; boundary="toprel"',
        b"7bit",
        ctx,
    )
    assert ok_nrel is True
    msg_nrel = email.message_from_bytes(out_nrel)
    cids_nrel = [p["Content-ID"] for p in msg_nrel.walk() if p["Content-ID"]]
    assert cids_nrel == ["<osw-logo-1@opensigweave.local>"]

    # 6. multipart/mixed plain-only upgrade also embeds CID images inside nested multipart/alternative -> multipart/related
    att_b64 = base64.b64encode(b"PDFDATA").decode("ascii")
    mixed_cid_body = (
        b"--mixcid\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee file\r\n"
        b'--mixcid\r\nContent-Type: application/pdf; name="a.pdf"\r\nContent-Disposition: attachment; filename="a.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
        + att_b64.encode("ascii")
        + b"\r\n--mixcid--\r\n"
    )
    ok_mcid, out_mcid, _ = mod[b"transform_message"](
        b'From: a@example.com\r\nContent-Type: multipart/mixed; boundary="mixcid"\r\n',
        mixed_cid_body,
        b'multipart/mixed; boundary="mixcid"',
        b"7bit",
        ctx,
    )
    assert ok_mcid is True
    assert not _has_bare_lf(out_mcid)
    msg_mcid = email.message_from_bytes(out_mcid)
    cids_mcid = [p["Content-ID"] for p in msg_mcid.walk() if p["Content-ID"]]
    assert cids_mcid == ["<osw-logo-1@opensigweave.local>"]
    assert msg_mcid.get_payload()[1].get_payload(decode=True) == b"PDFDATA"


def test_lua_cid_cache_deduplication_and_incremental_eviction() -> None:
    lua, mod, _http_calls, _logs = load_opensigweave_lua(cache_ttl=30)
    mod[b"clear_caches"]()

    img_entry = lua.table_from(
        {
            b"cid": b"shared-logo@opensigweave.cid",
            b"filename": b"logo.png",
            b"content_type": b"image/png",
            b"data_base64": b"ZmFrZS1sb2dvLWJ5dGVz",
        }
    )
    for sender in ("user1@example.com", "user2@example.com", "user3@example.com"):
        payload = lua.table_from(
            {
                b"html": b'<p><img src="cid:shared-logo@opensigweave.cid"></p>',
                b"text": b"Sig",
                b"inject_on_replies": True,
                b"inline_images": lua.table_from([img_entry]),
            }
        )
        mod[b"cache_store_response"](f"{sender}|0|1".encode("utf-8"), payload, 1000, 3, 2)

    stats = mod[b"get_cache_stats"]()
    assert stats[b"sig_count"] == 3
    assert stats[b"cid_count"] == 1  # Shared logo stored once across 3 senders

    loaded = mod[b"cache_load_response"](b"user2@example.com|0|1", 1005)
    assert loaded is not None
    assert loaded[b"inline_images"][1][b"data_base64"] == b"ZmFrZS1sb2dvLWJ5dGVz"

    # Incremental eviction removes only 1 oldest entry on overflow, keeping newer valid entries intact
    payload4 = lua.table_from({b"html": b"<p>4</p>", b"text": b"4", b"inject_on_replies": True})
    mod[b"cache_store_response"](b"user4@example.com|0|1", payload4, 1001, 3, 2)
    stats_after = mod[b"get_cache_stats"]()
    assert stats_after[b"sig_count"] == 3  # Incremented eviction kept 2 prior entries + new one
    assert mod[b"cache_load_response"](b"user4@example.com|0|1", 1002) is not None


def test_lua_cid_size_budget_skips_injection_over_max_message_size() -> None:
    huge_b64 = base64.b64encode(b"X" * 200_000).decode("ascii")
    lua, mod, http_calls, _logs = load_opensigweave_lua(
        api_response={
            "html": '<p><img src="cid:big@opensigweave.cid"></p>',
            "text": "Sig",
            "inject_on_replies": True,
            "trim_whitespace": True,
            "strip_device_signatures": False,
            "inline_images": [
                {
                    "cid": "big@opensigweave.cid",
                    "filename": "big.png",
                    "content_type": "image/png",
                    "data_base64": huge_b64,
                }
            ],
        }
    )
    # 15MB default MAX_MESSAGE_SIZE: simulate message right near limit so adding huge_b64 crosses 15MB
    task = _MockTask(
        lua,
        headers={"Content-Type": b"text/plain"},
        raw_body=b"Short body\r\n",
        size=(15 * 1024 * 1024) - 1024,
    )
    assert mod[b"inject_signature"](task) is True
    assert len(http_calls) == 1
    assert task.updated_message is None  # Skipped cleanly so MTA message_size_limit isn't exceeded


def test_lua_inline_cid_disabled_via_boolean_false_config_option() -> None:
    """`inline_cid_enabled = false` in local.d/opensigweave.conf must disable CID embedding (UCL gives a boolean)."""

    def request_url(extra_opts):
        lua, mod, http_calls, _ = load_opensigweave_lua(extra_opts=extra_opts)
        task = _MockTask(lua, headers={"Content-Type": b"text/plain"}, raw_body=b"Short body\r\n")
        assert mod[b"inject_signature"](task) is True
        assert len(http_calls) == 1
        return http_calls[0]["url"]

    assert b"&cid=true" in request_url({})
    assert b"&cid=true" not in request_url({b"inline_cid_enabled": False})
    assert b"&cid=true" not in request_url({b"inline_cid_enabled": b"false"})
    assert b"&cid=true" in request_url({b"inline_cid_enabled": True})
