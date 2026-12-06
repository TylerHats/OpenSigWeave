"""Unit and MIME-processing tests for rspamd/opensigweave.lua executed via lupa (Lua 5.1)."""

from __future__ import annotations

import base64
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
                    b"cache_ttl": 0,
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
    assert "Café crème".encode("utf-8") in _qp_decode_bytes(mp_msg.split(b"\r\n\r\n", 2)[2].split(b"--bnd123--")[0])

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
