local rspamd_logger = require "rspamd_logger"
local rspamd_http = require "rspamd_http"
local ucl = require "ucl"
local rspamd_util = require "rspamd_util"

-- ==========================================
-- OPENSIGWEAVE CONFIGURATION
-- ==========================================
-- Configure via /etc/rspamd/local.d/opensigweave.conf (or environment variables):
--   OPENSIGWEAVE_API_URL (e.g. "https://signature.yourdomain.com/api/signature")
--   OPENSIGWEAVE_API_KEY (must match ENGINE_API_KEY in OpenSigWeave .env)
local opts = (rspamd_config and rspamd_config:get_all_opt("opensigweave")) or {}

local function normalize_api_base(raw_url)
    if not raw_url or raw_url == "" then return "" end
    local trimmed = tostring(raw_url):gsub("^%s+", ""):gsub("%s+$", "")
    if trimmed == "" then return "" end
    trimmed = trimmed:gsub("/+$", "")
    return trimmed .. "/"
end

local API_URL_BASE = normalize_api_base(opts.api_url or os.getenv("OPENSIGWEAVE_API_URL") or "")
local ENGINE_API_KEY = tostring(opts.api_key or os.getenv("OPENSIGWEAVE_API_KEY") or ""):gsub("^%s+", ""):gsub("%s+$", "")
local REQUEST_TIMEOUT = tonumber(opts.timeout) or 3.0
local MAX_MESSAGE_SIZE = tonumber(opts.max_message_size) or (15 * 1024 * 1024)
local CACHE_TTL = tonumber(opts.cache_ttl) or 30
local CACHE_MAX_ENTRIES = 500

local sig_cache = {}
local sig_cache_count = 0

local html_splitters = {
    '<br[^>]*>[%s\r\n]*<br[^>]*>[%s\r\n]*<br[^>]*>[^<]*On .- wrote:',
    '<br[^>]*>[%s\r\n]*<br[^>]*>[^<]*On .- wrote:',
    '<br[^>]*>[%s\r\n]*[^<]*On .- wrote:',
    '<[pP][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[pP]>[%s\r\n]*<[pP][^>]*>[%s\r\n]*On .- wrote:',
    '<[pP][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[pP]>[%s\r\n]*<[pP][^>]*>[%s\r\n]*On .- wrote:',
    '<[pP][^>]*>[%s\r\n]*On .- wrote:',
    '<[dD][iI][vV][^>]*>[%s\r\n]*On .- wrote:',
    '<p[^>]*>&nbsp;</p>[%s\r\n]*On .- wrote:',
    '<hr[^>]*>[%s\r\n]*<b>From:</b>',
    '<div[^>]*>[%s\r\n]*<hr[^>]*>[%s\r\n]*<b>From:</b>',
    '<div class="gmail_quote"',
    '<div class="quote"',
    '<blockquote[^>]*type="cite"',
    '<div class="moz%-cite%-prefix">',
    '<hr tabindex="%-%d+"',
    '<div id="divRplyFwdMsg"',
    '<div style="border:none;border%-top:solid',
    '<div data%-marker="__QUOTED_TEXT__"',
    '<div class="yahoo_quoted"',
    '<blockquote id="isReplyContent"',
    '<span id="OLK_SRC_BODY_SECTION"',
    '<div class="ox-[0-9a-f]+-quote"'
}

local plain_splitters = {
    '\r?\n%-+ Original Message %-+',
    '\r?\nOn .- wrote:',
    '\r?\nAm .- schrieb .-*:',
    '\r?\nLe .- a écrit%s*:',
    '\r?\nEl .- escribió:',
    '\r?\n_+?\r?\nFrom: .-\r?\nTo: ',
    '\r?\nFrom: .-\r?\nTo: ',
    '\r?\n".-" %S+@%S+',
    '\r?\n> '
}

local function url_encode(str)
    if not str then return "" end
    return tostring(str):gsub("([^%w%-_%.~])", function(c)
        return string.format("%%%02X", string.byte(c))
    end)
end

local function fallback_html_to_plain(html_sig)
    local plain = tostring(html_sig or "")
    plain = plain:gsub("<[bB][rR][^>]*>", "\n")
    plain = plain:gsub("</[pP]>", "\n")
    plain = plain:gsub("</[dD][iI][vV]>", "\n")
    plain = plain:gsub("</[tT][rR]>", "\n")
    plain = plain:gsub("<[lL][iI][^>]*>", "\n- ")
    plain = plain:gsub("<[^>]+>", "")
    plain = plain:gsub("&nbsp;", " "):gsub("&amp;", "&"):gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&quot;", '"')
    plain = plain:gsub("\n\n+", "\n\n"):gsub("^[%s\r\n]+", ""):gsub("[%s\r\n]+$", "")
    return plain
end

local function clean_trailing_html(html, trim_whitespace)
    if not trim_whitespace then return html end
    local prev
    repeat
        prev = html
        html = html:gsub("[%s\r\n]+$", "")
        html = html:gsub("\194\160$", "")
        html = html:gsub("&nbsp;[%s\r\n]*$", "")
        html = html:gsub("&#160;[%s\r\n]*$", "")
        html = html:gsub("<[bB][rR][^>]*>[%s\r\n]*$", "")
        html = html:gsub("<[bB][rR][^>]*>[%s\r\n]*</[dD][iI][vV]>$", "</div>")
        html = html:gsub("<[bB][rR][^>]*>[%s\r\n]*</[pP]>$", "</p>")

        html = html:gsub("<[pP][^>]*>[%s\r\n]*</[pP]>$", "")
        html = html:gsub("<[pP][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[pP]>$", "")
        html = html:gsub("<[pP][^>]*>[%s\r\n]*&#160;[%s\r\n]*</[pP]>$", "")
        html = html:gsub("<[pP][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[pP]>$", "")
        html = html:gsub("<[pP][^>]*>[%s\r\n]*<[bB][rR][^>]*>[%s\r\n]*</[pP]>$", "")

        html = html:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*</[dD][iI][vV]>$", "")
        html = html:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[dD][iI][vV]>$", "")
        html = html:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*&#160;[%s\r\n]*</[dD][iI][vV]>$", "")
        html = html:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[dD][iI][vV]>$", "")
        html = html:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*<[bB][rR][^>]*>[%s\r\n]*</[dD][iI][vV]>$", "")

        html = html:gsub("</div>[%s\r\n]*<[bB][rR][^>]*>[%s\r\n]*$", "</div>")
    until html == prev
    return html
end

local function clean_trailing_plain(plain, trim_whitespace)
    if not trim_whitespace then return plain end
    local prev
    repeat
        prev = plain
        plain = plain:gsub("[%s\r\n]+$", "")
        plain = plain:gsub("\194\160$", "")
    until plain == prev
    return plain
end

local function strip_leading_empty_html(str)
    local prev
    repeat
        prev = str
        str = str:gsub("^[%s\r\n]+", "")
        str = str:gsub("^<[bB][rR][^>]*>", "")
        str = str:gsub("^<[pP][^>]*>[%s\r\n]*</[pP]>", "")
        str = str:gsub("^<[pP][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[pP]>", "")
        str = str:gsub("^<[pP][^>]*>[%s\r\n]*&#160;[%s\r\n]*</[pP]>", "")
        str = str:gsub("^<[pP][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[pP]>", "")
        str = str:gsub("^<[dD][iI][vV][^>]*>[%s\r\n]*</[dD][iI][vV]>", "")
        str = str:gsub("^<[dD][iI][vV][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[dD][iI][vV]>", "")
        str = str:gsub("^<[dD][iI][vV][^>]*>[%s\r\n]*&#160;[%s\r\n]*</[dD][iI][vV]>", "")
        str = str:gsub("^<[dD][iI][vV][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[dD][iI][vV]>", "")
    until str == prev
    return str
end

local function splice_body_logic(decoded_payload, splitters, signature, is_html, is_reply, opts_flags, task)
    local trim_whitespace = opts_flags.trim_whitespace
    local strip_device_signatures = opts_flags.strip_device_signatures
    local spliced = decoded_payload
    local success = false

    if strip_device_signatures then
        spliced = spliced:gsub("\r?\n[Ss]ent from my [^\r\n<]+", "")
        spliced = spliced:gsub("\r?\n[Gg]et Outlook for [^\r\n<]+", "")
        spliced = spliced:gsub("<[bB][rR]%s*/?>[Ss]ent from my [^<]+", "")
        spliced = spliced:gsub("<[bB][rR]%s*/?>[Gg]et Outlook for [^<]+", "")
    end

    local html_spacer_top = '\n<div style="display:block; clear:both; margin-top: 12px;">\n'
    local html_spacer_bottom = '\n</div>\n<br>\n'

    if is_reply then
        local best_s = nil
        for _, pattern in ipairs(splitters) do
            local s = string.find(spliced, pattern)
            if s and (not best_s or s < best_s) then best_s = s end
        end

        if best_s then
            local before = string.sub(spliced, 1, best_s - 1)
            local after = string.sub(spliced, best_s)

            if is_html then
                before = clean_trailing_html(before, trim_whitespace)
                after = trim_whitespace and strip_leading_empty_html(after) or after
                local clean_sig = trim_whitespace and clean_trailing_html(signature, true):gsub("^[%s\r\n]+", "") or signature
                spliced = before .. html_spacer_top .. clean_sig .. html_spacer_bottom .. after
            else
                before = clean_trailing_plain(before, trim_whitespace)
                local clean_sig = trim_whitespace and clean_trailing_plain(signature, true):gsub("^[%s\r\n]+", "") or signature
                after = trim_whitespace and after:gsub("^[%s\r\n]+", "") or after
                spliced = before .. "\r\n\r\n" .. clean_sig .. "\r\n\r\n" .. after
            end
            success = true
            if task then
                rspamd_logger.infox(task, "OpenSigWeave: Successfully injected inline reply signature.")
            end
        end
    end

    if not success then
        if is_html then
            local last_body_s = nil
            for s in string.gmatch(spliced, "()</[bB][oO][dD][yY]>") do last_body_s = s end
            local clean_sig = trim_whitespace and clean_trailing_html(signature, true):gsub("^[%s\r\n]+", "") or signature

            if last_body_s then
                local before = clean_trailing_html(string.sub(spliced, 1, last_body_s - 1), trim_whitespace)
                local after = string.sub(spliced, last_body_s)
                spliced = before .. html_spacer_top .. clean_sig .. html_spacer_bottom .. after
            else
                spliced = clean_trailing_html(spliced, trim_whitespace) .. html_spacer_top .. clean_sig .. html_spacer_bottom
            end
        else
            local clean_sig = trim_whitespace and clean_trailing_plain(signature, true):gsub("^[%s\r\n]+", "") or signature
            spliced = clean_trailing_plain(spliced, trim_whitespace) .. "\r\n\r\n" .. clean_sig .. "\r\n"
        end
        success = true
        if task then
            rspamd_logger.infox(task, "OpenSigWeave: Successfully appended new email signature to bottom.")
        end
    end

    return spliced, success
end

local function unfold_headers(hdr_str)
    return hdr_str:gsub("\r?\n([ \t]+)", " ")
end

local function extract_header_value(unfolded_hdrs, target_name_lower)
    for line in unfolded_hdrs:gmatch("([^\r\n]+)") do
        local name, val = line:match("^([A-Za-z0-9%-]+):%s*(.*)$")
        if name and name:lower() == target_name_lower then
            return val
        end
    end
    return nil
end

local function extract_boundary(ct_value)
    if not ct_value then return nil end
    local lower_ct = ct_value:lower()
    local b_start = lower_ct:find("boundary%s*=")
    if not b_start then return nil end
    local after_eq = ct_value:sub(b_start):match("^[Bb][Oo][Uu][Nn][Dd][Aa][Rr][Yy]%s*=%s*(.+)$")
    if not after_eq then return nil end
    local quoted = after_eq:match('^"([^"]+)"')
    if quoted and quoted ~= "" then return quoted end
    local unquoted = after_eq:match("^([^;%s\r\n]+)")
    if unquoted and unquoted ~= "" then return unquoted end
    return nil
end

local function split_headers_and_body(raw_part)
    local sep_s, sep_e = raw_part:find("\r?\n\r?\n")
    if not sep_s then
        -- Empty body or header-only segment
        return raw_part, "", "\r\n\r\n"
    end
    local hdrs = raw_part:sub(1, sep_s - 1)
    local sep = raw_part:sub(sep_s, sep_e)
    local body = raw_part:sub(sep_e + 1)
    return hdrs, body, sep
end

local function rewrite_part_headers_utf8_qp(part_headers, default_subtype)
    local lines = {}
    local current = nil

    for line in part_headers:gmatch("([^\n]*\n?)") do
        if line == "" then break end
        if line:match("^[ \t]") and current then
            current = current .. line
        else
            if current then table.insert(lines, current) end
            current = line
        end
    end
    if current then table.insert(lines, current) end

    local out = {}
    local saw_ct = false
    for _, hdr_block in ipairs(lines) do
        local name = hdr_block:match("^([A-Za-z0-9%-]+):")
        local lname = name and name:lower() or ""
        if lname == "content-transfer-encoding" then
            -- Skip; replaced with quoted-printable below.
        elseif lname == "content-type" then
            saw_ct = true
            local clean_ct = hdr_block:gsub("[\r\n]+$", "")
            local lower_ct = clean_ct:lower()
            if lower_ct:find("charset%s*=") then
                clean_ct = clean_ct:gsub("([Cc][Hh][Aa][Rr][Ss][Ee][Tt]%s*=%s*[\"']?)[^;\r\n\"']+([\"']?)", 'charset="utf-8"')
            else
                clean_ct = clean_ct .. '; charset="utf-8"'
            end
            table.insert(out, clean_ct .. "\r\n")
        else
            local clean_hdr = hdr_block:gsub("[\r\n]+$", "")
            table.insert(out, clean_hdr .. "\r\n")
        end
    end

    if not saw_ct then
        table.insert(out, 'Content-Type: text/' .. default_subtype .. '; charset="utf-8"\r\n')
    end
    table.insert(out, "Content-Transfer-Encoding: quoted-printable")
    return table.concat(out, "")
end

local function decode_payload(raw_payload, encoding)
    local enc = (encoding or "7bit"):lower()
    local decoded = tostring(raw_payload)
    if enc:find("base64", 1, true) then
        local dec = rspamd_util.decode_base64(raw_payload)
        if dec then decoded = tostring(dec) end
    elseif enc:find("quoted-printable", 1, true) then
        local dec = rspamd_util.decode_qp(raw_payload)
        if dec then decoded = tostring(dec) end
    end
    return decoded
end

local function encode_qp_payload(str)
    local enc = rspamd_util.encode_qp(str, 76)
    return enc and tostring(enc) or str
end

local function find_next_boundary(body_str, delim, from_pos)
    local search_pos = from_pos
    while search_pos <= #body_str do
        local s, e = string.find(body_str, delim, search_pos, true)
        if not s then return nil end
        local at_line_start = (s == 1) or (body_str:sub(s - 1, s - 1) == "\n")
        if at_line_start then
            local after = body_str:sub(e + 1, e + 2)
            local first_after = after:sub(1, 1)
            if after == "--" or first_after == "\r" or first_after == "\n" or first_after == " " or first_after == "\t" or first_after == "" then
                return s, e
            end
        end
        search_pos = e + 1
    end
    return nil
end

local function process_multipart_body(body_str, boundary, ctx, state)
    if not boundary or boundary == "" then
        return body_str
    end

    local delim = "--" .. boundary
    local first_s, first_e = find_next_boundary(body_str, delim, 1)
    if not first_s then
        return body_str
    end

    local pieces = { body_str:sub(1, first_s - 1) }
    local cur_s, cur_e = first_s, first_e

    while cur_s do
        local rest_start = cur_e + 1
        local is_closing = (body_str:sub(rest_start, rest_start + 1) == "--")
        if is_closing then
            table.insert(pieces, body_str:sub(cur_s))
            break
        end

        -- Consume optional transport padding and line break after boundary line
        local line_end = body_str:find("\n", rest_start, true)
        if not line_end then
            table.insert(pieces, body_str:sub(cur_s))
            break
        end
        local boundary_line_with_nl = body_str:sub(cur_s, line_end)
        table.insert(pieces, boundary_line_with_nl)

        local part_start = line_end + 1
        local next_s, next_e = find_next_boundary(body_str, delim, part_start)
        if not next_s then
            table.insert(pieces, body_str:sub(part_start))
            break
        end

        -- Preserve the single CRLF/LF immediately preceding the next boundary delimiter
        local part_end = next_s - 1
        local trailing_nl = ""
        if part_end >= part_start and body_str:sub(part_end, part_end) == "\n" then
            if part_end - 1 >= part_start and body_str:sub(part_end - 1, part_end - 1) == "\r" then
                trailing_nl = "\r\n"
                part_end = part_end - 2
            else
                trailing_nl = "\n"
                part_end = part_end - 1
            end
        end

        local part_raw = body_str:sub(part_start, part_end)
        local part_hdrs, part_body, hdr_sep = split_headers_and_body(part_raw)
        local unfolded = unfold_headers(part_hdrs)
        local part_ct = extract_header_value(unfolded, "content-type") or ""
        local part_ct_lower = part_ct:lower()
        local part_disp = (extract_header_value(unfolded, "content-disposition") or ""):lower()
        local part_cte = extract_header_value(unfolded, "content-transfer-encoding") or "7bit"

        local is_attachment = part_disp:match("^%s*attachment") ~= nil

        if is_attachment
            or part_ct_lower:find("multipart/signed", 1, true)
            or part_ct_lower:find("multipart/encrypted", 1, true)
            or part_ct_lower:find("message/rfc822", 1, true)
        then
            table.insert(pieces, part_raw)
        elseif part_ct_lower:find("multipart/", 1, true) then
            local sub_boundary = extract_boundary(part_ct)
            if sub_boundary then
                local updated_sub_body = process_multipart_body(part_body, sub_boundary, ctx, state)
                table.insert(pieces, part_hdrs .. hdr_sep .. updated_sub_body)
            else
                table.insert(pieces, part_raw)
            end
        elseif part_ct_lower:find("text/html", 1, true) and not state.html_done then
            local decoded = decode_payload(part_body, part_cte)
            local spliced = splice_body_logic(decoded, html_splitters, ctx.html_sig, true, ctx.is_reply, ctx.flags, ctx.task)
            local encoded = encode_qp_payload(spliced)
            local new_hdrs = rewrite_part_headers_utf8_qp(part_hdrs, "html")
            table.insert(pieces, new_hdrs .. "\r\n\r\n" .. encoded)
            state.html_done = true
            state.modified = true
        elseif (part_ct_lower == "" or part_ct_lower:find("text/plain", 1, true)) and not state.plain_done then
            local decoded = decode_payload(part_body, part_cte)
            local spliced = splice_body_logic(decoded, plain_splitters, ctx.plain_sig, false, ctx.is_reply, ctx.flags, ctx.task)
            local encoded = encode_qp_payload(spliced)
            local new_hdrs = rewrite_part_headers_utf8_qp(part_hdrs, "plain")
            table.insert(pieces, new_hdrs .. "\r\n\r\n" .. encoded)
            state.plain_done = true
            state.modified = true
        else
            table.insert(pieces, part_raw)
        end

        table.insert(pieces, trailing_nl)
        cur_s, cur_e = next_s, next_e
    end

    return table.concat(pieces, "")
end

local function rewrite_top_headers(raw_headers, new_ct, new_cte, ensure_mime_version)
    local out = {}
    local skip_mode = false
    local has_ct = false
    local has_cte = false
    local has_mime_version = false

    for line in raw_headers:gmatch("([^\n]*\n?)") do
        if line == "" then break end
        local is_new_header = line:match("^[A-Za-z0-9%-]+:")
        if is_new_header then
            local lname = line:match("^([A-Za-z0-9%-]+):"):lower()
            if lname == "content-type" then
                skip_mode = true
                table.insert(out, "Content-Type: " .. new_ct .. "\r\n")
                has_ct = true
            elseif lname == "content-transfer-encoding" then
                skip_mode = true
                table.insert(out, "Content-Transfer-Encoding: " .. new_cte .. "\r\n")
                has_cte = true
            elseif lname == "mime-version" then
                skip_mode = false
                has_mime_version = true
                table.insert(out, line)
            else
                skip_mode = false
                table.insert(out, line)
            end
        elseif not skip_mode then
            table.insert(out, line)
        end
    end

    if not has_ct then
        table.insert(out, "Content-Type: " .. new_ct .. "\r\n")
    end
    if not has_cte then
        table.insert(out, "Content-Transfer-Encoding: " .. new_cte .. "\r\n")
    end
    if ensure_mime_version and not has_mime_version then
        table.insert(out, "MIME-Version: 1.0\r\n")
    end

    return table.concat(out, ""):gsub("[\r\n]+$", ""), has_mime_version
end

local function transform_message(raw_headers, raw_body, ct_header, cte_header, ctx)
    local ct_lower = (ct_header or ""):lower()
    local is_multipart = ct_lower:find("multipart/", 1, true) ~= nil
    local is_flat_html = (not is_multipart) and (ct_lower:find("text/html", 1, true) ~= nil)
    local is_flat_plain = (not is_multipart) and (not is_flat_html) and (ct_lower == "" or ct_lower:find("text/plain", 1, true) ~= nil)

    if is_flat_plain then
        if ctx.task then
            rspamd_logger.infox(ctx.task, "OpenSigWeave: Upgrading flat text/plain message to multipart/alternative.")
        end
        local decoded = decode_payload(raw_body, cte_header)
        if ctx.flags.trim_whitespace then
            decoded = decoded:gsub("^[%s\r\n]+", ""):gsub("[%s\r\n]+$", "")
        end

        local spliced_plain = splice_body_logic(decoded, plain_splitters, ctx.plain_sig, false, ctx.is_reply, ctx.flags, ctx.task)
        local escaped_body = decoded:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub("\r?\n", "<br>\n")
        local html_body = "<!DOCTYPE html>\n<html>\n<body>\n" .. escaped_body .. "\n</body>\n</html>"
        local spliced_html = splice_body_logic(html_body, html_splitters, ctx.html_sig, true, ctx.is_reply, ctx.flags, ctx.task)

        local boundary = "----OpenSigWeaveAlt" .. rspamd_util.random_hex(12)
        local qp_plain = encode_qp_payload(spliced_plain):gsub("[%s\r\n]+$", "")
        local qp_html = encode_qp_payload(spliced_html):gsub("[%s\r\n]+$", "")

        local new_multipart_body = "--" .. boundary .. "\r\n" ..
            'Content-Type: text/plain; charset="utf-8"\r\n' ..
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n" ..
            qp_plain .. "\r\n" ..
            "--" .. boundary .. "\r\n" ..
            'Content-Type: text/html; charset="utf-8"\r\n' ..
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n" ..
            qp_html .. "\r\n" ..
            "--" .. boundary .. "--\r\n"

        local new_ct = 'multipart/alternative; boundary="' .. boundary .. '"'
        local new_headers_str, had_mime_ver = rewrite_top_headers(raw_headers, new_ct, "7bit", true)
        local add_headers = {
            ['Content-Type'] = { value = new_ct, order = 1 },
            ['Content-Transfer-Encoding'] = { value = '7bit', order = 1 }
        }
        if not had_mime_ver then
            add_headers['MIME-Version'] = { value = '1.0', order = 1 }
        end

        return true, new_headers_str .. "\r\n\r\n" .. new_multipart_body, {
            remove_headers = { ['Content-Type'] = 0, ['Content-Transfer-Encoding'] = 0 },
            add_headers = add_headers
        }
    elseif is_flat_html then
        local decoded = decode_payload(raw_body, cte_header)
        local spliced_html = splice_body_logic(decoded, html_splitters, ctx.html_sig, true, ctx.is_reply, ctx.flags, ctx.task)
        local qp_html = encode_qp_payload(spliced_html):gsub("[%s\r\n]+$", "")
        local new_ct = 'text/html; charset="utf-8"'
        local new_headers_str, had_mime_ver = rewrite_top_headers(raw_headers, new_ct, "quoted-printable", true)
        local add_headers = {
            ['Content-Type'] = { value = new_ct, order = 1 },
            ['Content-Transfer-Encoding'] = { value = 'quoted-printable', order = 1 }
        }
        if not had_mime_ver then
            add_headers['MIME-Version'] = { value = '1.0', order = 1 }
        end

        return true, new_headers_str .. "\r\n\r\n" .. qp_html .. "\r\n", {
            remove_headers = { ['Content-Type'] = 0, ['Content-Transfer-Encoding'] = 0 },
            add_headers = add_headers
        }
    elseif is_multipart then
        local boundary = extract_boundary(ct_header)
        if not boundary then
            return false, nil, nil
        end
        local state = { html_done = false, plain_done = false, modified = false }
        local updated_body = process_multipart_body(raw_body, boundary, ctx, state)
        if not state.modified then
            return false, nil, nil
        end
        local new_headers_str = raw_headers:gsub("\r?\n*$", "")
        return true, new_headers_str .. "\r\n\r\n" .. updated_body, nil
    end

    return false, nil, nil
end

local function inject_signature(task)
    local uname = task:get_user()
    local envfrom = task:get_from(1)
    if not uname or not envfrom or not envfrom[1] or not envfrom[1].addr or envfrom[1].addr == "" then
        return false
    end

    local msg_size = task:get_size() or 0
    if msg_size > MAX_MESSAGE_SIZE then
        rspamd_logger.infox(task, "OpenSigWeave: skipping oversized message (%s bytes)", msg_size)
        return false
    end

    local auto_sub = task:get_header_raw("Auto-Submitted")
    if auto_sub then
        local val = tostring(auto_sub):lower():gsub("^%s+", ""):gsub("%s+$", "")
        if val ~= "" and val ~= "no" then
            return false
        end
    end

    local ct_raw = task:get_header_raw("Content-Type")
    local ct_header = ct_raw and tostring(ct_raw) or ""
    local ct_lower = ct_header:lower()
    if ct_lower:find("multipart/signed", 1, true)
        or ct_lower:find("multipart/encrypted", 1, true)
        or ct_lower:find("application/pkcs7", 1, true)
        or ct_lower:find("application/pgp", 1, true)
        or ct_lower:find("multipart/report", 1, true)
        or ct_lower:find("text/calendar", 1, true)
    then
        return false
    end

    local sender_email = tostring(envfrom[1].addr):lower()
    local is_reply = (task:get_header_raw("in-reply-to") ~= nil or task:get_header_raw("references") ~= nil)

    local function apply_payload(data)
        local html_sig = data.html
        if not html_sig or html_sig == "" then return end

        local inject_on_replies = data.inject_on_replies
        if is_reply and not inject_on_replies then
            rspamd_logger.infox(task, "OpenSigWeave: Reply detected, API flag is FALSE. Skipping.")
            return
        end

        local trim_whitespace = data.trim_whitespace
        if trim_whitespace == nil then trim_whitespace = true end
        local strip_device_signatures = data.strip_device_signatures
        if strip_device_signatures == nil then strip_device_signatures = false end

        local plain_sig = (data.text and data.text ~= "") and data.text or fallback_html_to_plain(html_sig)

        local raw_body_data = task:get_rawbody()
        local raw_body = raw_body_data and tostring(raw_body_data) or ""
        local raw_headers_data = task:get_raw_headers()
        local raw_headers = raw_headers_data and tostring(raw_headers_data) or ""
        local cte_raw = task:get_header_raw("Content-Transfer-Encoding")
        local cte_header = cte_raw and tostring(cte_raw) or "7bit"

        local ctx = {
            html_sig = html_sig,
            plain_sig = plain_sig,
            is_reply = is_reply,
            flags = {
                trim_whitespace = trim_whitespace,
                strip_device_signatures = strip_device_signatures
            },
            task = task
        }

        local modified, full_msg, milter_reply = transform_message(raw_headers, raw_body, ct_header, cte_header, ctx)
        if modified and full_msg then
            task:set_message(full_msg)
            if milter_reply then
                task:set_milter_reply(milter_reply)
            end
        end
    end

    local cache_key = sender_email .. "|" .. (is_reply and "1" or "0")
    local now = os.time()
    if CACHE_TTL > 0 then
        local cached = sig_cache[cache_key]
        if cached and cached.expires_at > now then
            apply_payload(cached.data)
            return true
        end
    end

    local function http_callback(err, code, body, _headers)
        if err or code ~= 200 then
            rspamd_logger.errx(task, "OpenSigWeave: API error (%s)", err or code)
            return
        end

        local parser = ucl.parser()
        local res, ucl_err = parser:parse_string(body)
        if not res then
            rspamd_logger.errx(task, "OpenSigWeave: invalid JSON from API (%s)", ucl_err or "parse error")
            return
        end

        local data = parser:get_object()
        if CACHE_TTL > 0 then
            if sig_cache_count >= CACHE_MAX_ENTRIES then
                sig_cache = {}
                sig_cache_count = 0
            end
            if not sig_cache[cache_key] then
                sig_cache_count = sig_cache_count + 1
            end
            sig_cache[cache_key] = {
                expires_at = os.time() + CACHE_TTL,
                data = data
            }
        end
        apply_payload(data)
    end

    local req_url = API_URL_BASE .. url_encode(sender_email) .. "?is_reply=" .. (is_reply and "true" or "false")
    rspamd_http.request({
        url = req_url,
        task = task,
        method = "GET",
        timeout = REQUEST_TIMEOUT,
        headers = { ["X-Engine-Key"] = ENGINE_API_KEY },
        callback = http_callback
    })
    return true
end

if rspamd_config then
    if API_URL_BASE == "" or API_URL_BASE:find("yourdomain%.com") or ENGINE_API_KEY == "" or ENGINE_API_KEY == "your_super_secret_rspamd_key" then
        rspamd_logger.errx(
            rspamd_config,
            "OpenSigWeave: missing or placeholder api_url / api_key; configure local.d/opensigweave.conf or OPENSIGWEAVE_API_URL / OPENSIGWEAVE_API_KEY env vars."
        )
    else
        rspamd_config:register_symbol({
            name = "OPENSIGWEAVE_INJECT",
            type = "prefilter",
            callback = inject_signature,
            priority = 0
        })
    end
end

return {
    url_encode = url_encode,
    fallback_html_to_plain = fallback_html_to_plain,
    clean_trailing_html = clean_trailing_html,
    clean_trailing_plain = clean_trailing_plain,
    extract_boundary = extract_boundary,
    splice_body_logic = splice_body_logic,
    transform_message = transform_message,
    html_splitters = html_splitters,
    plain_splitters = plain_splitters,
}
