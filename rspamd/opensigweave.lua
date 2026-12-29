-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Tyler Hatfield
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
local CID_CACHE_MAX_ENTRIES = 128
local MOBILE_STRIP_TAIL_BYTES = 3072

local function parse_bool_opt(val, default_val)
    if val == nil or val == "" then return default_val end
    if type(val) == "boolean" then return val end
    local s = tostring(val):lower():gsub("^%s+", ""):gsub("%s+$", "")
    if s == "0" or s == "false" or s == "no" or s == "off" then
        return false
    end
    if s == "1" or s == "true" or s == "yes" or s == "on" then
        return true
    end
    return default_val
end

-- Do not write this as `a ~= nil and a or b`: that discards an explicit boolean `false` from the config file.
local inline_cid_opt = opts.inline_cid_enabled
if inline_cid_opt == nil then
    inline_cid_opt = os.getenv("OPENSIGWEAVE_INLINE_CID")
end
local INLINE_CID_ENABLED = parse_bool_opt(inline_cid_opt, true)

local sig_cache = {}
local sig_cache_count = 0
local cid_cache = {}
local cid_cache_count = 0

local function evict_cache_if_full(cache, cur_count, max_entries, now)
    if cur_count < max_entries then
        return cur_count
    end
    for k, v in pairs(cache) do
        if not v or (v.expires_at and v.expires_at <= now) then
            cache[k] = nil
            cur_count = cur_count - 1
        end
    end
    while cur_count >= max_entries do
        local oldest_k = nil
        local oldest_exp = nil
        for k, v in pairs(cache) do
            local exp = (v and v.expires_at) or 0
            if not oldest_exp or exp < oldest_exp then
                oldest_exp = exp
                oldest_k = k
            end
        end
        if not oldest_k then
            break
        end
        cache[oldest_k] = nil
        cur_count = cur_count - 1
    end
    return cur_count
end

local function cache_store_response(cache_key, data, now, max_sig_entries, max_cid_entries)
    local ttl = CACHE_TTL
    if ttl <= 0 or type(data) ~= "table" then
        return
    end
    local exp = now + ttl
    local cached_data = {}
    for k, v in pairs(data) do
        if k ~= "inline_images" then
            cached_data[k] = v
        end
    end

    if INLINE_CID_ENABLED and type(data.inline_images) == "table" and #data.inline_images > 0 then
        local cid_refs = {}
        local cap_cid = max_cid_entries or CID_CACHE_MAX_ENTRIES
        for _, img in ipairs(data.inline_images) do
            if type(img) == "table" and img.cid and img.cid ~= "" then
                local cid_key = tostring(img.cid)
                if not cid_cache[cid_key] then
                    cid_cache_count = evict_cache_if_full(cid_cache, cid_cache_count, cap_cid, now)
                    cid_cache_count = cid_cache_count + 1
                end
                cid_cache[cid_key] = { img = img, expires_at = exp }
                table.insert(cid_refs, cid_key)
            end
        end
        cached_data.cid_refs = cid_refs
    end

    local cap_sig = max_sig_entries or CACHE_MAX_ENTRIES
    if not sig_cache[cache_key] then
        sig_cache_count = evict_cache_if_full(sig_cache, sig_cache_count, cap_sig, now)
        sig_cache_count = sig_cache_count + 1
    end
    sig_cache[cache_key] = {
        expires_at = exp,
        data = cached_data,
    }
end

local function cache_load_response(cache_key, now)
    if CACHE_TTL <= 0 then
        return nil
    end
    local cached = sig_cache[cache_key]
    if not cached or not cached.expires_at or cached.expires_at <= now then
        if cached then
            sig_cache[cache_key] = nil
            sig_cache_count = math.max(0, sig_cache_count - 1)
        end
        return nil
    end

    local stored = cached.data
    if type(stored) ~= "table" then
        return nil
    end
    if stored.cid_refs and #stored.cid_refs > 0 then
        if not INLINE_CID_ENABLED then
            return nil
        end
        local hydrated_imgs = {}
        for _, cid_key in ipairs(stored.cid_refs) do
            local centry = cid_cache[cid_key]
            if not centry or not centry.expires_at or centry.expires_at <= now or not centry.img then
                sig_cache[cache_key] = nil
                sig_cache_count = math.max(0, sig_cache_count - 1)
                return nil
            end
            table.insert(hydrated_imgs, centry.img)
        end
        local hydrated = {}
        for k, v in pairs(stored) do
            if k ~= "cid_refs" then
                hydrated[k] = v
            end
        end
        hydrated.inline_images = hydrated_imgs
        return hydrated
    end
    return stored
end

-- ASCII-only lowercasing so UTF-8 byte lengths remain identical to the original string.
local function ascii_lower(str)
    return (tostring(str or ""):gsub("[A-Z]", string.lower))
end

local function trim_ws(str)
    return (tostring(str or ""):gsub("^[%s\r\n]+", ""):gsub("[%s\r\n]+$", ""))
end

local function normalize_crlf(str)
    return (tostring(str or ""):gsub("\r\n", "\n"):gsub("\r", "\n"):gsub("\n", "\r\n"))
end

local function url_encode(str)
    if not str then return "" end
    return (tostring(str):gsub("([^%w%-_%.~])", function(c)
        return string.format("%%%02X", string.byte(c))
    end))
end

-- Tier 1 structural HTML containers (matched against ascii_lower mirror)
local html_splitters = {
    '<div[^>]*class=["\'][^"\']*gmail_quote',
    '<div[^>]*class=["\'][^"\']*gmail_attr',
    '<div[^>]*id=["\']appendonsend["\']',
    '<div[^>]*id=["\']divrplyfwdmsg["\']',
    '<div[^>]*id=["\']x_divrplyfwdmsg["\']',
    '<hr[^>]*tabindex=["\']%-1["\']',
    '<div[^>]*style=["\'][^"\']*border:%s*none;%s*border%-top:%s*solid',
    '<span[^>]*id=["\']olk_src_body_section["\']',
    '<div[^>]*class=["\'][^"\']*moz%-cite%-prefix',
    '<div[^>]*class=["\'][^"\']*k9mail%-quote',
    '<div[^>]*class=["\'][^"\']*protonmail_quote',
    '<blockquote[^>]*class=["\'][^"\']*proton%-quoted',
    '<div[^>]*class=["\'][^"\']*yahoo_quoted',
    '<div[^>]*class=["\'][^"\']*zmail_extra',
    '<div[^>]*class=["\'][^"\']*zm_quote',
    '<blockquote[^>]*class=["\'][^"\']*zm_quote',
    '<hr[^>]*id=["\']zwchr["\']',
    '<div[^>]*class=["\'][^"\']*ox%-[0-9a-f]+%-quote',
    '<blockquote[^>]*type=["\']cite["\']',
    '<blockquote[^>]*class=["\'][^"\']*gmail_quote',
    '<blockquote[^>]*class=["\'][^"\']*mail_quote',
    '<blockquote[^>]*id=["\']isreplycontent["\']',
    '<div[^>]*data%-marker=["\']__quoted_text__["\']',
    '<div[^>]*class=["\'][^"\']*mail_quote',
    '<div[^>]*class=["\']quote["\']',
    '<div[^>]*class=["\'][^"\']*%squote[%s"\']',
    '<hr[^>]*>[%s\r\n]*<b[^>]*>from:</b>',
    '<hr[^>]*>[%s\r\n]*<strong[^>]*>from:</strong>',
    '<hr[^>]*>[%s\r\n]*<[pd][^>]*>[%s\r\n]*<b[^>]*>from:</b>',
    '<hr[^>]*>[%s\r\n]*<[pd][^>]*>[%s\r\n]*<strong[^>]*>from:</strong>',
    '<div[^>]*>[%s\r\n]*<hr[^>]*>[%s\r\n]*<b[^>]*>from:</b>',
}

local plain_splitters = {
    '%-+ *original message *%-+',
    '______+%s*\r?\n[ \t]*from:',
    'on .- wrote:',
    'am .- schrieb',
    'le .- a \195\169crit',
    'el .- escribi\195\179',
    'il .- ha scritto',
    'op .- schreef',
    'em .- escreveu',
    'from: .-\r?\nto: ',
    '> ',
}

local CP1252_UTF8 = {
    [0x80] = "\226\130\172", [0x82] = "\226\128\154", [0x83] = "\198\146",     [0x84] = "\226\128\158",
    [0x85] = "\226\128\166", [0x86] = "\226\128\160", [0x87] = "\226\128\161", [0x88] = "\203\134",
    [0x89] = "\226\128\176", [0x8A] = "\197\160",     [0x8B] = "\226\128\185", [0x8C] = "\197\146",
    [0x8E] = "\197\189",     [0x91] = "\226\128\152", [0x92] = "\226\128\153", [0x93] = "\226\128\156",
    [0x94] = "\226\128\157", [0x95] = "\226\128\162", [0x96] = "\226\128\147", [0x97] = "\226\128\148",
    [0x98] = "\203\156",     [0x99] = "\226\132\162", [0x9A] = "\197\161",     [0x9B] = "\226\128\186",
    [0x9C] = "\197\147",     [0x9E] = "\197\190",     [0x9F] = "\197\184",
}

local function extract_charset(ct_value)
    if not ct_value or ct_value == "" then return "" end
    local lower = ascii_lower(ct_value)
    local cs = lower:match('charset%s*=%s*"([^"]+)"')
        or lower:match("charset%s*=%s*'([^']+)'")
        or lower:match("charset%s*=%s*([^;%s\r\n]+)")
    if not cs then return "" end
    return trim_ws(cs)
end

local function transcode_to_utf8(str, charset)
    local raw = tostring(str or "")
    local cs = trim_ws(ascii_lower(charset or ""))
    if cs == "" or cs == "utf-8" or cs == "utf8" or cs == "us-ascii" or cs == "ascii" or cs == "ansi_x3.4-1968" then
        return raw, true
    end

    if rspamd_util and rspamd_util.to_utf8 then
        local ok, converted = pcall(rspamd_util.to_utf8, raw, cs)
        if ok and converted then
            return tostring(converted), true
        end
    end

    if cs == "windows-1252" or cs == "cp1252" or cs == "iso-8859-1" or cs == "iso_8859-1" or cs == "latin1" or cs == "latin-1" then
        local is_cp1252 = (cs == "windows-1252" or cs == "cp1252")
        local out = raw:gsub("[\128-\255]", function(ch)
            local b = string.byte(ch)
            if is_cp1252 and CP1252_UTF8[b] then
                return CP1252_UTF8[b]
            end
            return string.char(0xC0 + math.floor(b / 64), 0x80 + (b % 64))
        end)
        return out, true
    end

    return nil, false
end

local function fallback_html_to_plain(html_sig)
    local plain = tostring(html_sig or "")
    plain = plain:gsub("<[bB][rR][^>]*>", "\r\n")
    plain = plain:gsub("</[pP]>", "\r\n")
    plain = plain:gsub("</[dD][iI][vV]>", "\r\n")
    plain = plain:gsub("</[tT][rR]>", "\r\n")
    plain = plain:gsub("<[lL][iI][^>]*>", "\r\n- ")
    plain = plain:gsub("<[^>]+>", "")
    plain = plain:gsub("&nbsp;", " "):gsub("&amp;", "&"):gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&quot;", '"')
    plain = normalize_crlf(plain)
    plain = plain:gsub("\r\n\r\n+", "\r\n\r\n")
    return trim_ws(plain)
end

local function clean_trailing_html_chunk(chunk)
    local prev
    repeat
        prev = chunk
        chunk = chunk:gsub("[%s\r\n]+$", "")
        chunk = chunk:gsub("\194\160$", "")
        chunk = chunk:gsub("&nbsp;[%s\r\n]*$", "")
        chunk = chunk:gsub("&#160;[%s\r\n]*$", "")
        chunk = chunk:gsub("<[bB][rR][^>]*>[%s\r\n]*$", "")
        chunk = chunk:gsub("<[bB][rR][^>]*>[%s\r\n]*(</[dD][iI][vV]>)$", "%1")
        chunk = chunk:gsub("<[bB][rR][^>]*>[%s\r\n]*(</[pP]>)$", "%1")

        chunk = chunk:gsub("<[pP][^>]*>[%s\r\n]*</[pP]>$", "")
        chunk = chunk:gsub("<[pP][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[pP]>$", "")
        chunk = chunk:gsub("<[pP][^>]*>[%s\r\n]*&#160;[%s\r\n]*</[pP]>$", "")
        chunk = chunk:gsub("<[pP][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[pP]>$", "")
        chunk = chunk:gsub("<[pP][^>]*>[%s\r\n]*<[bB][rR][^>]*>[%s\r\n]*</[pP]>$", "")

        chunk = chunk:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*</[dD][iI][vV]>$", "")
        chunk = chunk:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[dD][iI][vV]>$", "")
        chunk = chunk:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*&#160;[%s\r\n]*</[dD][iI][vV]>$", "")
        chunk = chunk:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[dD][iI][vV]>$", "")
        chunk = chunk:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*<[bB][rR][^>]*>[%s\r\n]*</[dD][iI][vV]>$", "")

        chunk = chunk:gsub("(</[dD][iI][vV]>)[%s\r\n]*<[bB][rR][^>]*>[%s\r\n]*$", "%1")
    until chunk == prev
    return chunk
end

local function clean_trailing_html(html, trim_whitespace)
    if not trim_whitespace then return html end
    local s = tostring(html or "")
    if #s <= 4096 then
        return clean_trailing_html_chunk(s)
    end
    local cut_hint = #s - 4096
    local aligned = s:find("<", cut_hint, true)
    if not aligned or (aligned - cut_hint) > 512 then
        aligned = cut_hint
    end
    local prefix = s:sub(1, aligned - 1)
    local tail = clean_trailing_html_chunk(s:sub(aligned))
    local out = prefix .. tail
    if #tail < 256 and #prefix > 0 then
        local c2 = math.max(1, #out - 4096)
        local a2 = out:find("<", c2, true)
        if not a2 or (a2 - c2) > 512 then a2 = c2 end
        out = out:sub(1, a2 - 1) .. clean_trailing_html_chunk(out:sub(a2))
    end
    return out
end

local function clean_trailing_plain(plain, trim_whitespace)
    if not trim_whitespace then return plain end
    local s = tostring(plain or "")
    local tail_start = math.max(1, #s - 2048)
    local prefix = s:sub(1, tail_start - 1)
    local tail = s:sub(tail_start)
    local prev
    repeat
        prev = tail
        tail = tail:gsub("[%s\r\n]+$", "")
        tail = tail:gsub("\194\160$", "")
    until tail == prev
    if tail == "" and prefix ~= "" then
        return clean_trailing_plain(prefix, true)
    end
    return prefix .. tail
end

local function is_structural_empty_tag(open_tag_lower)
    if open_tag_lower:find("%sid%s*=")
        or open_tag_lower:find("%sclass%s*=")
        or open_tag_lower:find("%sdata%-")
    then
        return true
    end
    return open_tag_lower:find("appendonsend", 1, true) ~= nil
        or open_tag_lower:find("divrplyfwd", 1, true) ~= nil
        or open_tag_lower:find("quote", 1, true) ~= nil
end

local function strip_leading_empty_html(str)
    local prev
    repeat
        prev = str
        str = str:gsub("^[%s\r\n]+", "")
        str = str:gsub("^<[bB][rR][^>]*>", "")
        local matched_block = false
        for _, pat in ipairs({
            "^<[pP][^>]*>[%s\r\n]*</[pP]>",
            "^<[pP][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[pP]>",
            "^<[pP][^>]*>[%s\r\n]*&#160;[%s\r\n]*</[pP]>",
            "^<[pP][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[pP]>",
            "^<[dD][iI][vV][^>]*>[%s\r\n]*</[dD][iI][vV]>",
            "^<[dD][iI][vV][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[dD][iI][vV]>",
            "^<[dD][iI][vV][^>]*>[%s\r\n]*&#160;[%s\r\n]*</[dD][iI][vV]>",
            "^<[dD][iI][vV][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[dD][iI][vV]>",
        }) do
            local _, e = str:find(pat)
            if e then
                local open_tag = ascii_lower(str:match("^<[^>]+>"))
                if not is_structural_empty_tag(open_tag) then
                    str = str:sub(e + 1)
                    matched_block = true
                    break
                end
            end
        end
        if matched_block then
            -- Continue loop cleanly.
        end
    until str == prev
    return str
end

local function is_attribution_text(plain_line)
    local s = trim_ws(ascii_lower(plain_line))
    if s == "" or #s > 300 or s:find("\n", 1, true) then
        return false
    end
    s = s:gsub("[%s]+", " ")
    if s:match("^%-+ *original message *%-+$")
        or s:match("^%-+ *urspr\195\188ngliche nachricht *%-+$")
        or s:match("^%-+ *ursprungliche nachricht *%-+$")
        or s:match("^%-+ *message d'origine *%-+$")
        or s:match("^%-+ *mensaje original *%-+$")
        or s:match("^%-+ *forwarded message *%-+$")
        or s:match("^begin forwarded message:?$")
    then
        return true
    end
    if s:match("^on .+ wrote:$")
        or s:match("^am .+ schrieb[^:]*:$")
        or s:match("^le .+ a \195\169crit%s*:$")
        or s:match("^le .+ a ecrit%s*:$")
        or s:match("^el .+ escribi\195\179:$")
        or s:match("^el .+ escribio:$")
        or s:match("^il .+ ha scritto%s*:$")
        or s:match("^op .+ schreef[^:]*:$")
        or s:match("^em .+ escreveu:$")
    then
        return true
    end
    return false
end

local function strip_html_tags_inline(frag)
    local t = tostring(frag or ""):gsub("<[^>]+>", " ")
    t = t:gsub("&nbsp;", " "):gsub("&#160;", " "):gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&amp;", "&"):gsub("&eacute;", "\195\169"):gsub("&oacute;", "\195\179")
    return trim_ws(t:gsub("[%s\r\n]+", " "))
end

local function backtrack_html_attribution(lower_s, best_s)
    local win_start = math.max(1, best_s - 420)
    local win = lower_s:sub(win_start, best_s - 1)
    -- Peel off trailing whitespace / <br> spacers between attribution and quote block
    local trimmed_end = #win
    while trimmed_end > 0 do
        local sub = win:sub(1, trimmed_end)
        local ws_s = sub:find("[%s\r\n]+$")
        if ws_s then
            trimmed_end = ws_s - 1
        else
            local br_s = sub:find("<br[^>]*>$")
            if br_s then
                trimmed_end = br_s - 1
            else
                break
            end
        end
    end
    if trimmed_end == 0 then return best_s end

    local sub = win:sub(1, trimmed_end)
    -- Case 1: Attribution is inside an atomic <div...>...</div > or <p...>...</p>
    local close_tag = sub:match("</(div)>$") or sub:match("</(p)>$")
    if close_tag then
        local last_open = nil
        local search_p = 1
        local tag_pat = "<" .. close_tag .. "[^>]*>"
        while true do
            local os_idx = sub:find(tag_pat, search_p)
            if not os_idx then break end
            last_open = os_idx
            search_p = os_idx + 1
        end
        if last_open then
            local candidate = sub:sub(last_open)
            -- Reject if another closing div/p sits inside before the final close tag
            local inner = candidate:sub(1, #candidate - (#close_tag + 3))
            if not inner:find("</div", 1, true) and not inner:find("</p", 1, true) then
                if is_attribution_text(strip_html_tags_inline(inner)) then
                    return win_start + last_open - 1
                end
            end
        end
    end

    -- Case 2: Bare text after last block tag / <br> / newline
    local boundary_end = 0
    local pos = 1
    while true do
        local _, e = sub:find("<br[^>]*>", pos)
        if not e then break end
        if e > boundary_end then boundary_end = e end
        pos = e + 1
    end
    for _, pat in ipairs({ "</p>", "</div>", "<body[^>]*>", "<hr[^>]*>" }) do
        local p2 = 1
        while true do
            local _, e = sub:find(pat, p2)
            if not e then break end
            if e > boundary_end then boundary_end = e end
            p2 = e + 1
        end
    end
    local tail_frag = sub:sub(boundary_end + 1)
    local lead_ws = tail_frag:match("^[%s\r\n]*")
    local frag_offset = boundary_end + 1 + (lead_ws and #lead_ws or 0)
    local plain_cand = strip_html_tags_inline(sub:sub(frag_offset))
    if is_attribution_text(plain_cand) then
        return win_start + frag_offset - 1
    end

    return best_s
end

local function find_html_split_pos(html_str, custom_splitters)
    local lower_s = ascii_lower(html_str)
    local patterns = custom_splitters or html_splitters
    local best_s = nil

    for _, pattern in ipairs(patterns) do
        local pat_l = ascii_lower(pattern)
        local s = string.find(lower_s, pat_l)
        if s and (not best_s or s < best_s) then
            best_s = s
        end
    end

    if best_s then
        return backtrack_html_attribution(lower_s, best_s)
    end

    -- Tier 2: bounded attribution scan (no cross-paragraph or cross-<br> matching)
    local anchors = {
        { pat = "wrote:", expand_colon = false },
        { pat = "schrieb", expand_colon = true },
        { pat = "a \195\169crit", expand_colon = true },
        { pat = "a ecrit", expand_colon = true },
        { pat = "escribi\195\179", expand_colon = true },
        { pat = "escribio", expand_colon = true },
        { pat = "ha scritto", expand_colon = true },
        { pat = "schreef", expand_colon = true },
        { pat = "escreveu", expand_colon = true },
        { pat = "original message", expand_colon = false },
    }
    local tier2_best = nil
    for _, spec in ipairs(anchors) do
        local a_s, a_e = lower_s:find(spec.pat, 1, true)
        while a_s do
            local end_pos = a_e
            local span_valid = true
            if spec.expand_colon then
                local colon_pos = lower_s:find(":", a_e, true)
                if colon_pos and (colon_pos - a_e) <= 100 then
                    local between = lower_s:sub(a_e, colon_pos)
                    if between:find("</p>", 1, true) or between:find("</div>", 1, true) or between:find("<br", 1, true) or between:find("\n", 1, true) then
                        span_valid = false
                    else
                        end_pos = colon_pos
                    end
                else
                    span_valid = false
                end
            end

            if span_valid then
                local win_start = math.max(1, a_s - 280)
                local slice = lower_s:sub(win_start, math.min(#lower_s, end_pos + 20))
                local rel_anchor_end = end_pos - win_start + 1
                local head_part = slice:sub(1, rel_anchor_end)
                -- Find nearest structural break inside head_part before anchor
                local cut_rel = 1
                for _, brk in ipairs({ "</p>", "</div>", "<br[^>]*>", "<body[^>]*>", "<hr[^>]*>", "\r?\n[%s]*\r?\n" }) do
                    local p = 1
                    while true do
                        local _, e = head_part:find(brk, p)
                        if not e then break end
                        if (e + 1) > cut_rel then cut_rel = e + 1 end
                        p = e + 1
                    end
                end
                -- Also check if enclosed inside <p...> or <div...> starting after cut_rel
                local local_slice = head_part:sub(cut_rel)
                local container_rel = nil
                for _, cpat in ipairs({ "<p[^>]*>", "<div[^>]*>" }) do
                    local p = 1
                    while true do
                        local cs_idx, ce_idx = local_slice:find(cpat, p)
                        if not cs_idx then break end
                        container_rel = ce_idx + 1
                        p = cs_idx + 1
                    end
                end
                local text_start_rel = cut_rel + (container_rel and (container_rel - 1) or 0)
                local raw_span = head_part:sub(text_start_rel)
                local lead_ws = raw_span:match("^[%s\r\n]*")
                local cand_pos = win_start + text_start_rel + (lead_ws and #lead_ws or 0) - 1
                local cand_plain = strip_html_tags_inline(head_part:sub(text_start_rel))
                if is_attribution_text(cand_plain) then
                    if container_rel then
                        local pre_tag = local_slice:sub(1, container_rel - 1)
                        local open_tag_start = pre_tag:match(".*()<[pd]")
                        if open_tag_start then
                            cand_pos = win_start + cut_rel + open_tag_start - 2
                        end
                    end
                    if not tier2_best or cand_pos < tier2_best then
                        tier2_best = cand_pos
                    end
                    break
                end
            end
            a_s, a_e = lower_s:find(spec.pat, end_pos + 1, true)
        end
    end
    return tier2_best
end

local function find_plain_split_pos(plain_str, custom_splitters)
    if custom_splitters and custom_splitters ~= plain_splitters then
        local lower_s = ascii_lower(plain_str)
        local best_s = nil
        for _, pat in ipairs(custom_splitters) do
            local s = string.find(lower_s, ascii_lower(pat))
            if s and (not best_s or s < best_s) then best_s = s end
        end
        return best_s
    end

    local lower_s = ascii_lower(plain_str)
    local lines = {}
    local idx = 1
    while idx <= #lower_s do
        local nl_pos = lower_s:find("\n", idx, true)
        local line_end = nl_pos or #lower_s
        local raw_line = lower_s:sub(idx, line_end)
        local stripped = raw_line:gsub("[\r\n]+$", "")
        table.insert(lines, { start_pos = idx, text = stripped })
        if not nl_pos then break end
        idx = nl_pos + 1
    end

    local tier2_quote_pos = nil
    for i, entry in ipairs(lines) do
        local t = entry.text
        local t_trim = trim_ws(t)

        -- Ignore lines already inside an older `>` quoted block when picking Tier 1 split point
        local is_quoted = (t:match("^%s*>") ~= nil)
        if not is_quoted and t_trim ~= "" then
            if is_attribution_text(t_trim) then
                return entry.start_pos
            end

            -- Outlook desktop underscore divider followed by From:
            if t_trim:match("^______+$") and lines[i + 1] then
                if trim_ws(lines[i + 1].text):match("^from:%s*%S") then
                    return entry.start_pos
                end
            end

            -- Consecutive From: / Sent|Date|To: headers (Outlook/Apple forward or reply)
            if t_trim:match("^from:%s*%S") and lines[i + 1] then
                local nxt = trim_ws(lines[i + 1].text)
                if nxt:match("^sent:%s*%S") or nxt:match("^date:%s*%S") or nxt:match("^to:%s*%S") then
                    return entry.start_pos
                end
            end

            -- 2-line wrapped attribution (line 1 must not end with a sentence period)
            if i > 1 and not lines[i - 1].text:match("^%s*>") then
                local prev_t = trim_ws(lines[i - 1].text)
                if prev_t ~= "" and not prev_t:match("%.$") and #prev_t <= 220 then
                    if prev_t:match("^on ") or prev_t:match("^am ") or prev_t:match("^le ")
                        or prev_t:match("^el ") or prev_t:match("^il ") or prev_t:match("^op ") or prev_t:match("^em ")
                    then
                        local combined = prev_t .. " " .. t_trim
                        if is_attribution_text(combined) then
                            return lines[i - 1].start_pos
                        end
                    end
                end
            end
        elseif is_quoted and not tier2_quote_pos then
            if t:match("^%s*>+%s") or t:match("^%s*>+$") then
                tier2_quote_pos = entry.start_pos
            end
        end
    end

    return tier2_quote_pos
end

local function remove_balanced_outlook_mobile_divs(str)
    local out = tostring(str or "")
    while true do
        local lower_out = ascii_lower(out)
        local s, e = lower_out:find('<div[^>]*id=["\']ms%-outlook%-mobile%-signature["\'][^>]*>')
        if not s or not e then
            break
        end
        local depth = 1
        local pos = e + 1
        local close_end = nil
        while pos <= #lower_out do
            local tag_s, tag_e = lower_out:find("</?div[%s>]", pos)
            if not tag_s then
                break
            end
            if lower_out:sub(tag_s, tag_s + 1) == "</" then
                depth = depth - 1
                local gt_pos = lower_out:find(">", tag_e, true)
                local end_idx = gt_pos or tag_e
                if depth == 0 then
                    close_end = end_idx
                    break
                end
                pos = end_idx + 1
            else
                depth = depth + 1
                pos = tag_e + 1
            end
        end
        if close_end then
            out = out:sub(1, s - 1) .. out:sub(close_end + 1)
        else
            break
        end
    end
    return out
end

local function remove_case_insensitive_spans(str, patterns)
    local out = tostring(str or "")
    local lower_out = ascii_lower(out)
    for _, pat in ipairs(patterns) do
        while true do
            local s, e = lower_out:find(pat)
            if not s or not e then
                break
            end
            out = out:sub(1, s - 1) .. out:sub(e + 1)
            lower_out = lower_out:sub(1, s - 1) .. lower_out:sub(e + 1)
        end
    end
    return out
end

local MOBILE_HTML_PATTERNS = {
    '<div[^>]*>[^<\r\n]*sent from my [^<]+</div>',
    '<div[^>]*>[^<\r\n]*get outlook for [^<]+</div>',
    '<div[^>]*>[^<\r\n]*sent from proton mail[^<]*</div>',
    '<div[^>]*>[^<\r\n]*sent with proton mail[^<]*</div>',
    '<div[^>]*>[^<\r\n]*sent from yahoo mail[^<]*</div>',
    '<div[^>]*>[^<\r\n]*sent with spark[^<]*</div>',
    '<div[^>]*>[^<\r\n]*sent from bluemail[^<]*</div>',
    '<div[^>]*>[^<\r\n]*sent from mail for windows[^<]*</div>',
    '<p[^>]*>[^<\r\n]*sent from my [^<]+</p>',
    '<p[^>]*>[^<\r\n]*get outlook for [^<]+</p>',
    '<br[^>]*>[%s\r\n]*sent from my [^<\r\n]+',
    '<br[^>]*>[%s\r\n]*get outlook for [^<\r\n]+',
    '\r?\nsent from my [^\r\n<]+',
    '\r?\nget outlook for [^\r\n<]+',
}

local MOBILE_PLAIN_PATTERNS = {
    '\r?\nsent from my [^\r\n]+',
    '\r?\nget outlook for [^\r\n]+',
    '\r?\nsent from proton mail[^\r\n]*',
    '\r?\nsent with proton mail[^\r\n]*',
    '\r?\nsent from yahoo mail[^\r\n]*',
    '\r?\nsent with spark[^\r\n]*',
    '\r?\nsent from bluemail[^\r\n]*',
    '\r?\nsent from mail for windows[^\r\n]*',
    '^sent from my [^\r\n]+\r?\n?',
    '^get outlook for [^\r\n]+\r?\n?',
}

local function strip_mobile_signoffs_chunk(chunk, is_html)
    local out = tostring(chunk or "")
    if is_html then
        out = remove_balanced_outlook_mobile_divs(out)
        return remove_case_insensitive_spans(out, MOBILE_HTML_PATTERNS)
    end
    return remove_case_insensitive_spans(out, MOBILE_PLAIN_PATTERNS)
end

local function strip_mobile_signoffs(str, is_html)
    local s = tostring(str or "")
    if #s <= MOBILE_STRIP_TAIL_BYTES then
        return strip_mobile_signoffs_chunk(s, is_html)
    end
    local cut_hint = #s - MOBILE_STRIP_TAIL_BYTES + 1
    local aligned = cut_hint
    if is_html then
        local lt_pos = s:find("<", cut_hint, true)
        if lt_pos and (lt_pos - cut_hint) <= 512 then
            aligned = lt_pos
        end
    else
        local nl_pos = s:find("\n", cut_hint, true)
        if nl_pos and nl_pos < #s and (nl_pos - cut_hint) <= 512 then
            aligned = nl_pos + 1
        end
    end
    local prefix = s:sub(1, aligned - 1)
    local tail = strip_mobile_signoffs_chunk(s:sub(aligned), is_html)
    return prefix .. tail
end

local function find_quote_guard_pos(str, is_html)
    if is_html then
        local pos = find_html_split_pos(str, html_splitters)
        local lower_s = ascii_lower(str)
        local bq_pos = lower_s:find("<blockquote", 1, true)
        if bq_pos and (not pos or bq_pos < pos) then
            pos = bq_pos
        end
        return pos
    end
    return find_plain_split_pos(str, plain_splitters)
end

local function strip_mobile_signoffs_guarded(str, is_html)
    local s = tostring(str or "")
    local guard_pos = find_quote_guard_pos(s, is_html)
    if guard_pos then
        local head = strip_mobile_signoffs(s:sub(1, guard_pos - 1), is_html)
        return head .. s:sub(guard_pos)
    end
    return strip_mobile_signoffs(s, is_html)
end

local function splice_body_logic(decoded_payload, splitters, signature, is_html, is_reply, opts_flags, task)
    local trim_whitespace = opts_flags.trim_whitespace
    local strip_device_signatures = opts_flags.strip_device_signatures
    local spliced = tostring(decoded_payload or "")

    local html_spacer_top = '\r\n<div data-osw-sig="1" style="display:block; clear:both; margin-top: 12px;">\r\n'
    local html_spacer_bottom = '\r\n</div>\r\n<br>\r\n'

    if is_reply then
        local custom_arg = nil
        if is_html and splitters and splitters ~= html_splitters then
            custom_arg = splitters
        elseif (not is_html) and splitters and splitters ~= plain_splitters then
            custom_arg = splitters
        end

        local best_s = is_html
            and find_html_split_pos(spliced, custom_arg)
            or find_plain_split_pos(spliced, custom_arg)

        if best_s then
            local before = string.sub(spliced, 1, best_s - 1)
            local after = string.sub(spliced, best_s)

            if strip_device_signatures then
                before = strip_mobile_signoffs(before, is_html)
            end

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
            if task then
                rspamd_logger.infox(task, "OpenSigWeave: Successfully injected inline reply signature.")
            end
            return spliced, true
        end
    end

    if is_html then
        local last_body_s = nil
        for s in string.gmatch(ascii_lower(spliced), "()</body>") do last_body_s = s end
        local clean_sig = trim_whitespace and clean_trailing_html(signature, true):gsub("^[%s\r\n]+", "") or signature

        if last_body_s then
            local before = string.sub(spliced, 1, last_body_s - 1)
            if strip_device_signatures then
                before = strip_mobile_signoffs_guarded(before, true)
            end
            before = clean_trailing_html(before, trim_whitespace)
            local after = string.sub(spliced, last_body_s)
            spliced = before .. html_spacer_top .. clean_sig .. html_spacer_bottom .. after
        else
            local body_part = spliced
            if strip_device_signatures then
                body_part = strip_mobile_signoffs_guarded(body_part, true)
            end
            spliced = clean_trailing_html(body_part, trim_whitespace) .. html_spacer_top .. clean_sig .. html_spacer_bottom
        end
    else
        local body_part = spliced
        if strip_device_signatures then
            body_part = strip_mobile_signoffs_guarded(body_part, false)
        end
        local clean_sig = trim_whitespace and clean_trailing_plain(signature, true):gsub("^[%s\r\n]+", "") or signature
        spliced = clean_trailing_plain(body_part, trim_whitespace) .. "\r\n\r\n" .. clean_sig .. "\r\n"
    end
    if task then
        rspamd_logger.infox(task, "OpenSigWeave: Successfully appended new email signature to bottom.")
    end
    return spliced, true
end

local function unfold_headers(hdr_str)
    return (hdr_str:gsub("\r?\n([ \t]+)", " "))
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
    local lower_ct = ascii_lower(ct_value)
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
            -- Replaced below with quoted-printable.
        elseif lname == "content-type" then
            saw_ct = true
            local clean_ct = hdr_block:gsub("[\r\n]+$", "")
            if ascii_lower(clean_ct):find("charset%s*=") then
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
    local enc = trim_ws(ascii_lower(encoding or "7bit"))
    local raw_str = tostring(raw_payload or "")
    if enc == "" or enc == "7bit" or enc == "8bit" or enc == "binary" then
        return raw_str, true
    elseif enc:find("base64", 1, true) then
        if trim_ws(raw_str) == "" then
            return "", true
        end
        local dec = rspamd_util.decode_base64(raw_str)
        if not dec then
            return nil, false
        end
        return tostring(dec), true
    elseif enc:find("quoted-printable", 1, true) then
        local dec = rspamd_util.decode_qp(raw_str)
        if not dec then
            return nil, false
        end
        return tostring(dec), true
    end
    return nil, false
end

local function encode_qp_payload(str)
    local crlf_str = normalize_crlf(str)
    local enc = rspamd_util.encode_qp(crlf_str, 76)
    local out = enc and tostring(enc) or crlf_str
    return (out:gsub("[%s\r\n]+$", ""))
end

local function wrap_base64_76(b64_str)
    local cleaned = tostring(b64_str or ""):gsub("%s+", "")
    if cleaned == "" then return "" end
    local lines = {}
    local pos = 1
    while pos <= #cleaned do
        table.insert(lines, cleaned:sub(pos, pos + 75))
        pos = pos + 76
    end
    return table.concat(lines, "\r\n")
end

local function has_inline_images(ctx)
    return ctx and type(ctx.inline_images) == "table" and #ctx.inline_images > 0
end

local function sanitize_mime_param(val, fallback)
    local cleaned = tostring(val or fallback or "asset"):gsub('[\\"\r\n;<>]', "_")
    if cleaned == "" then return fallback or "asset" end
    return cleaned
end

local function build_cid_part(img)
    local cid = sanitize_mime_param(img.cid, "asset@opensigweave.cid")
    local fname = sanitize_mime_param(img.filename, "asset.png")
    local ctype = sanitize_mime_param(img.content_type, "application/octet-stream")
    local b64_wrapped = wrap_base64_76(img.data_base64 or "")
    return 'Content-Type: ' .. ctype .. '; name="' .. fname .. '"\r\n' ..
        'Content-Transfer-Encoding: base64\r\n' ..
        'Content-ID: <' .. cid .. '>\r\n' ..
        'Content-Disposition: inline; filename="' .. fname .. '"\r\n\r\n' ..
        b64_wrapped
end

local function build_related_wrapper(html_part_hdrs, html_qp_body, inline_images)
    local rel_boundary = "----OpenSigWeaveRel" .. rspamd_util.random_hex(12)
    local parts = {
        "--" .. rel_boundary .. "\r\n" .. html_part_hdrs .. "\r\n\r\n" .. html_qp_body .. "\r\n"
    }
    for _, img in ipairs(inline_images or {}) do
        if type(img) == "table" and img.cid and img.data_base64 and img.data_base64 ~= "" then
            table.insert(parts, "--" .. rel_boundary .. "\r\n" .. build_cid_part(img) .. "\r\n")
        end
    end
    table.insert(parts, "--" .. rel_boundary .. "--\r\n")
    local related_ct = 'multipart/related; type="text/html"; boundary="' .. rel_boundary .. '"'
    return related_ct, table.concat(parts, "")
end

local function escape_plain_for_html(str)
    return normalize_crlf(str):gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub("\r\n", "<br>\r\n")
end

local function build_upgraded_plain_to_alt(utf8_body, ctx)
    local working = tostring(utf8_body or "")
    if ctx.flags.trim_whitespace then
        working = trim_ws(working)
    end

    local spliced_plain = splice_body_logic(working, plain_splitters, ctx.plain_sig, false, ctx.is_reply, ctx.flags, ctx.task)
    local html_spacer_top = '\r\n<div data-osw-sig="1" style="display:block; clear:both; margin-top: 12px;">\r\n'
    local html_spacer_bottom = '\r\n</div>\r\n<br>\r\n'
    local clean_html_sig = ctx.flags.trim_whitespace
        and clean_trailing_html(ctx.html_sig, true):gsub("^[%s\r\n]+", "")
        or ctx.html_sig

    local split_pos = ctx.is_reply and find_plain_split_pos(working, plain_splitters) or nil
    local html_inner
    if split_pos then
        local before = working:sub(1, split_pos - 1)
        local after = working:sub(split_pos)
        if ctx.flags.strip_device_signatures then
            before = strip_mobile_signoffs(before, false)
        end
        if ctx.flags.trim_whitespace then
            before = clean_trailing_plain(before, true)
            after = after:gsub("^[%s\r\n]+", "")
        end
        local escaped_before = escape_plain_for_html(before)
        local escaped_after = escape_plain_for_html(after)
        html_inner = escaped_before .. html_spacer_top .. clean_html_sig .. html_spacer_bottom .. escaped_after
    else
        local working_for_html = working
        if ctx.flags.strip_device_signatures then
            working_for_html = strip_mobile_signoffs_guarded(working_for_html, false)
        end
        if ctx.flags.trim_whitespace then
            working_for_html = clean_trailing_plain(working_for_html, true)
        end
        html_inner = escape_plain_for_html(working_for_html) .. html_spacer_top .. clean_html_sig .. html_spacer_bottom
    end

    local spliced_html = "<!DOCTYPE html>\r\n<html>\r\n<body>\r\n" .. html_inner .. "\r\n</body>\r\n</html>"
    local qp_plain = encode_qp_payload(spliced_plain)
    local qp_html = encode_qp_payload(spliced_html)
    local boundary = "----OpenSigWeaveAlt" .. rspamd_util.random_hex(12)

    local html_section
    if has_inline_images(ctx) then
        local base_html_hdrs = 'Content-Type: text/html; charset="utf-8"\r\nContent-Transfer-Encoding: quoted-printable'
        local rel_ct, rel_body = build_related_wrapper(base_html_hdrs, qp_html, ctx.inline_images)
        html_section = "Content-Type: " .. rel_ct .. "\r\nContent-Transfer-Encoding: 7bit\r\n\r\n" .. rel_body
    else
        html_section = 'Content-Type: text/html; charset="utf-8"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n' .. qp_html .. "\r\n"
    end

    local new_multipart_body = "--" .. boundary .. "\r\n" ..
        'Content-Type: text/plain; charset="utf-8"\r\n' ..
        "Content-Transfer-Encoding: quoted-printable\r\n\r\n" ..
        qp_plain .. "\r\n" ..
        "--" .. boundary .. "\r\n" ..
        html_section ..
        "--" .. boundary .. "--\r\n"

    return 'multipart/alternative; boundary="' .. boundary .. '"', new_multipart_body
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

local function is_protected_or_attachment_part(part_ct_lower, part_disp_lower, parent_ct_lower)
    if part_disp_lower:match("^%s*attachment")
        or part_disp_lower:find("filename%s*=")
        or part_disp_lower:find("filename%*=")
        or part_ct_lower:find("name%s*=")
        or part_ct_lower:find("name%*=")
    then
        return true
    end
    -- Untyped children inside multipart/digest default to message/rfc822 (RFC 2046)
    if part_ct_lower == "" and parent_ct_lower:find("multipart/digest", 1, true) then
        return true
    end
    if part_ct_lower:find("multipart/signed", 1, true)
        or part_ct_lower:find("multipart/encrypted", 1, true)
        or part_ct_lower:find("multipart/report", 1, true)
        or part_ct_lower:find("multipart/digest", 1, true)
        or part_ct_lower:find("message/rfc822", 1, true)
        or part_ct_lower:find("text/calendar", 1, true)
        or part_ct_lower:find("application/ics", 1, true)
        or part_ct_lower:find("application/pkcs7", 1, true)
        or part_ct_lower:find("application/pgp", 1, true)
    then
        return true
    end
    return false
end

local function mixed_has_html_sibling(body_str, delim, parent_lower)
    local first_s, first_e = find_next_boundary(body_str, delim, 1)
    if not first_s then return false end
    local cur_s, cur_e = first_s, first_e
    while cur_s do
        local rest_start = cur_e + 1
        if body_str:sub(rest_start, rest_start + 1) == "--" then
            break
        end
        local line_end = body_str:find("\n", rest_start, true)
        if not line_end then break end
        local part_start = line_end + 1
        local next_s, next_e = find_next_boundary(body_str, delim, part_start)
        if not next_s then break end
        local part_raw = body_str:sub(part_start, next_s - 1)
        local part_hdrs = split_headers_and_body(part_raw)
        local unfolded = unfold_headers(part_hdrs)
        local pct = ascii_lower(extract_header_value(unfolded, "content-type") or "")
        local pdisp = ascii_lower(extract_header_value(unfolded, "content-disposition") or "")
        if not is_protected_or_attachment_part(pct, pdisp, parent_lower) then
            if pct:find("text/html", 1, true)
                or pct:find("multipart/alternative", 1, true)
                or pct:find("multipart/related", 1, true)
            then
                return true
            end
        end
        cur_s, cur_e = next_s, next_e
    end
    return false
end

local function collect_existing_content_ids(body_str, delim)
    local existing = {}
    local first_s, first_e = find_next_boundary(body_str, delim, 1)
    if not first_s then return existing end
    local cur_s, cur_e = first_s, first_e
    while cur_s do
        local rest_start = cur_e + 1
        if body_str:sub(rest_start, rest_start + 1) == "--" then break end
        local line_end = body_str:find("\n", rest_start, true)
        if not line_end then break end
        local part_start = line_end + 1
        local next_s, next_e = find_next_boundary(body_str, delim, part_start)
        if not next_s then break end
        local part_hdrs = split_headers_and_body(body_str:sub(part_start, next_s - 1))
        local cid_val = extract_header_value(unfold_headers(part_hdrs), "content-id")
        if cid_val then
            local clean_cid = trim_ws(cid_val):gsub("^<", ""):gsub(">$", "")
            if clean_cid ~= "" then existing[ascii_lower(clean_cid)] = true end
        end
        cur_s, cur_e = next_s, next_e
    end
    return existing
end

local function process_multipart_body(body_str, boundary, ctx, state, parent_ct_lower)
    if not boundary or boundary == "" then
        return body_str
    end

    local delim = "--" .. boundary
    local first_s, first_e = find_next_boundary(body_str, delim, 1)
    if not first_s then
        return body_str
    end

    local parent_lower = parent_ct_lower or ""
    local parent_is_mixed = parent_lower:find("multipart/mixed", 1, true) ~= nil
    local parent_is_related = parent_lower:find("multipart/related", 1, true) ~= nil
    local can_upgrade_mixed_plain = parent_is_mixed
        and (ctx.html_sig and ctx.html_sig ~= "")
        and not mixed_has_html_sibling(body_str, delim, parent_lower)
    local existing_cids = parent_is_related and has_inline_images(ctx) and collect_existing_content_ids(body_str, delim) or {}
    local appended_related_cids = false

    local pieces = { body_str:sub(1, first_s - 1) }
    local cur_s, cur_e = first_s, first_e

    while cur_s do
        local rest_start = cur_e + 1
        local is_closing = (body_str:sub(rest_start, rest_start + 1) == "--")
        if is_closing then
            if parent_is_related and state.html_done and has_inline_images(ctx) and not state.inline_images_attached and not appended_related_cids then
                local extra_parts = {}
                for _, img in ipairs(ctx.inline_images) do
                    if type(img) == "table" and img.cid and img.data_base64 and img.data_base64 ~= "" then
                        local cid_key = ascii_lower(img.cid)
                        if not existing_cids[cid_key] then
                            existing_cids[cid_key] = true
                            table.insert(extra_parts, delim .. "\r\n" .. build_cid_part(img) .. "\r\n")
                        end
                    end
                end
                if #extra_parts > 0 then
                    table.insert(pieces, table.concat(extra_parts, ""))
                    state.inline_images_attached = true
                end
                appended_related_cids = true
            end
            table.insert(pieces, body_str:sub(cur_s))
            break
        end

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
        local part_ct_lower = ascii_lower(part_ct)
        local part_disp = ascii_lower(extract_header_value(unfolded, "content-disposition") or "")
        local part_cte = extract_header_value(unfolded, "content-transfer-encoding") or "7bit"

        if is_protected_or_attachment_part(part_ct_lower, part_disp, parent_lower) then
            table.insert(pieces, part_raw)
        elseif part_ct_lower:find("multipart/", 1, true) then
            local sub_boundary = extract_boundary(part_ct)
            if sub_boundary then
                local updated_sub_body = process_multipart_body(part_body, sub_boundary, ctx, state, part_ct_lower)
                table.insert(pieces, part_hdrs .. hdr_sep .. updated_sub_body)
            else
                table.insert(pieces, part_raw)
            end
        elseif part_ct_lower:find("text/html", 1, true) and not state.html_done then
            local decoded, dec_ok = decode_payload(part_body, part_cte)
            if dec_ok then
                local utf8_body, cs_ok = transcode_to_utf8(decoded, extract_charset(part_ct))
                if cs_ok then
                    local spliced = splice_body_logic(utf8_body, html_splitters, ctx.html_sig, true, ctx.is_reply, ctx.flags, ctx.task)
                    local encoded = encode_qp_payload(spliced)
                    local new_hdrs = rewrite_part_headers_utf8_qp(part_hdrs, "html")
                    if has_inline_images(ctx) and not parent_is_related then
                        local rel_ct, rel_body = build_related_wrapper(new_hdrs, encoded, ctx.inline_images)
                        table.insert(pieces, "Content-Type: " .. rel_ct .. "\r\nContent-Transfer-Encoding: 7bit\r\n\r\n" .. rel_body)
                        state.inline_images_attached = true
                    else
                        table.insert(pieces, new_hdrs .. "\r\n\r\n" .. encoded)
                    end
                    state.html_done = true
                    state.modified = true
                else
                    if ctx.task then
                        rspamd_logger.warnx(ctx.task, "OpenSigWeave: skipping text/html part with unsupported charset (%s)", extract_charset(part_ct))
                    end
                    table.insert(pieces, part_raw)
                end
            else
                if ctx.task then
                    rspamd_logger.warnx(ctx.task, "OpenSigWeave: skipping text/html part after %s decode failure", part_cte)
                end
                table.insert(pieces, part_raw)
            end
        elseif (part_ct_lower == "" or part_ct_lower:find("text/plain", 1, true)) and not state.plain_done then
            local decoded, dec_ok = decode_payload(part_body, part_cte)
            if dec_ok then
                local utf8_body, cs_ok = transcode_to_utf8(decoded, extract_charset(part_ct))
                if cs_ok then
                    if can_upgrade_mixed_plain and not state.html_done then
                        if ctx.task then
                            rspamd_logger.infox(ctx.task, "OpenSigWeave: Upgrading text/plain inside multipart/mixed to nested multipart/alternative.")
                        end
                        local alt_ct, alt_body = build_upgraded_plain_to_alt(utf8_body, ctx)
                        table.insert(pieces, "Content-Type: " .. alt_ct .. "\r\nContent-Transfer-Encoding: 7bit\r\n\r\n" .. alt_body)
                        state.plain_done = true
                        state.html_done = true
                        if has_inline_images(ctx) then
                            state.inline_images_attached = true
                        end
                        state.modified = true
                    else
                        local spliced = splice_body_logic(utf8_body, plain_splitters, ctx.plain_sig, false, ctx.is_reply, ctx.flags, ctx.task)
                        local encoded = encode_qp_payload(spliced)
                        local new_hdrs = rewrite_part_headers_utf8_qp(part_hdrs, "plain")
                        table.insert(pieces, new_hdrs .. "\r\n\r\n" .. encoded)
                        state.plain_done = true
                        state.modified = true
                    end
                else
                    if ctx.task then
                        rspamd_logger.warnx(ctx.task, "OpenSigWeave: skipping text/plain part with unsupported charset (%s)", extract_charset(part_ct))
                    end
                    table.insert(pieces, part_raw)
                end
            else
                if ctx.task then
                    rspamd_logger.warnx(ctx.task, "OpenSigWeave: skipping text/plain part after %s decode failure", part_cte)
                end
                table.insert(pieces, part_raw)
            end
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
            local lname = ascii_lower(line:match("^([A-Za-z0-9%-]+):"))
            if lname == "content-type" and new_ct then
                skip_mode = true
                table.insert(out, "Content-Type: " .. new_ct .. "\r\n")
                has_ct = true
            elseif lname == "content-transfer-encoding" and new_cte then
                skip_mode = true
                table.insert(out, "Content-Transfer-Encoding: " .. new_cte .. "\r\n")
                has_cte = true
            elseif lname == "content-length" or lname == "x-opensigweave-injected" then
                skip_mode = true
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

    if new_ct and not has_ct then
        table.insert(out, "Content-Type: " .. new_ct .. "\r\n")
    end
    if new_cte and not has_cte then
        table.insert(out, "Content-Transfer-Encoding: " .. new_cte .. "\r\n")
    end
    if ensure_mime_version and not has_mime_version then
        table.insert(out, "MIME-Version: 1.0\r\n")
    end
    table.insert(out, "X-OpenSigWeave-Injected: 1\r\n")

    return table.concat(out, ""):gsub("[\r\n]+$", ""), has_mime_version
end

local function transform_message(raw_headers, raw_body, ct_header, cte_header, ctx)
    local ct_lower = ascii_lower(ct_header or "")
    local is_multipart = ct_lower:find("multipart/", 1, true) ~= nil
    local is_flat_html = (not is_multipart) and (ct_lower:find("text/html", 1, true) ~= nil)
    local is_flat_plain = (not is_multipart) and (not is_flat_html) and (ct_lower == "" or ct_lower:find("text/plain", 1, true) ~= nil)

    if is_flat_plain then
        local decoded, dec_ok = decode_payload(raw_body, cte_header)
        if not dec_ok then
            if ctx.task then
                rspamd_logger.warnx(ctx.task, "OpenSigWeave: skipping flat text/plain message after %s decode failure", cte_header)
            end
            return false, nil, nil
        end
        local utf8_body, cs_ok = transcode_to_utf8(decoded, extract_charset(ct_header))
        if not cs_ok then
            if ctx.task then
                rspamd_logger.warnx(ctx.task, "OpenSigWeave: skipping flat text/plain message with unsupported charset (%s)", extract_charset(ct_header))
            end
            return false, nil, nil
        end

        if ctx.task then
            rspamd_logger.infox(ctx.task, "OpenSigWeave: Upgrading flat text/plain message to multipart/alternative.")
        end
        local new_ct, new_multipart_body = build_upgraded_plain_to_alt(utf8_body, ctx)
        local new_headers_str, had_mime_ver = rewrite_top_headers(raw_headers, new_ct, "7bit", true)
        local add_headers = {
            ['Content-Type'] = { value = new_ct, order = 1 },
            ['Content-Transfer-Encoding'] = { value = '7bit', order = 1 },
            ['X-OpenSigWeave-Injected'] = { value = '1', order = 1 },
        }
        if not had_mime_ver then
            add_headers['MIME-Version'] = { value = '1.0', order = 1 }
        end

        return true, new_headers_str .. "\r\n\r\n" .. new_multipart_body, {
            remove_headers = { ['Content-Type'] = 0, ['Content-Transfer-Encoding'] = 0, ['Content-Length'] = 0, ['X-OpenSigWeave-Injected'] = 0 },
            add_headers = add_headers
        }
    elseif is_flat_html then
        local decoded, dec_ok = decode_payload(raw_body, cte_header)
        if not dec_ok then
            if ctx.task then
                rspamd_logger.warnx(ctx.task, "OpenSigWeave: skipping flat text/html message after %s decode failure", cte_header)
            end
            return false, nil, nil
        end
        local utf8_body, cs_ok = transcode_to_utf8(decoded, extract_charset(ct_header))
        if not cs_ok then
            if ctx.task then
                rspamd_logger.warnx(ctx.task, "OpenSigWeave: skipping flat text/html message with unsupported charset (%s)", extract_charset(ct_header))
            end
            return false, nil, nil
        end

        local spliced_html = splice_body_logic(utf8_body, html_splitters, ctx.html_sig, true, ctx.is_reply, ctx.flags, ctx.task)
        local qp_html = encode_qp_payload(spliced_html)
        if has_inline_images(ctx) then
            local base_html_hdrs = 'Content-Type: text/html; charset="utf-8"\r\nContent-Transfer-Encoding: quoted-printable'
            local new_ct, rel_body = build_related_wrapper(base_html_hdrs, qp_html, ctx.inline_images)
            local new_headers_str, had_mime_ver = rewrite_top_headers(raw_headers, new_ct, "7bit", true)
            local add_headers = {
                ['Content-Type'] = { value = new_ct, order = 1 },
                ['Content-Transfer-Encoding'] = { value = '7bit', order = 1 },
                ['X-OpenSigWeave-Injected'] = { value = '1', order = 1 },
            }
            if not had_mime_ver then
                add_headers['MIME-Version'] = { value = '1.0', order = 1 }
            end
            return true, new_headers_str .. "\r\n\r\n" .. rel_body, {
                remove_headers = { ['Content-Type'] = 0, ['Content-Transfer-Encoding'] = 0, ['Content-Length'] = 0, ['X-OpenSigWeave-Injected'] = 0 },
                add_headers = add_headers
            }
        end

        local new_ct = 'text/html; charset="utf-8"'
        local new_headers_str, had_mime_ver = rewrite_top_headers(raw_headers, new_ct, "quoted-printable", true)
        local add_headers = {
            ['Content-Type'] = { value = new_ct, order = 1 },
            ['Content-Transfer-Encoding'] = { value = 'quoted-printable', order = 1 },
            ['X-OpenSigWeave-Injected'] = { value = '1', order = 1 },
        }
        if not had_mime_ver then
            add_headers['MIME-Version'] = { value = '1.0', order = 1 }
        end

        return true, new_headers_str .. "\r\n\r\n" .. qp_html .. "\r\n", {
            remove_headers = { ['Content-Type'] = 0, ['Content-Transfer-Encoding'] = 0, ['Content-Length'] = 0, ['X-OpenSigWeave-Injected'] = 0 },
            add_headers = add_headers
        }
    elseif is_multipart then
        if ct_lower:find("multipart/signed", 1, true)
            or ct_lower:find("multipart/encrypted", 1, true)
            or ct_lower:find("multipart/report", 1, true)
            or ct_lower:find("multipart/digest", 1, true)
        then
            return false, nil, nil
        end
        local boundary = extract_boundary(ct_header)
        if not boundary then
            return false, nil, nil
        end
        local state = { html_done = false, plain_done = false, modified = false, inline_images_attached = false }
        local updated_body = process_multipart_body(raw_body, boundary, ctx, state, ct_lower)
        if not state.modified then
            return false, nil, nil
        end
        local new_headers_str = rewrite_top_headers(raw_headers, nil, nil, false)
        return true, new_headers_str .. "\r\n\r\n" .. updated_body, {
            remove_headers = { ['Content-Length'] = 0, ['X-OpenSigWeave-Injected'] = 0 },
            add_headers = { ['X-OpenSigWeave-Injected'] = { value = '1', order = 1 } },
        }
    end

    return false, nil, nil
end

local function has_disallowed_mime_structure(task, top_ct_lower)
    if top_ct_lower:find("multipart/signed", 1, true)
        or top_ct_lower:find("multipart/encrypted", 1, true)
        or top_ct_lower:find("application/pkcs7", 1, true)
        or top_ct_lower:find("application/pgp", 1, true)
        or top_ct_lower:find("multipart/report", 1, true)
        or top_ct_lower:find("multipart/digest", 1, true)
        or top_ct_lower:find("text/calendar", 1, true)
        or top_ct_lower:find("application/ics", 1, true)
    then
        return true
    end

    if task.get_parts then
        local ok, parts = pcall(task.get_parts, task)
        if ok and type(parts) == "table" then
            for _, p in ipairs(parts) do
                if p and p.get_type then
                    local tok, t1, t2 = pcall(p.get_type, p)
                    if tok and t1 and t2 then
                        local full_type = ascii_lower(tostring(t1) .. "/" .. tostring(t2))
                        if full_type == "text/calendar"
                            or full_type == "application/ics"
                            or full_type == "multipart/signed"
                            or full_type == "multipart/encrypted"
                            or full_type == "multipart/report"
                            or full_type:find("^application/pkcs7")
                            or full_type:find("^application/pgp")
                        then
                            return true
                        end
                    end
                end
            end
        end
    end
    return false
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

    -- Duplicate-injection guard
    local already_injected = task:get_header_raw("X-OpenSigWeave-Injected")
    if already_injected and trim_ws(tostring(already_injected)) ~= "" then
        return false
    end

    -- Automated, list, and bulk mail suppression
    local auto_sub = task:get_header_raw("Auto-Submitted")
    if auto_sub then
        local val = trim_ws(ascii_lower(tostring(auto_sub)))
        if val ~= "" and val ~= "no" then
            return false
        end
    end
    local list_id = task:get_header_raw("List-Id")
    if list_id and trim_ws(tostring(list_id)) ~= "" then
        return false
    end
    local precedence = task:get_header_raw("Precedence")
    if precedence then
        local pv = trim_ws(ascii_lower(tostring(precedence)))
        if pv == "bulk" or pv == "list" or pv == "junk" or pv == "auto_reply" or pv == "auto-reply" then
            return false
        end
    end
    local auto_supp = task:get_header_raw("X-Auto-Response-Suppress")
    if auto_supp then
        local sv = ascii_lower(tostring(auto_supp))
        if sv:find("oof", 1, true) or sv:find("all", 1, true) or sv:find("auto", 1, true) then
            return false
        end
    end

    local ct_raw = task:get_header_raw("Content-Type")
    local ct_header = ct_raw and tostring(ct_raw) or ""
    local ct_lower = ascii_lower(ct_header)
    if has_disallowed_mime_structure(task, ct_lower) then
        return false
    end

    local sender_email = ascii_lower(tostring(envfrom[1].addr))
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

        local inline_imgs = (INLINE_CID_ENABLED and type(data.inline_images) == "table") and data.inline_images or nil
        if inline_imgs and #inline_imgs > 0 then
            local msg_size = task:get_size() or 0
            local est_cid_bytes = 0
            for _, img in ipairs(inline_imgs) do
                if type(img) == "table" and img.data_base64 then
                    est_cid_bytes = est_cid_bytes + #tostring(img.data_base64) + 256
                end
            end
            if (msg_size + est_cid_bytes) > MAX_MESSAGE_SIZE then
                rspamd_logger.infox(
                    task,
                    "OpenSigWeave: skipping injection because message (%s) + inline CID images (%s) exceeds max_message_size (%s)",
                    msg_size,
                    est_cid_bytes,
                    MAX_MESSAGE_SIZE
                )
                return
            end
        end

        local ctx = {
            html_sig = html_sig,
            plain_sig = plain_sig,
            inline_images = inline_imgs,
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

    local cache_key = sender_email .. "|" .. (is_reply and "1" or "0") .. "|" .. (INLINE_CID_ENABLED and "1" or "0")
    local now = os.time()
    local cached_data = cache_load_response(cache_key, now)
    if cached_data then
        apply_payload(cached_data)
        return true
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
        cache_store_response(cache_key, data, os.time())
        apply_payload(data)
    end

    local req_url = API_URL_BASE .. url_encode(sender_email)
        .. "?is_reply=" .. (is_reply and "true" or "false")
        .. (INLINE_CID_ENABLED and "&cid=true" or "")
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
    ascii_lower = ascii_lower,
    normalize_crlf = normalize_crlf,
    url_encode = url_encode,
    extract_charset = extract_charset,
    transcode_to_utf8 = transcode_to_utf8,
    decode_payload = decode_payload,
    encode_qp_payload = encode_qp_payload,
    wrap_base64_76 = wrap_base64_76,
    fallback_html_to_plain = fallback_html_to_plain,
    clean_trailing_html = clean_trailing_html,
    clean_trailing_plain = clean_trailing_plain,
    strip_leading_empty_html = strip_leading_empty_html,
    strip_mobile_signoffs = strip_mobile_signoffs,
    strip_mobile_signoffs_guarded = strip_mobile_signoffs_guarded,
    find_html_split_pos = find_html_split_pos,
    find_plain_split_pos = find_plain_split_pos,
    extract_boundary = extract_boundary,
    build_upgraded_plain_to_alt = build_upgraded_plain_to_alt,
    splice_body_logic = splice_body_logic,
    transform_message = transform_message,
    inject_signature = inject_signature,
    evict_cache_if_full = evict_cache_if_full,
    cache_store_response = cache_store_response,
    cache_load_response = cache_load_response,
    get_cache_stats = function()
        local cid_n = 0
        for _ in pairs(cid_cache) do cid_n = cid_n + 1 end
        local sig_n = 0
        for _ in pairs(sig_cache) do sig_n = sig_n + 1 end
        return { sig_count = sig_n, cid_count = cid_n, sig_cache = sig_cache, cid_cache = cid_cache }
    end,
    clear_caches = function()
        sig_cache = {}
        sig_cache_count = 0
        cid_cache = {}
        cid_cache_count = 0
    end,
    html_splitters = html_splitters,
    plain_splitters = plain_splitters,
}
