
-- ---------------------------------------------------------------------------
-- L3: channel with multi-frame reassembly
-- ---------------------------------------------------------------------------

local CHANNEL_DATA_CONST = "\x55\xcd\x10\x00"
-- Reassembly state: key = layer|conversation|chanid, value =
-- { buf = L7 bytes so far (string), want = total L7 length, f4 = CRC from
-- the first frame, frames = count }
local reasm = {}

local function reasm_reset()
  reasm = {}
end

local function conv_key(pinfo)
  return tostring(pinfo.src) .. ":" .. tostring(pinfo.src_port) .. ">" ..
         tostring(pinfo.dst) .. ":" .. tostring(pinfo.dst_port)
end

local function pad4(n)
  return (4 - (n % 4)) % 4
end

local function to_hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

-- Build a tvb over a Lua string
local function tvb_from_string(s, name)
  return ByteArray.new(to_hex(s)):tvb(0, #s, name or "reassembled")
end

-- Dissect a channel service section (service id (2) + service data). `off` points at the 2-byte service id. Returns
-- the service id.
local function dissect_channel(subtree, tvb, off, len, pinfo, layer)
  local sid = tvb(off, 2):uint()  -- big-endian on the wire
  local sname = SID_NAMES[sid] or "UNKNOWN"
  local st = subtree:add(codesys, tvb(off, len - off),
    string.format("Channel: %s (0x%04x), %d bytes", sname, sid, len - off))
  addf(st, f_ch_sid, tvb, off, 2, sid)
  addf(st, f_ch_sid_name, tvb, 0, 0, sname)
  pinfo.cols.info = sname

  if sid == 0x02C2 or sid == 0x80C2 then
    return dissect_nameservice(st, tvb, off + 2, len, pinfo)
  end

  if sid == 0x0181 or sid == 0x0101 or sid == 0x0180 or sid == 0x0100 then
    if off + 16 > len then
      st:add(codesys, tvb(off, len - off), "channel-data section too short")
      return sid
    end
    local is_first = (sid == 0x0181 or sid == 0x0101)
    local is_reply = (sid == 0x0101 or sid == 0x0100)
    local chanid = tvb(off + 2, 2):uint()
    local cookie = tvb(off + 4, 4):le_uint()
    local seq = tvb(off + 8, 4):le_uint()
    local ack = tvb(off + 12, 4):le_uint()
    addf(st, f_ch_chanid, tvb, off + 2, 2, chanid)
    addf(st, f_ch_cookie, tvb, off + 4, 4, cookie)
    addf(st, f_ch_seq, tvb, off + 8, 4, seq)
    addf(st, f_ch_ack, tvb, off + 12, 4, ack)
    addf(st, f_ch_frag, tvb, 0, 0, (is_first and "first" or "continuation") .. (is_reply and " (reply)" or " (request)"))

    local key = layer .. "|" .. conv_key(pinfo) .. "|" .. chanid
    local entry = reasm[key]

    if is_first then
      if off + 28 > len then
        st:add(codesys, tvb(off, len - off), "first channel-data frame too short for len/F4/const")
        return sid
      end
      local total = tvb(off + 16, 4):le_uint()
      local f4 = tvb(off + 20, 4):le_uint()
      local const = rawstr(tvb, off + 24, 4)
      addf(st, f_ch_len, tvb, off + 16, 4, total)
      addf(st, f_ch_f4, tvb, off + 20, 4, f4)
      addf(st, f_ch_const, tvb, off + 24, 4, nil,
        const == CHANNEL_DATA_CONST and " (0x0010CD55)" or " (unexpected, expected 55cd1000)")
      local blob = rawstr(tvb, off + 24, len - (off + 24))
      if #blob >= total then
        -- complete in one frame (the common case)
        reasm[key] = nil
        blob = blob:sub(1, total)
        -- F4 = crc32(55cd1000 + payload)
        local crc_ok = crc32_raw(blob) == f4
        addf(st, f_ch_crc_ok, tvb, off + 20, 4, crc_ok, crc_ok and " (CRC OK)" or " (CRC BAD)")
        if const == CHANNEL_DATA_CONST then
          dissect_service(st, tvb, off + 28, off + 24 + total, layer)
        else
          st:add(codesys, tvb(off + 24, total), "secure-channel payload (not 55cd1000)")
          st:add(f_tag_data, tvb(off + 24, total))
        end
      elseif #blob < total then
        addf(st, f_ch_crc_ok, tvb, off + 20, 4, false, " (CRC pending: more frames)")
        reasm[key] = { buf = blob, want = total, f4 = f4, frames = 1, secure = const ~= CHANNEL_DATA_CONST }
        pinfo.cols.info = string.format("%s first %d/%d", sname, #blob, total)
      end
      return sid
    end

    -- continuation: sid token(6) seq(4) ack(4) payload
    local frag = rawstr(tvb, off + 16, len - (off + 16))
    if not entry then
      st:add(codesys, tvb(off + 16, #frag), "continuation without a first frame (" .. #frag .. " bytes)")
      return sid
    end
    entry.buf = entry.buf .. frag
    entry.frames = entry.frames + 1
    if #entry.buf >= entry.want then
      local blob = entry.buf:sub(1, entry.want)
      local crc_ok = crc32_raw(blob) == entry.f4
      reasm[key] = nil
      local rst = st:add(codesys, tvb(off + 16, #frag),
        string.format("Reassembled service: %d bytes in %d frames", entry.want, entry.frames))
      addf(rst, f_ch_reasm, tvb, 0, 0, string.format("complete, %d bytes", entry.want))
      addf(rst, f_ch_f4, tvb, 0, 0, entry.f4)
      addf(rst, f_ch_crc_ok, tvb, 0, 0, crc_ok, crc_ok and " (CRC OK)" or " (CRC BAD)")
      addf(rst, f_ch_frames, tvb, 0, 0, entry.frames)
      local l7 = tvb_from_string(blob, "reassembled L7")
      if not entry.secure then
        dissect_service(rst, l7, 4, entry.want, layer)
      else
        rst:add(f_tag_data, l7(0, entry.want))
      end
      pinfo.cols.info = sname .. " reassembled"
    else
      st:add(codesys, tvb(off + 16, #frag), string.format("fragment %d/%d", #entry.buf, entry.want))
      pinfo.cols.info = string.format("%s fragment %d/%d", sname, #entry.buf, entry.want)
    end
    return sid
  end

  -- open / open-reply / abort / close / ack / keepalive: fixed control frames
  if sid == 0xC300 or sid == 0x8300 then
    -- c3 00 | 02 01 | nonce(4) | ... ; the reply
    -- carries marker 03 05 | status u16 | chanid(2), cookie = last 4 bytes
    if len - off >= 8 then
      addf(st, f_ch_nonce, tvb, off + 4, 4, tvb(off + 4, 4):le_uint())
    end
    if sid == 0x8300 then
      local body = rawstr(tvb, off, len - off)
      local idx = body:find("\x03\x05", 9, true)
      if idx and off + idx + 5 <= len then
        local m = off + idx - 1
        addf(st, f_ch_open_status, tvb, m + 2, 2, tvb(m + 2, 2):le_uint())
        addf(st, f_ch_chanid, tvb, m + 4, 2, tvb(m + 4, 2):uint())
        addf(st, f_ch_cookie, tvb, len - 4, 4, tvb(len - 4, 4):le_uint())
      end
    end
  elseif sid == 0xC400 or sid == 0x8400 then
    -- c4 00 | 02 01 | crc32 | chanid(2) | reason u16 | cookie(4)
    if len - off >= 16 then
      addf(st, f_ch_ctrl_crc, tvb, off + 4, 4, tvb(off + 4, 4):le_uint())
      addf(st, f_ch_chanid, tvb, off + 8, 2, tvb(off + 8, 2):uint())
      local reason = tvb(off + 10, 2):le_uint()
      local rn = RESULT_NAMES[reason] or ""
      addf(st, f_ch_reason, tvb, off + 10, 2, reason, rn ~= "" and (" (" .. rn .. ")") or nil)
      addf(st, f_ch_cookie, tvb, off + 12, 4, tvb(off + 12, 4):le_uint())
    end
  elseif sid == 0x0280 or sid == 0x0200 then
    -- 02 80 | token(6) | acked server seq u32
    if len - off >= 12 then
      addf(st, f_ch_chanid, tvb, off + 2, 2, tvb(off + 2, 2):uint())
      addf(st, f_ch_cookie, tvb, off + 4, 4, tvb(off + 4, 4):le_uint())
      addf(st, f_ch_ack, tvb, off + 8, 4, tvb(off + 8, 4):le_uint(), " (acked)")
    end
  elseif sid == 0x0380 or sid == 0x0300 then
    -- 8-byte keepalive: sid | token(6); present in every capture
    -- (c2s 0380, s2c 0300) with the token.
    if len - off >= 8 then
      addf(st, f_ch_chanid, tvb, off + 2, 2, tvb(off + 2, 2):uint())
      addf(st, f_ch_cookie, tvb, off + 4, 4, tvb(off + 4, 4):le_uint())
    end
  else
    st:add(f_tag_data, tvb(off + 2, len - (off + 2)))
  end
  return sid
end

-- ---------------------------------------------------------------------------
-- name service
-- ---------------------------------------------------------------------------

-- Dissect the 02c2 / 80c2 section starting at the info command (`off` is
-- after the 2-byte service id).
function dissect_nameservice(subtree, tvb, off, len, pinfo)
  if off + 6 > len then
    subtree:add(codesys, tvb(off, len - off), "name-service section too short")
    return
  end
  local info_cmd = tvb(off, 2):uint()
  local cookie = tvb(off + 2, 4):le_uint()
  local st = subtree:add(codesys, tvb(off, len - off),
    string.format("Name service: info cmd 0x%04x cookie 0x%08x", info_cmd, cookie))
  addf(st, f_ns_info_cmd, tvb, off, 2, info_cmd, info_cmd == 0x0004 and " (NS_INFO_COMMAND)" or nil)
  addf(st, f_ns_cookie, tvb, off + 2, 4, cookie)
  local ioff = off + 6
  if ioff >= len then
    pinfo.cols.info = string.format("Name service request cookie 0x%08x", cookie)
    return
  end

  local function iu16(o)
    if ioff + o + 2 <= len then return tvb(ioff + o, 2):le_uint() end
  end
  local function iu32(o)
    if ioff + o + 4 <= len then return tvb(ioff + o, 4):le_uint() end
  end

  local counts = { iu16(6), iu16(8), iu16(10) }
  local ttype, tid, tver = iu32(12), iu32(16), iu32(20)
  addf(st, f_ns_max_channels, tvb, ioff, 2, iu16(0))
  local count_labels = { " (node)", " (device)", " (vendor)" }
  for i = 1, 3 do
    addf(st, f_ns_name_len, tvb, ioff + 4 + 2 * i, 2, counts[i], count_labels[i])
  end
  addf(st, f_ns_target_type, tvb, ioff + 12, 4, ttype)
  addf(st, f_ns_target_id, tvb, ioff + 16, 4, tid)
  addf(st, f_ns_version_raw, tvb, ioff + 20, 4, tver)
  addf(st, f_ns_version, tvb, ioff + 20, 4, ver_str(tver))

  -- Three NUL-terminated UTF-16LE names sized by the char counts at 6/8/10.
  -- Two prefix sizes exist: 40 bytes (current
  -- runtimes: flags at 24, serial byte count at 28, ASCII serial after the
  -- names) and 24 bytes (older runtimes: strings right after the version).
  -- The 40-byte layout is tried first; a misaligned terminator rejects it
  --.
  local function try_prefix(p)
    local p_off, out = ioff + p, {}
    for i = 1, 3 do
      local end_ = p_off + 2 * counts[i]
      if end_ + 2 > len or tvb(end_, 2):le_uint() ~= 0 then return nil end
      out[i] = utf16le_to_utf8(rawstr(tvb, p_off, 2 * counts[i]))
      p_off = end_ + 2
    end
    return out, p_off
  end
  local names, after, layout, flags, serial_len, serial = nil, nil, nil, nil, nil, ""
  if len - ioff >= 40 then
    local a, b = try_prefix(40)
    if a then
      names, after, layout = a, b, "40"
      flags = iu32(24)
      serial_len = iu16(28)
      if after + serial_len <= len then serial = cstr(rawstr(tvb, after, serial_len)) end
    end
  end
  if not names then
    local a, b = try_prefix(24)
    if a then names, after, layout = a, b, "24" end
  end
  if names then
    addf(st, f_ns_layout, tvb, 0, 0, layout .. "-byte prefix")
    if flags then addf(st, f_ns_flags, tvb, ioff + 24, 4, flags) end
    if serial_len then addf(st, f_ns_serial_len, tvb, ioff + 28, 2, serial_len) end
    local pos = ioff + (layout == "40" and 40 or 24)
    local fields = { f_ns_node, f_ns_device, f_ns_vendor }
    for i = 1, 3 do
      addf(st, fields[i], tvb, pos, 2 * counts[i], names[i], " (utf-16le)")
      pos = pos + 2 * counts[i] + 2
    end
    if serial ~= "" then
      addf(st, f_ns_serial, tvb, after, serial_len, serial, " (ascii)")
    end
    pinfo.cols.info = string.format("Name service reply: %s / %s (%s) %s",
      names[1], names[2], names[3], serial)
  else
    addf(st, f_ns_layout, tvb, 0, 0, "unrecognized; raw info")
    st:add(f_tag_data, tvb(ioff, len - ioff))
    pinfo.cols.info = "Name service reply (unrecognized layout)"
  end
end
