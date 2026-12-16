
-- ---------------------------------------------------------------------------
-- L7: service header + tags
-- ---------------------------------------------------------------------------

local REPLY_FLAG = 0x80
local ERROR_TAG = 0xFF7F
local TAG_PARENT_FLAG = 0x80
local function group_name(base)
  return GROUP_NAMES[base] or ("group_" .. tostring(base))
end

local function command_name(base, cmd)
  local t = GROUP_CMDS[base]
  if t and t[cmd] then return t[cmd] end
  return "cmd_" .. tostring(cmd)
end

local function result_name(code)
  return RESULT_NAMES[code] or ""
end

-- Tag names for the services the ref catalog documents
-- Keyed by group base, then tag id.
local TAG_NAMES = {
  [1] = {
    [1] = "target identity", [2] = "device name", [3] = "vendor", [4] = "node name",
    [5] = "result", [6] = "runtime version", [7] = "runtime flags", [8] = "operating mode",
    [9] = "serial", [10] = "target info", [0x20] = "interactive login state",
    [0x21] = "session handle", [0x22] = "login type", [0x23] = "challenge", [0x25] = "login mode",
    [0x26] = "nonce", [0x27] = "public key", [0x46] = "client identity trailer",
    [0x54] = "operating mode", [0x81] = "credentials", [0x83] = "client identity",
    [0xFF7F] = "error", [0xFF82] = "result wrapper", [0xFF83] = "access object",
  },
  [2] = {
    [1] = "app name", [2] = "version", [3] = "app name (list)", [4] = "author",
    [8] = "compiler version", [16] = "app name", [17] = "app session id", [19] = "area index",
    [20] = "result", [24] = "flags", [25] = "u16", [129] = "args", [130] = "reply",
    [135] = "app info", [0xFF7F] = "error", [117] = "error",
  },
  [4] = { [1] = "init", [3] = "poll", [4] = "data", [16] = "info" },
  [5] = { [1] = "logger name / handle", [2] = "start handle", [3] = "timestamp filter", [130] = "entry", [21] = "end", [14] = "overflow" },
  [8] = {
    [1] = "name", [2] = "file info", [3] = "session", [4] = "direction", [5] = "data",
    [6] = "length", [7] = "end", [8] = "result", [11] = "path", [14] = "name", [15] = "times",
    [31] = "handle", [129] = "file info", [132] = "session", [141] = "dir info", [145] = "entry",
  },
  [12] = {
    [0x10] = "username", [0x11] = "password / ciphertext", [0x12] = "new password",
    [0x13] = "backup file", [0x22] = "crypt type", [0x23] = "challenge", [0x25] = "step",
    [0x26] = "nonce", [0x27] = "public key", [0x28] = "nonce (new)", [0x29] = "challenge (new)",
    [0x81] = "user record", [0x82] = "group record", [0x83] = "object / rights node",
    [0xFF7F] = "error", [0xFF82] = "access result", [0xFF83] = "access object",
  },
  [17] = { [16] = "command", [17] = "session id", [18] = "args", [19] = "block id", [32] = "output", [129] = "block (more)", [130] = "block (last)", [0xFF7F] = "error" },
  [27] = { [0xFF7F] = "error" },
  [34] = { [0xFF7F] = "error" },
}

local function tag_name(base, id)
  local t = TAG_NAMES[base]
  local n = t and t[id]
  if n then return n end
  if id == ERROR_TAG then return "error" end
  if id >= 0xFF80 then
    t = TAG_NAMES[12]
    n = t and t[id]
    if n then return n end
  end
  return nil
end

-- Decode one tag's data as a typed value where the catalog says so.
-- `ctx` = {group_base=, id=, is_reply=, depth=}
local function decode_tag_value(subtree, tvb, off, size, ctx, note)
  local base, id = ctx.group_base, ctx.id
  local raw = rawstr(tvb, off, size)
  local function u16()
    if size >= 2 then return tvb(off, 2):le_uint() end
  end
  local function u32()
    if size >= 4 then return tvb(off, 4):le_uint() end
  end
  -- PLCShell output and command: ASCII
  if base == 17 and (id == 32 or id == 16 or id == 18) then
    addf(subtree, f_tag_str, tvb, off, size, cstr(raw), " (ascii)")
    return
  end
  -- credential username: ASCII
  if id == 0x10 and (base == 1 or base == 12) and ctx.in_credentials then
    addf(subtree, f_tag_str, tvb, off, size, cstr(raw), " (ascii)")
    return
  end
  -- GetTargetIdent reply strings ("PCAP-verified
  -- corrections"): u32 byte length prefix then UTF-16LE, NUL terminated; tag 9
  -- is the ASCII serial with the same u32 prefix.
  if base == 1 and ctx.is_reply and (id == 2 or id == 3 or id == 4 or id == 9) and size >= 4 then
    local n = u32()
    local label
    if id == 9 then
      label = cstr(rawstr(tvb, off + 4, math.min(n, size - 4)))
    elseif n >= 2 then
      label = utf16le_to_utf8(rawstr(tvb, off + 4, math.min(n, size - 4)))
    end
    addf(subtree, f_tag_u32, tvb, off, 4, n, " (byte length)")
    if label then
      addf(subtree, f_tag_str, tvb, off + 4, math.min(n, size - 4), label, id == 9 and " (ascii)" or " (utf-16le)")
    end
    return
  end
  -- GetTargetIdent tag 1: u32 type, u32 id, u32 version
  if base == 1 and ctx.is_reply and id == 1 and size == 12 then
    addf(subtree, f_tag_u32, tvb, off, 4, nil, " (type)")
    addf(subtree, f_tag_u32, tvb, off + 4, 4, nil, " (id)")
    addf(subtree, f_tag_u32, tvb, off + 8, 4, nil, " (version " .. ver_str(tvb(off + 8, 4):uint()) .. ")")
    return
  end
  -- version-like 4-byte tags shown as a.b.c.d (catalog: tag 6 runtime version)
  if id == 6 and size == 4 and base == 1 then
    addf(subtree, f_tag_u32, tvb, off, 4, nil, " (" .. ver_str(tvb(off, 4):uint()) .. ")")
    return
  end
  -- App.Login reply parent 129 {16=u16 result, ...}
  -- FileTransfer error leaf 8 (u16); generic u16 results
  if size == 2 then
    local v = u16()
    local text = " (u16)"
    local en = result_name(v)
    if id == ERROR_TAG or id == 5 or id == 0x20 or id == 8 or id == 1 or id == 16 then
      if en ~= "" then text = text .. " " .. en end
    end
    addf(subtree, f_tag_u16, tvb, off, 2, v, text)
    if id == ERROR_TAG then
      addf(subtree, f_err_code, tvb, off, 2, v, en ~= "" and (" (" .. en .. ")") or nil)
      if en ~= "" then addf(subtree, f_err_name, tvb, off, 0, en) end
    end
    return
  end
  if size == 4 then
    addf(subtree, f_tag_u32, tvb, off, 4, u32())
    return
  end
  if size == 8 then
    addf(subtree, f_tag_u64, tvb, off, 8, tvb(off, 8):le_uint64())
    return
  end
  -- otherwise raw bytes; a printable run is shown as a hint
  local printable = true
  for i = 1, #raw do
    local b = raw:byte(i)
    if b ~= 0 and (b < 0x20 or b > 0x7E) then printable = false break end
  end
  if printable and #raw > 0 then
    addf(subtree, f_tag_data, tvb, off, size, nil, " ascii: " .. cstr(raw))
  else
    addf(subtree, f_tag_data, tvb, off, size)
  end
end

-- Decode a flat run of tags. Parent tags (id bit 0x80 set)
-- recurse into their data as a nested run.
local function decode_tags(subtree, tvb, off, limit, ctx, depth)
  local n = 0
  while off < limit do
    local id, nid = read_varint(tvb, off, limit)
    if id == nil then return false end
    local size, nsize = read_varint(tvb, nid, limit)
    if size == nil then return false end
    id, size = math.tointeger(id) or id, math.tointeger(size) or size  -- read_varint returns floats
    local id_off, data_off = off, nsize
    if data_off + size > limit then
      subtree:add(codesys, tvb(id_off, limit - id_off), "truncated tag 0x" .. string.format("%x", id))
      return false
    end
    local is_parent = (id % 256) >= 0x80 and id < 0x100
    local name = tag_name(ctx.group_base, id)
    local label = "tag 0x" .. string.format("%x", id) .. (size > 0 and (" (" .. size .. " bytes)") or "")
    if name then label = label .. " " .. name end
    local item = subtree:add(codesys, tvb(id_off, data_off - id_off + size), label)
    addf(item, f_tag_id, tvb, id_off, nid - id_off, id)
    addf(item, f_tag_size, tvb, nid, nsize - nid, size)
    addf(item, f_tag_parent, tvb, id_off, 1, is_parent)
    if name then addf(item, f_tag_name, tvb, 0, 0, name) end
    n = n + 1
    local child_ctx = { group_base = ctx.group_base, id = id, is_reply = ctx.is_reply,
                        in_credentials = ctx.in_credentials or (id == 0x81 and (ctx.group_base == 1 or ctx.group_base == 12)) }
    if is_parent then
      if depth < 8 then
        local sub = item:add(codesys, tvb(data_off, size), "children")
        local ok, cnt = decode_tags(sub, tvb, data_off, data_off + size, child_ctx, depth + 1)
        if not ok then
          -- a "parent" whose data is not a tag run: show it raw
          sub:add(f_tag_data, tvb(data_off, size))
        end
        n = n + cnt
      end
    else
      decode_tag_value(item, tvb, data_off, size, child_ctx)
    end
    off = data_off + size
  end
  return true, n
end

-- Parse a service message at `off` (16-byte header) and
-- add its tree. Returns true if the header parsed.
local function dissect_service(subtree, tvb, off, len, layer)
  if off + 16 > len then
    subtree:add(codesys, tvb(off, len - off), "service payload too short for a header (" .. (len - off) .. " bytes)")
    return false
  end
  local group = tvb(off, 1):uint()
  local subgroup = tvb(off + 1, 1):uint()
  local cmd = tvb(off + 2, 2):le_uint()
  local handle = tvb(off + 4, 4):le_uint()
  local content_len = tvb(off + 8, 4):le_uint()
  local reserved = tvb(off + 12, 4):le_uint()
  local base = group % 0x80
  local is_reply = group >= 0x80
  local gname = group_name(base)
  local cname = command_name(base, cmd)
  local st = subtree:add(codesys, tvb(off, len - off),
    string.format("Service: %s%s %s (%d) handle 0x%x", gname, is_reply and " reply" or "", cname, cmd, handle))
  -- NOTE: some descriptions show a 20-byte CmpSrvServiceHeader with u16
  -- fields; on the wire it is a 16-byte header of group(u8) subgroup(u8)
  -- command(u16) handle(u32) len(u32) reserved(u32), which decodes every
  -- captured frame.
  addf(st, f_sv_group, tvb, off, 1, group, " (" .. gname .. (is_reply and ", reply" or "") .. ")")
  addf(st, f_sv_group_base, tvb, off, 1, base)
  addf(st, f_sv_group_name, tvb, 0, 0, gname)
  addf(st, f_sv_reply, tvb, off, 1, is_reply)
  addf(st, f_sv_subgroup, tvb, off + 1, 1, subgroup)
  addf(st, f_sv_cmd, tvb, off + 2, 2, cmd, " (" .. cname .. ")")
  addf(st, f_sv_cmd_name, tvb, 0, 0, cname)
  addf(st, f_sv_handle, tvb, off + 4, 4, handle, " (session handle)")
  addf(st, f_sv_content_len, tvb, off + 8, 4, content_len)
  addf(st, f_sv_reserved, tvb, off + 12, 4, reserved)
  addf(st, f_sv_layer, tvb, 0, 0, layer)
  local data_len = len - (off + 16)
  if content_len > data_len then
    st:add(codesys, tvb(off + 8, 4), string.format("content length %d exceeds available %d bytes", content_len, data_len))
    return false
  end
  local ctx = { group_base = base, id = 0, is_reply = is_reply, in_credentials = false }
  if content_len > 0 then
    local tag_st = st:add(codesys, tvb(off + 16, content_len), "Tags")
    decode_tags(tag_st, tvb, off + 16, off + 16 + content_len, ctx, 0)
  end
  return true
end
