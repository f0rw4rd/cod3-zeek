
-- ---------------------------------------------------------------------------
-- L2: router datagram
-- ---------------------------------------------------------------------------

-- Dissect a datagram at `off`. Returns the msg_type, or nil if not a datagram.
local function dissect_datagram(subtree, tvb, off, len, pinfo, layer)
  if off + 6 > len then return nil end
  if tvb(off, 1):uint() ~= 0xC5 then return nil end  -- DATAGRAM_START
  local byte1 = tvb(off + 1, 1):uint()
  local byte2 = tvb(off + 2, 1):uint()
  local header_length = (byte1 % 8) * 2
  local msg_type = tvb(off + 3, 1):uint()
  local byte5 = tvb(off + 5, 1):uint()
  local recv_words = byte5 % 16
  local send_words = byte5 // 16
  local st = subtree:add(codesys, tvb(off, len - off), "Router datagram")
  addf(st, f_dg_start, tvb, off, 1, 0xC5)
  -- bit fields carry the extracted value (see the field definitions); the
  -- extraction is spelled out in the item text
  addf(st, f_dg_hdr_len, tvb, off + 1, 1, header_length, " ((byte1 & 7) * 2)")
  -- hop_count = (int8)byte1 >> 3: arithmetic shift
  local hop_count = byte1 // 8
  if byte1 >= 128 then hop_count = hop_count - 32 end
  addf(st, f_dg_hops, tvb, off + 1, 1, hop_count, " (byte1 >> 3)")
  -- byte2 = priority(2) | signal | relative-address bit | data-block nibble
  -- (bit4 is type_address)
  local reladdr = byte2 % 32 // 16 == 1
  addf(st, f_dg_priority, tvb, off + 2, 1, byte2 // 64, " (byte2 >> 6)")
  addf(st, f_dg_signal, tvb, off + 2, 1, byte2 % 64 // 32 == 1, " (byte2 bit 5)")
  addf(st, f_dg_reladdr, tvb, off + 2, 1, reladdr, reladdr and " (byte2 bit 4: relative addressing)" or " (byte2 bit 4: direct addressing)")
  addf(st, f_dg_datablocks, tvb, off + 2, 1, byte2 % 16, " (byte2 & 0x0F)")
  addf(st, f_dg_msgtype, tvb, off + 3, 1, msg_type)
  addf(st, f_dg_reserved, tvb, off + 4, 1)
  addf(st, f_dg_send_words, tvb, off + 5, 1, send_words, " (byte5 >> 4)")
  addf(st, f_dg_recv_words, tvb, off + 5, 1, recv_words, " (byte5 & 0x0F)")

  if header_length < 6 then
    st:add(codesys, tvb(off, 6), "header length < 6: not a CODESYS datagram")
    return nil
  end
  local a_off = off + header_length
  local data_off = a_off + (recv_words + send_words) * 2
  local pad = pad4(data_off - off)  -- pad relative to the datagram start
  data_off = data_off + pad
  -- NOTE: padding is relative to the datagram start, not the buffer: the
  -- TCP block driver places the datagram at offset 8 of the frame tvb.
  if data_off > len then
    st:add(codesys, tvb(off, len - off), string.format("addresses end at %d beyond the datagram (%d)", data_off, len))
    return msg_type
  end

  -- NodeAddress: port (2, big-endian) + IP (4) + optional words
  local function node_address(o, words, label, f_addr, f_port, f_ip)
    if words == 0 then return o end
    local n = words * 2
    local item = st:add(codesys, tvb(o, n), string.format("%s node address (%d words)", label, words))
    addf(item, f_addr, tvb, o, n)
    if n >= 6 then
      addf(item, f_port, tvb, o, 2, tvb(o, 2):uint())
      addf(item, f_ip, tvb, o + 2, 4, tvb(o + 2, 4):ipv4())
      if n > 6 then item:add(f_dg_addr_trailer, tvb(o + 6, n - 6), "trailing words") end
    end
    return o + n
  end
  a_off = node_address(a_off, recv_words, "receiver", f_dg_recv_addr, f_dg_recv_port, f_dg_recv_ip)
  a_off = node_address(a_off, send_words, "sender", f_dg_send_addr, f_dg_send_port, f_dg_send_ip)
  if pad > 0 then addf(st, f_dg_pad, tvb, a_off, pad) end

  -- service section
  if msg_type == 0x02 or msg_type == 0x03 or msg_type == 0x04 or msg_type == 0x40 then
    dissect_channel(st, tvb, data_off, len, pinfo, layer)
  else
    st:add(f_tag_data, tvb(data_off, len - data_off))
  end
  return msg_type
end

-- ---------------------------------------------------------------------------
-- L1: block driver over TCP 11740-11743
-- ---------------------------------------------------------------------------

local BLOCKDRIVER_MAGIC = "\x00\x01\x17\xe8"
local MAX_FRAME = 0x200000
local function bd_frame_len(tvb, off)
  -- remaining() is the bytes still available; return the total frame length
  -- so dissect_tcp_pdus reassembles a frame split across segments.
  if tvb(off, 4):bytes():raw() ~= BLOCKDRIVER_MAGIC then return nil end
  local n = tvb(off + 4, 4):le_uint()
  if n < 8 or n > MAX_FRAME then return nil end
  return n
end

-- Walk the length-prefixed frames in one TCP segment. This is what
-- dissect_tcp_pdus does; this tshark build exposes it only with Dissector
-- handles for the length/PDU callbacks, so the loop is done by hand. A frame
-- cut off at the end of the segment asks TCP for one more segment
-- (pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT); tshark then hands the
-- reassembled frame back to this dissector.
local frame_loop
frame_loop = function(tvb, pinfo, tree, get_len, dissect_one, layer)
  local off = 0
  local n = tvb:len()
  local count = 0
  while off < n do
    local avail = n - off
    if avail < 8 then
      -- not enough for a length field: need more
      if pinfo.can_desegment > 0 then
        pinfo.desegment_offset = off
        pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
      end
      break
    end
    local total = get_len(tvb, off)
    if total == nil or total <= 0 or total > 0x400000 then
      -- not a frame boundary we understand: stop here (the caller only claims
      -- a segment that starts with a valid magic, so this is trailing junk)
      break
    end
    if total > avail then
      if pinfo.can_desegment > 0 then
        pinfo.desegment_offset = off
        pinfo.desegment_len = total - avail
        return
      end
      dissect_one(tvb(off, avail), pinfo, tree, layer)
      count = count + 1
      break
    end
    dissect_one(tvb(off, total), pinfo, tree, layer)
    count = count + 1
    off = off + total
  end
  if count > 1 then
    addf(tree, f_bd_count, tvb, 0, 0, count, " (frames in this segment)")
  end
end

-- Dissect one complete block-driver frame (TCP). tvb starts at the magic.
local function dissect_block_frame(tvb, pinfo, tree, layer)
  local total = tvb(4, 4):le_uint()
  local st = tree:add(codesys, tvb(0, total), string.format("Block driver frame (%d bytes, datagram %d)", total, total - 8))
  addf(st, f_bd_magic, tvb, 0, 4, 0xE8170100)
  addf(st, f_bd_len, tvb, 4, 4, total)
  local mt = dissect_datagram(st, tvb, 8, math.min(total, tvb:len()), pinfo, layer)
  if mt == nil then
    pinfo.cols.info = "Block driver (not a datagram)"
  end
end

local dissect_gateway  -- defined below

-- ---------------------------------------------------------------------------
-- UDP 1740-1743: bare datagram, no block-driver header
-- ---------------------------------------------------------------------------

local function dissect_udp(tvb, pinfo, tree)  -- bare datagram, UDP 1740-1743
  if tvb:len() < 6 or tvb(0, 1):uint() ~= 0xC5 then return 0 end
  pinfo.cols.protocol = "CODESYS"
  local st = tree:add(codesys, tvb(0, tvb:len()), "CODESYS V3 (UDP)")
  local mt = dissect_datagram(st, tvb, 0, tvb:len(), pinfo, "udp")
  if mt == nil then return 0 end
  return tvb:len()
end

function codesys.dissector(tvb, pinfo, tree)
  local len = tvb:len()
  if len == 0 then return end
  local port = pinfo.src_port == 1217 and 1217 or pinfo.dst_port
  if port >= 1740 and port <= 1743 then
    return dissect_udp(tvb, pinfo, tree)
  end
  if tvb(0, 4):bytes():raw() == BLOCKDRIVER_MAGIC then
    pinfo.cols.protocol = "CODESYS"
    frame_loop(tvb, pinfo, tree, bd_frame_len, dissect_block_frame, "tcp")
    return
  end
  -- A TCP segment on 11740 that does not start with the magic: leave it alone
  -- (heuristic decline so a non-CODESYS service on the port is not mis-decoded)
  if pinfo.dst_port == 1217 or pinfo.src_port == 1217 then
    return dissect_gateway(tvb, pinfo, tree)
  end
  return 0
end

-- ---------------------------------------------------------------------------
-- gateway, TCP 1217
-- ---------------------------------------------------------------------------

local GW_MAGIC_C2S = "\x6b\x6a\x77\xb6"
local GW_MAGIC_S2C = "\x04\xef\xef\xb3"
local GW_CMDS = {
  -- classId u16 LE | opId u16 LE
  [0x00010001] = "CONNECT", [0x00020001] = "CONNECT_CONFIRM", [0x00100001] = "KEEPALIVE",
  [0x00030101] = "RESOLVE", [0x00050101] = "RESOLVE (parent-scoped)",
  [0x00010003] = "OPEN_CHANNEL", [0x00020003] = "CLOSE_CHANNEL", [0x00030003] = "SEND_DATA",
}
local GW_REPLY_TYPES = { [1] = "reply", [3] = "progress" }

-- RESOLVE record offsets
local NI_ADDRESS = 0x08
local NI_SECOND_WC = 0x4C
local NI_SECOND_WORDS = 0x4E
local NI_LENGTHS = 0x54
local NI_STRINGS_V1 = 0x60
local NI_STRINGS_V2 = 0x74
local NODEADDR_MAX_WORDS = 15

local function dissect_resolve_record(subtree, tvb, off, size)
  local st = subtree:add(codesys, tvb(off, size), string.format("Node record (%d bytes)", size))
  addf(st, f_gw_rec_size, tvb, off, 4, size)
  local words = tvb(off + NI_ADDRESS, 2):le_uint()
  if words > NODEADDR_MAX_WORDS then
    st:add(codesys, tvb(off + NI_ADDRESS, 2), "node address word count > 15")
    return
  end
  addf(st, f_gw_node_addr, tvb, off + NI_ADDRESS, 2 + 2 * words)
  if NI_SECOND_WC + 2 <= size then
    -- second NODEADDRESS slot: word count at +0x4c, words at +0x4e
    local w2 = tvb(off + NI_SECOND_WC, 2):le_uint()
    if w2 > 0 and w2 <= NODEADDR_MAX_WORDS and NI_SECOND_WORDS + 2 * w2 <= size then
      addf(st, f_gw_node_addr2, tvb, off + NI_SECOND_WORDS, 2 * w2, nil,
        string.format(" (%d words, count 0x%04x at +0x4c)", w2, w2))
    end
  end
  local n1 = tvb(off + NI_LENGTHS, 4):le_uint()
  local n2 = tvb(off + NI_LENGTHS + 4, 4):le_uint()
  local n3 = tvb(off + NI_LENGTHS + 8, 4):le_uint()
  local names_size = 2 * (n1 + n2 + n3 + 3)
  addf(st, f_gw_name_len, tvb, off + NI_LENGTHS, 4, n1, " (node chars)")
  addf(st, f_gw_name_len, tvb, off + NI_LENGTHS + 4, 4, n2, " (device chars)")
  addf(st, f_gw_name_len, tvb, off + NI_LENGTHS + 8, 4, n3, " (vendor chars)")
  -- v2: four u32 lengths, strings at +0x74, then the ASCII serial; v1: three
  -- u32 lengths, strings at +0x60, no serial
  local pos, serial_len, layout = nil, nil, nil
  if size >= NI_STRINGS_V2 then
    local n4 = tvb(off + NI_LENGTHS + 12, 4):le_uint()
    if NI_STRINGS_V2 + names_size + n4 + 1 <= size then
      pos, serial_len, layout = NI_STRINGS_V2, n4, "v2"
      addf(st, f_gw_serial_len, tvb, off + NI_LENGTHS + 12, 4, n4)
    end
  end
  if not pos then
    if NI_STRINGS_V1 + names_size > size then
      st:add(codesys, tvb(off, size), "record matches no known layout")
      return
    end
    pos, layout = NI_STRINGS_V1, "v1"
  end
  addf(st, f_gw_layout, tvb, 0, 0, layout)
  local strs = {}
  for i, n in ipairs({ n1, n2, n3 }) do
    strs[i] = utf16le_to_utf8(rawstr(tvb, off + pos, 2 * n))
    pos = pos + 2 * n + 2
  end
  addf(st, f_gw_node, tvb, 0, 0, strs[1])
  addf(st, f_gw_device, tvb, 0, 0, strs[2])
  addf(st, f_gw_vendor, tvb, 0, 0, strs[3])
  local serial = ""
  if serial_len and serial_len > 0 then
    serial = cstr(rawstr(tvb, off + pos, math.min(serial_len, size - pos)))
    addf(st, f_gw_serial, tvb, off + pos, math.min(serial_len, size - pos), serial)
    pos = pos + serial_len
  end
  if pos < size then addf(st, f_gw_trailer, tvb, off + pos, size - pos) end
  st:append_text(string.format(": %s / %s (%s) %s", strs[1], strs[2], strs[3], serial))
end

-- Dissect one gateway frame; tvb starts at the magic.
local dissect_gateway_inner  -- defined below

local function dissect_gw_frame(tvb, pinfo, tree, is_client)
  local body_len = tvb(12, 4):le_uint()
  local total = 16 + body_len
  local st = tree:add(codesys, tvb(0, math.min(total, tvb:len())), "Gateway frame")
  addf(st, f_gw_magic, tvb, 0, 4)
  addf(st, f_gw_dir, tvb, 0, 0, is_client and "client -> gateway" or "gateway -> client")
  local field_a = tvb(4, 4):le_uint()
  local field_b = tvb(8, 4):le_uint()
  local cmd, cname
  if is_client then
    addf(st, f_gw_cmd_raw, tvb, 4, 4, field_a)
    cmd = field_a
    cname = GW_CMDS[cmd] or string.format("0x%08x", cmd)
    addf(st, f_gw_cmd, tvb, 4, 4, string.format("0x%08x", cmd))
    addf(st, f_gw_cmd_name, tvb, 0, 0, cname)
    addf(st, f_gw_handle, tvb, 8, 4, field_b)
    pinfo.cols.info = string.format("Gateway %s handle 0x%08x", cname, field_b)
  else
    addf(st, f_gw_handle, tvb, 4, 4, field_a, " (echoed)")
    local rtype = field_b % 0x10000
    local status = field_b // 0x10000
    addf(st, f_gw_reply_type, tvb, 8, 2, rtype, " (" .. (GW_REPLY_TYPES[rtype] or "type") .. ")")
    addf(st, f_gw_status, tvb, 10, 2, status)
    local sname = RESULT_NAMES[status] or ""
    if status ~= 0 then
      addf(st, f_gw_status_name, tvb, 0, 0, sname ~= "" and sname or string.format("0x%04x", status))
    end
    pinfo.cols.info = string.format("Gateway reply (%s%s)", GW_REPLY_TYPES[rtype] or "type",
      status ~= 0 and (", " .. (sname ~= "" and sname or string.format("0x%04x", status))) or "")
  end
  addf(st, f_gw_body_len, tvb, 12, 4, body_len)
  local blen = math.min(body_len, tvb:len() - 16)
  if blen <= 0 then return end

  if is_client then
    if cmd == 0x00010001 and blen >= 4 then  -- CONNECT: u32 version
      addf(st, f_gw_version, tvb, 16, 4, tvb(16, 4):le_uint())
    elseif cmd == 0x00030101 or cmd == 0x00050101 then
      -- resolve_request: parent NODEADDRESS (32 bytes) | u32 0 | u32 scan ms.
      -- The IDE sends a shorter form (4-byte parent [0x0000]),
      -- so every read is bounded by the body.
      if blen >= 4 then addf(st, f_gw_node_addr, tvb, 16, math.min(32, blen), nil, " (parent)") end
      if blen >= 40 then addf(st, f_gw_scan_ms, tvb, 36, 4, tvb(36, 4):le_uint()) end
    elseif cmd == 0x00010003 then
      -- open_channel body: u32 0 | NODEADDRESS 32 | u32 comm buffer | 42 pad
      if blen >= 36 then addf(st, f_gw_node_addr, tvb, 20, 32) end
      if blen >= 56 then addf(st, f_gw_comm_buf, tvb, 52, 4, tvb(52, 4):le_uint(), " (requested)") end
    elseif cmd == 0x00030003 and blen >= 8 then
      -- SEND_DATA request: channel(4) | u32 inner length | 55cd1000 + service
      -- Some descriptions say a block-driver frame/datagram is
      -- carried; the capture shows the bare L7 blob, so both are handled.
      addf(st, f_gw_channel, tvb, 16, 4, tvb(16, 4):le_uint())
      addf(st, f_gw_inner_len, tvb, 20, 4, tvb(20, 4):le_uint())
      dissect_gateway_inner(st, tvb, 24, 16 + blen, pinfo)
    else
      st:add(f_tag_data, tvb(16, blen))
    end
    return
  end

  -- server -> client
  local inner_ok = blen >= 4 and tvb(16, 4):bytes():raw() == CHANNEL_DATA_CONST
  if inner_ok then
    -- reply body is the bare L7 blob
    dissect_gateway_inner(st, tvb, 16, 16 + blen, pinfo)
  elseif blen >= 4 then
    local first = tvb(16, 4):le_uint()
    -- a resolve reply starts with the u32 node count followed by records
    -- whose u32 size fits the body
    local rec_size = blen >= 8 and tvb(20, 4):le_uint() or 0
    if first >= 1 and first <= 64 and rec_size >= NI_STRINGS_V1 and 4 + rec_size <= blen then
      addf(st, f_gw_node_count, tvb, 16, 4, first)
      local off = 20
      for _ = 1, first do
        if off + 4 > 16 + blen then break end
        local size = tvb(off, 4):le_uint()
        if size < NI_STRINGS_V1 or off + size > 16 + blen then break end
        dissect_resolve_record(st, tvb, off, size)
        off = off + size
      end
    else
      st:add(f_tag_data, tvb(16, blen))
    end
  end
end

-- Dissect the L7 blob / datagram carried inside a gateway frame body.
function dissect_gateway_inner(subtree, tvb, off, len, pinfo)
  local raw = rawstr(tvb, off, math.min(4, len - off))
  if raw == BLOCKDRIVER_MAGIC then
    local sub = subtree:add(codesys, tvb(off, len - off), "Tunneled block-driver frame")
    if len - off >= 8 then
      local total = tvb(off + 4, 4):le_uint()
      dissect_datagram(sub, tvb, off + 8, math.min(off + total, len), pinfo, "gateway")
    end
  elseif raw:sub(1, 1) == "\xc5" then
    local sub = subtree:add(codesys, tvb(off, len - off), "Tunneled datagram")
    dissect_datagram(sub, tvb, off, len, pinfo, "gateway")
  elseif raw == CHANNEL_DATA_CONST then
    -- 55cd1000 + service header + tags, no channel layer
    dissect_service(subtree, tvb, off + 4, len, "gateway")
  else
    subtree:add(f_tag_data, tvb(off, len - off))
  end
end
local function gw_frame_len(tvb, off)
  local raw = tvb(off, 4):bytes():raw()
  if raw ~= GW_MAGIC_C2S and raw ~= GW_MAGIC_S2C then return nil end
  local n = tvb(off + 12, 4):le_uint()
  if n > 2 * 0x1F4000 then return nil end
  return 16 + n
end

dissect_gateway = function(tvb, pinfo, tree)
  -- Only gateway frames are claimed: the first bytes must be a gateway magic
  --. Something else on 1217 is left to other dissectors.
  if tvb:len() < 4 then return 0 end
  local raw = tvb(0, 4):bytes():raw()
  if raw ~= GW_MAGIC_C2S and raw ~= GW_MAGIC_S2C then return 0 end
  pinfo.cols.protocol = "CODESYS-GW"
  local is_client = raw == GW_MAGIC_C2S
  frame_loop(tvb, pinfo, tree, gw_frame_len,
    function(f_tvb, f_pinfo, f_tree) dissect_gw_frame(f_tvb, f_pinfo, f_tree, is_client) end)
  return tvb:len()
end

