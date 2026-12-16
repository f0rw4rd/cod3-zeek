--[[
codesys_v3.lua - Wireshark dissector for the CODESYS V3 online protocol.

Byte layouts follow traffic observed between CODESYS V3.5 SP22 runtimes and
the IDE; the same layouts are parsed by the Zeek analyzer in
analyzer/codesys.spicy. Where public descriptions and observed traffic
disagree, the traffic wins and a NOTE marks it.

Layers, wire -> service:
  L1 block driver (TCP 11740-11743)
  L2 router datagram
  L3 channel (with reassembly)
  L7 service header + tags
  name service (UDP 1740-1743, TCP)
  gateway (TCP 1217)

Registered:
  codesys_v3  tcp.port 11740-11743 (block-driver framing, magic checked)
              udp.port 1740-1743   (bare datagram, no block-driver header)
              tcp.port 1217        (gateway; magic checked)
  (UDP 1740-1743 datagrams, including name service, are also codesys_v3.)

Every decoded value is a ProtoField so -T fields / -T json exposes it.
]]

-- ---------------------------------------------------------------------------
-- helpers
-- ---------------------------------------------------------------------------

-- LEB128 varint, 7 bits/byte, LSB first. Returns value and the
-- new 0-based offset, or nil if it runs past `limit`.
local function read_varint(tvb, off, limit)
  local result, shift = 0, 0
  while true do
    if off >= limit then return nil, off end
    local b = tvb(off, 1):uint()
    off = off + 1
    result = result + (b % 128) * 2 ^ shift
    if b < 128 then return result, off end
    shift = shift + 7
    if shift > 35 then return nil, off end
  end
end

-- Pure-Lua CRC-32 (IEEE, reflected, poly 0xEDB88320, init/xorout 0xFFFFFFFF).
-- Same algorithm as zlib.crc32, which is what the F4 field uses.
-- (This tshark build has no `util.crc32` and no `bit32`; the bitops library
-- is available as `bit`.)
local CRC_TABLE = {}
do
  for i = 0, 255 do
    local c = i
    for _ = 1, 8 do
      if c % 2 == 1 then
        c = 0xEDB88320 ~ (c // 2)
      else
        c = c // 2
      end
    end
    CRC_TABLE[i] = c
  end
end

local function crc32_raw(s)
  local crc = 0xFFFFFFFF
  for i = 1, #s do
    crc = CRC_TABLE[(crc ~ s:byte(i)) % 256] ~ (crc // 256)
  end
  return crc ~ 0xFFFFFFFF
end

-- UTF-16LE -> UTF-8 by hand (wslua here has no Encodings.UTF16 helper).
-- Stops at the first UTF-16 NUL.
local function utf16le_to_utf8(raw)
  local out = {}
  local i = 1
  while i + 1 <= #raw do
    local cp = raw:byte(i) + raw:byte(i + 1) * 256
    i = i + 2
    if cp == 0 then break end
    if cp >= 0xD800 and cp <= 0xDBFF and i + 1 <= #raw then
      local lo = raw:byte(i) + raw:byte(i + 1) * 256
      if lo >= 0xDC00 and lo <= 0xDFFF then
        cp = 0x10000 + (cp - 0xD800) * 0x400 + (lo - 0xDC00)
        i = i + 2
      end
    end
    if cp < 0x80 then
      out[#out + 1] = string.char(cp)
    elseif cp < 0x800 then
      out[#out + 1] = string.char(0xC0 + cp // 64, 0x80 + cp % 64)
    elseif cp < 0x10000 then
      out[#out + 1] = string.char(0xE0 + cp // 4096, 0x80 + (cp // 64) % 64, 0x80 + cp % 64)
    else
      out[#out + 1] = string.char(
        0xF0 + cp // 262144,
        0x80 + (cp // 4096) % 64,
        0x80 + (cp // 64) % 64,
        0x80 + cp % 64
      )
    end
  end
  return table.concat(out)
end

-- NUL-terminated ASCII/Latin-1 string from raw bytes
local function cstr(raw)
  local nul = raw:find("\0", 1, true)
  if nul then return raw:sub(1, nul - 1) end
  return raw
end

-- Read `n` raw bytes of a tvb as a Lua string
local function rawstr(tvb, off, n)
  if n <= 0 then return "" end
  return tvb(off, n):bytes():raw()
end

-- a.b.c.d from a version u32, big-endian byte order
local function ver_str(v)
  return string.format("%d.%d.%d.%d", v // 0x1000000 % 256, v // 0x10000 % 256, v // 0x100 % 256, v % 256)
end

local function tohex(v, width)
  return string.format("0x%0" .. (width or 2) .. "x", v)
end

-- add a field, optionally with an appended note.
-- A zero-length range exactly at the end of a tvb (an empty leaf tag, which
-- real runtimes send) is not accepted by wslua, so it is
-- highlighted as zero bytes at offset 0; a real overrun is clipped and
-- marked, never raised as a Lua error.
local function addf(subtree, pf, tvb, off, len, value, note)
  local tvlen = tvb:len()
  if off + len > tvlen then
    len = math.max(0, tvlen - off)
    if note then note = note .. " (truncated)" else note = " (truncated)" end
  end
  local item
  if len == 0 and off >= tvlen then
    if value == nil then
      item = subtree:add(pf, tvb(0, 0))
    else
      item = subtree:add(pf, tvb(0, 0), value)
    end
  elseif value == nil then
    item = subtree:add(pf, tvb(off, len))
  else
    item = subtree:add(pf, tvb(off, len), value)
  end
  if note then item:append_text(note) end
  return item
end

-- ---------------------------------------------------------------------------
-- protocols
-- ---------------------------------------------------------------------------

local codesys = Proto("codesys_v3", "CODESYS V3 Protocol")

-- ---------------------------------------------------------------------------
-- fields
-- ---------------------------------------------------------------------------

-- L1 block driver
local f_bd_magic = ProtoField.uint32("codesys_v3.bd.magic", "magic", base.HEX)
local f_bd_len = ProtoField.uint32("codesys_v3.bd.length", "frame length", base.DEC)
local f_bd_count = ProtoField.uint32("codesys_v3.bd.frames", "frames in segment", base.DEC)

-- L2 router datagram
local f_dg_start = ProtoField.uint8("codesys_v3.dg.start", "start", base.HEX)
-- byte1/byte2/byte5 bit fields. They are plain uint8
-- fields carrying the EXTRACTED value (not bit-masked fields): this wslua
-- exports a masked field's value unshifted, which would put the wrong number
-- into -T fields / -T json. The bit position is shown in the item text.
local f_dg_hdr_len = ProtoField.uint8("codesys_v3.dg.header_len", "header length", base.DEC)
local f_dg_hops = ProtoField.int8("codesys_v3.dg.hop_count", "hop count", base.DEC)
local f_dg_priority = ProtoField.uint8("codesys_v3.dg.priority", "priority", base.DEC)
local f_dg_signal = ProtoField.bool("codesys_v3.dg.signal", "signal")
local f_dg_reladdr = ProtoField.bool("codesys_v3.dg.relative_addr", "relative address")
local f_dg_datablocks = ProtoField.uint8("codesys_v3.dg.data_blocks", "data block count", base.DEC)
local f_dg_msgtype = ProtoField.uint8("codesys_v3.dg.msg_type", "msg type", base.HEX,
  { [0x02] = "Broadcast discovery", [0x03] = "Name service", [0x04] = "Name service reply", [0x40] = "Channel" },
  0xFF)
local f_dg_reserved = ProtoField.uint8("codesys_v3.dg.reserved", "reserved", base.HEX)
local f_dg_send_words = ProtoField.uint8("codesys_v3.dg.send_words", "sender address words", base.DEC)
local f_dg_recv_words = ProtoField.uint8("codesys_v3.dg.recv_words", "receiver address words", base.DEC)
local f_dg_recv_addr = ProtoField.bytes("codesys_v3.dg.recv_addr", "receiver node address", base.SPACE)
local f_dg_recv_port = ProtoField.uint16("codesys_v3.dg.recv_port", "receiver port", base.DEC)
local f_dg_recv_ip = ProtoField.ipv4("codesys_v3.dg.recv_ip", "receiver ip")
local f_dg_send_addr = ProtoField.bytes("codesys_v3.dg.send_addr", "sender node address", base.SPACE)
local f_dg_send_port = ProtoField.uint16("codesys_v3.dg.send_port", "sender port", base.DEC)
local f_dg_send_ip = ProtoField.ipv4("codesys_v3.dg.send_ip", "sender ip")
local f_dg_pad = ProtoField.bytes("codesys_v3.dg.pad", "padding", base.SPACE)
local f_dg_addr_trailer = ProtoField.bytes("codesys_v3.dg.addr_trailer", "address trailing words", base.SPACE)

-- L3 channel
local SID_NAMES = {
  [0xC300] = "CHANNEL_OPEN", [0x8300] = "CHANNEL_OPEN_REPLY",
  [0xC400] = "CHANNEL_ABORT", [0x8400] = "CHANNEL_CLOSE",
  [0x0181] = "CHANNEL_DATA", [0x0101] = "CHANNEL_DATA_REPLY",
  [0x0180] = "CHANNEL_DATA_REQ_CONT", [0x0100] = "CHANNEL_DATA_CONT",
  [0x0280] = "CHANNEL_ACK", [0x0200] = "CHANNEL_ACK_REPLY",
  [0x0380] = "CHANNEL_KEEPALIVE_REQ", [0x0300] = "CHANNEL_KEEPALIVE",
  [0x02C2] = "NAME_SERVICE", [0x80C2] = "NAME_SERVICE_REPLY",
}
local f_ch_sid = ProtoField.uint16("codesys_v3.ch.service_id", "service id", base.HEX, SID_NAMES, 0xFFFF)
local f_ch_sid_name = ProtoField.string("codesys_v3.ch.service", "channel service")
local f_ch_chanid = ProtoField.uint16("codesys_v3.ch.chanid", "channel id", base.HEX)
local f_ch_cookie = ProtoField.uint32("codesys_v3.ch.cookie", "cookie", base.HEX)
local f_ch_seq = ProtoField.uint32("codesys_v3.ch.seq", "seq", base.DEC)
local f_ch_ack = ProtoField.uint32("codesys_v3.ch.ack", "ack", base.DEC)
local f_ch_len = ProtoField.uint32("codesys_v3.ch.len", "length", base.DEC)
local f_ch_f4 = ProtoField.uint32("codesys_v3.ch.crc32", "crc32 (F4)", base.HEX)
local f_ch_crc_ok = ProtoField.bool("codesys_v3.ch.crc_ok", "crc ok")
local f_ch_const = ProtoField.bytes("codesys_v3.ch.const", "const", base.SPACE)
local f_ch_frag = ProtoField.string("codesys_v3.ch.fragment", "fragment")
local f_ch_reasm = ProtoField.string("codesys_v3.ch.reassembled", "reassembled service")
local f_ch_open_status = ProtoField.uint16("codesys_v3.ch.open_status", "open status", base.DEC)
local f_ch_nonce = ProtoField.uint32("codesys_v3.ch.nonce", "nonce / server bytes", base.HEX)
local f_ch_ctrl_crc = ProtoField.uint32("codesys_v3.ch.crc32_control", "crc32 (control frame)", base.HEX)
local f_ch_reason = ProtoField.uint16("codesys_v3.ch.reason", "reason", base.DEC)
local f_ch_frames = ProtoField.uint32("codesys_v3.ch.frames", "frames reassembled", base.DEC)

-- L7 service header
local f_sv_group = ProtoField.uint8("codesys_v3.group", "group", base.HEX)
local f_sv_group_base = ProtoField.uint8("codesys_v3.group_base", "group (reply bit cleared)", base.DEC)
local f_sv_group_name = ProtoField.string("codesys_v3.group_name", "group name")
local f_sv_reply = ProtoField.bool("codesys_v3.is_reply", "is reply")
local f_sv_subgroup = ProtoField.uint8("codesys_v3.subgroup", "subgroup", base.HEX)
local f_sv_cmd = ProtoField.uint16("codesys_v3.command", "command", base.DEC)
local f_sv_cmd_name = ProtoField.string("codesys_v3.command_name", "command name")
local f_sv_handle = ProtoField.uint32("codesys_v3.session", "session handle", base.HEX)
local f_sv_content_len = ProtoField.uint32("codesys_v3.content_length", "content length", base.DEC)
local f_sv_reserved = ProtoField.uint32("codesys_v3.reserved", "reserved", base.HEX)
local f_sv_layer = ProtoField.string("codesys_v3.transport", "carried by")

-- tags
local f_tag_id = ProtoField.uint32("codesys_v3.tag.id", "tag id", base.HEX)
local f_tag_size = ProtoField.uint32("codesys_v3.tag.size", "tag size", base.DEC)
local f_tag_parent = ProtoField.bool("codesys_v3.tag.parent", "parent tag")
local f_tag_name = ProtoField.string("codesys_v3.tag.name", "tag name")
local f_tag_u16 = ProtoField.uint16("codesys_v3.tag.u16", "tag u16", base.HEX)
local f_tag_u32 = ProtoField.uint32("codesys_v3.tag.u32", "tag u32", base.HEX)
local f_tag_u64 = ProtoField.uint64("codesys_v3.tag.u64", "tag u64", base.HEX)
local f_tag_str = ProtoField.string("codesys_v3.tag.string", "tag string")
local f_tag_data = ProtoField.bytes("codesys_v3.tag.data", "tag data", base.SPACE)

-- error tag 0xFF7F
local f_err_code = ProtoField.uint16("codesys_v3.error_code", "error code", base.HEX)
local f_err_name = ProtoField.string("codesys_v3.error_name", "error name")

-- name service
local f_ns_sid = ProtoField.uint16("codesys_v3.ns.service_id", "service id", base.HEX,
  { [0x02C2] = "Name service request", [0x80C2] = "Name service reply" }, 0xFFFF)
local f_ns_info_cmd = ProtoField.uint16("codesys_v3.ns.info_cmd", "info command", base.HEX)
local f_ns_cookie = ProtoField.uint32("codesys_v3.ns.cookie", "cookie", base.HEX)
local f_ns_layout = ProtoField.string("codesys_v3.ns.layout", "info layout")
local f_ns_max_channels = ProtoField.uint16("codesys_v3.ns.max_channels", "max channels", base.DEC)
local f_ns_name_len = ProtoField.uint16("codesys_v3.ns.name_chars", "name char count", base.DEC)
local f_ns_target_type = ProtoField.uint32("codesys_v3.ns.target_type", "target type", base.DEC)
local f_ns_target_id = ProtoField.uint32("codesys_v3.ns.target_id", "target id", base.HEX)
local f_ns_version_raw = ProtoField.uint32("codesys_v3.ns.version_raw", "version (raw)", base.HEX)
local f_ns_version = ProtoField.string("codesys_v3.ns.version", "version")
local f_ns_flags = ProtoField.uint32("codesys_v3.ns.flags", "flags", base.HEX)
local f_ns_serial_len = ProtoField.uint16("codesys_v3.ns.serial_bytes", "serial byte count", base.DEC)
local f_ns_node = ProtoField.string("codesys_v3.node_name", "node name")
local f_ns_device = ProtoField.string("codesys_v3.device_name", "device name")
local f_ns_vendor = ProtoField.string("codesys_v3.vendor", "vendor")
local f_ns_serial = ProtoField.string("codesys_v3.serial", "serial")

-- gateway
local f_gw_magic = ProtoField.bytes("codesys_v3.gw.magic", "magic", base.SPACE)
local f_gw_dir = ProtoField.string("codesys_v3.gw.direction", "direction")
local f_gw_cmd_raw = ProtoField.uint32("codesys_v3.gw.command_raw", "command (raw)", base.HEX)
local f_gw_cmd = ProtoField.string("codesys_v3.gw.command", "command")
local f_gw_cmd_name = ProtoField.string("codesys_v3.gw.command_name", "command name")
local f_gw_handle = ProtoField.uint32("codesys_v3.gw.handle", "transaction handle", base.HEX)
local f_gw_reply_type = ProtoField.uint16("codesys_v3.gw.reply_type", "reply type", base.DEC,
  { [1] = "reply", [3] = "progress" }, 0xFFFF)
local f_gw_status = ProtoField.uint16("codesys_v3.gw.status", "status", base.HEX)
local f_gw_status_name = ProtoField.string("codesys_v3.gw.status_name", "status name")
local f_gw_body_len = ProtoField.uint32("codesys_v3.gw.body_length", "body length", base.DEC)
local f_gw_version = ProtoField.uint32("codesys_v3.gw.version", "gateway version", base.DEC)
local f_gw_channel = ProtoField.uint32("codesys_v3.gw.channel", "channel", base.HEX)
local f_gw_inner_len = ProtoField.uint32("codesys_v3.gw.inner_length", "inner length", base.DEC)
local f_gw_comm_buf = ProtoField.uint32("codesys_v3.gw.comm_buffer", "comm buffer", base.DEC)
local f_gw_byteorder = ProtoField.uint8("codesys_v3.gw.byte_order", "target byte order", base.DEC)
local f_gw_node_count = ProtoField.uint32("codesys_v3.gw.resolve.node_count", "node count", base.DEC)
local f_gw_rec_size = ProtoField.uint32("codesys_v3.gw.resolve.record_size", "record size", base.DEC)
local f_gw_node_addr = ProtoField.bytes("codesys_v3.gw.resolve.node_address", "node address", base.SPACE)
local f_gw_node_addr2 = ProtoField.bytes("codesys_v3.gw.resolve.second_address", "second address", base.SPACE)
local f_gw_name_len = ProtoField.uint32("codesys_v3.gw.resolve.name_chars", "name char count", base.DEC)
local f_gw_serial_len = ProtoField.uint32("codesys_v3.gw.resolve.serial_bytes", "serial byte count", base.DEC)
local f_gw_node = ProtoField.string("codesys_v3.gw.resolve.node_name", "node name")
local f_gw_device = ProtoField.string("codesys_v3.gw.resolve.device_name", "device name")
local f_gw_vendor = ProtoField.string("codesys_v3.gw.resolve.vendor", "vendor")
local f_gw_serial = ProtoField.string("codesys_v3.gw.resolve.serial", "serial")
local f_gw_trailer = ProtoField.bytes("codesys_v3.gw.resolve.trailer", "trailer", base.SPACE)
local f_gw_layout = ProtoField.string("codesys_v3.gw.resolve.layout", "record layout")
local f_gw_scan_ms = ProtoField.uint32("codesys_v3.gw.scan_ms", "scan time (ms)", base.DEC)

codesys.fields = {
  f_bd_magic, f_bd_len, f_bd_count,
  f_dg_start, f_dg_hdr_len, f_dg_hops, f_dg_priority, f_dg_signal, f_dg_reladdr,
  f_dg_datablocks, f_dg_msgtype, f_dg_reserved, f_dg_send_words, f_dg_recv_words,
  f_dg_recv_addr, f_dg_recv_port, f_dg_recv_ip, f_dg_send_addr, f_dg_send_port,
  f_dg_send_ip, f_dg_pad, f_dg_addr_trailer,
  f_ch_sid, f_ch_sid_name, f_ch_chanid, f_ch_cookie, f_ch_seq, f_ch_ack, f_ch_len,
  f_ch_f4, f_ch_crc_ok, f_ch_const, f_ch_frag, f_ch_reasm,
  f_ch_open_status, f_ch_nonce, f_ch_ctrl_crc, f_ch_reason, f_ch_frames,
  f_sv_group, f_sv_group_base, f_sv_group_name, f_sv_reply, f_sv_subgroup, f_sv_cmd,
  f_sv_cmd_name, f_sv_handle, f_sv_content_len, f_sv_reserved, f_sv_layer,
  f_tag_id, f_tag_size, f_tag_parent, f_tag_name, f_tag_u16, f_tag_u32, f_tag_u64,
  f_tag_str, f_tag_data,
  f_err_code, f_err_name,
  f_ns_sid, f_ns_info_cmd, f_ns_cookie, f_ns_layout, f_ns_max_channels, f_ns_name_len,
  f_ns_target_type, f_ns_target_id, f_ns_version_raw, f_ns_version, f_ns_flags,
  f_ns_serial_len, f_ns_node, f_ns_device, f_ns_vendor, f_ns_serial,
  f_gw_magic, f_gw_dir, f_gw_cmd_raw, f_gw_cmd, f_gw_cmd_name, f_gw_handle, f_gw_reply_type,
  f_gw_status, f_gw_status_name, f_gw_body_len, f_gw_version, f_gw_channel,
  f_gw_inner_len, f_gw_comm_buf, f_gw_byteorder, f_gw_node_count, f_gw_rec_size,
  f_gw_node_addr, f_gw_node_addr2, f_gw_name_len, f_gw_serial_len, f_gw_node,
  f_gw_device, f_gw_vendor, f_gw_serial, f_gw_trailer, f_gw_layout, f_gw_scan_ms,
}


-- ---------------------------------------------------------------------------
