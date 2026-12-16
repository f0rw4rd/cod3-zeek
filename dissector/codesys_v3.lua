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

-- ---------------------------------------------------------------------------
-- name tables
-- ---------------------------------------------------------------------------

-- Component names by group id (the enum-style
-- member names are in GROUP_ENUM_NAMES below).
local GROUP_NAMES = {
  [1] = "CmpDevice", [2] = "CmpApp", [3] = "CmpMonitor", [4] = "CmpVisuServer",
  [5] = "CmpLog", [6] = "CmpSettings", [7] = "SysEthernet", [8] = "CmpFileTransfer",
  [9] = "CmpIecVarAccess", [11] = "CmpIoMgr", [12] = "CmpUserMgr", [15] = "CmpTraceMgr",
  [17] = "PlcShell", [18] = "CmpAppBP", [19] = "CmpAppForce", [20] = "CmpRedundancy",
  [24] = "CmpAlarmManager", [27] = "CmpMonitor2", [29] = "CmpCodeMeter",
  [31] = "CmpCoreDump", [34] = "X509Cert",
}

-- Command names per group and result-code names. Maintained by hand;
-- extend them as new services are identified.
local GROUP_CMDS = {
  [1] = {     [1] = "GET_TARGET_IDENT",
    [2] = "LOGIN",
    [3] = "LOGOUT",
    [4] = "RESET_ORIGIN",
    [5] = "ECHO",
    [6] = "SET_OPERATING_MODE",
    [7] = "GET_OPERATING_MODE",
    [8] = "INTERACTIVE_LOGIN",
    [10] = "SESSION_CREATE",
    [11] = "RESET_ORIGIN_GET_CONFIG" },
  [2] = {     [1] = "LOGIN",
    [2] = "LOGOUT",
    [3] = "CREATE_APP",
    [4] = "DELETE_APP",
    [5] = "DOWNLOAD",
    [6] = "ONLINE_CHANGE",
    [7] = "DEVICE_DOWNLOAD",
    [16] = "START",
    [17] = "STOP",
    [18] = "RESET",
    [19] = "SET_BP",
    [20] = "READ_STATUS",
    [21] = "DELETE_BP",
    [22] = "READ_CALL_STACK",
    [23] = "GET_AREA_OFFSET",
    [24] = "READ_APPLICATION_LIST",
    [25] = "SET_NEXT_STATEMENT",
    [32] = "RELEASE_FORCE_LIST",
    [33] = "UPLOAD_FORCE_LIST",
    [34] = "SINGLE_CYCLE",
    [35] = "CREATE_BOOT_PROJECT",
    [36] = "REINIT_APP",
    [37] = "READ_APPLICATION_LIST_WITH_STATES",
    [38] = "LOAD_BOOT_APPLICATION",
    [39] = "REGISTER_BOOT_APPLICATION",
    [40] = "CHECK_FILE_CONSISTENCY",
    [41] = "READ_APPLICATION_INFO",
    [48] = "DOWNLOAD_COMPACT",
    [49] = "READ_PROJECT_INFO",
    [52] = "DOWNLOAD_ENCRYPTED",
    [53] = "READ_APPLICATION_CONTENT",
    [56] = "GET_AREA_ADDRESS",
    [57] = "LEAVE_EXECPOINTS_ACTIVE",
    [65] = "UPLOAD_FORCE_LIST_EXTENDED" },
  [3] = {     [1] = "LIST_ONCE" },
  [4] = {     [1] = "INIT",
    [3] = "POLL",
    [4] = "DATA_EXCHANGE",
    [16] = "GET_INFO" },
  [5] = {     [1] = "GET_ENTRIES",
    [3] = "GET_LOGGER_LIST" },
  [6] = {     [3] = "GET_STRING",
    [6] = "READ",
    [7] = "WRITE" },
  [8] = {     [1] = "GET_FILE_INFO",
    [2] = "START_DOWNLOAD",
    [3] = "RESTART_DOWNLOAD",
    [4] = "DOWNLOAD",
    [5] = "START_UPLOAD",
    [6] = "RESTART_UPLOAD",
    [7] = "UPLOAD",
    [8] = "END",
    [9] = "CANCEL",
    [12] = "GET_DIRECTORY_INFO",
    [14] = "DELETE_FILE",
    [15] = "RENAME_FILE",
    [16] = "CREATE_DIRECTORY",
    [17] = "DELETE_DIRECTORY",
    [19] = "GET_FREE_DISK_SPACE",
    [20] = "SYNC_FILE_TRANSFER",
    [21] = "GET_MULTI_FILEINFO" },
  [9] = {     [1] = "CREATE_VAR_LIST",
    [2] = "DELETE_VAR_LIST",
    [3] = "READ_VAR_LIST",
    [4] = "WRITE_VAR_LIST",
    [7] = "GET_APPLICATION_LIST",
    [8] = "BROWSE",
    [9] = "GET_TYPE_DESC",
    [10] = "GET_ADDRESS_INFO",
    [11] = "RELEASE_VAR_INFO",
    [12] = "READ_SYMBOL_SET_RIGHTS",
    [13] = "WRITE_SYMBOL_SET_RIGHTS" },
  [11] = {     [1] = "SCAN_MODULES",
    [2] = "IDENTIFY",
    [3] = "NOMINATE" },
  [12] = {     [1] = "READ_USER_MGMT",
    [2] = "WRITE_USER_MGMT",
    [3] = "READ_RIGHTS_MGMT",
    [4] = "WRITE_RIGHTS_MGMT",
    [5] = "ADD_USER",
    [6] = "REMOVE_USER",
    [7] = "CHANGE_PASSWORD",
    [8] = "UPDATE_CURRENT_USER_CREDENTIALS",
    [9] = "ADD_USER_NEW",
    [10] = "REMOVE_USER_NEW",
    [11] = "SET_USER_PROPERTY",
    [12] = "SET_CREDENTIALS_USER",
    [13] = "ADD_GROUP",
    [14] = "REMOVE_GROUP",
    [15] = "SET_GROUP_CONFIG",
    [16] = "EXPORT_USER_MGMT",
    [17] = "IMPORT_USER_MGMT",
    [18] = "GET_USER_PROPERTY" },
  [15] = {     [1] = "ENUM_TRACES",
    [2] = "CREATE_PACKET",
    [3] = "DELETE_PACKET",
    [4] = "COMPLETE_PACKET",
    [5] = "OPEN_PACKET",
    [6] = "CLOSE_PACKET",
    [7] = "READ_DATA",
    [9] = "GET_CONFIG",
    [10] = "START_PACKET",
    [11] = "STOP_PACKET",
    [12] = "RESTART_PACKET",
    [13] = "ADD_RECORD",
    [14] = "REMOVE_RECORD",
    [15] = "GET_RECORD_CONFIG",
    [17] = "STORE_PACKET",
    [18] = "RESTORE_PACKET",
    [19] = "GET_CONFIG_FROM_FILE" },
  [17] = {     [1] = "EXECUTE" },
  [18] = {     [19] = "SET_BREAKPOINT",
    [21] = "DELETE_BREAKPOINT",
    [22] = "GET_CALL_STACK",
    [34] = "SINGLE_CYCLE",
    [50] = "DEFINE_FLOW",
    [51] = "READ_FLOW_VALUES",
    [64] = "ENABLE_DISABLE_FLOW" },
  [19] = {     [32] = "CLEAR_FORCE",
    [33] = "READ_FORCE_LIST",
    [65] = "READ_FORCE_SLOTS" },
  [20] = {     [1] = "SET_SETTINGS",
    [2] = "GET_SETTINGS",
    [3] = "GET_MAC_CONFIG",
    [5] = "SWITCH_TO_STANDBY",
    [6] = "SYNCHRONIZE",
    [7] = "SWITCH_TO_SIMULATION",
    [8] = "SWITCH_TO_STANDALONE",
    [9] = "SWITCH_TO_ACTIVE" },
  [29] = {     [1] = "ENUM_LICENSES",
    [2] = "QUERY_ITEMS",
    [3] = "CREATE_CONTEXT_FILE",
    [4] = "ACTIVATE_UPDATE",
    [5] = "READ_LICENSE_CACHE" },
  [31] = {     [1] = "GET_CHUNK",
    [2] = "GET_INFO" },
  [34] = {     [1] = "IMPORT_CERT",
    [2] = "EXPORT_CERT",
    [3] = "DELETE_CERT",
    [4] = "MOVE_CERT",
    [5] = "LIST_CERTS",
    [6] = "LIST_USE_CASES",
    [7] = "CREATE_SELF_SIGNED",
    [8] = "CREATE_CSR",
    [10] = "IMPORT_PKCS12",
    [11] = "EXPORT_PKCS12",
    [12] = "IMPORT_CRL",
    [13] = "EXPORT_CRL",
    [14] = "LIST_CRLS",
    [15] = "DELETE_CRL",
    [16] = "EXPORT_CSR",
    [17] = "DELETE_CSR",
    [18] = "LIST_CSRS" },
}
-- Result codes (code -> name; the '/'-joined SDK aliases are kept)
local RESULT_NAMES = {
  [0x0000] = "ERR_OK/ERR_CERT_OK",
  [0x0001] = "ERR_FAILED",
  [0x0002] = "ERR_PARAMETER",
  [0x0003] = "ERR_NOTINITIALIZED",
  [0x0004] = "ERR_VERSION",
  [0x0005] = "ERR_TIMEOUT",
  [0x0006] = "ERR_NOBUFFER",
  [0x000A] = "ERR_PENDING",
  [0x000B] = "ERR_NUMPENDING",
  [0x000C] = "ERR_NOTIMPLEMENTED",
  [0x000D] = "ERR_INVALIDID",
  [0x000E] = "ERR_OVERFLOW",
  [0x000F] = "ERR_BUFFERSIZE",
  [0x0010] = "ERR_NO_OBJECT",
  [0x0011] = "ERR_NOMEMORY/ERR_NO_MEMORY",
  [0x0012] = "ERR_DUPLICATE",
  [0x0013] = "ERR_MEMORY_OVERWRITE",
  [0x0014] = "ERR_INVALID_HANDLE",
  [0x0015] = "ERR_END_OF_OBJECT",
  [0x0016] = "ERR_NO_CHANGE",
  [0x0017] = "ERR_INVALID_INTERFACE",
  [0x0018] = "ERR_NOT_SUPPORTED",
  [0x0019] = "ERR_NO_ACCESS_RIGHTS",
  [0x001A] = "ERR_OUT_OF_LIMITS",
  [0x001B] = "ERR_ENTRIES_REMAINING",
  [0x001C] = "ERR_INVALID_SESSION_ID",
  [0x001D] = "ERR_EXCEPTION",
  [0x001E] = "ERR_SIGNATURE_MISMATCH",
  [0x001F] = "ERR_VERSION_MISMATCH",
  [0x0020] = "ERR_TYPE_MISMATCH",
  [0x0021] = "ERR_ID_MISMATCH",
  [0x0022] = "ERR_NO_CONSISTENCY",
  [0x0023] = "ERR_NO_COMM_CYCLE",
  [0x0024] = "ERR_DONT_SUSPEND_TASK",
  [0x0025] = "ERR_MEMORY_LOCK_FAILED",
  [0x0026] = "ERR_LICENSE_MISSING",
  [0x0027] = "ERR_OPERATION_DENIED",
  [0x0028] = "ERR_DEVICE",
  [0x0029] = "ERR_DISK_FULL",
  [0x0030] = "ERR_CRC_FAILED",
  [0x0031] = "ERR_MEDIA_ERASE",
  [0x0032] = "ERR_FILE_ERROR",
  [0x0033] = "ERR_NO_RETAIN_MEMORY",
  [0x0034] = "ERR_OUT_OF_LIMITS_MIN",
  [0x0035] = "ERR_OUT_OF_LIMITS_MAX",
  [0x0036] = "ERR_SIZE_MISMATCH",
  [0x0037] = "ERR_CALL_AGAIN",
  [0x0038] = "ERR_NOTHING_TO_DO",
  [0x0039] = "ERR_SECURITY_CHECKS_FAILED",
  [0x003A] = "ERR_INVALID_SEQUENCE",
  [0x003B] = "ERR_INVALID_REFERENCE",
  [0x003C] = "ERR_CONVERSION_INCOMPLETE",
  [0x003D] = "ERR_TOO_MANY_RETRIES",
  [0x003E] = "ERR_ALIGNMENT",
  [0x003F] = "ERR_CHANGE_PASSWORD",
  [0x0040] = "ERR_REAUTHENTICATE",
  [0x0041] = "ERR_RELOGIN",
  [0x0042] = "ERR_INVALID_URL",
  [0x0043] = "ERR_INVALID_STATE",
  [0x0044] = "ERR_USER_MISMATCH",
  [0x0045] = "ERR_NOT_READY_YET",
  [0x0046] = "ERR_ACTIVATE_USERMGMT",
  [0x0047] = "ERR_NO_USERMGMT",
  [0x0048] = "ERR_INVALID_ENCODING",
  [0x0049] = "ERR_TARGET_MISMATCH",
  [0x004A] = "ERR_CLIENT_IN_RO_MODE",
  [0x004B] = "ERR_LICENSE_EXCEEDED",
  [0x0100] = "ERR_NET_FAILED",
  [0x0101] = "ERR_NET_NOTCONNECTED",
  [0x0102] = "ERR_NET_MSGSIZE",
  [0x0103] = "ERR_NET_NOROUTE",
  [0x0104] = "ERR_NET_TIMEOUT",
  [0x0105] = "ERR_NET_PKGINVALID",
  [0x0106] = "ERR_NET_INVALIDADDR",
  [0x0120] = "ERR_SVC_PKGINVALID",
  [0x0121] = "ERR_SVC_INVALIDSERVICE",
  [0x0122] = "ERR_SVC_VERSION_MISMATCH",
  [0x0140] = "ERR_CLNT_PKGINVALID",
  [0x0181] = "ERR_CHS_CHINVALID",
  [0x0182] = "ERR_CHS_TIMEOUT",
  [0x0183] = "ERR_CHS_PROTOCOL",
  [0x0184] = "ERR_CHS_CHECKSUM",
  [0x0185] = "ERR_CHS_MODEHOST",
  [0x0186] = "ERR_CHS_MODEPEER",
  [0x0187] = "ERR_CHS_NUMCHANNELS",
  [0x0188] = "ERR_CHS_CLOSED",
  [0x0189] = "ERR_CHS_MESSAGESIZE",
  [0x018A] = "ERR_CHS_REQNOTHANDLED",
  [0x018B] = "ERR_CHS_SHUTDOWN",
  [0x018C] = "ERR_CHS_ENCRYPTION_NOT_READY_YET",
  [0x0190] = "ERR_CHS_NOTSERVER",
  [0x01A1] = "ERR_CHC_CHINVALID",
  [0x01A2] = "ERR_CHC_TIMEOUT",
  [0x01A3] = "ERR_CHC_PROTOCOL",
  [0x01A4] = "ERR_CHC_CHECKSUM",
  [0x01A5] = "ERR_CHC_MODEHOST",
  [0x01A6] = "ERR_CHC_MODEPEER",
  [0x01A7] = "ERR_CHC_NUMCHANNELS",
  [0x01A8] = "ERR_CHC_CLOSED",
  [0x01A9] = "ERR_CHC_MESSAGESIZE",
  [0x01AA] = "ERR_CHC_NOCHBUFFER",
  [0x01C0] = "ERR_GW_INVALIDPKG",
  [0x01C1] = "ERR_GW_PROTOCOL",
  [0x01C2] = "ERR_GW_VERSION",
  [0x01C3] = "ERR_GW_NOAUTHMODULE",
  [0x01C4] = "ERR_GW_UNKNOWNCMD",
  [0x01C5] = "ERR_GW_REQCANCELED",
  [0x01C6] = "ERR_GW_REQUNKNOWN",
  [0x01C7] = "ERR_GW_CANCELFAILED",
  [0x01C8] = "ERR_GW_INVALIDCONN",
  [0x01C9] = "ERR_GW_NUMCONNECTIONS",
  [0x01CA] = "ERR_GW_PARAMETER_NOT_SUPPORTED",
  [0x01CB] = "ERR_GW_COMMAND_NOT_SUPPORTED",
  [0x01CC] = "ERR_GW_CLIENT_TIMEOUT",
  [0x01CD] = "ERR_GW_TIMEOUT",
  [0x0201] = "ERR_SOCK_NOTINITIALIZED",
  [0x0202] = "ERR_SOCK_NOTSOCKET",
  [0x0203] = "ERR_SOCK_AFUNSUPPORTED",
  [0x0204] = "ERR_SOCK_PROTOUNSUPPORTED",
  [0x0205] = "ERR_SOCK_NOBUFFER",
  [0x0206] = "ERR_SOCK_WOULDBLOCK",
  [0x0207] = "ERR_SOCK_ADDRINUSE",
  [0x0208] = "ERR_SOCK_ADDRNOTAVAILABLE",
  [0x0209] = "ERR_SOCK_CONNREFUSED",
  [0x020A] = "ERR_SOCK_TIMEDOUT",
  [0x020B] = "ERR_SOCK_HOSTNOTFOUND",
  [0x020C] = "ERR_SOCK_HOSTUNREACHABLE",
  [0x020D] = "ERR_SOCK_ISCONNECTED",
  [0x020E] = "ERR_SOCK_NOTCONNECTED",
  [0x020F] = "ERR_SOCK_SHUTDOWN",
  [0x0210] = "ERR_SOCK_MSGSIZE",
  [0x0211] = "ERR_SOCK_CLOSED",
  [0x0300] = "ERR_L7_TAG_MISSING",
  [0x0301] = "ERR_L7_UNKNOWNCMDGROUP",
  [0x0302] = "ERR_L7_UNKNOWNCMD",
  [0x0303] = "ERR_L7_INCOMPLETE",
  [0x0304] = "ERR_L7_PROTOCOLMISMATCH",
  [0x0400] = "ERR_BTAG_TAGOVERLAP",
  [0x0401] = "ERR_BTAG_BUFFEROVERRUN",
  [0x0402] = "ERR_BTAG_MAXNESTINGDEPTH",
  [0x0403] = "ERR_BTAG_NOTAG",
  [0x0404] = "ERR_BTAG_NODATATAG",
  [0x0405] = "ERR_BTAG_NOCONTAINERTAG",
  [0x0406] = "ERR_BTAG_NOTTOPLEVEL",
  [0x0407] = "ERR_BTAG_ALIGNMENT",
  [0x0500] = "ERR_APP_EXISTS",
  [0x0501] = "ERR_APP_NOT_EXIST",
  [0x0502] = "ERR_APP_INVALID_SESSIONID",
  [0x0503] = "ERR_APP_INVALID_DATAID",
  [0x0504] = "ERR_APP_NOT_LOADED",
  [0x0505] = "ERR_APP_NO_SESSIONID",
  [0x0506] = "ERR_APP_UNRESOLVED_REFERENCE",
  [0x0507] = "ERR_APP_SIGNATURE_MISMATCH",
  [0x0508] = "ERR_APP_LOAD_RETAIN_DATA_FAILED",
  [0x0509] = "ERR_APP_VERSION_MISMATCH",
  [0x050A] = "ERR_APP_RETAIN_MISMATCH",
  [0x050B] = "ERR_APP_SINGLECYCLE_ON_BREAKPOINT",
  [0x050C] = "ERR_APP_CREATE_BOOTPROJECT_FAILED",
  [0x050D] = "ERR_APP_BP_CONDITION_TOO_COMPLEX",
  [0x050E] = "ERR_APP_BP_BREAKPOINT_NOT_SET",
  [0x050F] = "ERR_APP_BP_INTERP_CODE_TOO_COMPLEX",
  [0x0510] = "ERR_APP_CREATE_BOOTPROJECT_FAILED_DISK_FULL",
  [0x0511] = "ERR_APP_LOADING_CINTEGRATION_MODULES",
  [0x0512] = "ERR_APP_DONT_INIT_AREA",
  [0x0513] = "ERR_APP_MAPPED_AREA_NOT_FOUND",
  [0x0514] = "ERR_APP_SIGNATURE_MISSING",
  [0x0515] = "ERR_APP_DECRYPTION_FAILED",
  [0x0516] = "ERR_APP_ENCRYPTION_MISSING",
  [0x0517] = "ERR_APP_SIGNATURE_AND_ENCRYPTION_MISSING",
  [0x0518] = "ERR_APP_BP_BREAKPOINT_NOT_DELETED",
  [0x0600] = "ERR_TLS_INTERNAL",
  [0x0601] = "ERR_TLS_RAND_NOT_INIT",
  [0x0602] = "ERR_TLS_INVALID_SOCKETTYPE",
  [0x0603] = "ERR_TLS_ALREADY_STARTED",
  [0x0610] = "ERR_TLS_CONNECTION_CLOSED",
  [0x0611] = "ERR_TLS_RETRY_OPERATION",
  [0x0612] = "ERR_TLS_IO_SYSTEM",
  [0x0613] = "ERR_TLS_WANT_READ",
  [0x0614] = "ERR_TLS_WANT_WRITE",
  [0x0620] = "ERR_TLS_CERT_INVALID",
  [0x0621] = "ERR_TLS_CERT_SELFSIGNED",
  [0x0622] = "ERR_TLS_CERT_EXPIRED",
  [0x0701] = "ERR_CERT_UNABLE_TO_GET_ISSUER_CERT",
  [0x0702] = "ERR_CERT_UNABLE_TO_GET_CRL",
  [0x0703] = "ERR_CERT_UNABLE_TO_DECRYPT_CERT_SIGNATURE",
  [0x0704] = "ERR_CERT_UNABLE_TO_DECRYPT_CRL_SIGNATURE",
  [0x0705] = "ERR_CERT_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY",
  [0x0706] = "ERR_CERT_SIGNATURE_FAILURE",
  [0x0707] = "ERR_CERT_CRL_SIGNATURE_FAILURE",
  [0x0708] = "ERR_CERT_NOT_YET_VALID",
  [0x0709] = "ERR_CERT_HAS_EXPIRED",
  [0x070A] = "ERR_CERT_CRL_NOT_YET_VALID",
  [0x070B] = "ERR_CERT_CRL_HAS_EXPIRED",
  [0x070C] = "ERR_CERT_ERROR_IN_CERT_NOT_BEFORE_FIELD",
  [0x070D] = "ERR_CERT_ERROR_IN_CERT_NOT_AFTER_FIELD",
  [0x070E] = "ERR_CERT_ERROR_IN_CRL_LAST_UPDATE_FIELD",
  [0x070F] = "ERR_CERT_ERROR_IN_CRL_NEXT_UPDATE_FIELD",
  [0x0710] = "ERR_CERT_OUT_OF_MEM",
  [0x0711] = "ERR_CERT_DEPTH_ZERO_SELF_SIGNED_CERT",
  [0x0712] = "ERR_CERT_SELF_SIGNED_CERT_IN_CHAIN",
  [0x0713] = "ERR_CERT_UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  [0x0714] = "ERR_CERT_UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  [0x0715] = "ERR_CERT_CHAIN_TOO_LONG",
  [0x0716] = "ERR_CERT_REVOKED",
  [0x0717] = "ERR_CERT_INVALID_CA",
  [0x0718] = "ERR_CERT_PATH_LENGTH_EXCEEDED",
  [0x0719] = "ERR_CERT_INVALID_PURPOSE",
  [0x071A] = "ERR_CERT_UNTRUSTED",
  [0x071B] = "ERR_CERT_REJECTED",
  [0x071C] = "ERR_CERT_SUBJECT_ISSUER_MISMATCH",
  [0x071D] = "ERR_CERT_AKID_SKID_MISMATCH",
  [0x071E] = "ERR_CERT_AKID_ISSUER_SERIAL_MISMATCH",
  [0x071F] = "ERR_CERT_KEYUSAGE_NO_CERTSIGN",
  [0x0720] = "ERR_CERT_UNABLE_TO_GET_CRL_ISSUER",
  [0x0721] = "ERR_CERT_UNHANDLED_CRITICAL_EXTENSION",
  [0x0722] = "ERR_CERT_KEYUSAGE_NO_CRL_SIGN",
  [0x0723] = "ERR_CERT_UNHANDLED_CRITICAL_CRL_EXTENSION",
  [0x0724] = "ERR_CERT_INVALID_NON_CA",
  [0x0725] = "ERR_CERT_PROXY_PATH_LENGTH_EXCEEDED",
  [0x0726] = "ERR_CERT_KEYUSAGE_NO_DIGITAL_SIGNATURE",
  [0x0727] = "ERR_CERT_PROXY_CERTIFICATES_NOT_ALLOWED",
  [0x0728] = "ERR_CERT_INVALID_EXTENSION",
  [0x0729] = "ERR_CERT_INVALID_POLICY_EXTENSION",
  [0x072A] = "ERR_CERT_NO_EXPLICIT_POLICY",
  [0x072B] = "ERR_CERT_DIFFERENT_CRL_SCOPE",
  [0x072C] = "ERR_CERT_UNSUPPORTED_EXTENSION_FEATURE",
  [0x072D] = "ERR_CERT_UNNESTED_RESOURCE",
  [0x072E] = "ERR_CERT_PERMITTED_VIOLATION",
  [0x072F] = "ERR_CERT_EXCLUDED_VIOLATION",
  [0x0730] = "ERR_CERT_SUBTREE_MINMAX",
  [0x0731] = "ERR_CERT_UNSUPPORTED_CONSTRAINT_TYPE",
  [0x0732] = "ERR_CERT_UNSUPPORTED_CONSTRAINT_SYNTAX",
  [0x0733] = "ERR_CERT_UNSUPPORTED_NAME_SYNTAX",
  [0x0734] = "ERR_CERT_CRL_PATH_VALIDATION_ERROR",
  [0x0735] = "ERR_CERT_APPLICATION_VERIFICATION",
  [0x0736] = "ERR_CERT_MISSING",
  [0x0737] = "ERR_CERT_UNKNOWN_ERROR",
  [0x0750] = "ERR_P12_UNKNOWN_ERROR",
  [0x0751] = "ERR_P12_MAC_INVALID",
  [0x0752] = "ERR_P12_UNSUPPORTED_CIPHER",
  [0x0753] = "ERR_P12_UNSUPPORTED_DIGEST",
  [0x0754] = "ERR_P12_UNSUPPORTED_OPTION",
  [0x0755] = "ERR_P12_PARSE_ERROR",
  [0x0756] = "ERR_P12_KEY_NOMATCH",
  [0x0757] = "ERR_P12_NO_KEY",
  [0x0758] = "ERR_P12_NO_CERT",
  [0x0800] = "ERR_FT_FILE_SIZE_MISMATCH",
  [0x0801] = "ERR_FT_CRC_MISMATCH",
  [0x0900] = "ERR_IECVARACC_UNKNOWN_NODE_TYPE",
  [0x0901] = "ERR_IECVARACC_NO_CHILD_NODE",
  [0x0902] = "ERR_IECVARACC_CONFIG_CHANGED",
  [0x0903] = "ERR_IECVARACC_SYNC_CONSISTENCY_DENIED",
  [0x0A00] = "ERR_EDGE_INVALID_MESSAGEID",
  [0x0A01] = "ERR_EDGE_INVALID_STATE",
  [0x0A02] = "ERR_EDGE_SESSIONID_INVALID",
  [0x0A03] = "ERR_EDGE_PKGINVALID",
  [0x0A04] = "ERR_EDGE_NOBUFFER",
  [0x0A05] = "ERR_EDGE_TIMEOUT",
  [0x0A06] = "ERR_EDGE_VAR_MISMATCH",
  [0x0A07] = "ERR_EDGE_PLC_NOT_CONNECTED",
  [0x0A08] = "ERR_EDGE_PLC_NO_CYCLIC_LIST_DEFINED",
  [0x0A09] = "ERR_EDGE_COMM_FATAL",
  [0x0B00] = "ERR_REDU_TOO_TAGS/ERR_DM_SIG_SIG_MALFORMED_SIGNERS",
  [0x0B01] = "ERR_REDU_MEMORY/ERR_DM_SIG_SIG_MALFORMED_SIGNER",
  [0x0B02] = "ERR_REDU_CLIENT_CREATION_ERR/ERR_DM_SIG_SIG_MALFORMED_PUBLIC_KEY",
  [0x0B03] = "ERR_DM_SIG_SIG_MALFORMED_CERTIFICATE",
  [0x0B04] = "ERR_DM_SIG_SIG_MALFORMED_SIGNATURE",
  [0x0B05] = "ERR_DM_SIG_SIG_MALFORMED_DIGEST",
  [0x0B06] = "ERR_DM_SIG_SIG_MALFORMED_ADDITIONAL_ATTRIBUTE",
  [0x0B07] = "ERR_DM_SIG_SIG_NO_SIGNERS",
  [0x0B08] = "ERR_DM_SIG_SIG_UNKNOWN_SIG_ALGORITHM",
  [0x0B09] = "ERR_DM_SIG_SIG_UNKNOWN_ADDITIONAL_ATTRIBUTE",
  [0x0B0A] = "ERR_DM_SIG_SIG_VERIFY_ERROR",
  [0x0B0B] = "ERR_DM_SIG_SIG_DID_NOT_VERIFY",
  [0x0B0C] = "ERR_DM_SIG_SIG_NO_SIGNATURES",
  [0x0B0D] = "ERR_DM_SIG_SIG_NO_SUPPORTED_SIGNATURES",
  [0x0B0E] = "ERR_DM_SIG_SIG_NO_CERTIFICATES",
  [0x0B0F] = "ERR_DM_SIG_SIG_PUBLIC_KEY_MISMATCH_BETWEEN_CERTIFICATE_AND_SIGNATURES_RECORD",
  [0x0B10] = "ERR_DM_SIG_SIG_SIG_ALG_MISMATCH_BETWEEN_SIGNATURES_AND_DIGESTS_RECORDS",
  [0x0B11] = "ERR_DM_SIG_SIG_CFA_DIGEST_DID_NOT_VERIFY",
  [0x0B12] = "ERR_DM_SIG_CFA_SIG_BLOCK_UNKNOWN_ENTRY_ID",
}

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


-- ---------------------------------------------------------------------------
-- registration
-- ---------------------------------------------------------------------------

local tcp_port = DissectorTable.get("tcp.port")
local udp_port = DissectorTable.get("udp.port")

-- runtime block driver; the dissector declines a segment
-- that does not start with the block-driver magic
for _, port in ipairs({ 11740, 11741, 11742, 11743 }) do
  tcp_port:add(port, codesys)
end
-- gateway
tcp_port:add(1217, codesys)

-- UDP block driver / name service: a bare datagram with no
-- block-driver header; codesys.dissector branches on
-- the port.
for _, port in ipairs({ 1740, 1741, 1742, 1743 }) do
  udp_port:add(port, codesys)
end

-- Heuristic catch-all for a CODESYS block-driver stream on a nonstandard TCP
-- port: claims a segment only when it starts with 00 01 17 e8.
local heur = DissectorTable.get("tcp.heuristic")
if heur then
  heur:add(function(tvb, pinfo, tree)
    if tvb:len() >= 8 and tvb(0, 4):bytes():raw() == BLOCKDRIVER_MAGIC then
      codesys.dissector(tvb, pinfo, tree)
      return true
    end
    return false
  end)
end

-- Reassembly state lives for one capture file: reset it when a file is opened.
codesys.init = function()
  reasm_reset()
end
