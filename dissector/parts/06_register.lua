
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
