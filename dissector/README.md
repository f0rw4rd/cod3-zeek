# CODESYS V3 Wireshark dissector

`codesys_v3.lua` decodes the CODESYS V3 online protocol in Wireshark/tshark:
block driver (TCP 11740-11743), name service (UDP 1740-1743), gateway (TCP
1217), Schneider framing (TCP 1105). Layers: router datagram, channel with
multi-frame reassembly and CRC32, name service, service header, tags, error
tag, gateway frames with RESOLVE records.

Install: copy `codesys_v3.lua` into `~/.local/lib/wireshark/plugins/` (no
root), or use one-off:

    tshark -X lua_script:dissector/codesys_v3.lua -r trace.pcapng -Y codesys_v3

(The option key is `lua_script` with an underscore; `lua-script:` is silently
ignored by tshark 4.4.)

Build: the deliverable is assembled from `parts/` by `build.sh`; edit the
parts (the name tables are in `parts/02_tables.lua`), then rebuild:

    dissector/build.sh

`tools/run-dissector-check.sh` compares the dissector's decoded services with
the Zeek analyzer's over the trace corpus.
