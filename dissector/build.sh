#!/bin/sh
# Assemble dissector/codesys_v3.lua from its parts.
#
# The dissector ships as one file; it is kept in parts for editing:
#
#   parts/01_fields.lua      protocol + ProtoFields
#   parts/02_tables.lua      group, command and result-code name tables
#   parts/03_service.lua     L7 service header, tags, error tag
#   parts/04_channel.lua     L3 channel + reassembly + name service
#   parts/05_datagram.lua    L2 datagram, L1 framing loop, gateway, UDP entry
#   parts/06_register.lua    port registration
#
# Usage: dissector/build.sh   (run from anywhere)
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
cat "$dir/parts/01_fields.lua" "$dir/parts/02_tables.lua" \
    "$dir/parts/03_service.lua" "$dir/parts/04_channel.lua" \
    "$dir/parts/05_datagram.lua" "$dir/parts/06_register.lua" > "$dir/codesys_v3.lua"
echo "built $dir/codesys_v3.lua ($(wc -l < "$dir/codesys_v3.lua") lines)"
