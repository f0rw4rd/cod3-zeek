#!/usr/bin/env bash
# Entry point of the cod3-zeek image: run Zeek with the CODESYS V3 analyzer
# and detections on captures or on a live interface.
set -euo pipefail

PKG=/opt/cod3-zeek
ZEEK=(zeek -C "$PKG/codesys.hlto" "$PKG/scripts")
# Let ZEEK_ARGS name scripts relative to the working directory (/data),
# although Zeek runs inside each log folder.
export ZEEKPATH="$(zeek-config --zeekpath):$PWD"

usage() {
    cat <<'EOF'
Usage:
  cod3-zeek CAPTURE.pcap[ng] [...] [-- ZEEK_ARGS]   analyze captures
  cod3-zeek -i IFACE [-- ZEEK_ARGS]                 monitor an interface live
  cod3-zeek --version | --help

Captures are read relative to /data (mount your folder there). The logs of
CAPTURE.pcapng go to CAPTURE_logs/ next to it; live logs go to live_logs/.

ZEEK_ARGS are passed to Zeek, e.g. option redefs or your own scripts:
  cod3-zeek capture.pcapng -- CODESYS::notice_changes=T

Examples:
  docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/data ghcr.io/f0rw4rd/cod3-zeek capture.pcapng
  docker run --rm --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
      -v "$PWD":/data ghcr.io/f0rw4rd/cod3-zeek -i eth1
EOF
}

summary() {  # summary LOGDIR
    local dir=$1 n
    n=$(grep -vc '^#' "$dir/codesys.log" 2>/dev/null || true)
    echo "  codesys.log: ${n:-0} transactions"
    if [ -s "$dir/notice.log" ]; then
        echo "  notices:"
        zeek-cut note < "$dir/notice.log" | sort | uniq -c | sort -rn | sed 's/^/    /'
    else
        echo "  notices: none"
    fi
}

captures=()
iface=""
while [ $# -gt 0 ]; do
    case "$1" in
    -h|--help) usage; exit 0 ;;
    --version) zeek --version; exit 0 ;;
    -i) [ $# -ge 2 ] || { usage >&2; exit 2; }; iface=$2; shift 2 ;;
    --) shift; break ;;
    -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) captures+=("$1"); shift ;;
    esac
done
extra=("$@")

if [ -n "$iface" ]; then
    [ ${#captures[@]} -eq 0 ] || { echo "use either -i or captures, not both" >&2; exit 2; }
    mkdir -p live_logs && cd live_logs
    echo "monitoring $iface; logs in live_logs/ (Ctrl-C to stop)"
    exec "${ZEEK[@]}" -i "$iface" "${extra[@]}"
fi

[ ${#captures[@]} -gt 0 ] || { usage >&2; exit 2; }

status=0
for cap in "${captures[@]}"; do
    if [ ! -f "$cap" ]; then
        echo "$cap: not found (is its folder mounted at /data?)" >&2
        status=1
        continue
    fi
    cap=$(realpath "$cap")
    out="${cap%.*}_logs"
    mkdir -p "$out"
    # Zeek only writes the logs it has rows for: drop the last run's, or a
    # stale notice.log would survive a run without notices.
    rm -f "$out"/*.log
    echo "$cap -> $out/"
    if ! (cd "$out" && "${ZEEK[@]}" -r "$cap" "${extra[@]}"); then
        echo "  zeek failed on $cap" >&2
        status=1
        continue
    fi
    summary "$out"
done
exit $status
