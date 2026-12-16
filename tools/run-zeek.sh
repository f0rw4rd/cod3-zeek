#!/usr/bin/env bash
# Build the analyzer and/or run Zeek inside the zeek/zeek container, with the
# repo mounted at /src. Zeek is not installed on the host.
#
#   tools/run-zeek.sh build                  # -> build/codesys.hlto
#   tools/run-zeek.sh zeek -r trace.pcap ... # run zeek with the plugin loaded
#   tools/run-zeek.sh sh -c '...'            # anything else in the container
set -euo pipefail

IMAGE=${ZEEK_IMAGE:-cod3-zeek-build}

# Build the toolchain image on first use.
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker build -q -t "$IMAGE" "$(cd "$(dirname "$0")/.." && pwd)/docker" >/dev/null
fi
ROOT=$(cd "$(dirname "$0")/.." && pwd)

dock() {
    docker run --rm -i -u "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$ROOT":/src -w "${WORKDIR:-/src}" "$IMAGE" "$@"
}

case "${1:-}" in
build)
    mkdir -p "$ROOT/build"
    dock spicyz -o build/codesys.hlto \
        analyzer/codesys.spicy analyzer/codesys.evt analyzer/zeek_codesys.spicy
    ;;
zeek)
    shift
    dock zeek -C build/codesys.hlto /src/scripts "$@"
    ;;
*)
    dock "$@"
    ;;
esac
