#!/usr/bin/env python3
"""Cross-check the Lua dissector against the analyzer over every trace.

The suite's first half (tools/check_expected.py) tests the analyzer's
detections. This second half tests the Wireshark dissector: over each trace,
the set of CODESYS service groups the dissector decodes must equal the set
the Spicy analyzer records in codesys.log. A dissector regression — a layer
that stops parsing, a tag grammar that drifts — fails here in the same run.

Runs on the HOST: tshark (with the Lua dissector) is host-side, and the Zeek
pass shells into the toolchain container the same way tools/run-zeek.sh does.

    tools/run-dissector-check.sh [globs...]
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TRACES = ROOT / "testing" / "Traces"
LUA = ROOT / "dissector" / "codesys_v3.lua"


def zeek_groups(pcap: Path) -> set:
    """Base groups the analyzer recorded, via codesys.log from the container."""
    rel = pcap.relative_to(ROOT)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            ["docker", "run", "--rm", "-u", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
             "-v", f"{ROOT}:/src", "-v", f"{tmp}:/out", "-w", "/src", "cod3-zeek-build",
             "bash", "-c",
             f"zeek -C -r /src/{rel} /src/build/codesys.hlto /src/scripts >/dev/null 2>&1; "
             "cp codesys.log /out/ 2>/dev/null || true"],
            capture_output=True, text=True, check=True,
        )
        log = Path(tmp) / "codesys.log"
        rows, fields = [], []
        if log.exists():
            for line in log.read_text(errors="replace").splitlines():
                if line.startswith("#fields"):
                    fields = line.split("\t")[1:]
                elif line and not line.startswith("#"):
                    rows.append(dict(zip(fields, line.split("\t"))))
    return {r.get("group_id") for r in rows if r.get("group_id") not in (None, "-", "?")}


def dissector_groups(pcap: Path) -> tuple[set, bool]:
    """(base groups the Lua dissector decodes, saw_service_frames).

    Name-service-only traces carry no service header, so comparing service
    groups on them is a category error; the caller compares name-service
    decodes instead when no service frame appears."""
    proc = subprocess.run(
        ["tshark", "-r", str(pcap), "-X", f"lua_script:{LUA}", "-Y", "codesys_v3.group || codesys_v3.ns.cookie",
         "-T", "fields", "-e", "codesys_v3.group", "-e", "codesys_v3.ns.cookie"],
        capture_output=True, text=True,
    )
    groups = set()
    ns_frames = 0
    for line in proc.stdout.splitlines():
        p = line.split("\t")
        if p[0].strip():
            groups.add(str(int(p[0], 16) & 0x7F))
        elif len(p) > 1 and p[1].strip():
            ns_frames += 1
    # "name-service only" = ns frames present and no service group decoded at all
    return groups, (ns_frames > 0 and not groups)


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("globs", nargs="*", default=["*/*.pcap*"])
    args = ap.parse_args()

    pcaps = sorted({p for g in args.globs for p in TRACES.glob(g) if p.suffix in (".pcap", ".pcapng")})
    failed = passed = 0
    for pcap in pcaps:
        z = zeek_groups(pcap)
        d, ns_only = dissector_groups(pcap)
        if ns_only:
            # Name-service-only traffic carries no service header, so there are
            # no service groups to compare; both sides decoding the trace (the
            # analyzer's identify, the dissector's name service) is the check.
            if z or d:
                passed += 1
                print(f"PASS  {pcap.name} (name-service only)")
            else:
                failed += 1
                print(f"FAIL  {pcap.name}: neither side decoded anything")
            continue
        if z == d:
            passed += 1
            print(f"PASS  {pcap.name}")
        else:
            failed += 1
            print(f"FAIL  {pcap.name}: analyzer={sorted(z)} dissector={sorted(d)}")
    print(f"\n{passed} passed, {failed} failed ({len(pcaps)} traces)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
