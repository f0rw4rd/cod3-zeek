#!/usr/bin/env python3
"""Mutation fuzzer for the CODESYS analyzers.

Takes the traces under testing/Traces, mutates bytes inside the TCP/UDP
payloads in place (so TCP sequence numbers and record lengths stay valid and
the stream still reaches the analyzer), runs Zeek on each mutant, and keeps
every mutant that

  * makes Zeek exit non-zero or die on a signal,
  * runs longer than --timeout seconds,
  * writes a script/runtime error to stderr or reporter.log.

Analyzer violations and Protocol_Anomaly notices are expected outcomes, not
findings. Findings go to build/fuzz/ (gitignored) with the mutation recipe.

    tools/run-zeek.sh python3 tools/fuzz.py [-n 500] [-j 8] [--seed 1] [GLOB ...]
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TRACES = ROOT / "testing" / "Traces"
HLTO = ROOT / "build" / "codesys.hlto"
SCRIPTS = ROOT / "scripts"
OUT = ROOT / "build" / "fuzz"

CODESYS_PORTS = {11740, 11741, 11742, 11743, 1105, 1217, 1740, 1741, 1742, 1743}
INTERESTING = [b"\x00", b"\xff", b"\x7f", b"\x80", b"\x00\x00", b"\xff\xff", b"\x00\x80",
               b"\xff\xff\xff\xff", b"\x00\x00\x00\x80", b"\xff\xff\xff\x7f", b"\x00\x00\x00\x00",
               b"\x01\x00\x00\x00", b"\x00\x01\x00\x00", b"\xc5", b"\x55\xcd", b"\x57\x75"]


# ---------------------------------------------------------------------------
# Capture parsing: (file offset of L4 payload, payload length) per packet
# ---------------------------------------------------------------------------

def _l3_offset(linktype: int, pkt: bytes) -> int | None:
    if linktype == 1:                      # Ethernet (+ one 802.1Q tag)
        off, et = 14, struct.unpack_from("!H", pkt, 12)[0] if len(pkt) >= 14 else 0
        if et == 0x8100 and len(pkt) >= 18:
            off, et = 18, struct.unpack_from("!H", pkt, 16)[0]
        return off if et == 0x0800 else None
    if linktype == 0:                      # BSD loopback, 4-byte family
        return 4
    if linktype == 101:                    # raw IP
        return 0
    if linktype == 113:                    # Linux SLL
        return 16
    if linktype == 276:                    # Linux SLL2
        return 20
    return None


def _payload(linktype: int, pkt: bytes) -> tuple[int, int] | None:
    l3 = _l3_offset(linktype, pkt)
    if l3 is None or len(pkt) < l3 + 20 or pkt[l3] >> 4 != 4:
        return None
    ihl = (pkt[l3] & 0x0F) * 4
    proto = pkt[l3 + 9]
    total = struct.unpack_from("!H", pkt, l3 + 2)[0] or len(pkt) - l3
    l4 = l3 + ihl
    end = min(len(pkt), l3 + total)
    if proto == 6 and end >= l4 + 20:
        sport, dport = struct.unpack_from("!HH", pkt, l4)
        start = l4 + (pkt[l4 + 12] >> 4) * 4
    elif proto == 17 and end >= l4 + 8:
        sport, dport = struct.unpack_from("!HH", pkt, l4)
        start = l4 + 8
    else:
        return None
    if start >= end or not ({sport, dport} & CODESYS_PORTS):
        return None
    return start, end - start


def payload_spans(data: bytes) -> list[tuple[int, int]]:
    spans = []
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        linktype = struct.unpack_from("<I", data, 20)[0]
        off = 24
        while off + 16 <= len(data):
            incl = struct.unpack_from("<I", data, off + 8)[0]
            p = _payload(linktype, data[off + 16:off + 16 + incl])
            if p:
                spans.append((off + 16 + p[0], p[1]))
            off += 16 + incl
    elif magic == b"\x0a\x0d\x0d\x0a":
        linktypes: list[int] = []
        off = 0
        while off + 12 <= len(data):
            btype, blen = struct.unpack_from("<II", data, off)
            if blen < 12:
                break
            if btype == 0x0A0D0D0A:
                linktypes = []
            elif btype == 1:
                linktypes.append(struct.unpack_from("<H", data, off + 8)[0])
            elif btype == 6:
                ifid, _, _, incl = struct.unpack_from("<IIII", data, off + 8)
                lt = linktypes[ifid] if ifid < len(linktypes) else 1
                p = _payload(lt, data[off + 28:off + 28 + incl])
                if p:
                    spans.append((off + 28 + p[0], p[1]))
            off += blen
    return spans


# ---------------------------------------------------------------------------
# Mutation
# ---------------------------------------------------------------------------

def mutate(data: bytes, spans: list[tuple[int, int]], rng: random.Random) -> tuple[bytes, list[str]]:
    buf = bytearray(data)
    recipe = []
    for _ in range(rng.choice([1, 1, 1, 2, 3, 5, 8])):
        start, length = rng.choice(spans)
        # Bias toward the first bytes of a segment: that is where headers are.
        pos = start + min(length - 1, int(rng.expovariate(1 / 24)))
        op = rng.randrange(4)
        if op == 0:
            bit = 1 << rng.randrange(8)
            buf[pos] ^= bit
            recipe.append(f"flip {pos} ^{bit:#x}")
        elif op == 1:
            v = rng.randrange(256)
            buf[pos] = v
            recipe.append(f"set {pos} {v:#x}")
        elif op == 2:
            val = rng.choice(INTERESTING)[: start + length - pos]
            buf[pos:pos + len(val)] = val
            recipe.append(f"put {pos} {val.hex()}")
        else:
            s2, l2 = rng.choice(spans)
            n = min(rng.randrange(1, 17), l2, start + length - pos)
            src = s2 + rng.randrange(max(1, l2 - n + 1))
            buf[pos:pos + n] = data[src:src + n]
            recipe.append(f"copy {src}->{pos} {n}")
    return bytes(buf), recipe


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------

ERROR_MARKERS = ("error", "fatal", "internal", "assertion", "abort", "segmentation")


def run_one(job: tuple[str, int, int, float]) -> dict | None:
    trace, seed, timeout = job[0], job[1], job[3]
    src = Path(trace)
    data = src.read_bytes()
    spans = payload_spans(data)
    if not spans:
        return None
    rng = random.Random(seed)
    mutant, recipe = mutate(data, spans, rng)
    with tempfile.TemporaryDirectory(prefix="cfz") as wd:
        pcap = Path(wd) / ("m" + src.suffix)
        pcap.write_bytes(mutant)
        try:
            proc = subprocess.run(["zeek", "-C", "-r", str(pcap), str(HLTO), str(SCRIPTS)],
                                  cwd=wd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"trace": trace, "seed": seed, "kind": "timeout", "detail": f">{timeout}s",
                    "recipe": recipe, "mutant": mutant}
        detail = ""
        kind = ""
        if proc.returncode != 0:
            kind, detail = "exit", f"rc={proc.returncode} {proc.stderr[-400:]}"
        elif any(m in proc.stderr.lower() for m in ERROR_MARKERS):
            kind, detail = "stderr", proc.stderr[-400:]
        else:
            rep = Path(wd) / "reporter.log"
            if rep.exists():
                lines = [l for l in rep.read_text().splitlines() if not l.startswith("#")]
                if lines:
                    kind, detail = "reporter", "\n".join(lines[:5])
        if kind:
            return {"trace": trace, "seed": seed, "kind": kind, "detail": detail,
                    "recipe": recipe, "mutant": mutant}
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("globs", nargs="*", default=["*/*.pcap*"])
    ap.add_argument("-n", type=int, default=300, help="mutants in total")
    ap.add_argument("-j", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--max-size", type=int, default=2_000_000, help="skip traces larger than this (bytes)")
    args = ap.parse_args()

    traces = sorted({str(p) for g in args.globs for p in TRACES.glob(g)
                     if p.stat().st_size <= args.max_size and payload_spans(p.read_bytes())})
    if not traces:
        print("no traces with CODESYS payload matched", file=sys.stderr)
        return 2
    jobs = [(traces[i % len(traces)], args.seed * 1_000_003 + i, 0, args.timeout) for i in range(args.n)]
    print(f"{len(traces)} traces, {len(jobs)} mutants, {args.j} workers", flush=True)

    OUT.mkdir(parents=True, exist_ok=True)
    found = 0
    seen: set[tuple[str, str]] = set()
    with cf.ProcessPoolExecutor(args.j) as ex:
        for i, res in enumerate(ex.map(run_one, jobs, chunksize=4), 1):
            if i % 100 == 0:
                print(f"  {i}/{len(jobs)} done, {found} findings", flush=True)
            if not res:
                continue
            found += 1
            sig = (res["kind"], res["detail"].splitlines()[0][:120] if res["detail"] else "")
            name = f"{Path(res['trace']).stem}-{res['seed']}"
            ext = Path(res["trace"]).suffix
            (OUT / (name + ext)).write_bytes(res["mutant"])
            (OUT / (name + ".txt")).write_text(
                f"trace: {res['trace']}\nseed: {res['seed']}\nkind: {res['kind']}\n"
                f"recipe: {res['recipe']}\n\n{res['detail']}\n")
            if sig not in seen:
                seen.add(sig)
                print(f"FINDING {res['kind']}: {name}{ext}\n    {res['detail'][:300]}", flush=True)
    print(f"{found} findings ({len(seen)} distinct) in {len(jobs)} mutants; saved under {OUT.relative_to(ROOT)}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
