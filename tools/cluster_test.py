#!/usr/bin/env python3
"""Run traces through a small local Zeek cluster (one manager, N workers).

Each trace is split by connection across the workers (round robin in order
of first appearance), the way a cluster's flow hashing spreads connections,
so detections that correlate several connections only work if the workers
hand their observations to the manager. The notices the manager logs are
compared with the trace sidecar's expected_notices.

    tools/run-zeek.sh python3 tools/cluster_test.py [-w 2] [TRACE_GLOB ...]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TRACES = ROOT / "testing" / "Traces"
HLTO = ROOT / "build" / "codesys.hlto"
SCRIPTS = ROOT / "scripts"
BASE_PORT = 27760

DEFAULT_GLOBS = [
    "04-session-auth/auth_success_after_failures.pcap*",
    "04-session-auth/auth_bruteforce_fast.pcap*",
    "90-synthetic/syn_password_guessing_multiconn.pcap",
    "90-synthetic/syn_service_enumeration_multiconn.pcap",
    "90-synthetic/syn_discovery_sweep.pcap",
    "90-synthetic/syn_gateway_scan.pcap",
    "90-synthetic/syn_gateway_ide_scan_then_connect.pcap",
]


# ---------------------------------------------------------------------------
# Capture splitting
# ---------------------------------------------------------------------------

def read_packets(data: bytes) -> tuple[int, list[tuple[int, int, bytes]]]:
    """(linktype, [(ts_sec, ts_usec, frame)]) from pcap or single-interface pcapng."""
    pkts = []
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        nsec = data[:4] == b"\x4d\x3c\xb2\xa1"
        linktype = struct.unpack_from("<I", data, 20)[0]
        off = 24
        while off + 16 <= len(data):
            sec, frac, incl, _ = struct.unpack_from("<IIII", data, off)
            pkts.append((sec, frac // 1000 if nsec else frac, data[off + 16:off + 16 + incl]))
            off += 16 + incl
        return linktype, pkts
    if data[:4] != b"\x0a\x0d\x0d\x0a":
        raise ValueError("not a pcap or pcapng file")
    linktypes, resol = [], []
    off = 0
    while off + 12 <= len(data):
        btype, blen = struct.unpack_from("<II", data, off)
        if btype == 1:
            linktypes.append(struct.unpack_from("<H", data, off + 8)[0])
            resol.append(1_000_000)
            opt = off + 16
            while opt + 4 <= off + blen - 4:
                code, olen = struct.unpack_from("<HH", data, opt)
                if code == 0:
                    break
                if code == 9 and olen == 1:     # if_tsresol
                    r = data[opt + 4]
                    resol[-1] = 2 ** (r & 0x7F) if r & 0x80 else 10 ** r
                opt += 4 + ((olen + 3) & ~3)
        elif btype == 6:
            ifid, hi, lo, incl = struct.unpack_from("<IIII", data, off + 8)
            ts = (hi << 32 | lo) * 1_000_000 // resol[ifid]
            pkts.append((ts // 1_000_000, ts % 1_000_000, data[off + 28:off + 28 + incl]))
        off += blen
    if len(set(linktypes)) > 1:
        raise ValueError("pcapng with several link types is not supported")
    return linktypes[0], pkts


def flow_key(linktype: int, frame: bytes):
    l3 = {1: 14, 0: 4, 101: 0, 113: 16, 276: 20}.get(linktype)
    if l3 is None or len(frame) < l3 + 20:
        return None
    if linktype == 1 and struct.unpack_from("!H", frame, 12)[0] != 0x0800:
        return None
    ihl = (frame[l3] & 0x0F) * 4
    proto = frame[l3 + 9]
    src, dst = frame[l3 + 12:l3 + 16], frame[l3 + 16:l3 + 20]
    sport = dport = 0
    if proto in (6, 17) and len(frame) >= l3 + ihl + 4:
        sport, dport = struct.unpack_from("!HH", frame, l3 + ihl)
    return (proto,) + tuple(sorted([(src, sport), (dst, dport)]))


def marker_frame(linktype: int) -> bytes:
    """UDP 192.0.2.1:9 -> 192.0.2.2:9, framed for `linktype`."""
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0,
                               bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])))
    s = sum(struct.unpack("!10H", ip))
    s = (s & 0xFFFF) + (s >> 16)
    struct.pack_into("!H", ip, 10, ~s & 0xFFFF)
    pkt = bytes(ip) + struct.pack("!HHHH", 9, 9, 8, 0)
    return {1: b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00",
            0: struct.pack("<I", 2), 101: b"",
            113: b"\x00\x00\x00\x01\x00\x06" + b"\x00" * 8 + b"\x08\x00",
            276: b"\x08\x00" + b"\x00" * 18}[linktype] + pkt


def split(trace: Path, workers: int, outdir: Path) -> list[Path]:
    """Spread connections over `workers` pcaps. Each ends with a marker packet
    10 s after the last one: it moves the worker's clock past the (shortened)
    connection timeouts, so connections finish and their observations are
    published while the worker is still connected, and tells the harness the
    worker is done."""
    linktype, pkts = read_packets(trace.read_bytes())
    owner: dict = {}
    outs = [bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
            for _ in range(workers)]
    for sec, usec, frame in pkts:
        k = flow_key(linktype, frame)
        w = owner.setdefault(k, len(owner) % workers) if k is not None else 0
        outs[w] += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    last = max((sec for sec, _, _ in pkts), default=0) + 10
    marker = marker_frame(linktype)
    paths = []
    for i, buf in enumerate(outs):
        buf += struct.pack("<IIII", last, 0, len(marker), len(marker)) + marker
        p = outdir / f"worker-{i + 1}.pcap"
        p.write_bytes(bytes(buf))
        paths.append(p)
    return paths


# ---------------------------------------------------------------------------
# Cluster
# ---------------------------------------------------------------------------

LAYOUT = """
@load frameworks/cluster/backend/{backend}
redef Cluster::nodes = {
	["manager"] = [$node_type=Cluster::MANAGER, $ip=127.0.0.1, $p={mport}/tcp],
{workers}
};
"""

MANAGER = """
redef exit_only_after_terminate = T;
redef Log::default_rotation_interval = 0 secs;
global terminate_now: event();
global go: event();
global release: event();
global workers_down = 0;
global workers_up = 0;
event Cluster::node_up(name: string, id: string)
	{
	# Release the workers only once all of them are connected.
	if ( /^worker-/ in name && ++workers_up == {n} )
		schedule 1 sec { release() };
	}
event release() { Cluster::publish(Cluster::worker_topic, go); }
event Cluster::node_down(name: string, id: string)
	{
	if ( /^worker-/ in name && ++workers_down == {n} )
		schedule 2 sec { terminate_now() };
	}
event terminate_now() { terminate(); }
event zeek_init() { schedule 120 sec { terminate_now() }; }
"""

WORKER = """
redef exit_only_after_terminate = T;
redef tcp_close_delay = 1 secs;
redef tcp_inactivity_timeout = 5 secs;
redef udp_inactivity_timeout = 5 secs;
redef Log::default_rotation_interval = 0 secs;
event new_connection(c: connection)
	{
	if ( c$id$orig_h == 192.0.2.1 && c$id$resp_p == 9/udp )
		close(open("eof"));
	}
global go: event();
event zeek_init() &priority=100 { suspend_processing(); }
event go() { continue_processing(); }
"""


def check(what: str, p: subprocess.Popen, out: str) -> None:
    # Broker logs connection retries as errors while the manager comes up.
    bad = [l for l in out.splitlines() if "error" in l.lower() and "Broker error" not in l]
    if p.returncode not in (0, -signal.SIGTERM) or bad:
        raise RuntimeError(f"{what} failed (rc={p.returncode}):\n" + "\n".join(bad or out.splitlines()[-20:]))


def run_cluster(parts: list[Path], wd: Path, port: int, zeek_args: list[str], backend: str,
                speedup: float) -> list[str]:
    n = len(parts)
    workers = "\n".join(
        f'\t["worker-{i + 1}"] = [$node_type=Cluster::WORKER, $ip=127.0.0.1, $p={port + 1 + i}/tcp, $manager="manager"],'
        for i in range(n))
    (wd / "cluster-layout.zeek").write_text(LAYOUT.replace("{backend}", backend).replace("{mport}", str(port)).replace("{workers}", workers))
    (wd / "manager.zeek").write_text(MANAGER.replace("{n}", str(n)) + os.environ.get("MANAGER_EXTRA", ""))
    (wd / "worker.zeek").write_text(WORKER)
    zeekpath = subprocess.run(["zeek-config", "--zeekpath"], capture_output=True, text=True).stdout.strip()
    env = dict(os.environ, ZEEKPATH=f"{wd}:{zeekpath}")

    def start(name: str, extra: list[str]) -> subprocess.Popen:
        d = wd / name
        d.mkdir()
        return subprocess.Popen(["zeek", "-C", *extra, str(HLTO), str(SCRIPTS), *zeek_args],
                                cwd=d, env=dict(env, CLUSTER_NODE=name),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    mgr = start("manager", [str(wd / "manager.zeek")])
    time.sleep(1.5)
    # Pseudo-realtime keeps the workers in step, as live traffic would; at
    # full speed one worker could report a login success before another has
    # reported the failures that preceded it.
    procs = [start(f"worker-{i + 1}", ["-r", str(p), f"--pseudo-realtime={speedup}", str(wd / "worker.zeek")])
             for i, p in enumerate(parts)]
    try:
        deadline = time.time() + 300
        for i, p in enumerate(procs):
            while not (wd / f"worker-{i + 1}" / "eof").exists():
                if mgr.poll() is not None:
                    raise RuntimeError(f"manager ended early:\n{mgr.communicate()[0][-2000:]}")
                if p.poll() is not None or time.time() > deadline:
                    raise RuntimeError(f"worker-{i + 1} ended early:\n{p.communicate()[0][-2000:]}")
                time.sleep(0.2)
        time.sleep(2)   # let the last observations reach the manager
        for p in procs:
            p.send_signal(signal.SIGTERM)
        for p in procs:
            check("worker", p, p.communicate(timeout=60)[0])
        check("manager", mgr, mgr.communicate(timeout=150)[0])
    finally:
        for p in [mgr, *procs]:
            if p.poll() is None:
                p.kill()

    notices = set()
    log = wd / "manager" / "notice.log"
    if log.exists():
        lines = log.read_text().splitlines()
        fields = next(l for l in lines if l.startswith("#fields")).split("\t")[1:]
        col = fields.index("note")
        notices = {l.split("\t")[col] for l in lines if not l.startswith("#")}
    return sorted(notices)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("globs", nargs="*", default=DEFAULT_GLOBS)
    ap.add_argument("-w", "--workers", type=int, default=2)
    ap.add_argument("-b", "--backend", choices=["broker", "zeromq"], default="broker")
    ap.add_argument("-s", "--speedup", type=float, default=5.0, help="pseudo-realtime replay speed-up")
    args = ap.parse_args()

    traces = sorted({p for g in args.globs for p in TRACES.glob(g)})
    if not traces:
        print("no traces matched", file=sys.stderr)
        return 2
    failed = 0
    for i, t in enumerate(traces):
        meta = json.loads(t.with_suffix(".json").read_text())
        expected = sorted(meta.get("expected_notices") or [])
        wd = Path(tempfile.mkdtemp(prefix="czc"))
        try:
            parts = split(t, args.workers, wd)
            got = run_cluster(parts, wd, BASE_PORT + 10 * i, list(meta.get("zeek_args") or []), args.backend,
                              args.speedup)
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR {t.relative_to(TRACES)}: {exc}")
            failed += 1
            continue
        finally:
            if not os.environ.get("KEEP"):
                shutil.rmtree(wd, ignore_errors=True)
            else:
                print("kept", wd)
        ok = got == expected
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {str(t.relative_to(TRACES)):60} got={got}"
              + ("" if ok else f" expected={expected}"), flush=True)
    print(f"\n{len(traces) - failed} passed, {failed} failed ({args.workers} workers, {args.backend})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
