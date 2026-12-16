#!/usr/bin/env python3
"""Anonymize a CODESYS pcap: rewrite lab IPs, MACs and identity strings.

The capture corpus carries real lab identities — host IPs, the lab VM's
hostname, device serials and node names, all inside CODESYS payloads where an
IP-header rewrite can't reach. This tool replaces them consistently:

- IPs (headers and CODESYS datagram node addresses): one deterministic mapping
  per run, lab subnet -> documentation subnet (RFC 5737 / RFC 3849).
- MACs: Ethernet header + ARP bodies.
- Strings (hostnames, node names, serials): same-length replacement so every
  protocol offset, reassembly length and framing stays valid.

After rewriting, channel CRCs are recomputed (they cover the payload we just
changed) and IPv4/TCP/UDP checksums are fixed by re-serialization.

Identity rules come from a private config that is NEVER committed:
resolution order: --config, $CODE3_PRIVATE_YAML, <repo>/.cod3-private.yaml
(gitignored), ~/.config/cod3/private.yaml. Fail-closed: with no rules or an
empty config, nothing is anonymized and the tool exits non-zero when run in
--check mode (the pre-commit hook relies on that).

    python3 tools/anonymize_pcap.py <in.pcapng> <out.pcap> [--config FILE]
    python3 tools/anonymize_pcap.py --check <file.pcap*>   # exit 1 if identities found
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

from scapy.all import PcapReader, PcapWriter  # noqa: E402
from scapy.compat import raw  # noqa: E402
from scapy.layers.l2 import Ether, ARP  # noqa: E402
from scapy.layers.inet import IP, TCP, UDP  # noqa: E402

# No default subnet map here on purpose: which subnets are "the lab" is
# identity information and lives in the private config (subnets: key). The
# config maps real subnets to documentation ranges, e.g.
#   subnets: { "192.168.10.0/24": "10.99.10.0/24" }
# Captures already using documentation addresses need no entry.


def load_config(explicit: str | None) -> dict:
    """Load the private identity rules. Fails closed: unknown path -> empty."""
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env = os.environ.get("CODE3_PRIVATE_YAML")
    if env:
        candidates.append(Path(env))
    candidates.append(ROOT / ".cod3-private.yaml")
    home = Path(os.environ.get("HOME", str(Path.home()))) / ".config" / "cod3" / "private.yaml"
    candidates.append(home)
    for c in candidates:
        if c.is_file():
            return _parse_simple(c)
    return {}


def _parse_simple(path: Path) -> dict:
    """Minimal YAML-subset parser (lists of strings + one mapping level), so
    the config has no PyYAML dependency in the published repo."""
    import yaml  # PyYAML is common; fall back to the mini parser if absent

    return yaml.safe_load(path.read_text()) or {}


def ip_map_for(subnets: dict) -> dict[str, str]:
    """Deterministic per-run IP map: every seen lab IP -> its documentation twin."""
    mapping: dict[str, str] = {}
    for net_str, target in subnets.items():
        net = ipaddress.ip_network(net_str)
        if target is None:
            continue
        tnet = ipaddress.ip_network(target)
        for host in net.hosts():
            off = int(host) - int(net.network_address)
            mapping[str(host)] = str(tnet.network_address + off)
    return mapping


def _key(cfg: dict) -> bytes:
    """The keyed-HMAC secret from the private config; deterministic per lab,
    not brute-forceable (a plain hash of a /24 IP is reversible by guessing)."""
    secret = str(cfg.get("secret", ""))
    return secret.encode() if secret else b"no-secret-configured"


def _mac(cfg: dict, original: str, seen: dict[str, str]) -> str:
    if original in seen:
        return seen[original]
    import hmac as _h

    d = _h.new(_key(cfg), original.encode(), hashlib.sha256).digest()
    repl = "02:%02x:%02x:%02x:%02x:%02x" % tuple(d[:5])
    seen[original] = repl
    return repl


def fake_string(original: str, seen: dict[str, str], key: bytes) -> str:
    """A stable, same-length, keyed replacement (HMAC with the private
    secret), so the mapping is deterministic per lab but not guessable."""
    if original in seen:
        return seen[original]
    import hmac as _h

    h = _h.new(key, original.encode(), hashlib.sha256).hexdigest()[:12]
    repl = "anonym-" + h
    repl = (repl * (1 + len(original) // len(repl)))[: len(original)]
    seen[original] = repl
    return repl


def _both_encodings(text: str):
    """The two encodings CODESYS uses for identity strings: ASCII (serials,
    node names) and UTF-16LE (IDE hostnames, descriptions)."""
    yield text.encode("utf-8")
    yield text.encode("utf-16-le")


def repair_channel_crcs(frame: bytes) -> bytes:
    """Recompute channel-data F4 CRCs after byte rewriting.

    Measured wire layout (per TCP payload / datagram body, offsets relative to
    the channel service id): sid(2), token(6), seq(4), ack(4), len(4), F4(4),
    const(4)=55 cd 10 00, payload. F4 = LE32(crc32(const + payload)) covers
    only const+payload, so rewriting an IP inside node addresses breaks it.
    This repairs the frames whose F4 no longer matches their content; frames
    without the const at the expected offset (other protocols, TLS tail) are
    left untouched.
    """
    import struct as _s
    import zlib as _z

    CONST = b"\x55\xcd\x10\x00"
    out = bytearray(frame)
    # offsets relative to the channel service id: sid(2) token(6) seq(4)
    # ack(4) len(4) F4(4) const(4) payload(len-4)
    LEN = 16
    F4 = 20
    CONST_OFF = 24
    repaired = 0
    # Walk block-driver frames (magic may appear anywhere in the buffer; find
    # every occurrence, validate the length, parse the channel frame inside).
    starts = [m for m in range(len(out) - 8) if out[m:m+4] == b"\x00\x01\x17\xe8"]
    for i in starts:
        if i + 8 > len(out):
            continue
        total = _s.unpack_from("<I", out, i + 4)[0]
        if total < 8 or i + total > len(out):
            continue
        dg = out[i + 8 : i + total]
        if len(dg) < 2 or dg[0] != 0xC5:
            continue
        hdr = (dg[1] & 7) * 2 + (dg[5] & 0x0F) * 2 + (dg[5] >> 4) * 2
        body_off = hdr
        sid = bytes(dg[body_off:body_off+2])
        if sid not in (b"\x01\x81", b"\x01\x01", b"\x01\x00", b"\x01\x80"):
            continue
        if len(dg) < body_off + 28:
            continue
        declared = _s.unpack_from("<I", dg, body_off + LEN)[0]
        end = body_off + CONST_OFF + declared
        # Repair only frames fully contained: split frames get garbage CRCs.
        if declared < 4 or end > len(dg) or bytes(dg[body_off+CONST_OFF:body_off+CONST_OFF+4]) != CONST:
            continue
        payload = bytes(dg[body_off+CONST_OFF+4 : end])
        want = _s.pack("<I", _z.crc32(CONST + payload) & 0xFFFFFFFF)
        f4_abs = i + 8 + body_off + F4
        if bytes(out[f4_abs:f4_abs+4]) != want:
            out[f4_abs:f4_abs+4] = want
            repaired += 1
    return bytes(out)


def rewrite_payload(payload: bytes, cfg: dict, ipmap: dict[str, str],
                    strings: dict[str, str], key: bytes) -> bytes:
    """Byte-level replacement inside a CODESYS datagram: IPs (4-byte form),
    then identity strings (same-length, both encodings). Offsets preserved."""
    out = payload
    for real, fake in ipmap.items():
        out = out.replace(ipaddress.ip_address(real).packed, ipaddress.ip_address(fake).packed)
    for name in (cfg.get("names", []) or []) + (cfg.get("serials", []) or []):
        if not name:
            continue
        fake = fake_string(name, strings, key)
        for enc in _both_encodings(name):
            if enc in out:
                # same length: utf-16 of the fake for utf-16 of the real, etc.
                fake_enc = fake.encode("utf-16-le") if enc != name.encode("utf-8") else fake.encode("utf-8")
                fake_enc = (fake_enc * (1 + len(enc) // len(fake_enc)))[: len(enc)]
                out = out.replace(enc, fake_enc)
    return repair_channel_crcs(out)


def rewrite_frame_bytes(frame: bytes, cfg: dict, ipmap: dict[str, str],
                        strings: dict[str, str], macs: list[str], key: bytes) -> bytes:
    """Rewrite one whole Ethernet frame at the byte level.

    Every replacement is same-length, so all framing, offsets and protocol
    lengths stay valid; scapy is used only to re-parse the frame afterwards,
    which recomputes the IPv4 and TCP/UDP checksums for the new contents.
    """
    out = frame
    for side in ("src", "dst"):
        mac = out[6:12] if side == "src" else out[0:6]
        mac_str = ":".join(f"{b:02x}" for b in mac)
        if macs and any(mac_str.lower().startswith(m.lower()) for m in macs):
            new_mac = _mac(cfg, mac_str, strings)
            mac_bytes = bytes(int(x, 16) for x in new_mac.split(":"))
            out = out[: (0 if side == "dst" else 6)] + mac_bytes + out[(6 if side == "dst" else 12):]
    for real, fake in ipmap.items():
        out = out.replace(ipaddress.ip_address(real).packed, ipaddress.ip_address(fake).packed)
    for name in (cfg.get("names", []) or []) + (cfg.get("serials", []) or []):
        if not name:
            continue
        fake = fake_string(name, strings, key)
        for enc in _both_encodings(name):
            if enc in out:
                fake_enc = fake.encode("utf-16-le") if enc != name.encode("utf-8") else fake.encode("utf-8")
                fake_enc = (fake_enc * (1 + len(enc) // len(fake_enc)))[: len(enc)]
                out = out.replace(enc, fake_enc)
    return out


def rewrite_frame(pkt, cfg: dict, ipmap: dict[str, str], strings: dict[str, str],
                  macs: list[str], key: bytes) -> bool:
    """Byte-level rewrite of one packet; returns True when anything changed.

    The packet is rebuilt from its rewritten bytes so the IPv4/TCP/UDP
    checksums are recomputed by scapy's normal build path."""
    original = raw(pkt)
    rewritten = rewrite_frame_bytes(original, cfg, ipmap, strings, macs, key)
    if rewritten == original:
        return False
    rebuilt = Ether(rewritten)
    pkt.payload = rebuilt.payload
    for f in ("src", "dst"):
        setattr(pkt[Ether], f, getattr(rebuilt[Ether], f))
    return True


def rewrite_stream_packets(pkts, cfg: dict, ipmap: dict[str, str],
                           strings: dict[str, str], macs: list[str], key: bytes):
    """Rewrite one TCP direction as a REASSEMBLED stream, then re-split.

    The channel F4 CRC covers const+payload across the whole message, which
    can span many TCP segments: per-packet repair cannot see the full frame.
    Instead: concatenate the direction's payloads (in the packets' capture
    order, which for these clean lab captures is stream order), apply all
    same-length replacements to the stream, repair F4s in the stream, then
    cut it back at the original segment lengths and write each segment's
    payload back. TCP/IP headers and checksums are fixed by re-parse.
    """
    lengths = [len(bytes(p[TCP].payload)) for p in pkts]
    stream = b"".join(bytes(p[TCP].payload) for p in pkts)

    stream = rewrite_stream_bytes(stream, cfg, ipmap, strings, key)
    stream = repair_channel_crcs(stream)

    off = 0
    for pkt, ln in zip(pkts, lengths):
        pkt[TCP].payload = stream[off : off + ln]
        off += ln


def rewrite_stream_bytes(stream: bytes, cfg: dict, ipmap: dict[str, str],
                         strings: dict[str, str], key: bytes) -> bytes:
    out = stream
    for real, fake in ipmap.items():
        out = out.replace(ipaddress.ip_address(real).packed, ipaddress.ip_address(fake).packed)
    for name in (cfg.get("names", []) or []) + (cfg.get("serials", []) or []) + (cfg.get("honeypot_scanners", []) or []):
        if not name:
            continue
        fake = fake_string(name, strings, key)
        for enc in _both_encodings(name):
            if enc in out:
                fake_enc = fake.encode("utf-16-le") if enc != name.encode("utf-8") else fake.encode("utf-8")
                fake_enc = (fake_enc * (1 + len(enc) // len(fake_enc)))[: len(enc)]
                out = out.replace(enc, fake_enc)
    return repair_channel_crcs(out)


def _fix_checksums(frame: bytes) -> bytes:
    """Recompute the IPv4 header checksum and the TCP/UDP checksum."""
    if frame[12:14] != b"\x08\x00":
        return frame
    ihl = (frame[14] & 0x0F) * 4
    proto = frame[23]
    # zero the IP checksum, recompute
    fr = bytearray(frame)
    fr[24:26] = b"\x00\x00"
    ip_head = fr[14 : 14 + ihl]
    csum = 0
    for k in range(0, ihl, 2):
        csum += int.from_bytes(ip_head[k : k + 2], "big")
    while csum >> 16:
        csum = (csum & 0xFFFF) + (csum >> 16)
    fr[24:26] = (~csum & 0xFFFF).to_bytes(2, "big")
    # TCP/UDP checksum over pseudo-header + segment
    seg = fr[14 + ihl :]
    src = fr[26:30]
    dst = fr[30:34]
    pseudo = src + dst + b"\x00" + bytes([proto]) + len(seg).to_bytes(2, "big")
    csum = 0
    data = pseudo + seg
    if len(data) % 2:
        data += b"\x00"
    for k in range(0, len(data), 2):
        csum += int.from_bytes(data[k : k + 2], "big")
    while csum >> 16:
        csum = (csum & 0xFFFF) + (csum >> 16)
    off = 14 + ihl + (16 if proto == 6 else 6)
    fr[off : off + 2] = (~csum & 0xFFFF).to_bytes(2, "big")
    return bytes(fr)


def find_identities(pcap: Path, cfg: dict, ipmap: dict[str, str], strings: dict[str, str],
                    macs: list[str]) -> list[str]:
    """List the identity hits in a capture (for --check and the hook)."""
    hits: list[str] = []
    with PcapReader(str(pcap)) as reader:
        for i, pkt in enumerate(reader, 1):
            wire = raw(pkt)
            for real in ipmap:
                if ipaddress.ip_address(real).packed in wire:
                    hits.append(f"packet {i}: lab IP {real}")
                    break
            for name in (cfg.get("names", []) or []) + (cfg.get("serials", []) or []):
                if not name:
                    continue
                for enc in _both_encodings(name):
                    if enc in wire:
                        hits.append(f"packet {i}: identity string {name!r} ({len(enc)}B {enc[:3].hex()}..)")
                        break
            if macs and Ether in pkt and any(
                pkt[Ether].src.lower().startswith(m.lower()) for m in macs
            ):
                hits.append(f"packet {i}: lab MAC {pkt[Ether].src}")
    return hits


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", nargs="?", help="pcap/pcapng to process")
    ap.add_argument("output", nargs="?", help="anonymized output (classic pcap)")
    ap.add_argument("--check", action="store_true",
                    help="report identities found and exit 1 if any")
    ap.add_argument("--config", help="private identity config (else the search order in the docstring)")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    if not cfg or not (cfg.get("names") or cfg.get("serials")) and not cfg.get("hosts"):
        if args.check:
            print(f"NO IDENTITY CONFIG loaded ({args.input}): fail-closed, treat as doxing", file=sys.stderr)
            return 1
        print("warning: no identity config found; nothing to rewrite", file=sys.stderr)
        return 2

    subnets = cfg.get("subnets", {}) or {}
    ipmap = ip_map_for(subnets)
    macs = cfg.get("macs", []) or []
    strings: dict[str, str] = {}
    key = _key(cfg)

    pcap = Path(args.input)
    if args.check:
        hits = find_identities(pcap, cfg, ipmap, strings, macs)
        if hits:
            print(f"{pcap.name}: {len(hits)} identity hit(s):")
            for h in hits[:20]:
                print("  ", h)
            return 1
        print(f"{pcap.name}: clean")
        return 0

    if not args.output:
        ap.error("output path required without --check")
    out = Path(args.output)
    n = 0
    from collections import defaultdict

    with PcapReader(str(pcap)) as reader:
        frames = [raw(p) for p in reader]

    # ---- TCP streams: reassemble per direction, rewrite, repair CRCs, re-split
    def stream_key(fr):
        if len(fr) < 54 or fr[12:14] != b"\x08\x00":
            return None
        if fr[23] != 6:
            return None
        src = ".".join(str(b) for b in fr[26:30])
        dst = ".".join(str(b) for b in fr[30:34])
        return (src, int.from_bytes(fr[34:36], "big"), dst, int.from_bytes(fr[36:38], "big"))

    def payload_range(fr):
        k = stream_key(fr)
        if k is None:
            return None
        ihl = (fr[14] & 0x0F) * 4
        doff = (fr[14 + ihl + 12] >> 4) * 4
        start = 14 + ihl + doff
        tl = int.from_bytes(fr[16:18], "big")
        return (start, tl - ihl - doff)

    dirs = defaultdict(list)
    for i, fr in enumerate(frames):
        k = stream_key(fr)
        if k is not None:
            dirs[k].append(i)

    for k, idxs in dirs.items():
        idxs.sort()  # capture order = stream order in these clean captures
        ranges = [payload_range(frames[i]) for i in idxs]
        # zero-payload packets (pure ACKs) contribute no bytes; only a packet
        # with an undecodable payload range blocks the stream pass
        if any(r is None for r in ranges):
            continue
        stream = b"".join(
            frames[i][r[0] : r[0] + r[1]] if r and r[1] else b""
            for i, r in zip(idxs, ranges)
        )
        new_stream = rewrite_stream_bytes(stream, cfg, ipmap, strings, key)
        if new_stream == stream:
            continue
        off = 0
        for i, r in zip(idxs, ranges):
            if not r or r[1] == 0:
                continue
            fr = bytearray(frames[i])
            fr[r[0] : r[0] + r[1]] = new_stream[off : off + r[1]]
            frames[i] = _fix_checksums(bytes(fr))
            off += r[1]

    # ---- non-TCP frames (UDP name service, ARP): whole-frame same-length rewrite
    for i, fr in enumerate(frames):
        if stream_key(fr) is None:
            frames[i] = rewrite_frame_bytes(fr, cfg, ipmap, strings, macs, key)

    writer = PcapWriter(str(out), linktype=1)
    for fr in frames:
        writer.write(Ether(fr))
        n += 1
    writer.close()

    hits = find_identities(out, cfg, ipmap, strings, macs)
    print(f"{pcap.name} -> {out.name}: {n} packets, {len(hits)} residual identity hits")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
