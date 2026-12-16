#!/usr/bin/env python3
"""Generate synthetic CODESYS V3 traces (+ sidecars) for detections and
parser edge cases that no live trace covers yet.

Frames are built with the small builders in tools/frames.py (block driver,
datagram, channel, service, tags), wrapped in complete Ethernet/IPv4
TCP or UDP sessions with valid checksums, and written as classic pcap to
testing/Traces/90-synthetic/. Each trace gets a sidecar in the same format as
the recorded traces, so tools/check_expected.py judges it.

    python3 tools/gen_synthetic.py

Extra sidecar key used here:
    zeek_args        extra Zeek command-line arguments (e.g. option redefs)
"""

from __future__ import annotations

import hashlib
import json
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import frames  # noqa: E402
from frames import CHANNEL_DATA_CONST  # noqa: E402
from frames import channel_crc as channel_f4  # noqa: E402

OUT = ROOT / "testing" / "Traces" / "90-synthetic"
SECTION = "90-synthetic"

CLIENT = "10.99.1.10"
RUNTIME = "10.99.2.20"
ATTACKER = "203.0.113.66"
T0 = 1_780_000_000.0

rng = random.Random(0xC0DE5)

# ---------------------------------------------------------------------------
# pcap / IP / TCP / UDP
# ---------------------------------------------------------------------------


def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ip(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), rng.randrange(65536), 0x4000, 64, proto, 0,
        bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))),
    )
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return hdr + payload


def _pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    return bytes(map(int, src.split("."))) + bytes(map(int, dst.split("."))) + struct.pack("!BBH", 0, proto, length)


def _tcp(src, dst, sport, dport, seq, ack, flags, payload=b"") -> bytes:
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 64240, 0, 0)
    cs = _csum(_pseudo(src, dst, 6, len(hdr) + len(payload)) + hdr + payload)
    hdr = hdr[:16] + struct.pack("!H", cs) + hdr[18:]
    return _ip(src, dst, 6, hdr + payload)


def _udp(src, dst, sport, dport, payload) -> bytes:
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    cs = _csum(_pseudo(src, dst, 17, len(hdr) + len(payload)) + hdr + payload) or 0xFFFF
    hdr = hdr[:6] + struct.pack("!H", cs)
    return _ip(src, dst, 17, hdr + payload)


class Pcap:
    def __init__(self) -> None:
        self.t = T0
        self.packets: list[tuple[float, bytes]] = []

    def add(self, ip_packet: bytes, gap: float = 0.002) -> None:
        self.t += gap
        eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
        self.packets.append((self.t, eth + ip_packet))

    def write(self, path: Path) -> None:
        out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, pkt in self.packets:
            sec = int(t)
            usec = int(round((t - sec) * 1e6))
            out += struct.pack("<IIII", sec, usec, len(pkt), len(pkt)) + pkt
        path.write_bytes(bytes(out))


class TCPConn:
    """One TCP connection; send() emits a data segment plus the peer's ACK."""

    def __init__(self, pcap: Pcap, client: str, server: str, dport: int, sport: int | None = None,
                 handshake: bool = True):
        self.p, self.c, self.s, self.dport = pcap, client, server, dport
        self.sport = sport or rng.randrange(40000, 60000)
        self.cseq, self.sseq = rng.randrange(1 << 32), rng.randrange(1 << 32)
        if not handshake:   # capture starts inside an established connection
            return
        p, c, s = self.p, self.c, self.s
        p.add(_tcp(c, s, self.sport, dport, self.cseq, 0, 0x02))
        p.add(_tcp(s, c, dport, self.sport, self.sseq, self.cseq + 1, 0x12))
        self.cseq += 1
        self.sseq += 1
        p.add(_tcp(c, s, self.sport, dport, self.cseq, self.sseq, 0x10))

    def send(self, from_client: bool, data: bytes, gap: float = 0.002) -> None:
        if from_client:
            self.p.add(_tcp(self.c, self.s, self.sport, self.dport, self.cseq, self.sseq, 0x18, data), gap)
            self.cseq += len(data)
            self.p.add(_tcp(self.s, self.c, self.dport, self.sport, self.sseq, self.cseq, 0x10), 0.0005)
        else:
            self.p.add(_tcp(self.s, self.c, self.dport, self.sport, self.sseq, self.cseq, 0x18, data), gap)
            self.sseq += len(data)
            self.p.add(_tcp(self.c, self.s, self.sport, self.dport, self.cseq, self.sseq, 0x10), 0.0005)

    def close(self) -> None:
        p = self.p
        p.add(_tcp(self.c, self.s, self.sport, self.dport, self.cseq, self.sseq, 0x11))
        p.add(_tcp(self.s, self.c, self.dport, self.sport, self.sseq, self.cseq + 1, 0x11))
        p.add(_tcp(self.c, self.s, self.sport, self.dport, self.cseq + 1, self.sseq + 1, 0x10))


# ---------------------------------------------------------------------------
# CODESYS layers
# ---------------------------------------------------------------------------


def node_addrs(client: str, server: str):
    return frames.runtime_node(server), frames.client_node(client)


class Session:
    """A CODESYS channel over one TCP connection (block driver framing)."""

    def __init__(self, conn: TCPConn, framing: str = "std"):
        self.conn = conn
        self.framing = framing
        self.rt, self.cl = node_addrs(conn.c, conn.s)
        self.token = b""
        self.cseq = 1
        self.sseq = 0
        self.msg_id = rng.randrange(1 << 32)

    def _frame(self, dg: bytes) -> bytes:
        return frames.se_encode(dg) if self.framing == "se" else frames.bd_encode(dg)

    def client_dg(self, section: bytes) -> bytes:
        return self._frame(frames.build_datagram(self.rt, self.cl, section))

    def server_dg(self, section: bytes) -> bytes:
        return self._frame(frames.build_datagram(self.cl, self.rt, section, byte1=0x73))

    def open(self, reason: int = 0, chanid: int | None = None) -> None:
        req = b"\xc3\x00\x02\x01" + rng.randbytes(4) + struct.pack("<I", self.msg_id) + struct.pack("<I", 0x1F4000) + struct.pack("<I", 8)
        self.conn.send(True, self.client_dg(req))
        chanid = rng.randrange(1, 0xFFFF) if chanid is None else chanid
        cookie = rng.randbytes(4)
        rep = (b"\x83\x00\x02\x01" + rng.randbytes(4) + struct.pack("<I", self.msg_id) + struct.pack("<HH", reason, chanid)
               + struct.pack("<I", 0x17608) + struct.pack("<I", 0x80000) + cookie)
        self.conn.send(False, self.server_dg(rep))
        self.token = struct.pack("<H", chanid) + cookie

    def close(self) -> None:
        sec = b"\xc4\x00\x02\x01" + rng.randbytes(4) + self.token[:2] + b"\x00\x00" + self.token[2:]
        self.conn.send(True, self.client_dg(sec))

    def _data(self, sid: bytes, seq: int, ack: int, payload: bytes, crc: bytes | None = None) -> bytes:
        l7 = CHANNEL_DATA_CONST + payload
        return (sid + self.token + struct.pack("<II", seq, ack) + struct.pack("<I", len(l7))
                + (crc if crc is not None else channel_f4(payload)) + l7)

    def request(self, group: int, command: int, tag_data: bytes = b"", handle: int = 0, crc: bytes | None = None,
                raw_payload: bytes | None = None) -> None:
        payload = raw_payload if raw_payload is not None else frames.build_service(group, command, tag_data, handle)
        self.conn.send(True, self.client_dg(self._data(b"\x01\x81", self.cseq, self.sseq, payload, crc)))
        self.cseq += 1

    def reply(self, group: int, command: int, tag_data: bytes = b"", handle: int = 0) -> None:
        self.sseq += 1
        payload = frames.build_service(group | 0x80, command, tag_data, handle)
        self.conn.send(False, self.server_dg(self._data(b"\x01\x01", self.sseq, self.cseq - 1, payload)))

    def call(self, group: int, command: int, req_tags: bytes = b"", rep_tags: bytes = b"", handle: int = 0) -> None:
        self.request(group, command, req_tags, handle)
        self.reply(group, command, rep_tags, handle)


def u16(tid: int, v: int) -> bytes:
    return frames.u16_tag(tid, v)


def u32(tid: int, v: int) -> bytes:
    return frames.u32_tag(tid, v)


def leaf(tid: int, data: bytes) -> bytes:
    return frames.encode_tag(tid, data)


def parent(tid: int, children: bytes) -> bytes:
    return frames.encode_parent(tid, children)


def error_tag(code: int) -> bytes:
    return leaf(0xFF7F, struct.pack("<H", code))


def login_result(code: int) -> bytes:
    return parent(0xFF82, leaf(0x20, struct.pack("<H", code)))


IDENTITY = parent(0x83, leaf(0x41, b"CODESYS\x00") + leaf(0x42, b"CODESYS Development GmbH\x00")
                  + leaf(0x43, b"ENG-WS-01\x00") + leaf(0x44, b"CODESYS V3.5 SP22 Patch 2\x00"))


def session_create(s: Session) -> int:
    handle = rng.randrange(1, 1 << 31)
    s.call(1, 10, IDENTITY, u32(0x21, handle), handle=0x11)
    return handle


def login_asym(s: Session, handle: int, user: str, result: int) -> None:
    s.call(1, 2, u32(0x22, 2) + u32(0x25, 1),
           leaf(0x27, b"-----BEGIN PUBLIC KEY-----\nMIIBIjAN...\n-----END PUBLIC KEY-----\n")
           + leaf(0x26, rng.randbytes(32)) + login_result(0x0A), handle)
    creds = parent(0x81, leaf(0x10, user.encode() + b"\x00") + leaf(0x11, rng.randbytes(256)))
    s.call(1, 2, u32(0x22, 2) + u32(0x25, 2) + creds, login_result(result), handle)


# ---------------------------------------------------------------------------
# Gateway (TCP 1217)
# ---------------------------------------------------------------------------

GW_C2S = b"\x6b\x6a\x77\xb6"
GW_S2C = b"\x04\xef\xef\xb3"
GW_CONNECT, GW_CONNECT_CONFIRM = b"\x01\x00\x01\x00", b"\x01\x00\x02\x00"
GW_RESOLVE = b"\x01\x01\x03\x00"
GW_OPEN, GW_CLOSE, GW_SEND = b"\x03\x00\x01\x00", b"\x03\x00\x02\x00", b"\x03\x00\x03\x00"
GATEWAY = "10.99.2.5"


def gw_node_record(address: bytes, node: str, device: str, vendor: str, serial: str,
                   target_type: int, target_id: int, version: int) -> bytes:
    """One v2 resolve record (+0x48 is the target type and +0x4c the target id,
    as in the name-service record and GetTargetIdent)."""
    rec = bytearray(0x74)
    rec[0x08:0x08 + len(address)] = address
    struct.pack_into("<IIII", rec, 0x48, target_type, target_id, version, len(node))
    struct.pack_into("<III", rec, 0x58, len(device), len(vendor), len(serial))
    for text in (node, device, vendor):
        rec += text.encode("utf-16-le") + b"\x00\x00"
    rec += serial.encode() + b"\x00"
    struct.pack_into("<I", rec, 0, len(rec))
    return bytes(rec)


class GatewaySession:
    """A client of the gateway on one TCP connection."""

    def __init__(self, conn: TCPConn):
        self.conn = conn
        self.handle = rng.randrange(1, 1 << 16)
        self.channel = b""

    def call(self, command: bytes, body: bytes = b"", reply: bytes = b"", status: int = 0,
             handle: int | None = None) -> None:
        if handle is None:
            self.handle += 1
            handle = self.handle
        self.conn.send(True, GW_C2S + command + struct.pack("<II", handle, len(body)) + body)
        self.conn.send(False, GW_S2C + struct.pack("<III", handle, 1 | status << 16, len(reply)) + reply)

    def connect(self) -> None:
        self.handle += 1
        self.call(GW_CONNECT, struct.pack("<I", 2), struct.pack("<I", 2), handle=self.handle)
        self.call(GW_CONNECT_CONFIRM, handle=self.handle)

    def resolve(self, records: list[bytes]) -> None:
        body = b"\x00" * 32 + struct.pack("<II", 0, 1000)
        self.call(GW_RESOLVE, body, struct.pack("<I", len(records)) + b"".join(records))

    def open(self, address: bytes, status: int = 0) -> None:
        body = b"\x00" * 4 + address.ljust(32, b"\x00") + struct.pack("<I", 0x1F4000) + b"\x00" * 42
        self.channel = rng.randbytes(4) if status == 0 else b""
        reply = self.channel + struct.pack("<I", 0x17608) + b"\x00" if status == 0 else b""
        self.call(GW_OPEN, body, reply, status)

    def close(self) -> None:
        self.call(GW_CLOSE, self.channel)

    def service(self, group: int, command: int, req_tags: bytes = b"", rep_tags: bytes = b"",
                handle: int = 0) -> None:
        inner = CHANNEL_DATA_CONST + frames.build_service(group, command, req_tags, handle)
        rep = CHANNEL_DATA_CONST + frames.build_service(group | 0x80, command, rep_tags, handle)
        self.call(GW_SEND, self.channel + struct.pack("<I", len(inner)) + inner, rep)


PLC_A = b"\x02\x00\x0a\x63\x02\x14"   # two-word node addresses
PLC_B = b"\x02\x00\x0a\x63\x02\x15"
GW_NODES = [
    gw_node_record(PLC_A, "PLC-LINE-1", "CODESYS Control for Linux SL", "CODESYS", "SN-0001",
                   0x1006, 5, 0x04150000),
    gw_node_record(PLC_B, "PLC-LINE-2", "CODESYS Control for Linux SL", "CODESYS", "SN-0002",
                   0x1006, 5, 0x04150000),
]


def gw_session_create(g: GatewaySession) -> int:
    handle = rng.randrange(1, 1 << 31)
    g.service(1, 10, IDENTITY, u32(0x21, handle), handle=0x11)
    return handle


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

SCENARIOS = []


def scenario(name, priority, validates, expected, timeline, **extra):
    def deco(fn):
        SCENARIOS.append((name, priority, validates, expected, timeline, extra, fn))
        return fn
    return deco


@scenario("syn_password_guessing", "P0", "6 failed RSA logins in one connection (bad credentials 0x44)",
          ["CODESYS::Password_Guessing"], ["session create", "6x login admin -> 0x44"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    for _ in range(6):
        login_asym(s, h, "admin", 0x44)
    s.close()
    conn.close()


@scenario("syn_password_guessing_success", "P0", "6 failed logins over separate connections, then a successful one",
          ["CODESYS::Password_Guessing", "CODESYS::Password_Guessing_Success"],
          ["6x (connect, login admin -> 0x44)", "connect, login admin -> ok"])
def _(p: Pcap):
    for i in range(7):
        conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
        s = Session(conn)
        s.open()
        h = session_create(s)
        login_asym(s, h, "admin", 0x44 if i < 6 else 0)
        s.close()
        conn.close()


@scenario("syn_xor_login_success", "P0", "successful XOR login (login type 1): password recoverable (CVE-2019-9013)",
          ["CODESYS::Weak_Authentication"], ["session create", "XOR round 1 (challenge)", "XOR round 2 admin -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    s.call(1, 2, u32(0x22, 1) + u32(0x25, 1), u32(0x23, 0x12345678) + login_result(0x0A), h)
    creds = parent(0x81, leaf(0x10, b"admin\x00") + leaf(0x11, rng.randbytes(32)))
    s.call(1, 2, u32(0x22, 1) + u32(0x23, 0x12345678) + creds, login_result(0), h)
    s.close()
    conn.close()


@scenario("syn_plain_login_success", "P1", "successful plain (type 0) username-only login",
          ["CODESYS::Weak_Authentication"], ["session create", "plain login operator -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    s.call(1, 2, u32(0x22, 0) + parent(0x81, leaf(0x10, b"operator\x00")), login_result(0), h)
    s.close()
    conn.close()


@scenario("syn_service_enumeration", "P0", "probe of service groups 40..63: every reply ERR_L7_UNKNOWNCMDGROUP (0x301)",
          ["CODESYS::Service_Enumeration"], ["session create", "24 unknown groups -> 0x301"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    for g in range(40, 64):
        s.call(g, 1, b"", error_tag(0x0301), h)
    s.close()
    conn.close()


@scenario("syn_discovery_sweep", "P0", "directed UDP name-service queries to 25 hosts of a /24 (3 answer)",
          ["CODESYS::Discovery_Sweep"], ["25x UDP 1740 name-service request", "3 replies"])
def _(p: Pcap):
    for i in range(25):
        dst = f"10.99.2.{100 + i}"
        rt, cl = node_addrs(ATTACKER, dst)
        cookie = rng.randrange(1 << 32)
        req = frames.build_datagram(rt, cl, b"\x02\xc2\x00\x04" + struct.pack("<I", cookie), msg_type=0x03)
        p.add(_udp(ATTACKER, dst, 1743, 1740, req))
        if i < 3:
            info = bytearray(40)
            names = ["plc%d" % i, "CODESYS Control for Linux SL", "CODESYS GmbH"]
            struct.pack_into("<3H", info, 6, *(len(n) for n in names))
            struct.pack_into("<III", info, 12, 0x1006, 5, 0x04150000)
            serial = b"SYN%09d" % i
            struct.pack_into("<H", info, 28, len(serial) + 1)
            blob = bytes(info) + b"".join(n.encode("utf-16-le") + b"\x00\x00" for n in names) + serial + b"\x00"
            rep = frames.build_datagram(cl, rt, b"\x80\xc2\x00\x04" + struct.pack("<I", cookie) + blob, msg_type=0x04)
            p.add(_udp(dst, ATTACKER, 1740, 1743, rep))


@scenario("syn_channel_rejected", "P1", "channel-open answered with a non-zero reason (channel pool exhausted)",
          ["CODESYS::Channel_Rejected"], ["open channel -> reason 1"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open(reason=1, chanid=0xFFFF)
    conn.close()


@scenario("syn_unauth_app_stop", "P0", "App.Stop accepted without any login (device without user management)",
          ["CODESYS::Unauthenticated_Control"], ["session create", "App.Login Application", "App.Stop -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    s.call(2, 1, leaf(1, b"Application\x00"), parent(0x81, u16(0x10, 0) + u32(0x11, 0x1234)), h)
    s.call(2, 17, parent(0x81, u32(0x11, 0x1234)), error_tag(0), h)
    s.close()
    conn.close()


@scenario("syn_authenticated_app_stop_changes", "P1",
          "App.Stop by a logged-in user with CODESYS::notice_changes=T: change tracking",
          ["CODESYS::PLC_State_Change"], ["session create", "login admin -> ok", "App.Stop -> ok"],
          zeek_args=["CODESYS::notice_changes=T"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    login_asym(s, h, "admin", 0)
    s.call(2, 1, leaf(1, b"Application\x00"), parent(0x81, u16(0x10, 0) + u32(0x11, 0x1234)), h)
    s.call(2, 17, parent(0x81, u32(0x11, 0x1234)), error_tag(0), h)
    s.close()
    conn.close()


@scenario("syn_unauthorized_engineering_host", "P1",
          "login from a host outside CODESYS::engineering_hosts",
          ["CODESYS::Unauthorized_Engineering_Host"], ["session create", "login admin -> ok"],
          zeek_args=["CODESYS::engineering_hosts={10.99.1.0/24}"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    login_asym(s, h, "admin", 0)
    s.close()
    conn.close()


@scenario("syn_engineering_host_allowed", "P1",
          "login from a host inside CODESYS::engineering_hosts: no notice (negative control)",
          [], ["session create", "login admin -> ok"],
          zeek_args=["CODESYS::engineering_hosts={10.99.1.0/24}"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    login_asym(s, h, "admin", 0)
    s.close()
    conn.close()


@scenario("mal_chan_bad_crc", "P0", "channel data frame whose F4 CRC does not match the payload",
          ["CODESYS::Protocol_Anomaly"], ["session create", "GetTargetIdent with corrupted F4"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    session_create(s)
    s.request(1, 1, u32(1, 0), crc=b"\xde\xad\xbe\xef")
    s.close()
    conn.close()


@scenario("mal_tag_size_past_end", "P0", "service tag whose size runs past the end of the content",
          ["CODESYS::Protocol_Anomaly"], ["session create", "PLC shell request with a truncated tag"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    bad = b"\x10" + frames.encode_varint(4000) + b"sessinfo\x00"
    s.request(17, 1, bad, h)
    s.close()
    conn.close()


@scenario("mal_tag_deep_nesting", "P0", "50 nested parent tags (recursion bomb)",
          ["CODESYS::Protocol_Anomaly"], ["session create", "request with 50-deep parent tags"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    body = leaf(0x10, b"x")
    for _ in range(50):
        body = parent(0x81, body)
    s.request(1, 5, body, h)
    s.close()
    conn.close()


@scenario("mal_tag_overlong_varint", "P1", "tag id varint that never terminates within the content",
          ["CODESYS::Protocol_Anomaly"], ["session create", "request whose only tag id is 12 continuation bytes"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    s.request(1, 5, b"\xff" * 12, h)
    s.close()
    conn.close()


@scenario("mal_dg_oversize_513", "P0", "1200-byte datagram: larger than the runtime router's 513-byte limit",
          ["CODESYS::Protocol_Anomaly"], ["session create", "GetTargetIdent padded to a 1200-byte datagram"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    s.request(1, 1, u32(1, 0) + leaf(0x7E, b"A" * 1100), h)
    s.close()
    conn.close()


@scenario("mal_dg_addr_overflow", "P0", "datagram whose address word counts point past its end",
          ["CODESYS::Protocol_Anomaly"], ["block-driver frame with byte5 = 0xff and no addresses"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    conn.send(True, frames.bd_encode(bytes([0xC5, 0x6B, 0x40, 0x40, 0x00, 0xFF]) + b"\x00" * 8))
    conn.close()


@scenario("mal_bad_bd_magic", "P0", "block-driver magic sent in the wrong byte order (e8 17 01 00)",
          ["CODESYS::Protocol_Anomaly"], ["frame with byte-swapped magic"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    rt, cl = node_addrs(ATTACKER, RUNTIME)
    dg = frames.build_datagram(rt, cl, b"\x02\xc2\x00\x04\x01\x02\x03\x04", msg_type=0x03)
    conn.send(True, b"\xe8\x17\x01\x00" + struct.pack("<I", 8 + len(dg)) + dg)
    conn.close()


@scenario("tcp1105_schneider_session", "P1", "Schneider TCP 1105 framing: session create, GetTargetIdent, login",
          [], ["open channel", "session create", "GetTargetIdent", "login admin -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 1105)
    s = Session(conn, framing="se")
    s.open()
    h = session_create(s)
    ident = (leaf(1, struct.pack("<III", 0x1006, 5, 0x04150000))
             + leaf(2, struct.pack("<I", 24) + "TM241CEC24T".encode("utf-16-le") + b"\x00\x00"))
    s.call(1, 1, u32(1, 0), ident + u16(5, 0), h)
    login_asym(s, h, "admin", 0)
    s.close()
    conn.close()


@scenario("tcp_midstream_continuation", "P1",
          "capture starting inside a fragmented reply: continuation frames with no first frame",
          [], ["continuation (01 00) frames for an unseen message", "GetTargetIdent"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740, handshake=False)
    s = Session(conn)
    s.token = b"\x34\x12" + rng.randbytes(4)
    conn.send(False, s.server_dg(b"\x01\x00" + s.token + struct.pack("<II", 7, 3) + rng.randbytes(200)))
    h = session_create(s)
    s.call(1, 1, u32(1, 0), u16(5, 0), h)
    s.close()
    conn.close()


@scenario("syn_nonstandard_port_stop", "P0",
          "App.Stop without login on TCP 20000 (moved runtime port): found by the content signature",
          ["CODESYS::Unauthenticated_Control"], ["session create on 20000/tcp", "App.Login Application", "App.Stop -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 20000)
    s = Session(conn)
    s.open()
    h = session_create(s)
    s.call(2, 1, leaf(1, b"Application\x00"), parent(0x81, u16(0x10, 0) + u32(0x11, 0x1234)), h)
    s.call(2, 17, parent(0x81, u32(0x11, 0x1234)), error_tag(0), h)
    s.close()
    conn.close()


@scenario("tcp_nonstandard_port_http", "P1",
          "plain HTTP on TCP 20000: must not be taken for CODESYS (negative control for the signature)",
          [], ["HTTP GET / and a 200 reply on 20000/tcp"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 20000)
    conn.send(True, b"GET / HTTP/1.1\r\nHost: plc\r\n\r\n")
    conn.send(False, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    conn.close()


@scenario("syn_gateway_scan", "P0",
          "gateway RESOLVE from an outside host that then opens no channel: network scan via the gateway",
          ["CODESYS::Recon_GatewayResolve"], ["CONNECT", "RESOLVE -> 2 nodes", "close"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, GATEWAY, 1217)
    g = GatewaySession(conn)
    g.connect()
    g.resolve(GW_NODES)
    conn.close()


@scenario("syn_gateway_ide_scan_then_connect", "P0",
          "IDE pattern: network scan on one gateway connection, then a channel and RSA login on another",
          [], ["conn 1: CONNECT, RESOLVE -> 2 nodes", "conn 2: OPEN_CHANNEL to PLC-LINE-1, session, login ok, close"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, GATEWAY, 1217)
    g = GatewaySession(conn)
    g.connect()
    g.resolve(GW_NODES)
    conn.close()
    conn = TCPConn(p, CLIENT, GATEWAY, 1217)
    g = GatewaySession(conn)
    g.connect()
    g.open(PLC_A)
    h = gw_session_create(g)
    g.service(1, 2, u32(0x22, 2) + u32(0x25, 1), leaf(0x26, rng.randbytes(32)) + login_result(0x0A), h)
    creds = parent(0x81, leaf(0x10, b"admin\x00") + leaf(0x11, rng.randbytes(256)))
    g.service(1, 2, u32(0x22, 2) + u32(0x25, 2) + creds, login_result(0), h)
    g.service(2, 20, b"", error_tag(0), h)    # App.READ_STATUS
    g.close()
    conn.close()


@scenario("syn_gateway_channel_refused", "P1",
          "gateway refuses OPEN_CHANNEL to a node it cannot route to (status 0x0026)",
          ["CODESYS::Gateway_Channel_Refused"], ["CONNECT", "OPEN_CHANNEL to 0063.0299 -> status 0x26"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, GATEWAY, 1217)
    g = GatewaySession(conn)
    g.connect()
    g.open(b"\x02\x00\x00\x63\x02\x99", status=0x26)
    conn.close()


@scenario("syn_gateway_session_remote_runtime", "P0",
          "full session to a remote runtime through a gateway, on both legs: "
          "client->gateway (1217) CONNECT/RESOLVE/OPEN/SEND_DATA, and the gateway->runtime "
          "(11740) block-driver session the tunneling produces, for leg correlation",
          ["CODESYS::Unauthenticated_Control"],  # the tunneled stop on the second leg raises; the client leg raises nothing by itself
          ["client->gw: CONNECT, RESOLVE (2 nodes), OPEN_CHANNEL to PLC-LINE-1",
           "gw->runtime: block-driver session, session create, login admin ok",
           "client->gw: SEND_DATA App.Stop, reply ok",
           "gw->runtime: the same stop on the block-driver leg"])
def _(p: Pcap):
    # Leg 1: the engineering client to the gateway.
    c1 = TCPConn(p, CLIENT, GATEWAY, 1217)
    g = GatewaySession(c1)
    g.connect()
    g.resolve(GW_NODES)
    g.open(PLC_A)
    h = gw_session_create(g)
    # RSA login through the tunnel: the same two rounds as login_asym, as
    # gateway SEND_DATA service calls.
    g.service(1, 2, u32(0x22, 2) + u32(0x25, 1),
              leaf(0x27, b"-----BEGIN PUBLIC KEY-----\nMIIBIjAN...\n-----END PUBLIC KEY-----\n")
              + leaf(0x26, rng.randbytes(32)) + login_result(0x0A), handle=h)
    creds = parent(0x81, leaf(0x10, b"admin\x00") + leaf(0x11, rng.randbytes(256)))
    g.service(1, 2, u32(0x22, 2) + u32(0x25, 2) + creds, login_result(0), handle=h)
    # Leg 2: the gateway speaks block-driver framing to the runtime it routes to.
    # Address words carry the gateway's own address as sender, as a real gateway does.
    c2 = TCPConn(p, GATEWAY, RUNTIME, 11740)
    s = Session(c2)
    s.open()
    hs = session_create(s)
    login_asym(s, hs, "admin", 0)
    s.call(2, 17, b"", u32(0x20, 0))          # App.Stop, accepted
    s.close()
    c2.close()
    g.service(2, 17)                           # the same stop, tunnelled
    g.close()
    c1.close()


@scenario("syn_gateway_unauth_stop_nonstandard_port", "P0",
          "App.Stop without login tunnelled through a gateway on TCP 21217 (found by content signature)",
          ["CODESYS::Unauthenticated_Control"],
          ["CONNECT", "OPEN_CHANNEL to PLC-LINE-2", "session create", "App.Login", "App.Stop -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, GATEWAY, 21217)
    g = GatewaySession(conn)
    g.connect()
    g.open(PLC_B)
    h = gw_session_create(g)
    g.service(2, 1, leaf(1, b"Application\x00"), parent(0x81, u16(0x10, 0) + u32(0x11, 0x1234)), h)
    g.service(2, 17, parent(0x81, u32(0x11, 0x1234)), error_tag(0), h)
    g.close()
    conn.close()


@scenario("syn_authenticated_app_stop_default", "P0",
          "App.Stop by a logged-in user, default options: critical changes alert even when authenticated",
          ["CODESYS::PLC_State_Change"], ["session create", "login admin -> ok", "App.Stop -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    login_asym(s, h, "admin", 0)
    s.call(2, 1, leaf(1, b"Application\x00"), parent(0x81, u16(0x10, 0) + u32(0x11, 0x1234)), h)
    s.call(2, 17, parent(0x81, u32(0x11, 0x1234)), error_tag(0), h)
    s.close()
    conn.close()


@scenario("syn_authenticated_app_start_default", "P1",
          "App.Start by a logged-in user, default options: routine, no notice",
          [], ["session create", "login admin -> ok", "App.Start -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    login_asym(s, h, "admin", 0)
    s.call(2, 1, leaf(1, b"Application\x00"), parent(0x81, u16(0x10, 0) + u32(0x11, 0x1234)), h)
    s.call(2, 16, parent(0x81, u32(0x11, 0x1234)), error_tag(0), h)
    s.close()
    conn.close()


@scenario("syn_midstream_authenticated_stop", "P0",
          "capture starts inside an established, logged-in session: App.Stop is critical but must not look unauthenticated",
          ["CODESYS::PLC_State_Change"], ["(login happened before the capture)", "App.Login on the existing channel", "App.Stop -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740, handshake=False)
    s = Session(conn)
    s.token = b"\x21\x43" + rng.randbytes(4)
    s.cseq, s.sseq = 40, 39
    h = rng.randrange(1, 1 << 31)
    s.call(2, 1, leaf(1, b"Application\x00"), parent(0x81, u16(0x10, 0) + u32(0x11, 0x1234)), h)
    s.call(2, 17, parent(0x81, u32(0x11, 0x1234)), error_tag(0), h)
    s.close()
    conn.close()


@scenario("syn_ooo_block_store", "P0",
          "client data block 35 sent right after blocks 1-4 of a message (31 lower blocks missing): CVE-2026-127148 pattern",
          ["CODESYS::Out_Of_Order_Block"], ["session create", "first frame + blocks 2..4", "block 35", "close"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    session_create(s)
    payload = frames.build_service(2, 5, leaf(1, rng.randbytes(40 * 64)), 0)
    # 4 in-order frames, then the frame with block number base+34, never the rest.
    l7 = CHANNEL_DATA_CONST + payload
    base = s.cseq
    s.conn.send(True, s.client_dg(b"\x01\x81" + s.token + struct.pack("<II", base, s.sseq)
                                  + struct.pack("<I", len(l7)) + channel_f4(payload) + l7[:64]))
    for i in range(1, 4):
        s.conn.send(True, s.client_dg(b"\x01\x80" + s.token + struct.pack("<II", base + i, s.sseq)
                                      + l7[64 * i:64 * (i + 1)]))
    s.conn.send(True, s.client_dg(b"\x01\x80" + s.token + struct.pack("<II", base + 34, s.sseq) + rng.randbytes(64)))
    conn.close()


@scenario("syn_ooo_block_benign_reorder", "P1",
          "two client blocks overtaken by a later one (2 outstanding, the benign maximum measured on IDE captures)",
          [], ["session create", "message in 6 frames sent as 0 1 4 2 3 5 (CRC over arrival order)"])
def _(p: Pcap):
    conn = TCPConn(p, CLIENT, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    payload = frames.build_service(1, 1, u32(1, 0) + leaf(2, rng.randbytes(300)), h)
    l7 = CHANNEL_DATA_CONST + payload
    parts = [l7[i:i + 64] for i in range(0, len(l7), 64)][:6]
    order = [0, 1, 4, 2, 3, 5]
    stitched = b"".join(parts[i] for i in order)
    base = s.cseq
    for n, i in enumerate(order):
        if i == 0:
            frame = (b"\x01\x81" + s.token + struct.pack("<II", base, s.sseq) + struct.pack("<I", len(stitched))
                     + channel_f4(stitched[4:]) + parts[0])
        else:
            frame = b"\x01\x80" + s.token + struct.pack("<II", base + i, s.sseq) + parts[i]
        s.conn.send(True, s.client_dg(frame))
    s.cseq = base + len(parts)
    s.close()
    conn.close()


# ---------------------------------------------------------------------------
# Evasion / robustness regressions (from the code review)
# ---------------------------------------------------------------------------


class UDPConn:
    """Datagrams between two fixed endpoints; mirrors TCPConn.send."""

    def __init__(self, pcap: Pcap, client: str, server: str, cport: int = 1740, sport: int = 1740):
        self.p, self.c, self.s, self.cport, self.sport = pcap, client, server, cport, sport

    def send(self, from_client: bool, data: bytes, gap: float = 0.002) -> None:
        if from_client:
            self.p.add(_udp(self.c, self.s, self.cport, self.sport, data), gap)
        else:
            self.p.add(_udp(self.s, self.c, self.sport, self.cport, data), gap)


class UDPSession(Session):
    def _frame(self, dg: bytes) -> bytes:
        return dg


def send_big(s: Session, payload: bytes, max_section: int = 488) -> None:
    """Send a request split into a first frame and continuation frames."""
    l7 = CHANNEL_DATA_CONST + payload
    first = l7[:max_section - 24]
    frames = [b"\x01\x81" + s.token + struct.pack("<II", s.cseq, s.sseq) + struct.pack("<I", len(l7))
              + channel_f4(payload) + first]
    off, seq = len(first), s.cseq + 1
    while off < len(l7):
        chunk = l7[off:off + max_section - 16]
        frames.append(b"\x01\x80" + s.token + struct.pack("<II", seq, s.sseq) + chunk)
        off += len(chunk)
        seq += 1
    for f in frames:
        s.conn.send(True, s.client_dg(f), gap=0.0001)
    s.cseq = seq


def asym_creds(user: bytes = b"admin\x00", n: int = 64) -> bytes:
    return parent(0x81, leaf(0x10, user) + leaf(0x11, rng.randbytes(n)))


@scenario("eva_forged_reply_guess", "P0",
          "client sends its own forged ERR_PENDING 'reply' after each failed login to hide the guessing",
          ["CODESYS::Password_Guessing", "CODESYS::Protocol_Anomaly"],
          ["6x: login submit, client-forged reply frame (01 01), real reply 0x44"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    for _ in range(6):
        s.request(1, 2, u32(0x22, 2) + u32(0x25, 2) + asym_creds(), h)
        forged = frames.build_service(0x81, 2, login_result(0x0A), h)
        conn.send(True, s.client_dg(s._data(b"\x01\x01", 99, s.cseq - 1, forged)))
        s.reply(1, 2, login_result(0x44), h)
    conn.close()


@scenario("eva_forged_reply_auth", "P0",
          "client forges a login-success reply, then writes a variable and adds a user without user management",
          ["CODESYS::InsecureDevice", "CODESYS::Protocol_Anomaly", "CODESYS::Unauthenticated_Control",
           "CODESYS::UserAdded"],
          ["plain login, client-forged success reply, real reply 0x47", "Monitoring2.WRITE ok", "add user ok"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    s.request(1, 2, u32(0x22, 0) + parent(0x81, leaf(0x10, b"admin\x00")), h)
    forged = frames.build_service(0x81, 2, login_result(0), h)
    conn.send(True, s.client_dg(s._data(b"\x01\x01", 99, s.cseq - 1, forged)))
    s.reply(1, 2, login_result(0x47), h)
    s.call(27, 2, leaf(1, b"x"), error_tag(0), h)
    s.call(12, 5, leaf(0x10, b"backdoor\x00"), error_tag(0), h)
    conn.close()


@scenario("eva_decoy_pairing", "P0",
          "6 stale-sequence login decoys (dropped by the runtime) queued ahead of 6 real failed logins",
          ["CODESYS::Password_Guessing"], ["6x login request with seq 0, no reply", "6x login submit -> 0x44"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    for _ in range(6):
        payload = frames.build_service(1, 2, u32(0x22, 2) + u32(0x25, 1), h)
        s.conn.send(True, s.client_dg(s._data(b"\x01\x81", 0, s.sseq, payload)))
    for _ in range(6):
        s.call(1, 2, u32(0x22, 2) + u32(0x25, 2) + asym_creds(), login_result(0x44), h)
    s.close()
    conn.close()


@scenario("eva_forged_close", "P0",
          "client sends a forged server-side close (84 00) for its own channel, then App.Stop without login",
          ["CODESYS::Protocol_Anomaly", "CODESYS::Unauthenticated_Control"],
          ["session create", "client-sent 84 00 close", "App.Login", "App.Stop -> ok"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    conn.send(True, s.client_dg(b"\x84\x00\x02\x01" + rng.randbytes(4) + s.token[:2] + b"\x00\x00" + s.token[2:]))
    s.call(2, 1, leaf(1, b"Application\x00"), parent(0x81, u16(0x10, 0) + u32(0x11, 0x1234)), h)
    s.call(2, 17, parent(0x81, u32(0x11, 0x1234)), error_tag(0), h)
    conn.close()


@scenario("eva_udp_runtime_first", "P0",
          "UDP: the runtime's name-service reply opens the flow, then a client on the same 5-tuple guesses passwords and stops the app",
          ["CODESYS::Password_Guessing", "CODESYS::Unauthenticated_Control"],
          ["runtime -> client name-service reply", "channel open, session", "6 failed logins", "App.Stop ok"],
          expected_notice_src={"CODESYS::Password_Guessing": ATTACKER, "CODESYS::Unauthenticated_Control": ATTACKER})
def _(p: Pcap):
    conn = UDPConn(p, ATTACKER, RUNTIME)
    s = UDPSession(conn)
    info = bytearray(40)
    struct.pack_into("<HHH", info, 6, 4, 0, 0)
    struct.pack_into("<III", info, 12, 0x1006, 5, 0x04150000)
    info += "PLC1".encode("utf-16-le") + b"\x00" * 6
    conn.send(False, frames.build_datagram(s.cl, s.rt, b"\x80\xc2\x00\x04" + struct.pack("<I", 0x1234) + bytes(info),
                                             msg_type=0x04))
    s.open()
    h = session_create(s)
    s.call(1, 1, u32(1, 0), leaf(2, b"FakeDevice\x00"), h)
    for _ in range(6):
        login_asym(s, h, "admin", 0x44)
    s.call(2, 17, parent(0x81, u32(0x11, 1)), error_tag(0), h)


@scenario("eva_nested_login_mode", "P0",
          "each failed login carries a decoy mode tag 0x25=1 nested in an unrelated parent before the real 0x25=2",
          ["CODESYS::Password_Guessing"], ["6x login submit with nested decoy -> 0x44"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    for _ in range(6):
        decoy = parent(0x9F, u32(0x25, 1))
        s.call(1, 2, decoy + u32(0x22, 2) + u32(0x25, 2) + asym_creds(n=256), login_result(0x44), h)
    s.close()
    conn.close()


@scenario("eva_tag_cap", "P0",
          "512 junk tags in front of each failed login push the real tags past the analyzer's tag limit",
          ["CODESYS::Password_Guessing", "CODESYS::Protocol_Anomaly"], ["6x (512 junk tags + login submit) -> 0x44"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    junk = b"".join(leaf(0x7E, b"") for _ in range(512))
    for _ in range(6):
        send_big(s, frames.build_service(1, 2, junk + u32(0x22, 2) + u32(0x25, 2) + asym_creds(), h))
        s.reply(1, 2, login_result(0x44), h)
    s.close()
    conn.close()


@scenario("eva_tcp_gap", "P0",
          "one client segment missing from the capture, then a variable write and a user add without login",
          ["CODESYS::Unauthenticated_Control", "CODESYS::UserAdded"],
          ["session create", "(lost segment)", "Monitoring2.WRITE ok", "add user ok"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    h = session_create(s)
    lost = s.client_dg(s._data(b"\x01\x81", s.cseq, s.sseq, frames.build_service(1, 5, b"", h)))
    conn.cseq += len(lost)
    s.cseq += 1
    s.call(27, 2, leaf(1, b"x"), error_tag(0), h)
    s.call(12, 5, leaf(0x10, b"backdoor\x00"), error_tag(0), h)
    conn.close()


@scenario("eva_bogus_tokens", "P1",
          "2000 requests on random never-opened channel tokens: per-connection state must stay bounded",
          ["CODESYS::Channel_Open", "CODESYS::Protocol_Anomaly"], ["channel open", "2000 requests on random tokens"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
    s = Session(conn)
    s.open()
    for _ in range(2000):
        s.token = rng.randbytes(6)
        s.request(1, 5, b"")
    conn.close()


@scenario("eva_gateway_forged_reply", "P0",
          "through a gateway: the client sends a reply-magic frame for each failed login's handle to hide the result",
          ["CODESYS::Password_Guessing", "CODESYS::Protocol_Anomaly"],
          ["OPEN_CHANNEL", "6x: login submit, client frame with 04efefb3 magic, real reply 0x44"])
def _(p: Pcap):
    conn = TCPConn(p, ATTACKER, GATEWAY, 1217)
    g = GatewaySession(conn)
    g.connect()
    g.open(PLC_A)
    h = gw_session_create(g)
    for _ in range(6):
        inner = CHANNEL_DATA_CONST + frames.build_service(1, 2, u32(0x22, 2) + u32(0x25, 2) + asym_creds(), h)
        g.handle += 1
        conn.send(True, GW_C2S + GW_SEND + struct.pack("<II", g.handle, 8 + len(inner)) + g.channel
                  + struct.pack("<I", len(inner)) + inner)
        fake = CHANNEL_DATA_CONST + frames.build_service(0x81, 2, login_result(0x0A), h)
        conn.send(True, GW_S2C + struct.pack("<III", g.handle, 1, len(fake)) + fake)
        rep = CHANNEL_DATA_CONST + frames.build_service(0x81, 2, login_result(0x44), h)
        conn.send(False, GW_S2C + struct.pack("<III", g.handle, 1, len(rep)) + rep)
    conn.close()


@scenario("syn_password_guessing_multiconn", "P0",
          "8 failed RSA logins, each on its own connection (how brute-force tools usually work)",
          ["CODESYS::Password_Guessing"], ["8x: connect, channel, session, login -> 0x44, close"])
def _(p: Pcap):
    for _ in range(8):
        conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
        s = Session(conn)
        s.open()
        h = session_create(s)
        login_asym(s, h, "admin", 0x44)
        s.close()
        conn.close()


@scenario("syn_service_enumeration_multiconn", "P1",
          "12 unknown service groups probed, one connection each",
          ["CODESYS::Service_Enumeration"], ["12x: connect, channel, unknown group -> 0x301, close"])
def _(p: Pcap):
    for i in range(12):
        conn = TCPConn(p, ATTACKER, RUNTIME, 11740)
        s = Session(conn)
        s.open()
        s.call(0x60 + i, 1, b"", error_tag(0x301))
        s.close()
        conn.close()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, priority, validates, expected, timeline, extra, fn in SCENARIOS:
        pcap = Pcap()
        fn(pcap)
        path = OUT / f"{name}.pcap"
        pcap.write(path)
        sidecar = {
            "trace": f"{SECTION}/{name}",
            "section": SECTION,
            "source": "SYN",
            "priority": priority,
            "validates": validates,
            "runtime": "synthetic (tools/frames.py builders)",
            "device": "none",
            "auth_mode": "n/a",
            "encryption": "none",
            "tool": "tools/gen_synthetic.py",
            "credentials": "none (ciphertexts are random bytes)",
            "timeline": [{"action": a} for a in timeline],
            "expected_notices": expected,
            **extra,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        path.with_suffix(".json").write_text(json.dumps(sidecar, indent=2) + "\n")
        print(f"wrote {path.relative_to(ROOT)} ({len(pcap.packets)} packets)")


if __name__ == "__main__":
    main()
