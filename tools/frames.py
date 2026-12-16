"""Minimal CODESYS V3 frame builders for the synthetic-trace generator.

Only what tools/gen_synthetic.py needs to put well-formed frames on the
wire: block-driver and Schneider framing, the router datagram, the service
header, LEB128 tags and the channel-data CRC. The layouts are the ones the
Spicy analyzer in analyzer/codesys.spicy parses.
"""

from __future__ import annotations

import socket
import struct
import zlib

# Block-driver magic as it appears on the wire (u32 LE 0xE8170100).
BLOCKDRIVER_MAGIC = b"\x00\x01\x17\xe8"
BLOCKDRIVER_HEADER_SIZE = 8
DATAGRAM_START = 0xC5
# Every channel-data payload starts with these four bytes; the CRC covers them.
CHANNEL_DATA_CONST = b"\x55\xcd\x10\x00"
# Leaf tags in service requests use a fixed 3-byte size varint.
SERVICE_TAG_WIDTH = 3


def bd_encode(datagram: bytes) -> bytes:
    """Wrap a datagram in a block-driver frame (length counts the header)."""
    return BLOCKDRIVER_MAGIC + struct.pack("<I", BLOCKDRIVER_HEADER_SIZE + len(datagram)) + datagram


def se_encode(datagram: bytes) -> bytes:
    """Wrap a datagram in Schneider framing: u32 BE datagram length, no magic."""
    return struct.pack(">I", len(datagram)) + datagram


def runtime_node(ip: str, port: int = 11740) -> bytes:
    """Runtime node address: port (u16 BE) + IPv4."""
    return struct.pack(">H", port) + socket.inet_aton(ip)


def client_node(ip: str, trailer: bytes = b"\x03\x08") -> bytes:
    """Client node address: zero port word + IPv4 + trailing word."""
    return b"\x00\x00" + socket.inet_aton(ip) + trailer


def build_datagram(recv: bytes, send: bytes, section: bytes, msg_type: int = 0x40,
                   byte1: int = 0x6B, byte2: int = 0x40) -> bytes:
    """Router datagram from ``send`` to ``recv`` carrying ``section``."""
    header_length = (byte1 & 7) * 2
    if header_length < 6 or len(recv) % 2 or len(send) % 2:
        raise ValueError("bad datagram header length or odd node address")
    byte5 = (((len(send) // 2) & 0x0F) << 4) | ((len(recv) // 2) & 0x0F)
    header = bytes([DATAGRAM_START, byte1, byte2, msg_type, 0x00, byte5])
    header += b"\x00" * (header_length - len(header))
    off = header_length + len(recv) + len(send)
    return header + recv + send + b"\x00" * (-off % 4) + section


def encode_varint(value: int, width: int | None = None) -> bytes:
    """LEB128 varint; ``width`` pads it to exactly that many bytes."""
    if value < 0:
        raise ValueError("varint value must be non-negative")
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        more = value != 0 or (width is not None and len(out) + 1 < width)
        out.append(b | (0x80 if more else 0))
        if not more:
            return bytes(out)


def encode_tag(tag_id: int, data: bytes, size_width: int | None = None) -> bytes:
    """Leaf tag: varint id, varint size, data."""
    return encode_varint(tag_id) + encode_varint(len(data), size_width) + data


def encode_parent(tag_id: int, children: bytes, size_width: int | None = None) -> bytes:
    """Parent tag (id has bit 0x80) wrapping already-encoded children."""
    if not tag_id & 0x80:
        raise ValueError(f"parent tag id 0x{tag_id:x} lacks the 0x80 flag")
    return encode_varint(tag_id) + encode_varint(len(children), size_width) + children


def u16_tag(tag_id: int, value: int) -> bytes:
    return encode_tag(tag_id, struct.pack("<H", value), SERVICE_TAG_WIDTH)


def u32_tag(tag_id: int, value: int) -> bytes:
    return encode_tag(tag_id, struct.pack("<I", value), SERVICE_TAG_WIDTH)


def build_service(group: int, command: int, tag_data: bytes = b"", handle: int = 0,
                  subgroup: int = 0, reserved: int = 0) -> bytes:
    """Service header (group, subgroup, command, handle, length, reserved) + tags."""
    return (bytes([group & 0xFF, subgroup & 0xFF]) + struct.pack("<HIII", command, handle, len(tag_data), reserved)
            + tag_data)


def channel_crc(payload: bytes) -> bytes:
    """CRC field of a first channel frame: LE32(crc32(CHANNEL_DATA_CONST + payload))."""
    return struct.pack("<I", zlib.crc32(CHANNEL_DATA_CONST + payload) & 0xFFFFFFFF)
