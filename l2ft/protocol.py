# ==============================================================================
# File Name:     protocol.py
# Author:        Diogo Bortoletto and Evan Busby
#                assisted by Claude Code
#
# Course:        CS60: Computer Networks
# Assignment:    Final Project
#
# Description:   L2FT wire protocol: constants, frame header and message
#                payloads. Every message starts with a 17-byte header (network
#                byte order):
#                  magic "L2" (2) | type (1) | session id (4) | seq (4) |
#                  length (2) | CRC-32 (4)
#                The CRC-32 covers the header (with the CRC field set to 0) and
#                the payload.
# ==============================================================================

import struct
import zlib
from dataclasses import dataclass

# --- protocol constants (from the requirements) ---------------------------
HELLO_INTERVAL = 1.0     # s between HELLO broadcasts
PEER_EXPIRY = 5.0        # s of silence before a peer is forgotten
OFFER_TIMEOUT = 0.2      # s to wait for ACCEPT/REJECT before resending OFFER
OFFER_RETRIES = 5        # OFFER resends before "host unreachable"
CHUNK_SIZE = 256         # bytes per chunk
# Rate adaptation levels, most robust first:
# (chunks per DATA frame, window W = max chunks in flight, bit rate in Mbit/s)
LEVELS = [(1, 8, 1.0), (1, 16, 2.0), (2, 32, 5.5), (4, 64, 11.0), (4, 128, 24.0), (5, 256, 54.0)]
START_LEVEL = 3
LOSS_HIGH = 0.20         # loss above this over a window -> step down
LOSS_LOW = 0.02          # loss below this -> step up
RTO_INITIAL = 0.2        # retransmission timeout before any RTT sample (s)
RTO_MIN, RTO_MAX = 0.02, 1.0
FIN_RETRIES = 10
SACK_EVERY = 16          # receiver sends a SACK every 16 new chunks...
SACK_INTERVAL = 0.05     # ...or every 50 ms, whichever comes first
PING_AFTER = 1.0         # s of silence before PINGing the peer (then every 1 s)
MAX_PINGS = 5
DEAD_AFTER = 10.0        # s of silence before the peer is declared gone
KEEPALIVE = 0.5          # receiver PINGs the sender while its user decides
DECISION_TIMEOUT = 60.0  # unanswered offers are rejected after this long
LINGER = 10.0            # s a closed receiver keeps answering resent OFFER/FIN

# --- message types --------------------------------------------------------
HELLO, OFFER, ACCEPT, REJECT, DATA, SACK, FIN, FIN_ACK, PING, ABORT = range(1, 11)
TYPE_NAMES = {HELLO: "HELLO", OFFER: "OFFER", ACCEPT: "ACCEPT", REJECT: "REJECT",
              DATA: "DATA", SACK: "SACK", FIN: "FIN", FIN_ACK: "FIN-ACK",
              PING: "PING", ABORT: "ABORT"}

MAGIC = b"L2"
HEADER = struct.Struct("!2sBIIHI")


class BadFrame(Exception):
    """The bytes are not a valid L2FT frame (wrong magic, truncated, bad CRC)."""


@dataclass
class Frame:
    type: int
    session: int
    seq: int
    payload: bytes


def encode(type_, session, seq, payload=b""):
    header = HEADER.pack(MAGIC, type_, session, seq, len(payload), 0)
    crc = zlib.crc32(header + payload)
    return HEADER.pack(MAGIC, type_, session, seq, len(payload), crc) + payload


def decode(data):
    if len(data) < HEADER.size:
        raise BadFrame("too short")
    magic, type_, session, seq, length, crc = HEADER.unpack_from(data)
    if magic != MAGIC or type_ not in TYPE_NAMES:
        raise BadFrame("not an L2FT frame")
    payload = data[HEADER.size:HEADER.size + length]
    if len(payload) != length:
        raise BadFrame("truncated")
    header = HEADER.pack(magic, type_, session, seq, length, 0)
    if zlib.crc32(header + payload) != crc:
        raise BadFrame("CRC mismatch")
    return Frame(type_, session, seq, payload)


# --- payloads -------------------------------------------------------------
# HELLO: the nickname (the MAC address is the 802.11 source address)
# REJECT / ABORT: a short human-readable reason
# PING: b"\x00" = request, b"\x01" = reply

@dataclass
class Offer:
    name: str
    size: int
    chunk_size: int
    num_chunks: int
    sha256: bytes

    _FMT = struct.Struct("!QHI32s")

    def pack(self):
        return self._FMT.pack(self.size, self.chunk_size, self.num_chunks,
                              self.sha256) + self.name.encode()

    @classmethod
    def unpack(cls, payload):
        size, chunk_size, n, digest = cls._FMT.unpack_from(payload)
        name = payload[cls._FMT.size:].decode(errors="replace")
        return cls(name, size, chunk_size, n, digest)


def pack_data(chunk_id, data):
    return struct.pack("!I", chunk_id) + data


def unpack_data(payload):
    return struct.unpack_from("!I", payload)[0], payload[4:]


def pack_sack(received):
    """SACK from a per-chunk "received" flag array: the lowest missing chunk,
    then a bitmap of the chunks above it that were already received."""
    lowest = 0
    while lowest < len(received) and received[lowest]:
        lowest += 1
    bitmap = bytearray()
    for i, c in enumerate(range(lowest + 1, len(received))):
        if i % 8 == 0:
            if len(bitmap) == 1024:          # keep the frame small
                break
            bitmap.append(0)
        if received[c]:
            bitmap[-1] |= 1 << (i % 8)
    while bitmap and bitmap[-1] == 0:
        bitmap.pop()
    return struct.pack("!I", lowest) + bytes(bitmap)


def unpack_sack(payload):
    """Returns (lowest missing chunk, list of received chunks above it)."""
    lowest = struct.unpack_from("!I", payload)[0]
    received = [lowest + 1 + i * 8 + bit
                for i, byte in enumerate(payload[4:])
                for bit in range(8) if byte & (1 << bit)]
    return lowest, received


def pack_fin_ack(ok, digest):
    return bytes([ok]) + digest


def unpack_fin_ack(payload):
    return bool(payload[0]), payload[1:33]
