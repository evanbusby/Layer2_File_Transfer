import hashlib

import pytest

from l2ft import protocol as P


def test_frame_roundtrip():
    raw = P.encode(P.DATA, 0xABCD, 7, b"hello")
    f = P.decode(raw)
    assert (f.type, f.session, f.seq, f.payload) == (P.DATA, 0xABCD, 7, b"hello")


def test_corrupted_frame_rejected():
    raw = bytearray(P.encode(P.DATA, 1, 1, b"some payload"))
    raw[-3] ^= 0x04                      # flip one bit
    with pytest.raises(P.BadFrame):
        P.decode(bytes(raw))


def test_payloads():
    offer = P.Offer("data.csv", 1000, 256, 4, hashlib.sha256(b"x").digest())
    assert P.Offer.unpack(offer.pack()) == offer
    assert P.unpack_data(P.pack_data(5, b"abc")) == (5, b"abc")

    received = bytearray(12)
    for c in (0, 1, 3, 4, 9):
        received[c] = 1
    assert P.unpack_sack(P.pack_sack(received)) == (2, [3, 4, 9])
