import random

import pytest

from l2ft import protocol as P


class FakeMedium:
    """Every radio hears every other radio, with optional loss/corruption."""

    def __init__(self):
        self.radios = []
        self.loss = 0.0
        self.corrupt = 0.0

    def radio(self, mac):
        r = FakeRadio(self, mac)
        self.radios.append(r)
        return r


class FakeRadio:
    def __init__(self, medium, mac):
        self.medium, self.mac, self.callback = medium, mac, None

    def start(self, callback):
        self.callback = callback

    def send(self, data, dst, rate=None):
        for other in list(self.medium.radios):
            if other is self or other.callback is None:
                continue
            if random.random() < self.medium.loss:
                continue
            if random.random() < self.medium.corrupt:
                data = bytearray(data)
                data[random.randrange(len(data))] ^= 0x10
                data = bytes(data)
            other.callback(data, self.mac, dst, -50)

    def close(self):
        self.medium.radios.remove(self)


@pytest.fixture
def medium(monkeypatch):
    # speed the protocol timers up so the tests run quickly
    monkeypatch.setattr(P, "HELLO_INTERVAL", 0.05)
    monkeypatch.setattr(P, "PEER_EXPIRY", 0.3)
    return FakeMedium()


def wait_for(condition, timeout=5.0):
    import time
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.01)
    return False
