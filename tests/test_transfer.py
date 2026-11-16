import os
import time

from l2ft.node import Node

from .conftest import wait_for

A, B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"


def make_nodes(medium, tmp_path, accept_mode="always"):
    a = Node(medium.radio(A), "alice", str(tmp_path / "a")).start()
    b = Node(medium.radio(B), "bob", str(tmp_path / "b"), accept_mode).start()
    os.makedirs(tmp_path / "b", exist_ok=True)
    assert wait_for(lambda: B in a.peers)
    return a, b


def send(a, path, target="bob", timeout=30):
    session = a.call(lambda: a.send_file(str(path), target))
    assert session.done.wait(timeout), "transfer did not finish"
    return session.result


def test_offer_rejected(medium, tmp_path):
    a, b = make_nodes(medium, tmp_path, accept_mode="never")
    (tmp_path / "f.txt").write_bytes(b"hello")
    ok, message = send(a, tmp_path / "f.txt")
    assert not ok and "declined" in message
    a.stop()
    b.stop()


def test_transfer(medium, tmp_path):
    a, b = make_nodes(medium, tmp_path)
    data = os.urandom(200_000)
    (tmp_path / "photo.jpg").write_bytes(data)
    ok, message = send(a, tmp_path / "photo.jpg")
    assert ok, message
    assert (tmp_path / "b" / "photo.jpg").read_bytes() == data
    a.stop()
    b.stop()


def test_transfer_with_loss_and_corruption(medium, tmp_path):
    a, b = make_nodes(medium, tmp_path)
    medium.loss, medium.corrupt = 0.15, 0.05     # 15% dropped, 5% bit flips
    data = os.urandom(100_000)
    (tmp_path / "data.csv").write_bytes(data)
    ok, message = send(a, tmp_path / "data.csv")
    assert ok, message
    assert (tmp_path / "b" / "data.csv").read_bytes() == data
    assert b.bad_frames > 0                      # corrupted frames were dropped
    a.stop()
    b.stop()


def test_peer_walks_away(medium, tmp_path, monkeypatch):
    from l2ft import protocol as P
    monkeypatch.setattr(P, "PING_AFTER", 0.1)
    monkeypatch.setattr(P, "DEAD_AFTER", 0.5)
    a, b = make_nodes(medium, tmp_path)
    (tmp_path / "big.bin").write_bytes(os.urandom(3_000_000))
    session = a.call(lambda: a.send_file(str(tmp_path / "big.bin"), "bob"))
    assert wait_for(lambda: session.state == "sending")
    medium.loss = 1.0                            # out of range
    assert session.done.wait(5)
    ok, message = session.result
    assert not ok and "peer gone" in message
    a.stop()
    b.stop()


def test_rate_adapts_to_loss(medium, tmp_path, monkeypatch):
    from l2ft import protocol as P
    monkeypatch.setattr(P, "OFFER_RETRIES", 30)    # get the OFFER through
    a, b = make_nodes(medium, tmp_path)
    (tmp_path / "f.bin").write_bytes(os.urandom(50_000))
    medium.loss = 0.4
    levels = []
    def start():
        session = a.send_file(str(tmp_path / "f.bin"), "bob")
        session.listeners.append(lambda e: e["event"] == "rate" and levels.append(session.level))
        return session
    session = a.call(start)
    assert session.done.wait(60) and session.result[0], session.result
    assert levels and min(levels) < P.START_LEVEL
    a.stop()
    b.stop()


def test_user_takes_time_to_accept(medium, tmp_path):
    a, b = make_nodes(medium, tmp_path, accept_mode="ask")
    (tmp_path / "f.txt").write_bytes(b"hello bob")
    session = a.call(lambda: a.send_file(str(tmp_path / "f.txt"), "bob"))
    time.sleep(2)                     # longer than the 5 OFFER retries
    assert not session.done.is_set()
    assert b.call(lambda: b.respond(session.id, True))
    assert session.done.wait(5) and session.result[0], session.result
    a.stop()
    b.stop()
