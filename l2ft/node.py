# ==============================================================================
# File Name:     node.py
# Author:        Diogo Bortoletto and Evan Busby
#                assisted by Claude Code
#
# Course:        CS60: Computer Networks
# Assignment:    Final Project
#
# Description:   One L2FT node per host. The node owns the radio and runs a
#                single event-loop thread that broadcasts a HELLO every second
#                and keeps the peer table, checks every received frame (CRC) and
#                hands it to the session it belongs to: only frames with the
#                session's ID *and* from the session's peer. Other threads (the
#                daemon) talk to the node through call(), which runs a function
#                on the node thread, so no other locking is needed.
# ==============================================================================

import queue
import threading
import time
from dataclasses import dataclass

from . import protocol as P

BROADCAST = "ff:ff:ff:ff:ff:ff"


@dataclass
class Peer:
    mac: str
    nickname: str
    last_seen: float
    rssi: int = None


class Node:
    def __init__(self, radio, nickname, download_dir="."):
        self.radio = radio
        self.mac = radio.mac
        self.nickname = nickname
        self.download_dir = download_dir
        self.peers = {}        # mac -> Peer
        self.sessions = {}     # session id -> Session
        self.inbox = queue.Queue()
        self.bad_frames = 0
        self.running = False

    # -- lifecycle ---------------------------------------------------------
    def start(self):
        self.running = True
        self.radio.start(lambda *frame: self.inbox.put(frame))
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        return self

    def stop(self):
        self.running = False
        self.thread.join()
        self.radio.close()

    def call(self, fn):
        """Run fn() on the node thread and return its result."""
        done, box = threading.Event(), {}

        def job():
            try:
                box["value"] = fn()
            except Exception as exc:
                box["error"] = exc
            done.set()

        self.inbox.put(job)
        done.wait()
        if "error" in box:
            raise box["error"]
        return box["value"]

    # -- event loop --------------------------------------------------------
    def _loop(self):
        next_hello = 0
        while self.running:
            items = []
            try:
                items.append(self.inbox.get(timeout=0.005))
                while len(items) < 100:
                    items.append(self.inbox.get_nowait())
            except queue.Empty:
                pass
            now = time.monotonic()
            for item in items:
                if callable(item):
                    item()
                else:
                    self._on_frame(*item, now)
            if now >= next_hello:
                self.send(P.HELLO, 0, 0, self.nickname.encode(), BROADCAST)
                next_hello = now + P.HELLO_INTERVAL
            self.peers = {mac: p for mac, p in self.peers.items()
                          if now - p.last_seen <= P.PEER_EXPIRY}

    def _on_frame(self, data, src, dst, rssi, now):
        if dst not in (self.mac, BROADCAST):
            return
        try:
            frame = P.decode(data)
        except P.BadFrame:
            self.bad_frames += 1               # treated as lost
            return
        if frame.type == P.HELLO:
            self.peers[src] = Peer(src, frame.payload.decode(errors="replace"), now, rssi)
            return
        session = self.sessions.get(frame.session)
        if session is not None and session.peer == src:
            session.on_frame(frame, rssi, now)
        # anything else belongs to another transfer: discard

    # -- helpers -----------------------------------------------------------
    def send(self, type_, session, seq, payload, dst, rate=None):
        self.radio.send(P.encode(type_, session, seq, payload), dst, rate)

    def find_peer(self, target):
        """Look a peer up by MAC address or nickname."""
        target = target.lower()
        for peer in self.peers.values():
            if target in (peer.mac, peer.nickname.lower()):
                return peer
        raise LookupError(f"no nearby peer called {target!r}")
