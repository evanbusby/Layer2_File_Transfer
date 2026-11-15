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

import logging
import queue
import random
import struct
import threading
import time
from dataclasses import dataclass

from . import protocol as P
from .session import Receiver, Sender

BROADCAST = "ff:ff:ff:ff:ff:ff"
log = logging.getLogger("l2ft")


@dataclass
class Peer:
    mac: str
    nickname: str
    last_seen: float
    rssi: int = None


class Node:
    def __init__(self, radio, nickname, download_dir=".", accept_mode="always"):
        self.radio = radio
        self.mac = radio.mac
        self.nickname = nickname
        self.download_dir = download_dir
        self.accept_mode = accept_mode   # "always", "never" or "ask"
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
        self.call(lambda: [s.abort("peer shut down") for s in list(self.sessions.values())])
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
            for session in list(self.sessions.values()):
                if not session.done.is_set():
                    session.check_peer(now)
                if not session.done.is_set():
                    session.tick(now)
                elif now >= session.remove_at:
                    del self.sessions[session.id]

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
        elif session is None and frame.type == P.OFFER and dst == self.mac:
            self._on_offer(frame, src)
        # anything else belongs to another transfer: discard

    # -- transfers ---------------------------------------------------------
    def busy(self):
        return any(not s.done.is_set() for s in self.sessions.values())

    def _on_offer(self, frame, src):
        try:
            offer = P.Offer.unpack(frame.payload)
        except struct.error:
            return
        busy = self.busy()
        receiver = Receiver(self, frame.session, src, offer)
        self.sessions[receiver.id] = receiver
        who = self.peers[src].nickname if src in self.peers else src
        log.info("offer %08x from %s: %s (%d bytes)", receiver.id, who, offer.name, offer.size)
        if self.accept_mode == "ask" and not busy:
            log.info("  -> run 'l2ft accept %08x' or 'l2ft reject %08x'", receiver.id, receiver.id)
        if busy:
            receiver.decide(False, "busy")
        elif self.accept_mode == "always":
            receiver.decide(True)
        elif self.accept_mode == "never":
            receiver.decide(False, "declined")
        # "ask": stays pending until respond() is called

    def respond(self, session_id, accept):
        """Accept or reject a pending offer. Must run on the node thread."""
        session = self.sessions.get(session_id)
        if not isinstance(session, Receiver) or session.state != "pending":
            return False
        session.decide(accept)
        return True

    def send_file(self, path, target):
        """Offer a file to a peer. Must run on the node thread (use call())."""
        peer = self.find_peer(target)
        session_id = random.getrandbits(32)
        while session_id in self.sessions:
            session_id = random.getrandbits(32)
        sender = Sender(self, session_id, peer.mac, path)
        self.sessions[session_id] = sender
        return sender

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
