# ==============================================================================
# File Name:     session.py
# Author:        Diogo Bortoletto and Evan Busby
#                assisted by Claude Code
#
# Course:        CS60: Computer Networks
# Assignment:    Final Project
#
# Description:   Transfer sessions: the sending and the receiving side of one
#                file. Sessions have no threads of their own: the node calls
#                on_frame() for each frame of the session and tick() regularly
#                to drive the timers.
# ==============================================================================

import hashlib
import os
import threading
import time

from . import protocol as P


class Session:
    def __init__(self, node, session_id, peer):
        self.node = node
        self.id = session_id
        self.peer = peer
        self.state = ""
        self.seq = 0
        self.rssi = None
        self.last_heard = time.monotonic()
        self.result = None            # (ok, message) once finished
        self.done = threading.Event()
        self.remove_at = 0.0          # when the node may forget this session
        self.listeners = []           # callbacks receiving progress events

    def send(self, type_, payload=b"", rate=None):
        self.seq += 1
        self.node.send(type_, self.id, self.seq, payload, self.peer, rate)

    def on_frame(self, frame, rssi, now):
        self.last_heard = now
        if rssi is not None:
            self.rssi = rssi
        self.handle(frame, now)

    def emit(self, **event):
        event["session"] = self.id
        for listener in self.listeners:
            listener(event)

    def finish(self, ok, message, linger=0.0):
        if self.done.is_set():
            return
        self.state = "done"
        self.result = (ok, message)
        self.remove_at = time.monotonic() + linger
        self.on_close()
        self.done.set()
        self.emit(event="finished", ok=ok, message=message)

    def info(self):
        return {"session": f"{self.id:08x}", "role": type(self).__name__.lower(),
                "peer": self.peer, "state": self.state}

    # overridden by Sender / Receiver
    def handle(self, frame, now):
        pass

    def tick(self, now):
        pass

    def on_close(self):
        pass


class Sender(Session):
    def __init__(self, node, session_id, peer, path):
        super().__init__(node, session_id, peer)
        self.file = open(path, "rb")
        size = os.path.getsize(path)
        digest = hashlib.sha256()
        for block in iter(lambda: self.file.read(1 << 20), b""):
            digest.update(block)
        self.offer = P.Offer(os.path.basename(path), size, P.CHUNK_SIZE,
                             -(-size // P.CHUNK_SIZE), digest.digest())
        self.state = "offering"
        self.offers_sent = 0
        self.next_offer = 0.0

    def tick(self, now):
        if self.state == "offering" and now >= self.next_offer:
            if self.offers_sent > P.OFFER_RETRIES:
                self.finish(False, "host unreachable")
                return
            self.offers_sent += 1
            self.next_offer = now + P.OFFER_TIMEOUT
            self.send(P.OFFER, self.offer.pack())

    def handle(self, frame, now):
        if self.state == "offering":
            if frame.type == P.ACCEPT:
                self.state = "sending"
                self.emit(event="accepted")
                self.start_sending(now)
            elif frame.type == P.REJECT:
                self.finish(False, "rejected: " + frame.payload.decode(errors="replace"))

    def start_sending(self, now):
        pass

    def on_close(self):
        self.file.close()

    def info(self):
        return dict(super().info(), file=self.offer.name, size=self.offer.size)


class Receiver(Session):
    def __init__(self, node, session_id, peer, offer):
        super().__init__(node, session_id, peer)
        self.offer = offer
        self.name = os.path.basename(offer.name.replace("\\", "/")) or "received-file"
        self.state = "pending"
        self.reply = None        # our ACCEPT/REJECT, repeated if the OFFER is resent

    def decide(self, accept, reason="declined"):
        if self.state != "pending":
            return
        if accept:
            self.prepare()
            self.reply = (P.ACCEPT, b"")
            self.state = "receiving"
            self.send(*self.reply)
        else:
            self.reply = (P.REJECT, reason.encode())
            self.send(*self.reply)
            # stay around for a while to answer retransmitted OFFERs
            self.finish(False, f"offer rejected ({reason})", linger=P.LINGER)

    def prepare(self):
        pass

    def handle(self, frame, now):
        if frame.type == P.OFFER and self.reply:
            self.send(*self.reply)

    def info(self):
        return dict(super().info(), file=self.name, size=self.offer.size)
