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
        self.fin_ack = None      # our FIN-ACK, repeated if the FIN is resent
        self.file = None
        self.path = None
        self.received = bytearray(offer.num_chunks)
        self.count = 0
        self.new_since_sack = 0
        self.last_sack = 0.0
        self.last_progress = 0.0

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
        """Create <name>.part with the final size; chunks are written in place."""
        os.makedirs(self.node.download_dir, exist_ok=True)
        self.part = os.path.join(self.node.download_dir, self.name + ".part")
        self.file = open(self.part, "w+b")
        self.file.truncate(self.offer.size)
        self.last_sack = time.monotonic()

    def handle(self, frame, now):
        if frame.type == P.OFFER and self.reply:
            self.send(*self.reply)
        elif frame.type == P.DATA and self.state == "receiving":
            self.on_data(frame.payload, now)
        elif frame.type == P.FIN:
            if self.fin_ack:
                self.send(P.FIN_ACK, self.fin_ack)     # our FIN-ACK was lost
            elif self.state == "receiving" and self.count == self.offer.num_chunks:
                self.on_fin()

    def on_data(self, payload, now):
        # a DATA frame carries one or more consecutive chunks
        chunk, data = P.unpack_data(payload)
        size = self.offer.chunk_size
        for pos in range(0, len(data), size):
            if chunk >= self.offer.num_chunks:
                break
            if not self.received[chunk]:          # duplicates are ignored
                self.file.seek(chunk * size)
                self.file.write(data[pos:pos + size])
                self.received[chunk] = 1
                self.count += 1
                self.new_since_sack += 1
            chunk += 1
        complete = self.count == self.offer.num_chunks
        if self.new_since_sack >= P.SACK_EVERY or complete:
            self.send_sack(now)
        if now - self.last_progress > 0.25 or complete:
            self.last_progress = now
            self.emit(event="progress", done=self.count, total=self.offer.num_chunks)

    def send_sack(self, now):
        self.send(P.SACK, P.pack_sack(self.received))
        self.new_since_sack = 0
        self.last_sack = now

    def tick(self, now):
        if self.state == "receiving" and now - self.last_sack >= P.SACK_INTERVAL:
            self.send_sack(now)

    def on_fin(self):
        self.file.flush()
        self.file.seek(0)
        digest = hashlib.sha256()
        for block in iter(lambda: self.file.read(1 << 20), b""):
            digest.update(block)
        ok = digest.digest() == self.offer.sha256
        if ok:
            self.file.close()
            self.path = self.free_path()
            os.replace(self.part, self.path)
        self.fin_ack = P.pack_fin_ack(ok, digest.digest())
        self.send(P.FIN_ACK, self.fin_ack)
        if ok:
            self.finish(True, f"received {self.path}", linger=P.LINGER)
        else:
            self.finish(False, "SHA-256 mismatch, file discarded", linger=P.LINGER)

    def free_path(self):
        base, ext = os.path.splitext(os.path.join(self.node.download_dir, self.name))
        path, n = base + ext, 1
        while os.path.exists(path):
            path, n = f"{base} ({n}){ext}", n + 1
        return path

    def on_close(self):
        if self.file:
            self.file.close()
        if self.path is None and self.file and os.path.exists(self.part):
            os.remove(self.part)                 # incomplete transfer

    def info(self):
        return dict(super().info(), file=self.name, size=self.offer.size,
                    done=self.count, total=self.offer.num_chunks)
