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
import logging
import os
import threading
import time

from . import protocol as P

log = logging.getLogger("l2ft")


class Session:
    def __init__(self, node, session_id, peer):
        self.node = node
        self.id = session_id
        self.peer = peer
        self.state = ""
        self.seq = 0
        self.rssi = None
        self.last_heard = time.monotonic()
        self.pings = 0
        self.result = None            # (ok, message) once finished
        self.done = threading.Event()
        self.remove_at = 0.0          # when the node may forget this session
        self.listeners = []           # callbacks receiving progress events

    def send(self, type_, payload=b"", rate=None):
        self.seq += 1
        self.node.send(type_, self.id, self.seq, payload, self.peer, rate)

    def on_frame(self, frame, rssi, now):
        self.last_heard = now
        self.pings = 0
        if rssi is not None:
            self.rssi = rssi
        if frame.type == P.PING:
            if frame.payload == b"\x00":
                self.send(P.PING, b"\x01")           # answer the request
        elif frame.type == P.ABORT:
            if not self.done.is_set():
                self.finish(False, "peer aborted: " + frame.payload.decode(errors="replace"))
        else:
            self.handle(frame, now)

    def check_peer(self, now):
        """Peer departure: PING after 1 s of silence, give up after 10 s."""
        if not self.watching():
            self.last_heard = now                    # not expecting traffic
            return
        silence = now - self.last_heard
        if silence >= P.DEAD_AFTER:
            self.send(P.ABORT, b"timeout")
            self.finish(False, f"peer gone: nothing heard for {P.DEAD_AFTER:g} s, "
                               "transfer not completed")
        elif self.pings < P.MAX_PINGS and silence >= P.PING_AFTER * (self.pings + 1):
            self.pings += 1
            self.send(P.PING, b"\x00")

    def watching(self):
        """Whether the peer is expected to be talking to us right now."""
        return self.state in ("sending", "finishing", "receiving")

    def abort(self, reason):
        if not self.done.is_set():
            self.send(P.ABORT, reason.encode())
            self.finish(False, reason)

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
        log.info("%s %08x with %s: %s", type(self).__name__.lower(), self.id, self.peer, message)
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
        self.peer_deciding = False    # receiver got the OFFER, its user is deciding

        n = self.offer.num_chunks
        self.acked = bytearray(n)
        self.acked_count = 0
        self.base = 0                 # every chunk below this is confirmed
        self.next_new = 0             # next chunk never sent
        self.inflight = {}            # chunk -> time last sent (oldest first)
        self.sent_at = [0.0] * n
        self.sends = [0] * n
        self.resend = []              # chunks waiting to be resent
        self.delivered = self.lost = 0   # chunk counts for rate adaptation
        self.set_level(P.START_LEVEL)
        self.srtt, self.rttvar, self.rto = None, 0.0, P.RTO_INITIAL
        self.fins_sent = 0
        self.next_fin = 0.0
        self.last_progress = 0.0

    def watching(self):
        return super().watching() or (self.state == "offering" and self.peer_deciding)

    def on_frame(self, frame, rssi, now):
        if self.state == "offering" and frame.type == P.PING:
            self.peer_deciding = True
        super().on_frame(frame, rssi, now)

    # -- timers --------------------------------------------------------------
    def tick(self, now):
        if self.state == "offering" and self.peer_deciding:
            # keep the OFFER alive at a slow pace so a lost ACCEPT is repeated;
            # departure of the peer is handled by check_peer()
            if now >= self.next_offer:
                self.next_offer = now + 1.0
                self.send(P.OFFER, self.offer.pack())
        elif self.state == "offering" and now >= self.next_offer:
            if self.offers_sent > P.OFFER_RETRIES:
                self.finish(False, "host unreachable")
                return
            self.offers_sent += 1
            self.next_offer = now + P.OFFER_TIMEOUT
            self.send(P.OFFER, self.offer.pack())
        elif self.state == "sending":
            self.check_timeouts(now)
            self.fill_window(now)
        elif self.state == "finishing" and now >= self.next_fin:
            if self.fins_sent > P.FIN_RETRIES:
                self.finish(False, "no FIN-ACK from peer")
            else:
                self.send_fin(now)

    def check_timeouts(self, now):
        """Resend chunks unconfirmed for longer than the RTO (e.g. lost SACK)."""
        expired = False
        for chunk, sent in self.inflight.items():
            if now - sent <= self.rto:
                break                               # the rest were sent later
            if chunk not in self.resend:
                self.mark_lost(chunk)
                expired = True
        if expired:
            self.rto = min(P.RTO_MAX, self.rto * 2)   # back off
            self.adapt()

    def mark_lost(self, chunk):
        self.resend.append(chunk)
        self.lost += 1

    # -- rate adaptation -----------------------------------------------------
    def set_level(self, level):
        self.level = level
        self.per_frame, self.window, self.rate = P.LEVELS[level]

    def adapt(self):
        """After each window of chunks, step the frame size, window and bit
        rate down if loss > 20 %, up if loss < 2 %. A weak RSSI caps the level."""
        if self.delivered + self.lost < self.window:
            return
        loss = self.lost / (self.delivered + self.lost)
        self.delivered = self.lost = 0
        level = self.level
        if loss > P.LOSS_HIGH:
            level -= 1
        elif loss < P.LOSS_LOW:
            level += 1
        if self.rssi is not None and self.rssi < -80:
            level = min(level, 1)
        elif self.rssi is not None and self.rssi < -70:
            level = min(level, 3)
        level = max(0, min(level, len(P.LEVELS) - 1))
        if level != self.level:
            self.set_level(level)
            self.emit(event="rate", loss=round(loss, 3), rssi=self.rssi,
                      frame_bytes=self.per_frame * self.offer.chunk_size,
                      window=self.window, rate=self.rate)

    # -- frames --------------------------------------------------------------
    def handle(self, frame, now):
        if self.state == "offering":
            if frame.type in (P.ACCEPT, P.SACK):     # SACK: our ACCEPT was lost
                self.state = "sending"
                self.emit(event="accepted")
                self.start_sending(now)
            elif frame.type == P.REJECT:
                self.finish(False, "rejected: " + frame.payload.decode(errors="replace"))
        elif self.state == "sending" and frame.type == P.SACK:
            self.on_sack(frame.payload, now)
        elif self.state == "finishing" and frame.type == P.FIN_ACK:
            ok, digest = P.unpack_fin_ack(frame.payload)
            if ok and digest == self.offer.sha256:
                self.finish(True, "sent, SHA-256 verified by peer")
            else:
                self.finish(False, "peer reported a SHA-256 mismatch")

    # -- sending -------------------------------------------------------------
    def start_sending(self, now):
        if self.offer.num_chunks == 0:
            self.send_fin(now)
        else:
            self.fill_window(now)

    def next_run(self):
        """Chunks for the next DATA frame: resends first, then new chunks."""
        while self.resend:
            run = [self.resend.pop(0)]
            if self.acked[run[0]]:
                continue
            while (self.resend and len(run) < self.per_frame
                   and self.resend[0] == run[-1] + 1):
                run.append(self.resend.pop(0))
            return run
        room = self.window - len(self.inflight)
        count = min(self.per_frame, room, self.offer.num_chunks - self.next_new)
        if count <= 0:
            return []
        self.next_new += count
        return list(range(self.next_new - count, self.next_new))

    def fill_window(self, now):
        for _ in range(64):          # bounded, so incoming SACKs keep flowing
            run = self.next_run()
            if not run:
                return
            self.file.seek(run[0] * self.offer.chunk_size)
            data = self.file.read(len(run) * self.offer.chunk_size)
            self.send(P.DATA, P.pack_data(run[0], data), self.rate)
            for chunk in run:
                self.inflight.pop(chunk, None)
                self.inflight[chunk] = now
                self.sent_at[chunk] = now
                self.sends[chunk] += 1

    def on_sack(self, payload, now):
        lowest, above = P.unpack_sack(payload)
        n = self.offer.num_chunks
        newest = 0.0
        for chunk in list(range(self.base, min(lowest, n))) + [c for c in above if c < n]:
            if not self.acked[chunk]:
                self.acked[chunk] = 1
                self.acked_count += 1
                self.inflight.pop(chunk, None)
                self.delivered += 1
                if self.sends[chunk] == 1:             # Karn: no resent chunks
                    newest = max(newest, self.sent_at[chunk])
        self.base = max(self.base, min(lowest, n))
        if newest:
            self.update_rto(now - newest)
        # a missing chunk sent before one that arrived was lost: resend it now
        above = [c for c in above if c < n]
        if above:
            horizon = self.sent_at[above[-1]]
            for chunk in range(lowest, above[-1]):
                if (not self.acked[chunk] and chunk in self.inflight
                        and self.sent_at[chunk] < horizon and chunk not in self.resend):
                    self.mark_lost(chunk)
        self.adapt()
        if now - self.last_progress > 0.25:
            self.last_progress = now
            self.emit(event="progress", done=self.acked_count, total=n)
        if self.acked_count == n:
            self.send_fin(now)
        else:
            self.fill_window(now)

    def update_rto(self, rtt):
        """RFC 6298 estimator, clamped to [20 ms, 1 s]."""
        if self.srtt is None:
            self.srtt, self.rttvar = rtt, rtt / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - rtt)
            self.srtt = 0.875 * self.srtt + 0.125 * rtt
        self.rto = max(P.RTO_MIN, min(P.RTO_MAX, self.srtt + 4 * self.rttvar))

    def send_fin(self, now):
        self.state = "finishing"
        self.fins_sent += 1
        self.next_fin = now + max(self.rto, 0.2)
        self.send(P.FIN, self.offer.sha256)

    def on_close(self):
        self.file.close()

    def info(self):
        return dict(super().info(), file=self.offer.name, size=self.offer.size,
                    done=self.acked_count, total=self.offer.num_chunks)


class Receiver(Session):
    def __init__(self, node, session_id, peer, offer):
        super().__init__(node, session_id, peer)
        self.offer = offer
        self.name = os.path.basename(offer.name.replace("\\", "/")) or "received-file"
        self.state = "pending"
        self.created = time.monotonic()
        self.next_keepalive = self.created + 0.1   # before the sender's first retry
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

    def watching(self):
        return super().watching() or self.state == "pending"

    def tick(self, now):
        if self.state == "receiving" and now - self.last_sack >= P.SACK_INTERVAL:
            self.send_sack(now)
        elif self.state == "pending":
            # the user has not answered yet: tell the sender to keep waiting
            if now - self.created >= P.DECISION_TIMEOUT:
                self.decide(False, "no answer")
            elif now >= self.next_keepalive:
                self.next_keepalive = now + P.KEEPALIVE
                self.send(P.PING, b"\x00")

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
