# ==============================================================================
# File Name:     daemon.py
# Author:        Diogo Bortoletto and Evan Busby
#                assisted by Claude Code
#
# Course:        CS60: Computer Networks
# Assignment:    Final Project
#
# Description:   l2ft-daemon: the always-running background process. It owns the
#                monitor-mode interface, announces this host, receives files and
#                performs the transfers requested by the `l2ft` tool. The tool
#                talks to it over a Unix socket: one JSON request per
#                connection, JSON lines back.
# ==============================================================================

import argparse
import json
import logging
import os
import queue
import socket
import socketserver

from .node import Node
from .session import Receiver

DEFAULT_SOCKET = "/tmp/l2ft.sock"
log = logging.getLogger("l2ft")


def handle(node, request, reply):
    cmd = request.get("cmd")
    if cmd == "peers":
        def peers():
            return [{"nickname": p.nickname, "mac": p.mac, "rssi": p.rssi}
                    for p in node.peers.values()]
        reply({"peers": node.call(peers)})
    elif cmd == "status":
        sessions = node.call(lambda: [s.info() for s in node.sessions.values()
                                      if not s.done.is_set()])
        reply({"nickname": node.nickname, "mac": node.mac, "sessions": sessions})
    elif cmd == "pending":
        reply({"pending": node.call(lambda: [
            s.info() for s in node.sessions.values()
            if isinstance(s, Receiver) and s.state == "pending"])})
    elif cmd in ("accept", "reject"):
        ok = node.call(lambda: node.respond(int(request["session"], 16), cmd == "accept"))
        reply({"ok": True} if ok else {"error": "no such pending offer"})
    elif cmd == "send":
        send(node, request, reply)
    else:
        reply({"error": f"unknown command {cmd!r}"})


def send(node, request, reply):
    events = queue.Queue()

    def start():
        session = node.send_file(request["path"], request["target"])
        session.listeners.append(events.put)
        return session

    try:
        session = node.call(start)
    except (LookupError, OSError) as exc:
        reply({"error": str(exc)})
        return
    reply(dict(session.info(), event="started"))
    try:
        while True:
            event = events.get()
            reply(event)
            if event["event"] == "finished":
                return
    except OSError:                       # the l2ft tool was interrupted
        node.call(lambda: session.abort("cancelled by sender"))


def main():
    parser = argparse.ArgumentParser(
        prog="l2ft-daemon", description="l2ft-daemon: the always-running L2FT background process")
    parser.add_argument("-i", "--iface", required=True, help="monitor-mode interface")
    parser.add_argument("-n", "--nickname", default=socket.gethostname())
    parser.add_argument("-d", "--download-dir", default=os.path.expanduser("~/l2ft-received"))
    parser.add_argument("--accept", choices=["ask", "always", "never"], default="ask",
                        help="what to do with incoming offers (default: ask)")
    parser.add_argument("-s", "--socket", default=DEFAULT_SOCKET)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

    from .radio import Radio              # needs root and Scapy
    node = Node(Radio(args.iface), args.nickname, args.download_dir, args.accept).start()
    log.info("l2ft-daemon: %s (%s) on %s, files go to %s", node.nickname, node.mac,
             args.iface, args.download_dir)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            def reply(obj):
                self.wfile.write(json.dumps(obj).encode() + b"\n")
                self.wfile.flush()
            try:
                handle(node, json.loads(self.rfile.readline()), reply)
            except (ValueError, KeyError) as exc:
                reply({"error": f"bad request: {exc}"})

    if os.path.exists(args.socket):
        os.remove(args.socket)
    server = socketserver.ThreadingUnixStreamServer(args.socket, Handler)
    os.chmod(args.socket, 0o666)          # let normal users run `l2ft`
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        node.stop()
        os.remove(args.socket)


if __name__ == "__main__":
    main()
