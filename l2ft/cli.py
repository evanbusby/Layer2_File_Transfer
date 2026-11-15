# ==============================================================================
# File Name:     cli.py
# Author:        Diogo Bortoletto and Evan Busby
#                assisted by Claude Code
#
# Course:        CS60: Computer Networks
# Assignment:    Final Project
#
# Description:   l2ft: command-line tool to discover peers and send files. It
#                talks to l2ft-daemon over its Unix socket. Commands: peers,
#                send, pending, accept, reject and status (run `l2ft -h` for
#                details).
# ==============================================================================

import argparse
import json
import os
import socket
import sys

from .daemon import DEFAULT_SOCKET

DESCRIPTION = """\
l2ft: command-line tool to discover peers and send files (talks to l2ft-daemon).

  l2ft peers                  list nearby L2FT hosts
  l2ft send TARGET FILE       send FILE to a peer (nickname or MAC)
  l2ft pending                incoming offers waiting for a decision
  l2ft accept|reject ID       answer an incoming offer
  l2ft status                 active transfers
"""


def request(sock_path, obj):
    """Send one request to the daemon and yield its JSON responses."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
    except OSError:
        sys.exit(f"l2ft: cannot reach l2ft-daemon at {sock_path} (is it running?)")
    with s, s.makefile("rwb") as f:
        f.write(json.dumps(obj).encode() + b"\n")
        f.flush()
        for line in f:
            response = json.loads(line)
            if "error" in response:
                sys.exit(f"l2ft: {response['error']}")
            yield response


def one(sock_path, obj):
    return next(request(sock_path, obj))


def main():
    parser = argparse.ArgumentParser(prog="l2ft", description=DESCRIPTION,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-s", "--socket", default=DEFAULT_SOCKET)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("peers")
    sub.add_parser("status")
    sub.add_parser("pending")
    p = sub.add_parser("send")
    p.add_argument("target")
    p.add_argument("file")
    for name in ("accept", "reject"):
        sub.add_parser(name).add_argument("session")
    args = parser.parse_args()
    sock = args.socket

    if args.cmd == "peers":
        peers = one(sock, {"cmd": "peers"})["peers"]
        for p in peers:
            rssi = f"{p['rssi']} dBm" if p["rssi"] is not None else "?"
            print(f"{p['nickname']:<20} {p['mac']}  {rssi}")
        if not peers:
            print("no peers nearby")

    elif args.cmd == "status":
        st = one(sock, {"cmd": "status"})
        print(f"{st['nickname']} ({st['mac']})")
        for s in st["sessions"]:
            print(f"  {s['session']}  {s['role']:<8} {s['state']:<10} {s['file']} "
                  f"({s['done']}/{s['total']} chunks) with {s['peer']}")
        if not st["sessions"]:
            print("  no active transfers")

    elif args.cmd == "pending":
        offers = one(sock, {"cmd": "pending"})["pending"]
        for o in offers:
            print(f"{o['session']}  {o['file']} ({o['size']} bytes) from {o['peer']}")
        if not offers:
            print("no pending offers")

    elif args.cmd in ("accept", "reject"):
        one(sock, {"cmd": args.cmd, "session": args.session})
        print(f"{args.cmd}ed {args.session}")

    elif args.cmd == "send":
        path = os.path.abspath(args.file)
        if not os.path.isfile(path):
            sys.exit(f"l2ft: {args.file}: no such file")
        try:
            for event in request(sock, {"cmd": "send", "target": args.target, "path": path}):
                kind = event["event"]
                if kind == "started":
                    print(f"offering {event['file']} ({event['size']} bytes) to {args.target}...")
                elif kind == "accepted":
                    print("accepted, sending")
                elif kind == "progress":
                    pct = 100 * event["done"] / max(event["total"], 1)
                    print(f"\r  {pct:5.1f}%", end="", flush=True)
                elif kind == "rate":
                    print(f"\r  loss {event['loss']:.0%}: now {event['frame_bytes']} B frames, "
                          f"window {event['window']}, {event['rate']} Mbit/s")
                elif kind == "finished":
                    print(f"\r{'done' if event['ok'] else 'FAILED'}: {event['message']}")
                    sys.exit(0 if event["ok"] else 1)
        except KeyboardInterrupt:
            sys.exit("\ncancelled")


if __name__ == "__main__":
    main()
