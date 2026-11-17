# L2FT — Layer-2 Wi-Fi File Transfer

CS 60: Networks final project — Diogo Bortoletto & Evan Busby.

L2FT sends files between nearby Linux hosts using raw 802.11 frames, with no
access point or IP configuration. It has two programs:

* `l2ft-daemon`: the background process. It announces the host, keeps a
  table of nearby peers and receives files.
* `l2ft`: the command-line tool. It lists peers, sends files, and accepts or
  rejects incoming offers.

## Requirements

Linux, Python 3.9+, root, and a Wi-Fi adapter (e.g. a USB stick) that
supports monitor mode and frame injection.

## Usage

```bash
sudo pip install .                             # installs l2ft and l2ft-daemon
sudo scripts/setup-monitor.sh wlan1            # monitor mode, channel 6
sudo l2ft-daemon -i wlan1 -n diogo             # on each laptop
```

In another terminal:

```bash
l2ft peers                     # who is nearby
l2ft send evan notes.pdf       # send by nickname (or MAC address)
l2ft pending                   # offers waiting for your answer
l2ft accept 1a2b3c4d           # or: l2ft reject 1a2b3c4d
l2ft status
```

Received files go to `~/l2ft-received` (change it with `-d`). Use
`--accept always` to accept every offer without asking. When you are done,
run `sudo scripts/setup-monitor.sh wlan1 off`.

## How it works

| File | What it does |
| --- | --- |
| `l2ft/protocol.py` | constants, the 17-byte header with CRC-32, message payloads |
| `l2ft/radio.py` | sends and sniffs 802.11 data frames with Scapy |
| `l2ft/node.py` | event loop: HELLO/peer table, dispatch by session ID + peer MAC, offers |
| `l2ft/session.py` | `Sender` and `Receiver`: window, SACKs, timeouts, PING/ABORT, rate adaptation |
| `l2ft/daemon.py`, `l2ft/cli.py` | the two programs (they talk over `/tmp/l2ft.sock`) |

Protocol summary:

* **Discovery**: a HELLO broadcast every 1 s; peers expire after 5 s.
* **Handshake**: OFFER (name, size, chunk size, chunk count, SHA-256) and
  ACCEPT/REJECT. The OFFER is resent every 200 ms, up to 5 times. While the
  user decides, the receiver PINGs the sender.
* **Data**: the file is split into 256-byte chunks. Up to W chunks are in
  flight, and a DATA frame can carry several consecutive chunks. The receiver
  sends a SACK (lowest missing chunk + bitmap) every 16 chunks or 50 ms. The
  sender resends only the missing chunks, or any chunk older than the RTO
  (RTT-based, 20 ms to 1 s).
* **Errors**: a CRC-32 on every frame (bad frames are dropped), and a SHA-256
  check of the whole file at FIN/FIN-ACK.
* **Departure**: a PING after 1 s of silence (up to 5), then ABORT after 10 s.
* **Rate adaptation**: after each window, loss > 20 % lowers the frame size,
  window and bit rate, and loss < 2 % raises them. A weak RSSI caps the
  level.

## Tests

```bash
pip install scapy pytest && pytest
```

The tests run two nodes over a fake in-memory radio with loss and bit
errors, so they need no hardware.
