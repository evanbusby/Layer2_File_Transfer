# ==============================================================================
# File Name:     radio.py
# Author:        Diogo Bortoletto and Evan Busby
#                assisted by Claude Code
#
# Course:        CS60: Computer Networks
# Assignment:    Final Project
#
# Description:   Send and receive L2FT frames as raw 802.11 data frames using
#                Scapy. The interface must already be in monitor mode on the
#                L2FT channel (see scripts/setup-monitor.sh). Each frame looks
#                like:
#                  RadioTap(rate) / Dot11(addr1=dst, addr2=us, addr3=L2FT_BSSID)
#                                 / LLC / SNAP(code=0x88B5) / <L2FT frame>
# ==============================================================================

import threading

from scapy.all import AsyncSniffer, Dot11, LLC, RadioTap, Raw, SNAP, conf, get_if_hwaddr

BROADCAST = "ff:ff:ff:ff:ff:ff"
L2FT_BSSID = "02:4c:32:46:54:00"    # fixed address marking L2FT traffic
L2FT_ETHERTYPE = 0x88B5              # IEEE "local experimental" EtherType


class Radio:
    def __init__(self, iface):
        self.iface = iface
        self.mac = get_if_hwaddr(iface).lower()
        self.socket = conf.L2socket(iface=iface)
        self.sniffer = None
        self.lock = threading.Lock()

    def start(self, callback):
        """Call callback(data, src, dst, rssi) for every L2FT frame heard."""
        def on_packet(pkt):
            if not pkt.haslayer(Dot11) or not pkt.haslayer(SNAP):
                return
            d = pkt[Dot11]
            if d.addr3 != L2FT_BSSID or pkt[SNAP].code != L2FT_ETHERTYPE:
                return
            if d.addr2 == self.mac:          # our own frame echoed back
                return
            rssi = getattr(pkt[RadioTap], "dBm_AntSignal", None) if pkt.haslayer(RadioTap) else None
            callback(bytes(pkt[SNAP].payload), d.addr2, d.addr1, rssi)

        self.sniffer = AsyncSniffer(iface=self.iface, prn=on_packet, store=False)
        self.sniffer.start()

    def send(self, data, dst=BROADCAST, rate=None):
        """Inject one frame; rate is the PHY bit rate in Mbit/s (if the driver allows)."""
        radiotap = RadioTap(present="Rate", Rate=rate) if rate else RadioTap()
        pkt = (radiotap
               / Dot11(type=2, subtype=0, addr1=dst, addr2=self.mac, addr3=L2FT_BSSID)
               / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
               / SNAP(OUI=0, code=L2FT_ETHERTYPE)
               / Raw(data))
        with self.lock:
            self.socket.send(pkt)

    def close(self):
        if self.sniffer:
            self.sniffer.stop()
        self.socket.close()
