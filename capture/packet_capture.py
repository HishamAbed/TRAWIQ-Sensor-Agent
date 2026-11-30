import threading
from collections import Counter
from datetime import datetime, timezone

from scapy.all import sniff, IP, TCP, UDP, ICMP, Ether


class PacketCapture:
    """Capture IPv4 packet metadata on one selected network interface."""

    def __init__(self, interface, callback=None):
        self.interface = interface
        self.callback = callback
        self.running = False
        self.capture_thread = None
        self.last_error = None
        self.lock = threading.Lock()
        self.stats = {
            "total_packets": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "other": 0,
            "total_bytes": 0,
            "protocols": Counter()
        }

    def process_packet(self, packet):
        if not packet.haslayer(IP):
            return

        ip_layer = packet[IP]
        protocol = "OTHER"
        if packet.haslayer(TCP):
            protocol = "TCP"
        elif packet.haslayer(UDP):
            protocol = "UDP"
        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        source_mac = None
        destination_mac = None
        if packet.haslayer(Ether):
            source_mac = packet[Ether].src
            destination_mac = packet[Ether].dst

        packet_info = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "interface": self.interface,
            "source_ip": ip_layer.src,
            "destination_ip": ip_layer.dst,
            "source_mac": source_mac,
            "destination_mac": destination_mac,
            "protocol": protocol,
            "source_port": None,
            "destination_port": None,
            "packet_size": len(packet)
        }

        if packet.haslayer(TCP):
            packet_info["source_port"] = packet[TCP].sport
            packet_info["destination_port"] = packet[TCP].dport
        elif packet.haslayer(UDP):
            packet_info["source_port"] = packet[UDP].sport
            packet_info["destination_port"] = packet[UDP].dport

        with self.lock:
            self.stats["total_packets"] += 1
            self.stats["total_bytes"] += len(packet)
            self.stats[protocol.lower()] += 1
            self.stats["protocols"][protocol] += 1

        if self.callback:
            try:
                self.callback(packet_info)
            except Exception as error:
                # A downstream callback failure must not kill packet capture.
                self.last_error = f"Packet callback failed: {error}"

    def start(self):
        if self.running:
            return

        if self.capture_thread and self.capture_thread.is_alive():
            raise RuntimeError("Previous packet-capture thread is still stopping.")

        self.last_error = None
        self.running = True
        self.capture_thread = threading.Thread(
            target=self._capture_loop,
            name="TRAWIQ-Packet-Capture",
            daemon=True
        )
        self.capture_thread.start()

    def _capture_loop(self):
        try:
            # A finite timeout lets the worker observe stop requests even
            # when the selected interface is completely idle.
            while self.running:
                sniff(
                    iface=self.interface,
                    prn=self.process_packet,
                    store=False,
                    timeout=1
                )
        except Exception as error:
            self.last_error = str(error)
            self.running = False

    def stop(self):
        self.running = False
        thread = self.capture_thread
        if thread and thread.is_alive():
            thread.join(timeout=5)
        if thread and thread.is_alive():
            raise TimeoutError("Packet capture did not stop within 5 seconds.")

    def get_stats(self):
        with self.lock:
            return {
                "total_packets": self.stats["total_packets"],
                "total_bytes": self.stats["total_bytes"],
                "tcp": self.stats["tcp"],
                "udp": self.stats["udp"],
                "icmp": self.stats["icmp"],
                "other": self.stats["other"],
                "protocols": dict(self.stats["protocols"])
            }

    def get_status(self):
        thread_alive = bool(
            self.capture_thread and self.capture_thread.is_alive()
        )
        return {
            "running": self.running and thread_alive,
            "thread_alive": thread_alive,
            "error": self.last_error
        }


if __name__ == "__main__":
    print("This module is designed to be used by the TRAWIQ application.")
