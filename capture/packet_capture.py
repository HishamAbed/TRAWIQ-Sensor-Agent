
import threading
import time
from collections import Counter
from datetime import datetime, timezone

from scapy.all import sniff, IP, TCP, UDP, ICMP


class PacketCapture:

    def __init__(self, interface, callback=None):

        self.interface = interface
        self.callback = callback

        self.running = False
        self.capture_thread = None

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

        packet_info = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),

            "interface": self.interface,

            "source_ip": ip_layer.src,
            "destination_ip": ip_layer.dst,

            "protocol": protocol,

            "source_port": None,
            "destination_port": None,

            "packet_size": len(packet)
        }

        if packet.haslayer(TCP):
            packet_info["source_port"] = (
                packet[TCP].sport
            )

            packet_info["destination_port"] = (
                packet[TCP].dport
            )

        elif packet.haslayer(UDP):
            packet_info["source_port"] = (
                packet[UDP].sport
            )

            packet_info["destination_port"] = (
                packet[UDP].dport
            )

        with self.lock:

            self.stats["total_packets"] += 1

            self.stats["total_bytes"] += len(packet)

            self.stats[protocol.lower()] += 1

            self.stats["protocols"][protocol] += 1

        # Send metadata to the next component.
        if self.callback:

            try:
                self.callback(packet_info)

            except Exception as error:
                print(f"Callback error: {error}")

    def start(self):

        if self.running:
            print("Capture is already running.")
            return

        self.running = True

        self.capture_thread = threading.Thread(
            target=self._capture_loop,
            daemon=True
        )

        self.capture_thread.start()

        print(
            f"TRAWIQ capture started on: "
            f"{self.interface}"
        )

    def _capture_loop(self):

        try:

            sniff(
                iface=self.interface,
                prn=self.process_packet,
                store=False,
                stop_filter=lambda packet: not self.running
            )

        except Exception as error:

            self.running = False

            print(f"Capture error: {error}")

    def stop(self):

        self.running = False

        print("Stopping packet capture...")

        if self.capture_thread:
            self.capture_thread.join(timeout=3)

        print("Capture stopped.")

    def get_stats(self):

        with self.lock:

            return {
                "total_packets": self.stats["total_packets"],
                "total_bytes": self.stats["total_bytes"],
                "tcp": self.stats["tcp"],
                "udp": self.stats["udp"],
                "icmp": self.stats["icmp"],
                "other": self.stats["other"],
                "protocols": dict(
                    self.stats["protocols"]
                )
            }


if __name__ == "__main__":

    print(
        "This module is designed to be used "
        "by the TRAWIQ application."
    )
