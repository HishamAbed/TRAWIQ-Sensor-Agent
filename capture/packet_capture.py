import threading
from collections import Counter

from scapy.all import sniff

from capture.packet_decoder import decode_packet


class PacketCapture:
    """Capture packets and decode their protocol headers for the TRAWIQ inspector."""

    def __init__(self, interface, callback=None):
        self.interface = interface
        self.callback = callback
        self.running = False
        self.capture_thread = None
        self.last_error = None
        self.lock = threading.Lock()
        self.stats = {
            "total_packets": 0, "tcp": 0, "udp": 0, "icmp": 0,
            "other": 0, "total_bytes": 0, "protocols": Counter()
        }

    def process_packet(self, packet):
        try:
            packet_info = decode_packet(packet, self.interface)
        except Exception as error:
            self.last_error = f"Packet decode failed: {error}"
            return

        protocol = str(packet_info.get("protocol") or "OTHER").lower()
        with self.lock:
            self.stats["total_packets"] += 1
            self.stats["total_bytes"] += len(packet)
            self.stats[protocol if protocol in {"tcp", "udp", "icmp"} else "other"] += 1
            self.stats["protocols"][packet_info["protocol"]] += 1

        if self.callback:
            try:
                self.callback(packet_info)
            except Exception as error:
                self.last_error = f"Packet callback failed: {error}"

    def start(self):
        if self.running:
            return
        if self.capture_thread and self.capture_thread.is_alive():
            raise RuntimeError("Previous packet-capture thread is still stopping.")
        self.last_error = None
        self.running = True
        self.capture_thread = threading.Thread(
            target=self._capture_loop, name="TRAWIQ-Packet-Capture", daemon=True
        )
        self.capture_thread.start()

    def _capture_loop(self):
        try:
            while self.running:
                sniff(iface=self.interface, prn=self.process_packet, store=False, timeout=1)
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
                "tcp": self.stats["tcp"], "udp": self.stats["udp"],
                "icmp": self.stats["icmp"], "other": self.stats["other"],
                "protocols": dict(self.stats["protocols"]),
            }

    def get_status(self):
        thread_alive = bool(self.capture_thread and self.capture_thread.is_alive())
        return {"running": self.running and thread_alive,
                "thread_alive": thread_alive, "error": self.last_error}


if __name__ == "__main__":
    print("This module is designed to be used by the TRAWIQ application.")
