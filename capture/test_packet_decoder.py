import unittest

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether, Dot1Q
from scapy.packet import Raw

from capture.packet_decoder import decode_packet


def test_ether():
    # Explicit MAC addresses prevent Scapy from resolving the CI runner's
    # default network interface while serializing synthetic test packets.
    return Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")


class PacketDecoderTests(unittest.TestCase):
    def test_tcp_packet_has_wireshark_style_header_tree_without_payload(self):
        packet = (
            test_ether()
            / IP(src="192.168.1.10", dst="1.1.1.1", ttl=47)
            / TCP(sport=51515, dport=443, flags="PA", seq=123, ack=456)
            / Raw(load=b"DO-NOT-CAPTURE-APPLICATION-PAYLOAD")
        )
        decoded = decode_packet(packet, "Wi-Fi")
        self.assertEqual(decoded["src_ip"], "192.168.1.10")
        self.assertEqual(decoded["dst_ip"], "1.1.1.1")
        self.assertEqual(decoded["layers"]["ethernet"]["source_mac"], "00:11:22:33:44:55")
        self.assertEqual(decoded["layers"]["network"]["version"], 4)
        self.assertEqual(decoded["layers"]["network"]["ttl"], 47)
        self.assertEqual(decoded["layers"]["transport"]["name"], "TCP")
        self.assertEqual(decoded["layers"]["transport"]["flags"], "PA")
        self.assertNotIn("DO-NOT-CAPTURE", repr(decoded))

    def test_dns_udp_packet_has_application_layer(self):
        packet = (
            test_ether()
            / IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=53000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com"))
        )
        decoded = decode_packet(packet, "Ethernet")
        self.assertEqual(decoded["protocol"], "UDP")
        self.assertEqual(decoded["layers"]["transport"]["destination_port"], 53)
        self.assertEqual(decoded["layers"]["application"]["name"], "DNS")
        self.assertEqual(decoded["layers"]["application"]["query_name"], "example.com")

    def test_arp_and_vlan_packets_are_not_discarded(self):
        packet = (
            test_ether()
            / Dot1Q(vlan=42, dei=1)
            / ARP(op=1, psrc="192.168.1.1", pdst="192.168.1.20")
        )
        decoded = decode_packet(packet, "Wi-Fi")
        self.assertEqual(decoded["protocol"], "ARP")
        self.assertEqual(decoded["layers"]["vlan"]["vlan_id"], 42)
        self.assertEqual(decoded["layers"]["vlan"]["drop_eligible"], 1)
        self.assertEqual(decoded["layers"]["network"]["operation"], 1)

    def test_ipv6_udp_packet_is_decoded(self):
        packet = test_ether() / IPv6(
            src="2001:db8::1", dst="2001:db8::2", hlim=32
        ) / UDP(sport=1234, dport=5353)
        decoded = decode_packet(packet, "Wi-Fi")
        self.assertEqual(decoded["layers"]["network"]["name"], "IPv6")
        self.assertEqual(decoded["layers"]["network"]["hop_limit"], 32)
        self.assertEqual(decoded["layers"]["transport"]["name"], "UDP")


if __name__ == "__main__":
    unittest.main()
