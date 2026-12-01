from types import SimpleNamespace

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether, Dot1Q
from scapy.packet import Raw

from capture.packet_decoder import decode_packet


def test_tcp_packet_has_wireshark_style_header_tree_without_payload():
    packet = (
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.10", dst="1.1.1.1", ttl=47)
        / TCP(sport=51515, dport=443, flags="PA", seq=123, ack=456)
        / Raw(load=b"DO-NOT-CAPTURE-APPLICATION-PAYLOAD")
    )
    decoded = decode_packet(packet, "Wi-Fi")
    assert decoded["src_ip"] == "192.168.1.10"
    assert decoded["dst_ip"] == "1.1.1.1"
    assert decoded["layers"]["ethernet"]["source_mac"] == "00:11:22:33:44:55"
    assert decoded["layers"]["network"]["version"] == 4
    assert decoded["layers"]["network"]["ttl"] == 47
    assert decoded["layers"]["transport"]["name"] == "TCP"
    assert decoded["layers"]["transport"]["flags"] == "PA"
    assert "DO-NOT-CAPTURE" not in repr(decoded)


def test_dns_udp_packet_has_application_layer():
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    decoded = decode_packet(packet, "Ethernet")
    assert decoded["protocol"] == "UDP"
    assert decoded["layers"]["transport"]["destination_port"] == 53
    assert decoded["layers"]["application"]["name"] == "DNS"
    assert decoded["layers"]["application"]["query_name"] == "example.com"


def test_arp_and_vlan_packets_are_not_discarded():
    packet = (
        Ether()
        / Dot1Q(vlan=42, dei=1)
        / ARP(op=1, psrc="192.168.1.1", pdst="192.168.1.20")
    )
    decoded = decode_packet(packet, "Wi-Fi")
    assert decoded["protocol"] == "ARP"
    assert decoded["layers"]["vlan"]["vlan_id"] == 42
    assert decoded["layers"]["vlan"]["drop_eligible"] == 1
    assert decoded["layers"]["network"]["operation"] == 1


def test_ipv6_udp_packet_is_decoded():
    packet = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=32) / UDP(sport=1234, dport=5353)
    decoded = decode_packet(packet, "Wi-Fi")
    assert decoded["layers"]["network"]["name"] == "IPv6"
    assert decoded["layers"]["network"]["hop_limit"] == 32
    assert decoded["layers"]["transport"]["name"] == "UDP"
