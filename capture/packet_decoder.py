"""Wireshark-style, header-only packet decoder for TRAWIQ.

The decoder records structured protocol fields, never application payload bytes.
"""
from datetime import datetime, timezone
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether, Dot1Q
from scapy.layers.dns import DNS
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.packet import Raw


def _safe(value):
    """Convert Scapy field values into JSON-safe, payload-free values."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip(chr(0))[:256]
    if isinstance(value, (list, tuple)):
        return [_safe(item) for item in value[:32]]
    return str(value)[:256]


def decode_packet(packet, interface_name):
    """Return a Wireshark-like protocol tree and packet summary."""
    layers = {
        "frame": {
            "captured_length": int(len(packet)),
            "layer_count": len(packet.layers()),
            "encapsulation": "Ethernet" if packet.haslayer(Ether) else "Raw",
        }
    }
    src_mac = dst_mac = src_ip = dst_ip = None
    src_port = dst_port = None
    protocol = "OTHER"

    if packet.haslayer(Ether):
        eth = packet[Ether]
        src_mac, dst_mac = str(eth.src), str(eth.dst)
        layers["ethernet"] = {
            "source_mac": src_mac,
            "destination_mac": dst_mac,
            "ether_type": int(eth.type),
        }
    if packet.haslayer(Dot1Q):
        vlan = packet[Dot1Q]
        layers["vlan"] = {
            "priority": int(vlan.prio), "drop_eligible": int(vlan.dei),
            "vlan_id": int(vlan.vlan), "encapsulated_type": int(vlan.type),
        }

    if packet.haslayer(ARP):
        arp = packet[ARP]
        src_ip, dst_ip, protocol = str(arp.psrc), str(arp.pdst), "ARP"
        layers["network"] = {
            "name": "ARP", "hardware_type": int(arp.hwtype),
            "protocol_type": int(arp.ptype), "hardware_size": int(arp.hwlen or 6),
            "protocol_size": int(arp.plen or 4), "operation": int(arp.op),
            "sender_mac": str(arp.hwsrc), "sender_ip": str(arp.psrc),
            "target_mac": str(arp.hwdst), "target_ip": str(arp.pdst),
        }
    elif packet.haslayer(IP):
        ip = packet[IP]
        src_ip, dst_ip = str(ip.src), str(ip.dst)
        protocol = {1: "ICMP", 6: "TCP", 17: "UDP", 41: "IPV6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPV6", 89: "OSPF", 132: "SCTP"}.get(int(ip.proto), f"IP/{int(ip.proto)}")
        layers["network"] = {
            "name": "IPv4", "version": int(ip.version),
            "header_length": int(ip.ihl or 0) * 4,
            "dscp": int(ip.tos) >> 2, "ecn": int(ip.tos) & 3,
            "total_length": int(ip.len or 0), "identification": int(ip.id),
            "flags": str(ip.flags), "fragment_offset": int(ip.frag),
            "ttl": int(ip.ttl), "protocol_number": int(ip.proto),
            "header_checksum": int(ip.chksum or 0),
            "source_ip": src_ip, "destination_ip": dst_ip,
        }
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        src_ip, dst_ip = str(ip6.src), str(ip6.dst)
        protocol = f"IPV6/{int(ip6.nh)}"
        layers["network"] = {
            "name": "IPv6", "version": int(ip6.version),
            "traffic_class": int(ip6.tc), "flow_label": int(ip6.fl),
            "payload_length": int(ip6.plen or 0), "next_header": int(ip6.nh),
            "hop_limit": int(ip6.hlim), "source_ip": src_ip,
            "destination_ip": dst_ip,
        }

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        src_port, dst_port, protocol = int(tcp.sport), int(tcp.dport), "TCP"
        layers["transport"] = {
            "name": "TCP", "source_port": src_port, "destination_port": dst_port,
            "sequence_number": int(tcp.seq), "acknowledgment_number": int(tcp.ack),
            "data_offset": int(tcp.dataofs or 0), "reserved": int(tcp.reserved),
            "flags": str(tcp.flags), "window_size": int(tcp.window),
            "checksum": int(tcp.chksum or 0), "urgent_pointer": int(tcp.urgptr),
            "options": [_safe(option) for option in (tcp.options or [])],
        }
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        src_port, dst_port, protocol = int(udp.sport), int(udp.dport), "UDP"
        layers["transport"] = {
            "name": "UDP", "source_port": src_port, "destination_port": dst_port,
            "length": int(udp.len or 0), "checksum": int(udp.chksum or 0),
        }
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        protocol = "ICMP"
        layers["transport"] = {
            "name": "ICMP", "type": int(icmp.type), "code": int(icmp.code),
            "checksum": int(icmp.chksum or 0), "identifier": int(icmp.id),
            "sequence": int(icmp.seq),
        }

    if packet.haslayer(DNS):
        dns = packet[DNS]
        app = {
            "name": "DNS", "transaction_id": int(dns.id),
            "response": bool(dns.qr), "opcode": int(dns.opcode),
            "authoritative": bool(dns.aa), "truncated": bool(dns.tc),
            "recursion_desired": bool(dns.rd), "recursion_available": bool(dns.ra),
            "response_code": int(dns.rcode or 0),
            "question_count": int(dns.qdcount or (1 if dns.qd else 0)),
            "answer_count": int(dns.ancount or 0),
            "authority_count": int(dns.nscount or 0),
            "additional_count": int(dns.arcount or 0),
        }
        try:
            question = dns.qd
            if isinstance(question, (list, tuple)):
                question = question[0] if question else None
            query_name = getattr(question, "qname", None)
            if query_name is not None:
                if isinstance(query_name, bytes):
                    query_name = query_name.decode("utf-8", errors="replace")
                app["query_name"] = str(query_name).rstrip(".")
                app["query_type"] = int(getattr(question, "qtype", 0) or 0)
                app["query_class"] = int(getattr(question, "qclass", 0) or 0)
        except (AttributeError, TypeError, ValueError):
            pass
        layers["application"] = app

    # Application dissectors expose protocol metadata, never request bodies or payloads.
    app_protocols = []
    known_lower_layers = {"Ether", "Dot1Q", "IP", "IPv6", "ARP", "TCP", "UDP", "ICMP", "Raw", "Padding"}
    for layer_class in packet.layers():
        layer_name = layer_class.__name__
        if layer_name not in known_lower_layers and not layer_name.startswith("ICMPv6"):
            app_protocols.append(layer_name)

    if packet.haslayer(HTTPRequest):
        request = packet[HTTPRequest]
        layers["application"] = {
            "name": "HTTP Request",
            "method": _safe(request.Method),
            "host": _safe(request.Host),
            "path": _safe(request.Path),
            "http_version": _safe(request.Http_Version),
        }
    elif packet.haslayer(HTTPResponse):
        response = packet[HTTPResponse]
        layers["application"] = {
            "name": "HTTP Response",
            "http_version": _safe(response.Http_Version),
            "status_code": _safe(response.Status_Code),
            "reason_phrase": _safe(response.Reason_Phrase),
        }
    elif app_protocols and "application" not in layers:
        # This identifies TLS and other Scapy-dissected protocols without
        # copying encrypted records, HTTP bodies, or arbitrary Raw payload.
        layers["application"] = {
            "name": app_protocols[0],
            "decoded_protocols": app_protocols[:16],
        }

    # Keep an ordered protocol list so the inspector can show every decoded layer.
    layers["protocol_stack"] = {"protocols": [layer.__name__ for layer in packet.layers()]}
    stamp = getattr(packet, "time", None)
    try:
        timestamp = datetime.fromtimestamp(float(stamp), timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError):
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    return {
        "timestamp": timestamp, "interface": str(interface_name),
        "interface_name": str(interface_name), "direction": "OBSERVED",
        "source_ip": src_ip, "destination_ip": dst_ip,
        "source_port": src_port, "destination_port": dst_port,
        "source_mac": src_mac, "destination_mac": dst_mac,
        "src_ip": src_ip, "dst_ip": dst_ip, "src_port": src_port, "dst_port": dst_port,
        "src_mac": src_mac, "dst_mac": dst_mac,
        "protocol": protocol, "packet_size": int(len(packet)),
        "length": int(len(packet)), "layers": layers,
    }
