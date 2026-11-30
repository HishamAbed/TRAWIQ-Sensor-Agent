
from monitoring.traffic_stats import TrafficStats


def main():
    traffic = TrafficStats()

    # First packet: A -> B
    traffic.process_packet({
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "packet_size": 1000
    })

    # Second packet: A -> B
    traffic.process_packet({
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "packet_size": 500
    })

    # Third packet: B -> A (reverse direction)
    traffic.process_packet({
        "source_ip": "192.168.1.20",
        "destination_ip": "192.168.1.10",
        "source_port": 443,
        "destination_port": 50000,
        "protocol": "TCP",
        "packet_size": 800
    })

    print("\n========== TRAFFIC SUMMARY ==========")
    print(traffic.get_summary())

    print("\n========== NETWORK FLOWS ==========")

    for flow in traffic.get_flows():
        print(flow)

    print("\n========== TEST RESULTS ==========")

    summary = traffic.get_summary()
    flows = traffic.get_flows()

    assert summary["active_flows"] == 1
    assert summary["total_packets"] == 3
    assert summary["total_bytes"] == 2300

    assert len(flows) == 1
    assert flows[0]["source_to_destination"]["packets"] == 2
    assert flows[0]["destination_to_source"]["packets"] == 1

    print("All Traffic Analysis tests passed successfully!")


if __name__ == "__main__":
    main()
