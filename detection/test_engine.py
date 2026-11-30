
from detection.engine import DetectionEngine


def main():
    engine = DetectionEngine()

    # ==========================================
    # TEST 1: SHORT FLOW
    # ==========================================
    print("\n========== SHORT FLOW TEST ==========")

    short_flow = {
        "flow_id": "short-flow-001",
        "protocol": "TCP",
        "duration_seconds": 0.01,
        "total_packets": 5,
        "total_bytes": 5000,
        "packets_per_second": 500,
        "bytes_per_second": 500_000
    }

    short_events = engine.analyze_flow(short_flow)

    print(f"Generated events: {len(short_events)}")

    assert len(short_events) == 0

    # ==========================================
    # TEST 2: NORMAL TRAFFIC
    # ==========================================
    print("\n========== NORMAL TRAFFIC TEST ==========")

    normal_flow = {
        "flow_id": "normal-flow-001",
        "protocol": "TCP",
        "duration_seconds": 10,
        "total_packets": 50,
        "total_bytes": 15000,
        "packets_per_second": 5,
        "bytes_per_second": 1500
    }

    normal_events = engine.analyze_flow(normal_flow)

    print(f"Generated events: {len(normal_events)}")

    assert len(normal_events) == 0

    # ==========================================
    # TEST 3: SUSPICIOUS TRAFFIC
    # ==========================================
    print("\n========== SUSPICIOUS TRAFFIC TEST ==========")

    suspicious_flow = {
        "flow_id": "suspicious-flow-001",
        "protocol": "TCP",
        "duration_seconds": 10,
        "total_packets": 8000,
        "total_bytes": 5_000_000,
        "packets_per_second": 800,
        "bytes_per_second": 2_000_000
    }

    suspicious_events = engine.analyze_flow(suspicious_flow)

    for event in suspicious_events:
        print(
            f"{event['rule_id']} - {event['title']}"
        )

    print(f"Generated events: {len(suspicious_events)}")

    expected_rules = {
        "HIGH_PACKET_RATE",
        "HIGH_BANDWIDTH",
        "HIGH_PACKET_VOLUME"
    }

    detected_rules = {
        event["rule_id"]
        for event in suspicious_events
    }

    assert detected_rules == expected_rules

    # ==========================================
    # TEST 4: EVENT CLASSIFICATION
    # ==========================================
    print("\n========== EVENT CLASSIFICATION TEST ==========")

    expected_classifications = {
        "HIGH_PACKET_RATE": {
            "severity": "medium",
            "category": "network_behavior",
            "subcategory": "high_packet_rate"
        },
        "HIGH_BANDWIDTH": {
            "severity": "medium",
            "category": "network_behavior",
            "subcategory": "high_bandwidth"
        },
        "HIGH_PACKET_VOLUME": {
            "severity": "low",
            "category": "network_behavior",
            "subcategory": "high_packet_volume"
        }
    }

    for event in suspicious_events:
        rule_id = event["rule_id"]
        expected = expected_classifications[rule_id]

        assert event["severity"] == expected["severity"], (
            f"Wrong severity for {rule_id}"
        )

        assert event["classification"]["category"] == expected["category"], (
            f"Wrong category for {rule_id}"
        )

        assert event["classification"]["subcategory"] == expected["subcategory"], (
            f"Wrong subcategory for {rule_id}"
        )

        print(
            f"{rule_id}: "
            f"{event['severity']} | "
            f"{event['classification']['category']} | "
            f"{event['classification']['subcategory']}"
        )

    print("All event classifications are correct.")

    # ==========================================
    # DETECTION STATUS
    # ==========================================
    print("\n========== DETECTION STATUS ==========")

    print(engine.get_status())

    print("\n==========================================")
    print("ALL DETECTION ENGINE TESTS PASSED")
    print("==========================================")


if __name__ == "__main__":
    main()
