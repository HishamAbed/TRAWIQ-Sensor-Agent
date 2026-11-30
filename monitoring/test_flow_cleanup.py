
import time

from monitoring.traffic_stats import TrafficStats


def main():
    print("\n========== FLOW CLEANUP TEST ==========")

    stats = TrafficStats(idle_timeout=2)

    test_packet = {
        "source_ip": "192.168.1.10",
        "destination_ip": "8.8.8.8",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "packet_size": 100
    }

    print("\n[1] Creating test flow...")

    stats.process_packet(test_packet)

    initial_summary = stats.get_summary()

    print("Before cleanup:")
    print(initial_summary)

    assert initial_summary["active_flows"] == 1

    print("\n[2] Waiting for flow to expire...")

    time.sleep(3)

    print("\n[3] Running cleanup...")

    expired_flows = stats.flush_expired()

    print(f"Expired flows removed: {len(expired_flows)}")

    final_summary = stats.get_summary()

    print("\nAfter cleanup:")
    print(final_summary)

    assert len(expired_flows) == 1
    assert final_summary["active_flows"] == 0

    print("\n========================================")
    print("FLOW CLEANUP TEST PASSED SUCCESSFULLY")
    print("========================================")


if __name__ == "__main__":
    main()

