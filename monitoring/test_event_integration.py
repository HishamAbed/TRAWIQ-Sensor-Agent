
import tempfile
from pathlib import Path
from datetime import datetime, timezone

from monitoring.live_monitor import LiveTrafficMonitor
from monitoring.event_store import SecurityEventStore


def create_test_event(agent_id):
    return {
        "schema_version": "1.0",
        "event_id": "integration-test-001",
        "event_type": "traffic_anomaly",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "severity": "medium",
        "classification": {
            "category": "network_behavior",
            "subcategory": "high_packet_rate"
        },
        "agent": {
            "agent_id": agent_id,
            "agent_name": "TRAWIQ Sensor Agent",
            "agent_version": "1.0.0"
        },
        "rule_id": "HIGH_PACKET_RATE",
        "title": "Unusually High Packet Rate",
        "description": "Integration test event",
        "flow_id": "test-flow-001",
        "protocol": "TCP",
        "source": {
            "ip": "192.168.1.10",
            "port": 50000
        },
        "destination": {
            "ip": "192.168.1.20",
            "port": 443
        },
        "metrics": {
            "duration_seconds": 5.0,
            "total_packets": 1500,
            "total_bytes": 250000,
            "packets_per_second": 300.0,
            "bytes_per_second": 50000.0
        }
    }


def assert_classification(event, stage):
    assert event["severity"] == "medium", (
        f"Wrong severity at {stage}"
    )

    assert event["classification"]["category"] == (
        "network_behavior"
    ), f"Wrong category at {stage}"

    assert event["classification"]["subcategory"] == (
        "high_packet_rate"
    ), f"Wrong subcategory at {stage}"

    print(f"Classification at {stage}: VALID")


def main():
    print("\n========== LIVE MONITOR EVENT INTEGRATION TEST ==========")

    with tempfile.TemporaryDirectory() as temp_dir:

        storage_path = Path(temp_dir) / "security_events.jsonl"

        print("\n[1] Creating Live Traffic Monitor...")

        monitor = LiveTrafficMonitor(
            interface="TEST_INTERFACE"
        )

        monitor.event_store = SecurityEventStore(storage_path)

        test_event = create_test_event(
            monitor.identity["agent_id"]
        )

        print("Live Monitor initialized successfully.")

        # ==========================================
        # TEST 1: EVENT STORAGE
        # ==========================================
        print("\n[2] Testing event storage...")

        monitor._store_events([test_event])

        memory_events = monitor.get_events()

        assert len(memory_events) == 1
        assert memory_events[0]["event_id"] == "integration-test-001"

        assert_classification(
            memory_events[0],
            "memory storage"
        )

        stored_events = monitor.event_store.get_events()

        assert len(stored_events) == 1
        assert stored_events[0]["event_id"] == "integration-test-001"

        assert_classification(
            stored_events[0],
            "persistent storage"
        )

        print("Memory storage: VALID")
        print("Persistent storage: VALID")

        # ==========================================
        # TEST 2: TELEMETRY
        # ==========================================
        print("\n[3] Testing telemetry payload...")

        telemetry = monitor.get_telemetry()

        assert telemetry["schema_version"] == "1.0"
        assert telemetry["agent"]["agent_id"] == (
            monitor.identity["agent_id"]
        )
        assert isinstance(telemetry["security_events"], list)
        assert len(telemetry["security_events"]) == 1

        telemetry_event = telemetry["security_events"][0]

        assert telemetry_event["event_id"] == "integration-test-001"

        assert_classification(
            telemetry_event,
            "telemetry"
        )

        print("Telemetry schema: VALID")
        print("Agent identity: VALID")
        print("Security events collection: VALID")

        # ==========================================
        # TEST 3: MONITOR SNAPSHOT
        # ==========================================
        print("\n[4] Testing monitor snapshot...")

        snapshot = monitor.get_snapshot()

        assert snapshot["stored_events_count"] == 1
        assert len(snapshot["security_events"]) == 1

        snapshot_event = snapshot["telemetry"]["security_events"][0]

        assert snapshot_event["event_id"] == "integration-test-001"

        assert_classification(
            snapshot_event,
            "monitor snapshot"
        )

        print("Snapshot event count: VALID")
        print("Snapshot telemetry: VALID")

        # ==========================================
        # TEST 4: EVENT RESTORATION
        # ==========================================
        print("\n[5] Testing event restoration...")

        restored_store = SecurityEventStore(storage_path)

        restored_events = restored_store.get_events()

        assert len(restored_events) == 1
        assert restored_events[0]["event_id"] == "integration-test-001"

        assert_classification(
            restored_events[0],
            "event restoration"
        )

        print("Event restoration: VALID")

    print("\n==============================================")
    print("LIVE MONITOR EVENT INTEGRATION TEST PASSED")
    print("==============================================")


if __name__ == "__main__":
    main()
