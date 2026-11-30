
import tempfile
from pathlib import Path

from monitoring.event_store import SecurityEventStore


def main():
    print("\n========== SECURITY EVENT STORE TEST ==========")

    with tempfile.TemporaryDirectory() as temp_dir:

        storage_file = Path(temp_dir) / "security_events.jsonl"

        # 1. Create the first event store.
        print("\n[1] Creating event store...")

        store = SecurityEventStore(storage_file)

        event = {
            "schema_version": "1.0",
            "event_id": "test-event-001",
            "event_type": "traffic_anomaly",
            "severity": "high",
            "rule_id": "HIGH_PACKET_RATE",
            "title": "Unusually High Packet Rate",
            "description": "Test security event",
            "protocol": "TCP",
            "metrics": {
                "total_packets": 5000,
                "total_bytes": 500000
            }
        }

        # 2. Save the event.
        print("\n[2] Saving security event...")

        store.append_event(event)

        assert store.get_event_count() == 1

        print("Event saved successfully.")

        # 3. Create a new store instance.
        print("\n[3] Reopening event store...")

        reopened_store = SecurityEventStore(storage_file)

        restored_events = reopened_store.get_events()

        assert len(restored_events) == 1
        assert restored_events[0]["event_id"] == "test-event-001"
        assert restored_events[0]["rule_id"] == "HIGH_PACKET_RATE"

        print("Previously saved event restored successfully.")

        # 4. Save multiple events.
        print("\n[4] Testing multiple events...")

        second_event = {
            **event,
            "event_id": "test-event-002",
            "rule_id": "HIGH_BANDWIDTH"
        }

        third_event = {
            **event,
            "event_id": "test-event-003",
            "rule_id": "HIGH_PACKET_VOLUME"
        }

        reopened_store.append_events([
            second_event,
            third_event
        ])

        all_events = reopened_store.get_events()

        assert len(all_events) == 3
        assert reopened_store.get_event_count() == 3

        print("Multiple events saved successfully.")

        # 5. Verify event order.
        event_ids = [
            item["event_id"] for item in all_events
        ]

        assert event_ids == [
            "test-event-001",
            "test-event-002",
            "test-event-003"
        ]

        print("Event order: VALID")

    print("\n========================================")
    print("SECURITY EVENT STORE TEST PASSED")
    print("========================================")


if __name__ == "__main__":
    main()
