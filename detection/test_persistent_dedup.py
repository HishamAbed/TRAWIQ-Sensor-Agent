
import time
import tempfile

from pathlib import Path

from detection.engine import DetectionEngine
from monitoring.event_store import SecurityEventStore


def create_suspicious_flow():
    return {
        "flow_id": "persistent-test-flow-001",
        "protocol": "TCP",
        "duration_seconds": 10,
        "total_packets": 8000,
        "total_bytes": 5_000_000,
        "packets_per_second": 800,
        "bytes_per_second": 2_000_000
    }


def main():

    print("\n========== PERSISTENT ALERT DEDUPLICATION TEST ==========")

    with tempfile.TemporaryDirectory() as temp_dir:

        storage_path = Path(temp_dir) / "security_events.jsonl"

        event_store = SecurityEventStore(storage_path)

        # ==========================================
        # TEST 1: FIRST AGENT RUN
        # ==========================================

        print("\n[1] First Agent Run")

        first_engine = DetectionEngine(
            cooldown_seconds=2
        )

        flow = create_suspicious_flow()

        first_events = first_engine.analyze_flow(flow)

        print(f"First run events: {len(first_events)}")

        assert len(first_events) == 3

        event_store.append_events(first_events)

        print("Events saved successfully.")

        # ==========================================
        # TEST 2: SAME ENGINE DUPLICATE CHECK
        # ==========================================

        print("\n[2] Same Engine Duplicate Check")

        duplicate_events = first_engine.analyze_flow(flow)

        print(f"Duplicate events: {len(duplicate_events)}")

        assert len(duplicate_events) == 0

        # ==========================================
        # TEST 3: SIMULATE AGENT RESTART
        # ==========================================

        print("\n[3] Simulating Agent Restart")

        restarted_engine = DetectionEngine(
            cooldown_seconds=2
        )

        stored_events = event_store.get_events()

        restored_count = restarted_engine.load_alert_history(
            stored_events
        )

        print(f"Restored alert entries: {restored_count}")

        assert restored_count == 3

        print("Alert history restored successfully.")

        # ==========================================
        # TEST 4: DUPLICATE AFTER RESTART
        # ==========================================

        print("\n[4] Duplicate Check After Restart")

        restarted_events = restarted_engine.analyze_flow(flow)

        print(f"Events after restart: {len(restarted_events)}")

        assert len(restarted_events) == 0

        print("Duplicate alerts successfully blocked.")

        # ==========================================
        # TEST 5: COOLDOWN EXPIRATION
        # ==========================================

        print("\n[5] Waiting For Cooldown Expiration")

        time.sleep(2.2)

        new_events = restarted_engine.analyze_flow(flow)

        print(f"Events after cooldown: {len(new_events)}")

        assert len(new_events) == 3

        print("New alerts allowed after cooldown.")

    print("\n==============================================")
    print("PERSISTENT DEDUPLICATION TEST PASSED")
    print("==============================================")


if __name__ == "__main__":
    main()
