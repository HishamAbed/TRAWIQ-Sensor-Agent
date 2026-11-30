
from agent.identity import get_agent_identity
from agent.schemas import (
    build_agent_metadata,
    build_network_flow,
    build_security_event,
    build_telemetry_payload
)


def main():
    print("\n========== AGENT METADATA TEST ==========")

    identity = get_agent_identity()
    agent = build_agent_metadata(identity)

    assert agent["agent_id"] == identity["agent_id"]
    assert agent["hostname"] == identity["hostname"]

    print("Agent metadata: PASSED")

    print("\n========== NETWORK FLOW TEST ==========")

    sample_flow = {
        "schema_version": "1.0",
        "flow_id": "test-flow-001",
        "protocol": "TCP",
        "endpoint_a": {"ip": "192.168.1.10", "port": 5000},
        "endpoint_b": {"ip": "192.168.1.20", "port": 443},
        "source_to_destination": {
            "packets": 10,
            "bytes": 5000
        },
        "destination_to_source": {
            "packets": 5,
            "bytes": 2500
        },
        "total_packets": 15,
        "total_bytes": 7500,
        "first_seen": "2026-11-30T20:00:00+00:00",
        "last_seen": "2026-11-30T20:00:05+00:00",
        "duration_seconds": 5.0,
        "packets_per_second": 3.0,
        "bytes_per_second": 1500.0
    }

    flow = build_network_flow(sample_flow)

    assert flow["flow_id"] == "test-flow-001"
    assert flow["total_packets"] == 15
    assert flow["endpoint_a"]["ip"] == "192.168.1.10"

    print("Network flow: PASSED")

    print("\n========== SECURITY EVENT TEST ==========")

    sample_event = {
        "event_id": "event-001",
        "timestamp": "2026-11-30T20:00:00+00:00",
        "event_type": "traffic_anomaly",
        "severity": "high",
        "agent": agent,
        "rule_id": "HIGH_PACKET_RATE",
        "title": "High Packet Rate",
        "description": "Unusually high packet rate detected."
    }

    event = build_security_event(sample_event)

    assert event["event_id"] == "event-001"
    assert event["rule_id"] == "HIGH_PACKET_RATE"

    print("Security event: PASSED")

    print("\n========== TELEMETRY PAYLOAD TEST ==========")

    payload = build_telemetry_payload(
        identity=identity,
        interface="Wi-Fi",
        flows=[sample_flow],
        security_events=[sample_event]
    )

    assert payload["schema_version"] == "1.0"
    assert payload["agent"]["agent_id"] == identity["agent_id"]
    assert payload["network"]["interface"] == "Wi-Fi"
    assert len(payload["network"]["flows"]) == 1
    assert len(payload["security_events"]) == 1

    print("Telemetry payload: PASSED")

    print("\n========== FINAL RESULT ==========")
    print("ALL SCHEMA TESTS PASSED")


if __name__ == "__main__":
    main()
