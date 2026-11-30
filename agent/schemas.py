
from datetime import datetime, timezone
from copy import deepcopy


SCHEMA_VERSION = "1.0"


def utc_now():
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def build_agent_metadata(identity):
    """Build a standardized agent metadata object."""

    required_fields = [
        "agent_id",
        "agent_name",
        "agent_version",
        "hostname",
        "platform"
    ]

    if not isinstance(identity, dict):
        raise TypeError("Identity must be a dictionary.")

    missing = [
        field for field in required_fields
        if not identity.get(field)
    ]

    if missing:
        raise ValueError(
            f"Missing agent identity fields: {', '.join(missing)}"
        )

    return {
        "agent_id": identity["agent_id"],
        "agent_name": identity["agent_name"],
        "agent_version": identity["agent_version"],
        "hostname": identity["hostname"],
        "platform": identity["platform"],
        "platform_release": identity.get("platform_release"),
        "architecture": identity.get("architecture"),
        "network_interfaces": deepcopy(
            identity.get("network_interfaces", [])
        )
    }


def build_network_flow(flow):
    """Validate and normalize a network flow."""

    if not isinstance(flow, dict):
        raise TypeError("Flow must be a dictionary.")

    required_fields = [
        "flow_id",
        "protocol",
        "endpoint_a",
        "endpoint_b",
        "total_packets",
        "total_bytes",
        "first_seen",
        "last_seen"
    ]

    missing = [
        field for field in required_fields
        if field not in flow
    ]

    if missing:
        raise ValueError(
            f"Missing flow fields: {', '.join(missing)}"
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "flow_id": str(flow["flow_id"]),
        "protocol": flow["protocol"],
        "endpoint_a": deepcopy(flow["endpoint_a"]),
        "endpoint_b": deepcopy(flow["endpoint_b"]),
        "source_to_destination": deepcopy(
            flow.get("source_to_destination", {})
        ),
        "destination_to_source": deepcopy(
            flow.get("destination_to_source", {})
        ),
        "total_packets": int(flow["total_packets"]),
        "total_bytes": int(flow["total_bytes"]),
        "first_seen": flow["first_seen"],
        "last_seen": flow["last_seen"],
        "duration_seconds": float(
            flow.get("duration_seconds", 0)
        ),
        "packets_per_second": float(
            flow.get("packets_per_second", 0)
        ),
        "bytes_per_second": float(
            flow.get("bytes_per_second", 0)
        )
    }


def build_security_event(event):
    """Validate and normalize a security event."""

    if not isinstance(event, dict):
        raise TypeError("Security event must be a dictionary.")

    required_fields = [
        "event_id",
        "timestamp",
        "event_type",
        "severity",
        "rule_id",
        "title",
        "description",
        "agent"
    ]

    missing = [
        field for field in required_fields
        if field not in event
    ]

    if missing:
        raise ValueError(
            f"Missing security event fields: {', '.join(missing)}"
        )

    result = deepcopy(event)
    result["schema_version"] = SCHEMA_VERSION

    return result


def build_telemetry_payload(
    identity,
    interface,
    flows=None,
    security_events=None
):
    """
    Build a complete telemetry payload.

    This is an internal data format, not a backend API contract.
    """

    normalized_flows = [
        build_network_flow(flow)
        for flow in (flows or [])
    ]

    normalized_events = [
        build_security_event(event)
        for event in (security_events or [])
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": utc_now(),
        "agent": build_agent_metadata(identity),
        "network": {
            "interface": interface,
            "flows": normalized_flows
        },
        "security_events": normalized_events
    }
