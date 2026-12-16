
from collections import defaultdict
from datetime import datetime, timezone
from threading import Lock
import time
import uuid


class TrafficStats:
    """
    Aggregates network packets into bidirectional flows.

    A flow is identified by:
    - Endpoint A (IP, Port)
    - Endpoint B (IP, Port)
    - Protocol
    """

    def __init__(self, idle_timeout=60):
        self.idle_timeout = idle_timeout
        self.flows = {}
        self.lock = Lock()

    @staticmethod
    def _get_endpoint(ip, port):
        return (ip or "", port if port is not None else 0)

    def _build_flow_key(self, packet):
        src = self._get_endpoint(
            packet.get("source_ip"),
            packet.get("source_port")
        )

        dst = self._get_endpoint(
            packet.get("destination_ip"),
            packet.get("destination_port")
        )

        protocol = packet.get("protocol", "OTHER")

        endpoint_a, endpoint_b = sorted((src, dst))

        return endpoint_a, endpoint_b, protocol

    @staticmethod
    def _generate_flow_id(key):
        """
        Generate a unique ID for this flow instance.

        A five-tuple can be reused by later connections or another sensor.
        Deterministic IDs would make the backend treat those new flows as
        duplicates, so each newly observed flow instance needs its own ID.
        """
        return uuid.uuid4().hex

    def process_packet(self, packet):
        """
        Add one captured packet to its corresponding network flow.
        """

        if not isinstance(packet, dict):
            return

        src_ip = packet.get("source_ip")
        dst_ip = packet.get("destination_ip")

        if not src_ip or not dst_ip:
            return

        protocol = packet.get("protocol", "OTHER")
        src_port = packet.get("source_port")
        dst_port = packet.get("destination_port")
        packet_size = int(packet.get("packet_size", 0))

        key = self._build_flow_key(packet)
        now = time.monotonic()

        timestamp = (
            packet.get("timestamp")
            or datetime.now(timezone.utc).isoformat()
        )

        with self.lock:
            flow = self.flows.get(key)

            if flow is None:
                endpoint_a, endpoint_b, _ = key

                flow = {
                    "schema_version": "1.0",
                    "flow_id": self._generate_flow_id(key),
                    "protocol": protocol,
                    "endpoint_a": {
                        "ip": endpoint_a[0],
                        "port": endpoint_a[1] or None
                    },
                    "endpoint_b": {
                        "ip": endpoint_b[0],
                        "port": endpoint_b[1] or None
                    },
                    "source_to_destination": {
                        "packets": 0,
                        "bytes": 0
                    },
                    "destination_to_source": {
                        "packets": 0,
                        "bytes": 0
                    },
                    "total_packets": 0,
                    "total_bytes": 0,
                    "first_seen": timestamp,
                    "last_seen": timestamp,
                    "_first_monotonic": now,
                    "_last_monotonic": now
                }

                self.flows[key] = flow

            endpoint_a, endpoint_b, _ = key

            if (
                src_ip == endpoint_a[0]
                and (src_port or 0) == endpoint_a[1]
            ):
                direction = "source_to_destination"
            else:
                direction = "destination_to_source"

            flow[direction]["packets"] += 1
            flow[direction]["bytes"] += packet_size

            flow["total_packets"] += 1
            flow["total_bytes"] += packet_size
            flow["last_seen"] = timestamp
            flow["_last_monotonic"] = now

    def _serialize_flow(self, flow, now=None):
        now = now if now is not None else time.monotonic()

        duration = max(
            0.0,
            flow["_last_monotonic"] - flow["_first_monotonic"]
        )

        # Avoid unrealistic rates on very short flows.
        rate_duration = max(duration, 1.0)

        result = {
            key: value
            for key, value in flow.items()
            if not key.startswith("_")
        }

        result["duration_seconds"] = round(duration, 3)

        result["packets_per_second"] = round(
            flow["total_packets"] / rate_duration,
            3
        )

        result["bytes_per_second"] = round(
            flow["total_bytes"] / rate_duration,
            3
        )

        return result

    def get_flow_for_packet(self, packet):
        """Return the active flow snapshot corresponding to a decoded packet."""
        key = self._build_flow_key(packet)
        with self.lock:
            flow = self.flows.get(key)
            return self._serialize_flow(flow) if flow is not None else None

    def get_flow_by_id(self, flow_id):
        """Return an active flow snapshot by its stable per-instance identifier."""
        with self.lock:
            for flow in self.flows.values():
                if flow.get("flow_id") == flow_id:
                    return self._serialize_flow(flow)
        return None

    def get_flows(self):
        """Return a JSON-serializable snapshot of active flows."""

        with self.lock:
            now = time.monotonic()

            return [
                self._serialize_flow(flow, now)
                for flow in self.flows.values()
            ]

    def flush_expired(self):
        """
        Remove inactive flows and return their final snapshots.
        """

        now = time.monotonic()
        expired = []

        with self.lock:
            expired_keys = [
                key
                for key, flow in self.flows.items()
                if now - flow["_last_monotonic"] >= self.idle_timeout
            ]

            for key in expired_keys:
                flow = self.flows.pop(key)
                expired.append(
                    self._serialize_flow(flow, now)
                )

        return expired

    def get_summary(self):
        """Return a summary of currently active flows."""

        with self.lock:
            flows = list(self.flows.values())

            return {
                "active_flows": len(flows),
                "total_packets": sum(
                    flow["total_packets"] for flow in flows
                ),
                "total_bytes": sum(
                    flow["total_bytes"] for flow in flows
                ),
                "protocols": dict(
                    self._count_protocols(flows)
                )
            }

    @staticmethod
    def _count_protocols(flows):
        counts = defaultdict(int)

        for flow in flows:
            counts[flow["protocol"]] += 1

        return counts
