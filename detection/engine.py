
import time
import uuid

from datetime import datetime, timezone

from agent.identity import get_agent_identity
from detection.classification import classify_rule


class DetectionEngine:

    def __init__(
        self,
        packet_rate_threshold=200,
        bandwidth_threshold=1_000_000,
        packet_volume_threshold=5000,
        min_flow_duration=3.0,
        min_packets_for_rate=20,
        min_bytes_for_bandwidth=100_000,
        cooldown_seconds=60
    ):
        self.packet_rate_threshold = packet_rate_threshold
        self.bandwidth_threshold = bandwidth_threshold
        self.packet_volume_threshold = packet_volume_threshold

        self.min_flow_duration = min_flow_duration
        self.min_packets_for_rate = min_packets_for_rate
        self.min_bytes_for_bandwidth = min_bytes_for_bandwidth

        self.cooldown_seconds = cooldown_seconds
        self.alert_history = {}

        identity = get_agent_identity()

        self.agent_info = {
            "agent_id": identity["agent_id"],
            "agent_name": identity["agent_name"],
            "agent_version": identity["agent_version"],
            "hostname": identity["hostname"],
            "platform": identity["platform"]
        }

    def load_alert_history(self, events):
        """
        Restore alert cooldown history from persisted events.
        Only events belonging to this agent are considered.
        """

        if not isinstance(events, list):
            raise TypeError("Events must be a list.")

        restored_count = 0

        for event in events:

            if not isinstance(event, dict):
                continue

            agent = event.get("agent", {})

            if agent.get("agent_id") != self.agent_info["agent_id"]:
                continue

            rule_id = event.get("rule_id")
            flow_id = event.get("flow_id")
            timestamp = event.get("timestamp")

            if not rule_id or not flow_id or not timestamp:
                continue

            try:
                event_time = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )

                if event_time.tzinfo is None:
                    event_time = event_time.replace(
                        tzinfo=timezone.utc
                    )

                event_epoch = event_time.timestamp()

            except (ValueError, TypeError, AttributeError):
                continue

            alert_key = f"{rule_id}:{flow_id}"

            previous_time = self.alert_history.get(alert_key)

            if (
                previous_time is None
                or event_epoch > previous_time
            ):
                self.alert_history[alert_key] = event_epoch
                restored_count += 1

        return restored_count

    def _create_event(
        self,
        flow,
        rule_id,
        title,
        description
    ):
        now = time.time()

        flow_id = flow.get("flow_id", "unknown")
        alert_key = f"{rule_id}:{flow_id}"

        previous_alert = self.alert_history.get(alert_key)

        if previous_alert is not None:
            if now - previous_alert < self.cooldown_seconds:
                return None

        self.alert_history[alert_key] = now

        # Get severity and classification from classification module.
        rule_classification = classify_rule(rule_id)

        return {
            "schema_version": "1.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "traffic_anomaly",

            "severity": rule_classification["severity"],

            "classification": {
                "category": rule_classification["category"],
                "subcategory": rule_classification["subcategory"]
            },

            "agent": self.agent_info.copy(),

            "rule_id": rule_id,
            "title": title,
            "description": description,

            "flow_id": flow_id,
            "protocol": flow.get("protocol"),
            "source": flow.get("endpoint_a"),
            "destination": flow.get("endpoint_b"),

            "metrics": {
                "duration_seconds": flow.get("duration_seconds", 0),
                "total_packets": flow.get("total_packets", 0),
                "total_bytes": flow.get("total_bytes", 0),
                "packets_per_second": flow.get(
                    "packets_per_second", 0
                ),
                "bytes_per_second": flow.get(
                    "bytes_per_second", 0
                )
            }
        }

    def analyze_flow(self, flow):

        if not isinstance(flow, dict):
            return []

        events = []

        duration = float(
            flow.get("duration_seconds", 0) or 0
        )

        packet_count = int(
            flow.get("total_packets", 0) or 0
        )

        total_bytes = int(
            flow.get("total_bytes", 0) or 0
        )

        packet_rate = float(
            flow.get("packets_per_second", 0) or 0
        )

        bandwidth = float(
            flow.get("bytes_per_second", 0) or 0
        )

        # Rule 1: High packet rate.
        if (
            duration >= self.min_flow_duration
            and packet_count >= self.min_packets_for_rate
            and packet_rate >= self.packet_rate_threshold
        ):

            event = self._create_event(
                flow,
                "HIGH_PACKET_RATE",
                "Unusually High Packet Rate",
                (
                    f"Flow packet rate reached {packet_rate:.2f} "
                    f"packets per second over "
                    f"{duration:.2f} seconds."
                )
            )

            if event:
                events.append(event)

        # Rule 2: High bandwidth.
        if (
            duration >= self.min_flow_duration
            and total_bytes >= self.min_bytes_for_bandwidth
            and bandwidth >= self.bandwidth_threshold
        ):

            event = self._create_event(
                flow,
                "HIGH_BANDWIDTH",
                "Unusually High Network Bandwidth",
                (
                    f"Flow bandwidth reached {bandwidth:.2f} "
                    f"bytes per second."
                )
            )

            if event:
                events.append(event)

        # Rule 3: High packet volume.
        if packet_count >= self.packet_volume_threshold:

            event = self._create_event(
                flow,
                "HIGH_PACKET_VOLUME",
                "High Network Packet Volume",
                f"Flow contains {packet_count} packets."
            )

            if event:
                events.append(event)

        return events

    def analyze_flows(self, flows):

        events = []

        for flow in flows:
            events.extend(
                self.analyze_flow(flow)
            )

        return events

    def get_status(self):

        return {
            "engine": "TRAWIQ Detection Engine",
            "status": "running",

            "agent": self.agent_info.copy(),

            "rules": [
                "HIGH_PACKET_RATE",
                "HIGH_BANDWIDTH",
                "HIGH_PACKET_VOLUME"
            ],

            "thresholds": {
                "packets_per_second": self.packet_rate_threshold,
                "bytes_per_second": self.bandwidth_threshold,
                "total_packets": self.packet_volume_threshold
            },

            "minimum_observation": {
                "flow_duration_seconds": self.min_flow_duration,
                "packets_for_rate": self.min_packets_for_rate,
                "bytes_for_bandwidth": self.min_bytes_for_bandwidth
            }
        }
