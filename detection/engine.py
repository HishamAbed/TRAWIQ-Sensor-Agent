
import time
import uuid
from collections import deque
from threading import Lock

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
        cooldown_seconds=60,
        syn_window_seconds=1.0,
        syn_threshold=30,
        incomplete_ratio_threshold=0.50,
        handshake_grace_seconds=0.25,
    ):
        self.packet_rate_threshold = packet_rate_threshold
        self.bandwidth_threshold = bandwidth_threshold
        self.packet_volume_threshold = packet_volume_threshold

        self.min_flow_duration = min_flow_duration
        self.min_packets_for_rate = min_packets_for_rate
        self.min_bytes_for_bandwidth = min_bytes_for_bandwidth

        self.cooldown_seconds = cooldown_seconds
        self.syn_window_seconds = float(syn_window_seconds)
        self.syn_threshold = int(syn_threshold)
        self.incomplete_ratio_threshold = float(incomplete_ratio_threshold)
        self.handshake_grace_seconds = float(handshake_grace_seconds)
        if self.syn_window_seconds <= 0 or self.syn_threshold < 1:
            raise ValueError("SYN detection window and threshold must be positive")
        if not 0 <= self.incomplete_ratio_threshold <= 1 or self.handshake_grace_seconds < 0:
            raise ValueError("Invalid SYN detection ratio or handshake grace period")
        self._syn_attempts = deque()
        self._seen_syn_attempts = set()
        self._syn_lock = Lock()
        self._alert_lock = Lock()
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

            metrics = event.get("metrics", {})
            cooldown_key = metrics.get("cooldown_key") or flow_id
            alert_key = f"{rule_id}:{cooldown_key}"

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
        description,
        cooldown_key=None,
        extra_metrics=None,
    ):
        now = time.time()

        flow_id = flow.get("flow_id", "unknown")
        cooldown_identity = cooldown_key or flow_id
        alert_key = f"{rule_id}:{cooldown_identity}"

        with self._alert_lock:
            previous_alert = self.alert_history.get(alert_key)
            if previous_alert is not None and now - previous_alert < self.cooldown_seconds:
                return None
            self.alert_history[alert_key] = now

        # Get severity and classification from classification module.
        rule_classification = classify_rule(rule_id)

        metrics = {
            "duration_seconds": flow.get("duration_seconds", 0),
            "total_packets": flow.get("total_packets", 0),
            "total_bytes": flow.get("total_bytes", 0),
            "packets_per_second": flow.get("packets_per_second", 0),
            "bytes_per_second": flow.get("bytes_per_second", 0),
        }
        if cooldown_key:
            metrics["cooldown_key"] = cooldown_key
        if extra_metrics:
            metrics.update(extra_metrics)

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

            "metrics": metrics
        }

    @staticmethod
    def _packet_epoch(packet):
        value = packet.get("timestamp")
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
        except (TypeError, ValueError, OverflowError):
            return time.time()

    def analyze_packet(self, packet, flow, flow_lookup=None):
        """Detect TCP SYN floods from decoded live packet headers."""
        with self._syn_lock:
            return self._analyze_packet_locked(packet, flow, flow_lookup)

    def _analyze_packet_locked(self, packet, flow, flow_lookup=None):
        if not isinstance(packet, dict) or not isinstance(flow, dict):
            return []
        if str(packet.get("protocol", "")).upper() != "TCP":
            return []

        transport = (packet.get("layers") or {}).get("transport") or {}
        flags = str(transport.get("flags") or "").upper()
        src_ip = packet.get("source_ip")
        dst_ip = packet.get("destination_ip")
        src_port = packet.get("source_port")
        dst_port = packet.get("destination_port")
        if not src_ip or not dst_ip or src_port is None or dst_port is None:
            return []

        try:
            src_port, dst_port = int(src_port), int(dst_port)
            sequence = int(transport.get("sequence_number") or 0)
            acknowledgment = int(transport.get("acknowledgment_number") or 0)
        except (TypeError, ValueError):
            return []

        timestamp = self._packet_epoch(packet)
        is_syn = "S" in flags
        is_ack = "A" in flags

        if is_syn and not is_ack:
            session_key = (src_ip, src_port, dst_ip, dst_port, sequence)
            if session_key not in self._seen_syn_attempts:
                self._seen_syn_attempts.add(session_key)
                self._syn_attempts.append({
                    "session_key": session_key,
                    "timestamp": timestamp,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "flow_id": flow.get("flow_id"),
                    "server_ack": None,
                    "completed": False,
                })
        elif is_syn and is_ack:
            for attempt in reversed(self._syn_attempts):
                key = attempt["session_key"]
                if (
                    attempt["src_ip"] == dst_ip
                    and attempt["dst_ip"] == src_ip
                    and attempt["src_port"] == dst_port
                    and attempt["dst_port"] == src_port
                    and acknowledgment == ((key[4] + 1) % (2 ** 32))
                ):
                    attempt["server_ack"] = (sequence + 1) % (2 ** 32)
                    break
        elif is_ack and not is_syn:
            for attempt in reversed(self._syn_attempts):
                if (
                    attempt["src_ip"] == src_ip
                    and attempt["dst_ip"] == dst_ip
                    and attempt["src_port"] == src_port
                    and attempt["dst_port"] == dst_port
                    and attempt["server_ack"] is not None
                    and acknowledgment == attempt["server_ack"]
                ):
                    attempt["completed"] = True
                    break

        return self._evaluate_syn_attempts(
            timestamp,
            flow_lookup=flow_lookup,
            fallback_flow=flow,
        )

    def _evaluate_syn_attempts(self, timestamp, flow_lookup=None, fallback_flow=None):
        cutoff = timestamp - self.syn_window_seconds
        while self._syn_attempts and self._syn_attempts[0]["timestamp"] < cutoff:
            expired = self._syn_attempts.popleft()
            self._seen_syn_attempts.discard(expired["session_key"])

        events = []
        destinations = {attempt["dst_ip"] for attempt in self._syn_attempts}
        for destination_ip in destinations:
            attempts = [
                attempt for attempt in self._syn_attempts
                if attempt["dst_ip"] == destination_ip
            ]
            if len(attempts) < self.syn_threshold:
                continue

            mature = [
                attempt for attempt in attempts
                if timestamp - attempt["timestamp"] >= self.handshake_grace_seconds
            ]
            if not mature:
                continue

            incomplete = sum(not attempt["completed"] for attempt in mature)
            ratio = incomplete / len(mature)
            if ratio < self.incomplete_ratio_threshold:
                continue

            candidate = mature[-1]
            event_flow = None
            if flow_lookup and candidate.get("flow_id"):
                event_flow = flow_lookup(candidate["flow_id"])
            if not event_flow:
                event_flow = fallback_flow
            if not event_flow:
                continue

            event_flow = dict(event_flow)
            event_flow["flow_id"] = candidate.get("flow_id") or event_flow.get("flow_id")
            event_flow["protocol"] = "TCP"
            event_flow["endpoint_a"] = {
                "ip": candidate["src_ip"],
                "port": candidate["src_port"],
            }
            event_flow["endpoint_b"] = {
                "ip": candidate["dst_ip"],
                "port": candidate["dst_port"],
            }

            event = self._create_event(
                event_flow,
                "TCP_SYN_FLOOD",
                "TCP SYN Flood Detected",
                (
                    f"Observed {len(attempts)} initial TCP SYN attempts to "
                    f"{destination_ip} within {self.syn_window_seconds:.1f} second(s); "
                    f"{ratio:.0%} of mature attempts did not complete the handshake."
                ),
                cooldown_key=f"destination:{destination_ip}",
                extra_metrics={
                    "syn_attempts": len(attempts),
                    "mature_attempts": len(mature),
                    "incomplete_handshakes": incomplete,
                    "incomplete_ratio": round(ratio, 4),
                    "window_seconds": self.syn_window_seconds,
                    "threshold": self.syn_threshold,
                },
            )
            if event:
                events.append(event)

        return events

    def evaluate_pending_syn_floods(self, flow_lookup=None, now=None):
        """Evaluate mature SYN attempts even if the packet burst has stopped."""
        with self._syn_lock:
            return self._evaluate_syn_attempts(
                time.time() if now is None else float(now),
                flow_lookup=flow_lookup,
            )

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
                "HIGH_PACKET_VOLUME",
                "TCP_SYN_FLOOD"
            ],

            "thresholds": {
                "packets_per_second": self.packet_rate_threshold,
                "bytes_per_second": self.bandwidth_threshold,
                "total_packets": self.packet_volume_threshold,
                "syn_window_seconds": self.syn_window_seconds,
                "syn_attempts": self.syn_threshold,
                "incomplete_handshake_ratio": self.incomplete_ratio_threshold,
                "handshake_grace_seconds": self.handshake_grace_seconds
            },

            "minimum_observation": {
                "flow_duration_seconds": self.min_flow_duration,
                "packets_for_rate": self.min_packets_for_rate,
                "bytes_for_bandwidth": self.min_bytes_for_bandwidth
            }
        }
