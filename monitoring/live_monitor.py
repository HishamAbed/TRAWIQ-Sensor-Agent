import threading
from collections import deque

from capture.packet_capture import PacketCapture
from monitoring.traffic_stats import TrafficStats
from monitoring.event_store import SecurityEventStore
from detection.engine import DetectionEngine

from agent.identity import get_agent_identity
from agent.schemas import build_telemetry_payload


class LiveTrafficMonitor:

    def __init__(
        self,
        interface,
        idle_timeout=60,
        analysis_interval=1.0
    ):
        self.interface = interface
        self.analysis_interval = analysis_interval

        self.identity = get_agent_identity()
        self.recent_packets = deque(maxlen=100)
        self.packet_history_lock = threading.Lock()

        self.traffic_stats = TrafficStats(
            idle_timeout=idle_timeout
        )

        self.event_store = SecurityEventStore()

        # Restore previously stored security events.
        self.events = self.event_store.get_events()
        self.events_lock = threading.Lock()

        # Initialize detection engine.
        self.detection_engine = DetectionEngine()

        # Restore persistent alert cooldown history.
        restored_alerts = (
            self.detection_engine.load_alert_history(
                self.events
            )
        )

        print(
            f"Restored alert history entries: "
            f"{restored_alerts}"
        )

        self.packet_capture = PacketCapture(
            interface=self.interface,
            callback=self._handle_packet
        )

        self.running = False
        self.analyzer_thread = None
        self.stop_event = threading.Event()

        self.expired_flows_count = 0
        self._next_flow_analysis_at = 0.0
        self.cleanup_lock = threading.Lock()

    def _handle_packet(self, packet):
        if not self.running:
            return

        with self.packet_history_lock:
            self.recent_packets.append(dict(packet))

        self.traffic_stats.process_packet(packet)
        flow = self.traffic_stats.get_flow_for_packet(packet)
        if flow:
            new_events = self.detection_engine.analyze_packet(
                packet,
                flow,
                flow_lookup=self.traffic_stats.get_flow_by_id,
            )
            self._store_events(new_events)

    def _store_events(self, new_events):
        if not new_events:
            return

        # Persist events before adding them to memory.
        self.event_store.append_events(new_events)

        with self.events_lock:
            self.events.extend(new_events)

        for event in new_events:
            print(
                f"\n[SECURITY ALERT] "
                f"{event['rule_id']} - "
                f"{event['title']}"
            )

    def _analyze_flows(self, flows):
        if not flows:
            return

        new_events = self.detection_engine.analyze_flows(
            flows
        )

        self._store_events(new_events)

    def _cleanup_expired_flows(self):
        try:
            expired_flows = self.traffic_stats.flush_expired()

            if expired_flows:
                with self.cleanup_lock:
                    self.expired_flows_count += len(
                        expired_flows
                    )

                print(
                    f"\n[FLOW CLEANUP] "
                    f"Removed {len(expired_flows)} expired flows."
                )

        except Exception as error:
            print(f"[CLEANUP ERROR] {error}")

    def _analysis_loop(self):
        while not self.stop_event.wait(
            min(self.analysis_interval, 0.1)
        ):
            if not self.running:
                break

            try:
                pending_rule_events = self.detection_engine.evaluate_pending_syn_floods(
                    flow_lookup=self.traffic_stats.get_flow_by_id
                )
                self._store_events(pending_rule_events)

                if not hasattr(self, "_next_flow_analysis_at") or time.monotonic() >= self._next_flow_analysis_at:
                    flows = self.traffic_stats.get_flows()
                    self._analyze_flows(flows)
                    self._cleanup_expired_flows()
                    self._next_flow_analysis_at = time.monotonic() + self.analysis_interval

            except Exception as error:
                print(f"[ANALYZER ERROR] {error}")

    def start(self):
        if self.running:
            print("Traffic monitor is already running.")
            return

        print(f"Starting monitor on: {self.interface}")

        self.stop_event.clear()
        self.running = True

        try:
            self.analyzer_thread = threading.Thread(
                target=self._analysis_loop,
                name="TRAWIQ-Detection-Analyzer",
                daemon=True
            )

            self.analyzer_thread.start()

            self.packet_capture.start()

        except Exception:
            self.running = False
            self.stop_event.set()

            if self.analyzer_thread:
                self.analyzer_thread.join(timeout=5)

            raise

    def stop(self):
        if not self.running:
            return

        print("Stopping traffic monitor...")

        self.running = False
        self.stop_event.set()

        self.packet_capture.stop()

        if self.analyzer_thread:
            self.analyzer_thread.join(timeout=5)

        print("Traffic monitor stopped.")

    def get_events(self):
        with self.events_lock:
            return list(self.events)

    def clear_events(self):
        with self.events_lock:
            self.events.clear()

    def get_telemetry(self):
        flows = self.traffic_stats.get_flows()
        events = self.get_events()

        return build_telemetry_payload(
            identity=self.identity,
            interface=self.interface,
            flows=flows,
            security_events=events
        )

    def get_snapshot(self):
        with self.cleanup_lock:
            expired_count = self.expired_flows_count

        with self.packet_history_lock:
            recent_packets = list(self.recent_packets)

        return {
            "interface": self.interface,
            "capture_stats": self.packet_capture.get_stats(),
            "traffic_summary": self.traffic_stats.get_summary(),
            "flows": self.traffic_stats.get_flows(),
            "expired_flows_removed": expired_count,
            "detection_status": self.detection_engine.get_status(),
            "security_events": self.get_events(),
            "stored_events_count": self.event_store.get_event_count(),
            "recent_packets": recent_packets,
            "telemetry": self.get_telemetry()
        }
