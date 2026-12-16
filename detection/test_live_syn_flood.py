"""End-to-end unit tests for the sensor's live TCP SYN-flood rule."""

import unittest
from datetime import datetime, timezone

from detection.engine import DetectionEngine
from monitoring.traffic_stats import TrafficStats


def make_packet(timestamp, src, dst, sport, dport, flags, seq=0, ack=0):
    return {
        "timestamp": datetime.fromtimestamp(
            timestamp, timezone.utc
        ).isoformat().replace("+00:00", "Z"),
        "protocol": "TCP",
        "source_ip": src,
        "destination_ip": dst,
        "source_port": sport,
        "destination_port": dport,
        "packet_size": 60,
        "layers": {
            "transport": {
                "flags": flags,
                "sequence_number": seq,
                "acknowledgment_number": ack,
            }
        },
    }


class LiveSynFloodTests(unittest.TestCase):
    def setUp(self):
        self.stats = TrafficStats()
        self.engine = DetectionEngine(
            syn_threshold=3,
            syn_window_seconds=1.0,
            incomplete_ratio_threshold=0.5,
            handshake_grace_seconds=0.25,
        )

    def send(self, packet):
        self.stats.process_packet(packet)
        flow = self.stats.get_flow_for_packet(packet)
        return self.engine.analyze_packet(
            packet, flow, flow_lookup=self.stats.get_flow_by_id
        )

    def test_live_syn_flood_creates_high_severity_event(self):
        for index in range(3):
            events = self.send(make_packet(
                1000.0 + index * 0.1,
                "192.0.2.10", "192.0.2.20",
                51000 + index, 443, "S", seq=100 + index,
            ))
            self.assertEqual(events, [])

        events = self.engine.evaluate_pending_syn_floods(
            flow_lookup=self.stats.get_flow_by_id,
            now=1000.3,
        )
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["rule_id"], "TCP_SYN_FLOOD")
        self.assertEqual(event["severity"], "high")
        self.assertEqual(event["protocol"], "TCP")
        self.assertEqual(event["source"]["ip"], "192.0.2.10")
        self.assertEqual(event["destination"]["ip"], "192.0.2.20")
        self.assertEqual(event["metrics"]["syn_attempts"], 3)
        self.assertEqual(event["metrics"]["incomplete_ratio"], 1.0)
        self.assertTrue(event["flow_id"])

        # Destination cooldown prevents duplicate alerts for the same burst.
        self.assertEqual(
            self.engine.evaluate_pending_syn_floods(
                flow_lookup=self.stats.get_flow_by_id,
                now=1000.4,
            ),
            [],
        )

    def test_completed_handshakes_do_not_create_syn_flood_event(self):
        for index in range(2):
            src, dst = "192.0.2.10", "192.0.2.20"
            sport, dport = 52000 + index, 443
            client_seq = 200 + index
            self.send(make_packet(
                1000.0 + index * 0.1, src, dst, sport, dport,
                "S", seq=client_seq,
            ))
            self.send(make_packet(
                1000.02 + index * 0.1, dst, src, dport, sport,
                "SA", seq=500 + index, ack=client_seq + 1,
            ))
            self.send(make_packet(
                1000.04 + index * 0.1, src, dst, sport, dport,
                "A", seq=client_seq + 1, ack=501 + index,
            ))

        self.assertEqual(
            self.engine.evaluate_pending_syn_floods(
                flow_lookup=self.stats.get_flow_by_id,
                now=1000.5,
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
