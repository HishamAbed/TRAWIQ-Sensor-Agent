"""Offline tests for the TRAWIQ Security heartbeat contract."""

import os
import unittest
from unittest.mock import patch

from agent.backend_client import (\n    BackendTelemetryPublisher, FLOW_INGEST_PATH, RULE_DETECTION_PATH,\n    build_heartbeat_payload, get_backend_configuration,\n    get_backend_credential_header, enroll_sensor,\n)


def _identity():
    return {"agent_id": "TRAWIQ-AGENT-123", "hostname": "LAB-PC", "agent_version": "1.0.0"}


def _interfaces():
    return [{
        "name": "Wi-Fi",
        "type": "Wi-Fi",
        "description": "Wireless adapter",
        "ipv4": "192.168.1.20",
        "mac": "00:11:22:33:44:55",
        "is_up": True,
    }]


class BackendHeartbeatTests(unittest.TestCase):
    def test_build_heartbeat_matches_backend_v1_schema(self):
        snapshot = {
            "capture_stats": {"total_packets": 25, "total_bytes": 4096},
            "recent_packets": [{
                "timestamp": "2026-11-30T18:00:00+00:00",
                "interface": "Wi-Fi",
                "source_ip": "192.168.1.20",
                "destination_ip": "1.1.1.1",
                "source_port": 51515,
                "destination_port": 443,
                "source_mac": "00:11:22:33:44:55",
                "destination_mac": "aa:bb:cc:dd:ee:ff",
                "protocol": "TCP",
                "packet_size": 74,
                "layers": {
                    "frame": {"captured_length": 74},
                    "network": {"name": "IPv4", "ttl": 64},
                    "transport": {"name": "TCP", "flags": "S"},
                },
            }],
        }
        payload = build_heartbeat_payload(
            _identity(), _interfaces(), "Wi-Fi", snapshot, "capturing", 2.5, 300.0
        )
        self.assertEqual(payload["sensor_id"], "TRAWIQ-AGENT-123")
        self.assertEqual(payload["hostname"], "LAB-PC")
        self.assertEqual(payload["active_interface"], "Wi-Fi")
        self.assertEqual(payload["capture_state"], "capturing")
        self.assertEqual(payload["packet_count"], 25)
        self.assertEqual(payload["byte_count"], 4096)
        self.assertEqual(payload["packets_per_second"], 2.5)
        self.assertEqual(payload["interfaces"][0]["category"], "wifi")
        self.assertEqual(payload["recent_packets"][0]["direction"], "OBSERVED")
        self.assertEqual(payload["recent_packets"][0]["dst_ip"], "1.1.1.1")
        self.assertEqual(payload["recent_packets"][0]["dst_port"], 443)
        self.assertNotIn("payload", payload["recent_packets"][0])
        self.assertEqual(payload["recent_packets"][0]["layers"]["network"]["ttl"], 64)
        self.assertEqual(payload["recent_packets"][0]["layers"]["transport"]["flags"], "S")

    def test_heartbeat_without_recent_packets_has_null_last_packet(self):
        payload = build_heartbeat_payload(
            _identity(), _interfaces(), "Wi-Fi",
            {"capture_stats": {"total_packets": 0, "total_bytes": 0}, "recent_packets": []},
            "starting",
        )
        self.assertIsNone(payload["last_packet_at"])
        self.assertEqual(payload["recent_packets"], [])

    def test_backend_configuration_returns_default_url_without_key(self):
        with patch.dict(os.environ, {}, clear=True), patch(
            "agent.backend_client.get_saved_ingest_api_key", return_value=""
        ), patch("agent.backend_client.get_saved_sensor_key", return_value=""):
            self.assertEqual(
                get_backend_configuration(),
                ("https://trawiq-security.vercel.app", ""),
            )

    def test_device_credential_uses_sensor_header(self):
        with patch.dict(os.environ, {"TRAWIQ_SENSOR_KEY": "device-key-value"}, clear=True):
            self.assertEqual(get_backend_credential_header(), "X-TRAWIQ-SENSOR-KEY")

    def test_legacy_credential_keeps_legacy_header(self):
        with patch.dict(os.environ, {"TRAWIQ_INGEST_API_KEY": "legacy-key"}, clear=True), patch(
            "agent.backend_client.get_saved_sensor_key", return_value=""
        ):
            self.assertEqual(get_backend_credential_header(), "X-TRAWIQ-INGEST-KEY")

    def test_enrollment_exchanges_code_and_saves_device_key(self):
        class FakeResponse:
            status = 201

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _limit):
                return b'{"sensor_id":"TRAWIQ-AGENT-123","sensor_key":"device-key-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}'

        with patch("agent.backend_client.urlopen", return_value=FakeResponse()) as open_url, patch(
            "agent.backend_client.save_sensor_key"
        ) as save_key:
            result = enroll_sensor("https://trawiq-security.vercel.app", "one-time-code", _identity())
        self.assertEqual(result["sensor_id"], "TRAWIQ-AGENT-123")
        save_key.assert_called_once_with(result["sensor_key"])
        request = open_url.call_args.args[0]
        self.assertTrue(request.full_url.endswith("/api/v1/sensors/enroll"))
        self.assertIn(b"one-time-code", request.data)

    def test_backend_configuration_rejects_public_http(self):
        with patch.dict(os.environ, {
            "TRAWIQ_BACKEND_URL": "http://example.com",
            "TRAWIQ_INGEST_API_KEY": "test-key",
        }, clear=True):
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                get_backend_configuration()

    def test_backend_configuration_allows_local_http(self):
        with patch.dict(os.environ, {
            "TRAWIQ_BACKEND_URL": "http://127.0.0.1:8000/",
            "TRAWIQ_INGEST_API_KEY": "test-key",
        }, clear=True):
            self.assertEqual(
                get_backend_configuration(),
                ("http://127.0.0.1:8000", "test-key"),
            )


if __name__ == "__main__":
    unittest.main()


class BackendRuleTelemetryTests(unittest.TestCase):
    def _publisher(self):
        publisher = BackendTelemetryPublisher.__new__(BackendTelemetryPublisher)
        publisher.identity = {"agent_id": "TRAWIQ-AGENT-123"}
        publisher._sent_flow_ids = set()
        publisher._sent_event_ids = set()
        publisher.sent_requests = []
        publisher._post_ingest = lambda path, payload: publisher.sent_requests.append((path, payload)) or {}
        return publisher

    def _snapshot(self):
        return {
            "flows": [{
                "flow_id": "flow-abc123",
                "protocol": "TCP",
                "endpoint_a": {"ip": "192.168.1.10", "port": 443},
                "endpoint_b": {"ip": "192.168.1.20", "port": 51515},
                "first_seen": "2026-12-08T17:00:00+00:00",
                "last_seen": "2026-12-08T17:00:05+00:00",
                "total_packets": 250,
                "total_bytes": 64000,
                "duration_seconds": 5.0,
                "packets_per_second": 50.0,
                "bytes_per_second": 12800.0,
            }],
            "security_events": [{
                "event_id": "event-xyz789",
                "timestamp": "2026-12-08T17:00:06+00:00",
                "event_type": "traffic_anomaly",
                "severity": "medium",
                "classification": {
                    "category": "network_behavior",
                    "subcategory": "high_packet_rate",
                },
                "agent": {"agent_id": "TRAWIQ-AGENT-123"},
                "rule_id": "HIGH_PACKET_RATE",
                "title": "Unusually High Packet Rate",
                "description": "Flow packet rate exceeded the configured threshold.",
                "flow_id": "flow-abc123",
                "protocol": "TCP",
                "source": {"ip": "192.168.1.10", "port": 443},
                "destination": {"ip": "192.168.1.20", "port": 51515},
                "metrics": {"total_packets": 250, "packets_per_second": 50.0},
            }],
        }

    def test_rule_telemetry_sends_flow_before_linked_detection(self):
        publisher = self._publisher()
        publisher._send_rule_telemetry(self._snapshot())

        self.assertEqual(
            [path for path, _payload in publisher.sent_requests],
            [FLOW_INGEST_PATH, RULE_DETECTION_PATH],
        )
        flow = publisher.sent_requests[0][1]["flows"][0]
        self.assertEqual(flow["external_flow_id"], "flow-abc123")
        self.assertEqual(flow["packet_count"], 250)

        event = publisher.sent_requests[1][1]["events"][0]
        self.assertEqual(event["external_event_id"], "event-xyz789")
        self.assertEqual(event["external_flow_id"], "flow-abc123")
        self.assertEqual(event["rule_id"], "HIGH_PACKET_RATE")
        self.assertTrue(event["is_attack"])
        self.assertEqual(event["classification_result"], "rule_match")

    def test_rule_telemetry_is_idempotent_within_publisher_lifetime(self):
        publisher = self._publisher()
        snapshot = self._snapshot()
        publisher._send_rule_telemetry(snapshot)
        publisher._send_rule_telemetry(snapshot)
        self.assertEqual(len(publisher.sent_requests), 2)

    def test_detection_waits_until_its_flow_is_ingested(self):
        publisher = self._publisher()
        snapshot = self._snapshot()
        snapshot["flows"] = []
        publisher._send_rule_telemetry(snapshot)
        self.assertEqual(publisher.sent_requests, [])
        self.assertEqual(publisher._sent_event_ids, set())
