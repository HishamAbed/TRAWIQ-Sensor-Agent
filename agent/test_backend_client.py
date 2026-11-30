"""Offline tests for the TRAWIQ Security heartbeat contract."""

import os

from agent.backend_client import (
    build_heartbeat_payload,
    get_backend_configuration,
)


def _identity():
    return {
        "agent_id": "TRAWIQ-AGENT-123",
        "hostname": "LAB-PC",
        "agent_version": "1.0.0",
    }


def _interfaces():
    return [{
        "name": "Wi-Fi",
        "type": "Wi-Fi",
        "description": "Wireless adapter",
        "ipv4": "192.168.1.20",
        "mac": "00:11:22:33:44:55",
        "is_up": True,
    }]


def test_build_heartbeat_matches_backend_v1_schema():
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
        }],
    }

    payload = build_heartbeat_payload(
        _identity(), _interfaces(), "Wi-Fi", snapshot, "capturing", 2.5, 300.0
    )

    assert payload["sensor_id"] == "TRAWIQ-AGENT-123"
    assert payload["hostname"] == "LAB-PC"
    assert payload["active_interface"] == "Wi-Fi"
    assert payload["capture_state"] == "capturing"
    assert payload["packet_count"] == 25
    assert payload["byte_count"] == 4096
    assert payload["packets_per_second"] == 2.5
    assert payload["interfaces"][0]["category"] == "wifi"
    assert payload["recent_packets"][0]["direction"] == "OBSERVED"
    assert payload["recent_packets"][0]["dst_ip"] == "1.1.1.1"
    assert payload["recent_packets"][0]["dst_port"] == 443
    assert "payload" not in payload["recent_packets"][0]


def test_heartbeat_without_recent_packets_has_null_last_packet():
    payload = build_heartbeat_payload(
        _identity(),
        _interfaces(),
        "Wi-Fi",
        {"capture_stats": {"total_packets": 0, "total_bytes": 0}, "recent_packets": []},
        "starting",
    )
    assert payload["last_packet_at"] is None
    assert payload["recent_packets"] == []


def test_backend_configuration_requires_both_values(monkeypatch):
    monkeypatch.delenv("TRAWIQ_BACKEND_URL", raising=False)
    monkeypatch.delenv("TRAWIQ_INGEST_API_KEY", raising=False)
    assert get_backend_configuration() == (None, None)


def test_backend_configuration_rejects_public_http(monkeypatch):
    monkeypatch.setenv("TRAWIQ_BACKEND_URL", "http://example.com")
    monkeypatch.setenv("TRAWIQ_INGEST_API_KEY", "test-key")
    try:
        get_backend_configuration()
    except ValueError as error:
        assert "HTTPS" in str(error)
    else:
        raise AssertionError("Public HTTP backend URL must be rejected.")


def test_backend_configuration_allows_local_http(monkeypatch):
    monkeypatch.setenv("TRAWIQ_BACKEND_URL", "http://127.0.0.1:8000/")
    monkeypatch.setenv("TRAWIQ_INGEST_API_KEY", "test-key")
    assert get_backend_configuration() == (
        "http://127.0.0.1:8000",
        "test-key",
    )
