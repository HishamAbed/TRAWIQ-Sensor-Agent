"""Authenticated telemetry client for the TRAWIQ Security sensor API.

The backend URL defaults to the existing TRAWIQ Security deployment. The
ingestion key is read from TRAWIQ_INGEST_API_KEY or the current OS credential
vault; credentials are never committed to source control or embedded in the installer.
"""

from datetime import datetime, timezone
import json
import os

import keyring
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


HEARTBEAT_PATH = "/api/v1/sensors/heartbeat"
HEARTBEAT_INTERVAL_SECONDS = 2.0
REQUEST_TIMEOUT_SECONDS = 4.0
KEYRING_SERVICE = "TRAWIQ Sensor Agent"
KEYRING_ACCOUNT = "ingest-api-key"
SENSOR_KEYRING_ACCOUNT = "sensor-device-key"
ENROLL_PATH = "/api/v1/sensors/enroll"


def save_ingest_api_key(api_key):
    """Store the ingestion key in the current Windows user's credential vault."""
    value = str(api_key or "").strip()
    if len(value) < 32:
        raise ValueError("The ingestion key looks too short. Check the value and try again.")
    keyring.set_password(KEYRING_SERVICE, KEYRING_ACCOUNT, value)


def save_sensor_key(sensor_key):
    """Store a per-device credential in the current user's credential vault."""
    value = str(sensor_key or "").strip()
    if len(value) < 40:
        raise ValueError("The sensor credential is invalid or incomplete.")
    keyring.set_password(KEYRING_SERVICE, SENSOR_KEYRING_ACCOUNT, value)


def get_saved_sensor_key():
    """Read the per-device credential from the OS credential vault."""
    try:
        return keyring.get_password(KEYRING_SERVICE, SENSOR_KEYRING_ACCOUNT) or ""
    except Exception:
        return ""


def get_sensor_key():
    return os.environ.get("TRAWIQ_SENSOR_KEY", "").strip() or get_saved_sensor_key().strip()


def get_backend_credential_header():
    return "X-TRAWIQ-SENSOR-KEY" if get_sensor_key() else "X-TRAWIQ-INGEST-KEY"


def enroll_sensor(base_url, enrollment_code, identity):
    """Exchange a one-time enrollment code for a unique per-device credential."""
    code = str(enrollment_code or "").strip()
    if not code:
        raise ValueError("Enter the one-time enrollment code from your TRAWIQ dashboard.")
    payload = {
        "enrollment_code": code,
        "sensor_id": str(identity["agent_id"])[:128],
        "hostname": str(identity["hostname"])[:255],
    }
    request = Request(
        base_url.rstrip("/") + ENROLL_PATH,
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            result = json.loads(response.read(4096).decode("utf-8"))
    except HTTPError as error:
        detail = error.read(2048).decode("utf-8", errors="replace")
        raise RuntimeError(f"Sensor enrollment failed (HTTP {error.code}): {detail}") from error
    sensor_key = result.get("sensor_key")
    if not sensor_key:
        raise RuntimeError("The backend did not return a sensor credential.")
    save_sensor_key(sensor_key)
    return result


def get_saved_ingest_api_key():
    """Read the key from the OS credential vault; never store it in project files."""
    try:
        return keyring.get_password(KEYRING_SERVICE, KEYRING_ACCOUNT) or ""
    except Exception:
        return ""


def get_backend_configuration():
    """Read and validate backend URL and ingestion key from the environment."""
    base_url = os.environ.get("TRAWIQ_BACKEND_URL", "https://trawiq-security.vercel.app").strip().rstrip("/")
    api_key = get_sensor_key() or os.environ.get("TRAWIQ_INGEST_API_KEY", "").strip() or get_saved_ingest_api_key().strip()

    if not base_url:
        return None, None

    parsed = urlparse(base_url)
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not (
        parsed.scheme == "http" and parsed.hostname in local_hosts
    ):
        raise ValueError(
            "TRAWIQ_BACKEND_URL must use HTTPS. HTTP is allowed only for localhost."
        )
    if not parsed.netloc:
        raise ValueError("TRAWIQ_BACKEND_URL is not a valid absolute URL.")

    return base_url, api_key


def _normalize_interface(item):
    """Map local adapter discovery data to the backend v1 sensor schema."""
    category = str(item.get("type") or "Other").strip().lower()
    category_map = {
        "wi-fi": "wifi",
        "wifi": "wifi",
        "ethernet": "ethernet",
        "vmware": "virtual",
        "virtualbox": "virtual",
        "hyper-v": "virtual",
    }
    return {
        "name": str(item["name"]),
        "description": item.get("description") or None,
        "ip": item.get("ipv4") or None,
        "mac": item.get("mac") or None,
        "category": category_map.get(category, "other"),
        "default_route": bool(item.get("default_route", False)),
        "can_capture": True,
    }


def build_heartbeat_payload(
    identity,
    interfaces,
    active_interface,
    snapshot,
    capture_state,
    packets_per_second=0.0,
    bytes_per_second=0.0,
):
    """Build the exact v1 heartbeat body expected by TRAWIQ Security."""
    if capture_state not in {"starting", "capturing", "stopped"}:
        raise ValueError("Unsupported capture state.")

    stats = snapshot.get("capture_stats", {})
    recent_packets = []
    for packet in snapshot.get("recent_packets", [])[-100:]:
        recent_packets.append({
            "timestamp": packet.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "interface_name": packet.get("interface") or active_interface,
            "direction": "OBSERVED",
            "src_ip": packet.get("source_ip"),
            "dst_ip": packet.get("destination_ip"),
            "src_port": packet.get("source_port"),
            "dst_port": packet.get("destination_port"),
            "src_mac": packet.get("source_mac"),
            "dst_mac": packet.get("destination_mac"),
            "protocol": str(packet.get("protocol") or "OTHER").upper(),
            "length": max(0, int(packet.get("packet_size", 0))),
            "layers": packet.get("layers") if isinstance(packet.get("layers"), dict) else {},
        })

    return {
        "sensor_id": str(identity["agent_id"])[:128],
        "hostname": str(identity["hostname"])[:255],
        "interfaces": [_normalize_interface(item) for item in interfaces[:64]],
        "active_interface": str(active_interface)[:256],
        "agent_version": str(identity.get("agent_version", "1.0.0"))[:64],
        "capture_state": capture_state,
        "packet_count": max(0, int(stats.get("total_packets", 0))),
        "byte_count": max(0, int(stats.get("total_bytes", 0))),
        "packets_per_second": max(0.0, float(packets_per_second)),
        "bytes_per_second": max(0.0, float(bytes_per_second)),
        "last_packet_at": recent_packets[-1]["timestamp"] if recent_packets else None,
        "recent_packets": recent_packets,
    }


class BackendTelemetryPublisher:
    """Send periodic sensor heartbeats without blocking the desktop UI."""

    def __init__(
        self,
        identity,
        interfaces_provider,
        snapshot_provider,
        active_interface_provider,
        interval=HEARTBEAT_INTERVAL_SECONDS,
    ):
        self.identity = identity
        self.interfaces_provider = interfaces_provider
        self.snapshot_provider = snapshot_provider
        self.active_interface_provider = active_interface_provider
        self.interval = interval
        self.base_url, self.api_key = get_backend_configuration()
        if not self.base_url or not self.api_key:
            raise ValueError(
                "Set TRAWIQ_BACKEND_URL and enroll this sensor, or configure a legacy ingestion key."
            )

        self._stop_event = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self._last_success_at = None
        self._last_error = None
        self._previous_packets = 0
        self._previous_bytes = 0
        self._previous_time = None
        self._last_packet_timestamp = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="TRAWIQ-Backend-Telemetry",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout=6):
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def get_status(self):
        with self._lock:
            return {
                "configured": True,
                "online": self._last_success_at is not None and self._last_error is None,
                "last_success_at": self._last_success_at,
                "error": self._last_error,
                "thread_alive": bool(self._thread and self._thread.is_alive()),
            }

    def _send_heartbeat(self, capture_state):
        snapshot = self.snapshot_provider()
        now = time.monotonic()
        stats = snapshot.get("capture_stats", {})
        packets = int(stats.get("total_packets", 0))
        byte_count = int(stats.get("total_bytes", 0))

        if self._previous_time is None:
            packets_per_second = 0.0
            bytes_per_second = 0.0
        else:
            elapsed = max(now - self._previous_time, 0.001)
            packets_per_second = max(0, packets - self._previous_packets) / elapsed
            bytes_per_second = max(0, byte_count - self._previous_bytes) / elapsed

        # The backend appends packet summaries. Send only new packets.
        packet_history = snapshot.get("recent_packets", [])
        new_packets = [
            item for item in packet_history
            if self._last_packet_timestamp is None
            or str(item.get("timestamp", "")) > self._last_packet_timestamp
        ]
        snapshot = dict(snapshot)
        snapshot["recent_packets"] = new_packets

        payload = build_heartbeat_payload(
            identity=self.identity,
            interfaces=self.interfaces_provider(),
            active_interface=self.active_interface_provider(),
            snapshot=snapshot,
            capture_state=capture_state,
            packets_per_second=packets_per_second,
            bytes_per_second=bytes_per_second,
        )
        request = Request(
            self.base_url + HEARTBEAT_PATH,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                get_backend_credential_header(): self.api_key,
            },
            method="POST",
        )

        with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(f"Backend returned HTTP {response.status}.")
            response.read(4096)

        self._previous_packets = packets
        self._previous_bytes = byte_count
        self._previous_time = now
        if new_packets:
            self._last_packet_timestamp = str(new_packets[-1].get("timestamp", ""))
        with self._lock:
            self._last_success_at = datetime.now(timezone.utc).isoformat()
            self._last_error = None

    def _run(self):
        while not self._stop_event.is_set():
            try:
                self._send_heartbeat("capturing")
            except HTTPError as error:
                with self._lock:
                    self._last_error = f"Backend rejected heartbeat (HTTP {error.code})."
            except (URLError, TimeoutError, OSError, ValueError, RuntimeError) as error:
                with self._lock:
                    self._last_error = str(error)[:300]
            except Exception:
                with self._lock:
                    self._last_error = "Unexpected telemetry error."

            if self._stop_event.wait(self.interval):
                break

        # Send a final stopped heartbeat so the dashboard does not show a
        # recently stopped process as actively capturing.
        try:
            self._send_heartbeat("stopped")
        except HTTPError as error:
            with self._lock:
                self._last_error = f"Final heartbeat rejected (HTTP {error.code})."
        except Exception as error:
            with self._lock:
                self._last_error = f"Final heartbeat failed: {str(error)[:250]}"


# Browser-assisted pairing: the authenticated dashboard sends a short-lived code
# to this process over a loopback-only callback.
import hmac
import secrets
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlencode


def enroll_sensor_via_browser(base_url, identity, timeout_seconds=150):
    """Pair to the account active in the user's browser without manual code entry."""
    received = {"code": None}
    state = secrets.token_urlsafe(32)
    expected_origin = "https://trawiq-security.vercel.app"

    class PairingHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def _cors(self):
            if self.headers.get("Origin", "") == expected_origin:
                self.send_header("Access-Control-Allow-Origin", expected_origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def do_OPTIONS(self):
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_POST(self):
            from urllib.parse import urlparse, parse_qs
            supplied_state = parse_qs(urlparse(self.path).query).get("state", [""])[0]
            if self.headers.get("Origin", "") != expected_origin or not hmac.compare_digest(supplied_state, state):
                self.send_response(403)
                self.end_headers()
                return
            try:
                length = min(int(self.headers.get("Content-Length", "0")), 4096)
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                code = str(payload.get("enrollment_code", "")).strip()
                if not 20 <= len(code) <= 256:
                    raise ValueError("Invalid enrollment code")
                received["code"] = code
                self.send_response(200)
                self._cors()
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"received":true}')
            except Exception:
                self.send_response(400)
                self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), PairingHandler)
    server.timeout = 1
    query = urlencode({"sensor_pair_port": server.server_address[1], "sensor_pair_state": state})
    pairing_url = base_url.rstrip("/") + "/dashboard?" + query
    try:
        if not webbrowser.open(pairing_url):
            raise RuntimeError("Could not open the TRAWIQ dashboard in your browser.")
        import time
        deadline = time.monotonic() + timeout_seconds
        while received["code"] is None and time.monotonic() < deadline:
            server.handle_request()
        if received["code"] is None:
            raise TimeoutError("Browser pairing timed out. Sign in to TRAWIQ in your browser and restart the agent.")
        return enroll_sensor(base_url, received["code"], identity)
    finally:
        server.server_close()
