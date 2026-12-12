# Development Guide

## Project role

TRAWIQ Sensor Agent is a standalone Windows desktop sensor for the [TRAWIQ Security platform](https://trawiq-security.vercel.app/). Keep this repository independently buildable and maintain the backend contract in the main repository:

https://github.com/HishamAbed/trawiq-security/blob/main/backend/docs/API_CONTRACTS.md

The Agent is responsible for local adapter discovery, packet capture/decoding, flow statistics, basic rule-based anomaly detection, local event persistence, and authenticated sensor telemetry. The main TRAWIQ backend remains responsible for customer accounts, sensor authorization, persistence, and dashboard delivery.

## Current integration

- Default backend: `https://trawiq-security.vercel.app`.
- Heartbeat endpoint: `POST /api/v1/sensors/heartbeat`.
- Customer pairing: browser-assisted pairing through the signed-in TRAWIQ dashboard.
- Device authentication: unique per-sensor credential sent with `X-TRAWIQ-SENSOR-KEY`.
- Credential storage: current Windows user's credential vault via `keyring`.
- Legacy ingestion-key support remains for development/demo compatibility only.
- Heartbeat interval: two seconds while monitoring.
- Remote backend connections must use HTTPS; HTTP is allowed only for localhost development.

Do not add shared production secrets to source code, GitHub, or installer assets. Do not duplicate backend account or enrollment logic in this repository.

## Main modules

| Module | Responsibility |
|---|---|
| `agent/` | Application entry point, stable identity, telemetry schemas, backend pairing/client |
| `capture/` | Network adapter discovery, packet capture, packet decoding |
| `desktop/` | PySide6 desktop UI and monitoring controls |
| `monitoring/` | Bidirectional flow statistics, live monitor, local event store |
| `detection/` | Threshold-based network anomaly rules and event classification |
| `installer/` | Inno Setup definition for the Windows installer |
| `.github/workflows/` | Automated tests and Windows installer build |

## Local development

Use Windows 10/11 with a supported Python version, install Npcap for packet capture, then:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m agent.main
```

For local backend development, set `TRAWIQ_BACKEND_URL` to a localhost URL. The Agent rejects non-local HTTP URLs. Use a test credential only; never use or commit production secrets.

## Validation

Run tests from the repository root:

```powershell
python -m agent.test_backend_client
python -m agent.test_schemas
python -m capture.test_capture
python -m capture.test_packet_decoder
python -m detection.test_classification
python -m detection.test_engine
python -m detection.test_persistent_dedup
python -m monitoring.test_event_integration
python -m monitoring.test_event_store
python -m monitoring.test_flow_cleanup
python -m monitoring.test_live_monitor
python -m monitoring.test_traffic_stats
```

Packet capture must be validated on Windows with Npcap and suitable permissions. Validate customer pairing and heartbeat delivery against the deployed HTTPS backend using a test customer account and a test sensor.

## Windows build

The maintained build pipeline is `.github/workflows/build-agent-windows.yml`. It creates the PyInstaller application directory, compiles the Inno Setup installer, and uploads both artifacts. Keep the installer definition and PyInstaller output paths aligned.

## Current limitations

- The supported runtime is the interactive desktop application; a Windows Service is not implemented.
- Capture only observes traffic visible to the selected adapter.
- The anomaly engine currently applies threshold-based rules; its events are triage indicators, not confirmed attacks.
- Full hosted end-to-end validation must be repeated after changes to the backend contract, pairing flow, or installer.
