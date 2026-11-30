# TRAWIQ Sensor Agent

A lightweight Windows network monitoring agent developed as part of the TRAWIQ Security project.

## Purpose

The agent discovers available network interfaces, captures packets from a selected interface, monitors network traffic, and detects basic suspicious traffic patterns. When configured, it also sends authenticated sensor heartbeats and packet-header telemetry to the TRAWIQ Security backend.

## Features

- Physical and virtual network interface discovery.
- Desktop interface selection.
- Live IPv4 packet capture using Scapy.
- Bidirectional network flow monitoring.
- Basic suspicious traffic detection.
- Security event classification and persistent local event storage.
- Stable agent identity.
- Structured local telemetry.
- Optional TRAWIQ Security v1 heartbeat integration.
- Packet-header telemetry (packet payloads are not transmitted).

## Backend integration

The standalone agent communicates with the existing TRAWIQ Security API. It uses:

- `POST /api/v1/sensors/heartbeat`
- Header: `X-TRAWIQ-INGEST-KEY`
- JSON heartbeat schema documented in the main repository at `backend/docs/API_CONTRACTS.md`.

Set the following environment variables before launching the agent:

PowerShell (current terminal only):

```powershell
$env:TRAWIQ_BACKEND_URL = "https://YOUR-TRAWIQ-SERVICE.onrender.com"
$env:TRAWIQ_INGEST_API_KEY = "YOUR_INGEST_API_KEY"
python -m agent.main
```

The backend URL must use HTTPS. HTTP is accepted only for local development on localhost / 127.0.0.1. The agent sends a heartbeat every two seconds while monitoring and a final `stopped` heartbeat when monitoring stops. The heartbeat includes the persistent Agent ID, hostname, adapter inventory, capture state, packet/byte counters, rates, and up to 100 recent packet-header summaries.

If the ingestion key is missing, the agent continues in local-only mode. The backend URL can be overridden with `TRAWIQ_BACKEND_URL`; otherwise the confirmed Vercel URL is used. The desktop app selects the active default-route adapter and starts capture automatically after launch. Network errors do not stop packet capture; the publisher retries on the next heartbeat interval.

**Credential warning:** the current backend uses one shared `INGEST_API_KEY` for all sensors. This is suitable only for a controlled demo or trusted test machines. Do not embed the shared key in a public installer or distribute it to untrusted users. Before public multi-customer distribution, the backend needs per-sensor credentials / enrollment tokens and tenant-scoped authorization.

## Requirements

- Windows 10/11
- Python 3.14+ for source development
- Npcap for live packet capture
- Dependencies listed in `requirements.txt`

## Installation and development

```powershell
git clone https://github.com/HishamAbed/TRAWIQ-Sensor-Agent.git
cd TRAWIQ-Sensor-Agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Run the desktop application:

```powershell
python -m agent.main
```

Build the Windows application folder with PyInstaller (including the credential-vault backend):

```powershell
pyinstaller --noconfirm --clean --onedir --name TRAWIQ-Sensor-Agent --paths . --collect-all keyring agent\\main.py
```

The desktop app automatically selects the active default-route adapter and starts monitoring after launch. You can stop monitoring to refresh or change the selected adapter. The window displays packet and byte counters, active flows, recent security events, and backend heartbeat status.

Install a compatible Npcap release before attempting packet capture. If capture fails, run the terminal with the permissions required by your Npcap installation and check the error shown in the application. Adapter discovery and an Up status do not guarantee that packet capture permissions are available.

## Tests

Run the existing module tests from the project root, including:

```powershell
python -m agent.test_backend_client
python -m agent.test_schemas
python -m detection.test_engine
python -m detection.test_classification
python -m detection.test_persistent_dedup
python -m monitoring.test_traffic_stats
python -m monitoring.test_flow_cleanup
python -m monitoring.test_event_store
python -m monitoring.test_event_integration
python -m capture.test_capture
```

Live packet-capture validation requires a Windows machine with Npcap and suitable permissions. End-to-end backend validation additionally requires the deployed backend URL and a valid ingestion key.

## Project structure

- `agent/` - Agent identity, schemas, and backend client.
- `capture/` - Interface discovery and packet capture.
- `desktop/` - Desktop monitoring window.
- `detection/` - Detection rules and event classification.
- `monitoring/` - Traffic statistics, event storage, and live monitor.
- `installer/` - Inno Setup installer files.
- `service/` - Future Windows service implementation (not yet implemented).

## Project status

The desktop runtime and initial backend heartbeat integration are implemented on `agent/runtime-integration`. Windows service deployment, IPv6 capture, per-sensor credentials, and full end-to-end validation against the hosted backend remain future work.

## License

To be determined.
