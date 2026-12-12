# TRAWIQ Sensor Agent

**TRAWIQ Sensor Agent** is the Windows endpoint companion to [TRAWIQ Security](https://trawiq-security.vercel.app/). It captures network traffic visible to a selected adapter, decodes packet headers, builds bidirectional flows, detects basic traffic anomalies, and reports sensor telemetry to the TRAWIQ backend.

- **Main platform:** https://trawiq-security.vercel.app/
- **Main project repository:** https://github.com/HishamAbed/trawiq-security
- **Sensor Agent repository:** https://github.com/HishamAbed/TRAWIQ-Sensor-Agent

## What it does

- Discovers physical and virtual network adapters, including Wi-Fi, Ethernet, and VMware adapters.
- Selects the active/default-route adapter and supports adapter refresh and selection.
- Captures packets through Scapy/Npcap on Windows.
- Decodes packet metadata and protocol layers, including Ethernet/VLAN, IPv4/IPv6, ARP, TCP, UDP, ICMP, DNS, and other layers supported by Scapy.
- Displays packet and byte counters, traffic rates, active bidirectional flows, and recent security events in a PySide6 desktop interface.
- Aggregates packets into flows and calculates packet/byte counts and rates.
- Detects basic anomalies using configurable-style threshold rules: high packet rate, high bandwidth, and high packet volume.
- Stores a persistent Agent ID and local security-event history under the user's `.trawiq` directory.
- Sends sensor heartbeats and recent packet-header metadata to the TRAWIQ Security backend.

Detection events are investigation signals, not confirmation that an attack has occurred. Capture visibility depends on the selected adapter, driver support, permissions, and traffic observable by that interface.

## How it connects to TRAWIQ Security

The default backend is the existing TRAWIQ deployment:

`https://trawiq-security.vercel.app`

On first launch, if the Agent has no saved per-device credential, it starts browser-assisted pairing:

1. The Agent requests a short-lived pairing session from the backend.
2. It opens the TRAWIQ dashboard in the default browser.
3. The customer signs in and authorizes the pending sensor from the dashboard.
4. The Agent polls for authorization and exchanges the one-time enrollment code for a unique per-device sensor credential.
5. The credential is stored in the current Windows user's credential vault through `keyring`.

No shared API key or enrollment code needs to be copied into the installer. A customer must have an active TRAWIQ account session in the browser to authorize the device. The desktop application also provides a **Re-enroll sensor** action for replacing a revoked or lost device credential; stop monitoring before re-enrolling.

For legacy/demo or local development only, the Agent can use environment overrides:

- `TRAWIQ_BACKEND_URL` — backend base URL; defaults to the deployed TRAWIQ URL.
- `TRAWIQ_SENSOR_KEY` — per-device sensor credential.
- `TRAWIQ_INGEST_API_KEY` — legacy ingestion credential.

The Agent requires HTTPS for remote backend connections. Plain HTTP is accepted only for localhost development. Never commit credentials, put them in source files, or embed them in the installer.

### Telemetry

While monitoring is active, the Agent sends a heartbeat every two seconds to:

`POST /api/v1/sensors/heartbeat`

The request uses `X-TRAWIQ-SENSOR-KEY` for a per-device credential (or the legacy `X-TRAWIQ-INGEST-KEY` header for legacy setups). Heartbeats include the persistent sensor ID, hostname, adapter inventory, active adapter, capture state, packet/byte counters, rates, and up to 100 recent packet summaries.

The packet summaries contain header/layer metadata only. Application payload contents are not sent. When monitoring stops, the Agent attempts to send a final `stopped` heartbeat. Temporary backend/network errors are reported in the UI and do not intentionally terminate local packet capture.

The heartbeat contract is maintained by the main backend. See [API contracts](https://github.com/HishamAbed/trawiq-security/blob/main/backend/docs/API_CONTRACTS.md).

## Runtime architecture

```text
Windows Network Adapter
        |
        v
 Scapy / Npcap Capture
        |
        v
 Packet Decoder
        |
        v
 Traffic Flow Statistics
        |
        +------> Rule-Based Detection
        |                 |
        |                 v
        |          Local Event Store
        |
        v
 PySide6 Desktop Monitor
        |
        v
 Backend Telemetry Publisher
        |
        v
 TRAWIQ Security API
        |
        v
 Database and SOC Dashboard
```

## Repository layout

```text
TRAWIQ-Sensor-Agent/
├── .github/workflows/    # Windows build and automated test workflows
├── agent/                # Entry point, identity, schemas, backend client
├── capture/              # Adapter discovery, packet capture, packet decoder
├── desktop/              # PySide6 desktop application and interface
├── detection/            # Rule engine, event classification
├── installer/            # Inno Setup installer definition
├── monitoring/           # Flow statistics, event storage, live monitor
├── DEVELOPMENT.md        # Maintainer/developer notes
├── requirements.txt      # Python runtime dependencies
└── README.md
```

## Requirements

- Windows 10 or Windows 11 (primary runtime target).
- Python 3.12+ for source development.
- Npcap installed for live packet capture on Windows.
- Administrator/elevated permissions may be required depending on the Npcap installation and adapter.

Dependencies are pinned or bounded in `requirements.txt`.

## Run from source

Open PowerShell in the repository directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m agent.main
```

The desktop application discovers adapters and selects the active default-route adapter when available. The monitoring interface lets the user stop monitoring before changing or refreshing the adapter.

## Build the Windows installer

The supported GitHub Actions workflow is **Build TRAWIQ Sensor Agent for Windows** (`.github/workflows/build-agent-windows.yml`). It builds the application folder with PyInstaller, compiles the Inno Setup installer, and publishes both outputs as workflow artifacts.

To build locally after installing the dependencies and PyInstaller:

```powershell
python -m pip install pyinstaller
pyinstaller --noconfirm --clean --onedir --uac-admin --name TRAWIQ-Sensor-Agent --paths . --collect-all keyring --collect-all scapy agent\main.py
```

Then compile `installer/TRAWIQ-Sensor-Agent.iss` with Inno Setup 6. The installer creates Start Menu and Desktop shortcuts and can launch the Agent after installation.

## Tests

Run the module tests from the repository root:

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

Automated CI also compiles the Python modules and runs the packet-decoder and backend-client tests. Live capture and full hosted-backend pairing should additionally be validated on a Windows machine with Npcap and a signed-in TRAWIQ customer account.

## Current scope

Implemented in the desktop runtime: adapter discovery/selection, packet capture and decoding, flow statistics, threshold-based anomaly events, local event persistence, browser-assisted customer pairing, per-device credential storage, and periodic backend heartbeat telemetry.

A Windows Service/always-on background service is **not implemented**. The current supported experience is the interactive desktop application. The installer does not turn the Agent into a Windows Service.

## License

To be determined.
