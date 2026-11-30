# TRAWIQ Sensor Agent

A lightweight network monitoring agent developed as part of the TRAWIQ Security project.

## Purpose

The agent discovers available network interfaces, captures packets from a selected interface, monitors network traffic, and detects basic suspicious traffic patterns.

## Features

- Physical and virtual network interface discovery.
- Desktop interface selection.
- Live packet capture using Scapy.
- Bidirectional network flow monitoring.
- Basic suspicious traffic detection.
- Security event classification.
- Persistent event storage.
- Stable agent identity.
- Structured telemetry generation.

## Project Structure

- `agent/` - Agent identity and telemetry schemas.
- `capture/` - Interface discovery and packet capture.
- `desktop/` - Desktop interface selection.
- `detection/` - Detection rules and event classification.
- `monitoring/` - Traffic statistics and event storage.
- `service/` - Windows service components.
- `installer/` - Installer-related files.

## Requirements

- Python 3.14+
- Windows
- Npcap for packet capture on Windows.
- Dependencies listed in `requirements.txt`.

## Installation

Clone the repository:

    git clone https://github.com/HishamAbed/TRAWIQ-Sensor-Agent.git
    cd TRAWIQ-Sensor-Agent

Create a virtual environment:

    python -m venv .venv
    .venv\Scripts\activate

Install dependencies:

    python -m pip install -r requirements.txt

## Tests

Run tests from the project root using commands such as:

    python -m detection.test_engine
    python -m detection.test_classification
    python -m detection.test_persistent_dedup
    python -m monitoring.test_traffic_stats
    python -m monitoring.test_flow_cleanup
    python -m monitoring.test_event_store
    python -m monitoring.test_event_integration
    python -m capture.test_capture
    python -m agent.test_schemas

Packet capture may require administrator privileges and a compatible Npcap installation.

## Backend Integration

The agent is designed to integrate with the main TRAWIQ Security platform. Backend communication will be implemented after the backend API contract is defined.

## Project Status

The core monitoring and detection components are under development. Application startup, desktop integration, Windows service deployment, and backend communication are not yet finalized.

## License

To be determined.
