
import time
import json

from capture.interfaces import discover_interfaces
from monitoring.live_monitor import LiveTrafficMonitor


def display_flows(flows):
    print("\n========== DETECTED NETWORK FLOWS ==========")

    if not flows:
        print("No network flows detected.")
        return

    for index, flow in enumerate(flows[:15], 1):
        print(f"\n--- Flow {index} ---")
        print(f"Flow ID: {flow['flow_id']}")
        print(f"Protocol: {flow['protocol']}")
        print(f"Endpoint A: {flow['endpoint_a']}")
        print(f"Endpoint B: {flow['endpoint_b']}")
        print(f"Packets: {flow['total_packets']}")
        print(f"Bytes: {flow['total_bytes']}")
        print(f"Duration: {flow['duration_seconds']} seconds")
        print(f"Packets/sec: {flow['packets_per_second']}")
        print(f"Bytes/sec: {flow['bytes_per_second']}")


def display_events(events):
    print("\n========== SECURITY EVENTS ==========")

    if not events:
        print("No security events detected.")
        return

    print(f"Total Security Events: {len(events)}")

    for index, event in enumerate(events, 1):
        print(f"\n--- Security Event {index} ---")
        print(f"Event ID: {event['event_id']}")
        print(f"Title: {event['title']}")
        print(f"Rule: {event['rule_id']}")
        print(f"Severity: {event['severity']}")
        print(f"Protocol: {event.get('protocol')}")
        print(f"Description: {event['description']}")


def display_telemetry(telemetry):
    print("\n========== TELEMETRY PAYLOAD ==========")

    print(f"Schema Version: {telemetry['schema_version']}")
    print(f"Collected At: {telemetry['collected_at']}")

    agent = telemetry["agent"]

    print("\n--- Agent Information ---")
    print(f"Agent ID: {agent['agent_id']}")
    print(f"Agent Name: {agent['agent_name']}")
    print(f"Version: {agent['agent_version']}")
    print(f"Hostname: {agent['hostname']}")
    print(f"Platform: {agent['platform']}")

    network = telemetry["network"]

    print("\n--- Network Information ---")
    print(f"Interface: {network['interface']}")
    print(f"Telemetry Flows: {len(network['flows'])}")

    print("\n--- Telemetry Validation ---")

    assert telemetry["schema_version"] == "1.0"
    assert agent["agent_id"]
    assert network["interface"]
    assert isinstance(network["flows"], list)
    assert isinstance(telemetry["security_events"], list)

    print("Schema version: VALID")
    print("Agent identity: VALID")
    print("Network interface: VALID")
    print("Flows collection: VALID")
    print("Security events collection: VALID")

    print("\n--- Complete Payload (JSON) ---")
    print(
        json.dumps(
            telemetry,
            indent=4,
            ensure_ascii=False
        )
    )


def main():
    print("\n========================================")
    print("       TRAWIQ SENSOR AGENT")
    print("       LIVE TELEMETRY TEST")
    print("========================================")

    interfaces = discover_interfaces()

    active_interfaces = [
        interface
        for interface in interfaces
        if interface.get("is_up")
        and interface.get("type") in (
            "Wi-Fi",
            "Ethernet",
            "VMware",
            "VirtualBox",
            "Hyper-V"
        )
    ]

    if not active_interfaces:
        print("\nNo active network interfaces found.")
        return

    print("\nAvailable Network Interfaces:")

    for index, interface in enumerate(active_interfaces, 1):
        print(
            f"{index}. {interface['name']} "
            f"({interface['type']}) - "
            f"{interface.get('ipv4')}"
        )

    try:
        choice = int(input("\nSelect interface number: "))

        if not 1 <= choice <= len(active_interfaces):
            print("Invalid interface selection.")
            return

    except ValueError:
        print("Please enter a valid number.")
        return

    selected = active_interfaces[choice - 1]

    monitor = LiveTrafficMonitor(
        interface=selected["name"]
    )

    print("\n========== MONITOR CONFIGURATION ==========")
    print(f"Interface: {selected['name']}")
    print(f"IPv4: {selected.get('ipv4')}")
    print("Monitoring Duration: 30 seconds")

    try:
        monitor.start()

        print("\nLive monitoring started successfully.")
        print("Generate normal network activity.")
        print("Press CTRL+C to stop early.")

        time.sleep(30)

    except KeyboardInterrupt:
        print("\nMonitoring interrupted by user.")

    except Exception as error:
        print(f"\nMonitoring error: {error}")

    finally:
        monitor.stop()

    snapshot = monitor.get_snapshot()

    print("\n========================================")
    print("           MONITORING RESULTS")
    print("========================================")

    print("\n========== CAPTURE SUMMARY ==========")
    print(snapshot["capture_stats"])

    print("\n========== TRAFFIC SUMMARY ==========")
    print(snapshot["traffic_summary"])

    display_flows(snapshot["flows"])

    display_events(snapshot["security_events"])

    display_telemetry(snapshot["telemetry"])

    print("\n========== DETECTION ENGINE STATUS ==========")
    print(snapshot["detection_status"])

    print("\n========================================")
    print("      LIVE TELEMETRY TEST COMPLETED")
    print("========================================")


if __name__ == "__main__":
    main()
