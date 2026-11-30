
import time

from capture.interfaces import discover_interfaces
from capture.packet_capture import PacketCapture


def display_packet(packet):

    print(
        f"[{packet['protocol']}] "
        f"{packet['source_ip']} -> "
        f"{packet['destination_ip']} "
        f"| Size: {packet['packet_size']} bytes"
    )


def main():

    interfaces = discover_interfaces()

    active_interfaces = [
        item for item in interfaces
        if item["is_up"]
        and item["type"] in [
            "Wi-Fi",
            "Ethernet",
            "VMware",
            "VirtualBox",
            "Hyper-V"
        ]
    ]

    if not active_interfaces:

        print("No active supported interfaces found.")
        return

    print("\nAvailable interfaces:\n")

    for index, interface in enumerate(
        active_interfaces,
        start=1
    ):

        print(
            f"{index}. {interface['name']} "
            f"({interface['type']})"
        )

    try:

        choice = int(
            input("\nChoose interface number: ")
        )

        if choice < 1 or choice > len(active_interfaces):
            print("Invalid selection.")
            return

    except ValueError:

        print("Please enter a valid number.")
        return

    selected = active_interfaces[choice - 1]

    capture = PacketCapture(
        interface=selected["name"],
        callback=display_packet
    )

    try:

        capture.start()

        print("\nCapturing packets for 30 seconds...")
        print("Generate normal network traffic to test.")
        print("Press Ctrl+C to stop early.\n")

        start_time = time.time()

        while time.time() - start_time < 30:

            time.sleep(1)

        capture.stop()

    except KeyboardInterrupt:

        capture.stop()

    print("\n========== CAPTURE SUMMARY ==========")

    stats = capture.get_stats()

    for key, value in stats.items():

        print(f"{key}: {value}")

    print("=====================================")


if __name__ == "__main__":
    main()
