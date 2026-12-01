
import psutil
import socket
import subprocess
import json


def get_adapter_details():
    """
    Get all Windows network adapters,
    including physical and virtual adapters.
    """

    adapters = {}

    command = """
    Get-NetAdapter -IncludeHidden |
    Select-Object Name, InterfaceDescription, Status,
    InterfaceIndex, MacAddress, InterfaceType |
    ConvertTo-Json -Compress
    """

    try:
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0 or not result.stdout.strip():
            return adapters

        data = json.loads(result.stdout)

        if isinstance(data, dict):
            data = [data]

        for adapter in data:
            name = adapter.get("Name", "Unknown")
            description = adapter.get(
                "InterfaceDescription", ""
            )

            text = f"{name} {description}".lower()

            if any(word in text for word in [
                "vmware", "vmnet"
            ]):
                adapter_type = "VMware"

            elif any(word in text for word in [
                "virtualbox", "virtual box"
            ]):
                adapter_type = "VirtualBox"

            elif any(word in text for word in [
                "hyper-v", "vethernet"
            ]):
                adapter_type = "Hyper-V"

            elif any(word in text for word in [
                "wi-fi", "wireless", "802.11"
            ]):
                adapter_type = "Wi-Fi"

            elif "ethernet" in text:
                adapter_type = "Ethernet"

            else:
                adapter_type = "Other"

            adapters[name] = {
                "type": adapter_type,
                "description": description,
                "windows_status": adapter.get("Status", "Unknown"),
                "interface_index": adapter.get("InterfaceIndex")
            }

    except (
        subprocess.SubprocessError,
        json.JSONDecodeError,
        OSError
    ) as error:
        print(f"Adapter discovery warning: {error}")

    return adapters


def get_default_route_interface_index():
    """Return the Windows interface index used by the active IPv4 default route."""
    command = (
        "Get-NetRoute -DestinationPrefix '0.0.0.0/0' "
        "| Where-Object { $_.State -eq 'Alive' } "
        "| Sort-Object RouteMetric, InterfaceMetric "
        "| Select-Object -First 1 -ExpandProperty InterfaceIndex"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0 and result.stdout.strip():
            return int(result.stdout.strip().splitlines()[0])
    except (subprocess.SubprocessError, OSError, ValueError):
        pass
    return None


def discover_interfaces():
    """
    Discover physical and virtual network interfaces.
    """

    system_interfaces = psutil.net_if_addrs()
    interface_stats = psutil.net_if_stats()

    windows_adapters = get_adapter_details()
    default_route_index = get_default_route_interface_index()

    discovered = []

    # Include adapters returned by Windows,
    # even if they do not have an IP address.
    all_names = set(system_interfaces.keys())
    all_names.update(windows_adapters.keys())

    for name in sorted(all_names):

        ipv4 = None
        mac = None

        addresses = system_interfaces.get(name, [])

        for address in addresses:

            if address.family == socket.AF_INET:
                ipv4 = address.address

            elif address.family == psutil.AF_LINK:
                mac = address.address

        stats = interface_stats.get(name)

        is_up = stats.isup if stats else False

        windows_info = windows_adapters.get(name, {})

        adapter_type = windows_info.get(
            "type", "Other"
        )

        discovered.append({
            "name": name,
            "type": adapter_type,
            "status": "Up" if is_up else "Down",
            "is_up": is_up,
            "ipv4": ipv4,
            "mac": mac,
            "description": windows_info.get(
                "description", ""
            ),
            "interface_index": windows_info.get(
                "interface_index"
            ),
            "default_route": (
                default_route_index is not None
                and windows_info.get("interface_index") == default_route_index
            )
        })

    return discovered


def print_interfaces():

    interfaces = discover_interfaces()

    print("\n")
    print("=" * 65)
    print("             TRAWIQ SENSOR AGENT")
    print("             NETWORK INTERFACES")
    print("=" * 65)

    if not interfaces:
        print("No network interfaces found.")
        return

    for index, interface in enumerate(interfaces, start=1):

        print(f"\n[{index}] {interface['name']}")
        print(f"    Type        : {interface['type']}")
        print(f"    Status      : {interface['status']}")
        print(f"    IPv4        : {interface['ipv4'] or 'N/A'}")
        print(f"    MAC         : {interface['mac'] or 'N/A'}")
        print(f"    Description : {interface['description'] or 'N/A'}")

        print("-" * 65)

    print(f"\nTotal Adapters: {len(interfaces)}")
    print("=" * 65)


if __name__ == "__main__":
    print_interfaces()
