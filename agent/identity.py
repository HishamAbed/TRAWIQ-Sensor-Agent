
import json
import platform
import socket
import uuid
from pathlib import Path

import psutil


AGENT_NAME = "TRAWIQ Sensor Agent"
AGENT_VERSION = "1.0.0"

IDENTITY_DIRECTORY = Path.home() / ".trawiq"
IDENTITY_FILE = IDENTITY_DIRECTORY / "agent_identity.json"


def generate_agent_id():
    """
    Generate a unique agent identifier.
    """

    return f"TRAWIQ-{uuid.uuid4().hex.upper()}"


def load_or_create_agent_id():
    """
    Load the existing Agent ID or create a new one.
    """

    IDENTITY_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True
    )

    if IDENTITY_FILE.exists():
        try:
            with open(
                IDENTITY_FILE,
                "r",
                encoding="utf-8"
            ) as file:
                saved_data = json.load(file)

            agent_id = saved_data.get("agent_id")

            if isinstance(agent_id, str) and agent_id.strip():
                return agent_id

        except (json.JSONDecodeError, OSError):
            pass

    agent_id = generate_agent_id()

    saved_data = {
        "agent_id": agent_id
    }

    temporary_file = IDENTITY_FILE.with_suffix(".tmp")

    with open(
        temporary_file,
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            saved_data,
            file,
            indent=4
        )

    temporary_file.replace(IDENTITY_FILE)

    return agent_id


def get_network_interfaces():
    """
    Collect network interface information.
    """

    interfaces = []

    for name, addresses in psutil.net_if_addrs().items():
        interface_data = {
            "name": name,
            "ipv4": [],
            "ipv6": [],
            "mac": None
        }

        for address in addresses:

            if address.family == socket.AF_INET:
                interface_data["ipv4"].append(
                    address.address
                )

            elif address.family == socket.AF_INET6:
                interface_data["ipv6"].append(
                    address.address
                )

            elif getattr(address.family, "name", "") == "AF_LINK":
                interface_data["mac"] = address.address

        interfaces.append(interface_data)

    return interfaces


def get_agent_identity():
    """
    Return complete TRAWIQ Sensor Agent identity.
    """

    return {
        "agent_id": load_or_create_agent_id(),
        "agent_name": AGENT_NAME,
        "agent_version": AGENT_VERSION,
        "hostname": socket.gethostname(),
        "platform": platform.system(),
        "platform_release": platform.release(),
        "architecture": platform.machine(),
        "network_interfaces": get_network_interfaces()
    }


if __name__ == "__main__":

    identity = get_agent_identity()

    print("\n========== TRAWIQ AGENT IDENTITY ==========\n")

    print(
        json.dumps(
            identity,
            indent=4,
            ensure_ascii=False
        )
    )

    print("\n===========================================\n")

    print(f"Identity saved at: {IDENTITY_FILE}")

