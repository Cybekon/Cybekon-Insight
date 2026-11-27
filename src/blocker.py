from ipaddress import ip_address
from typing import Literal


def simulate_block(address: str) -> Literal["simulated", "invalid_address"]:
    """Validate a hypothetical block target without accessing the firewall."""
    try:
        ip_address(address)
    except ValueError:
        return "invalid_address"
    return "simulated"
