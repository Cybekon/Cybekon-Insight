from typing import Literal

from src.addresses import canonical_address


def simulate_block(address: str) -> Literal["simulated", "invalid_address"]:
    """Validate a hypothetical block target without accessing the firewall."""
    if canonical_address(address) is None:
        return "invalid_address"
    return "simulated"
