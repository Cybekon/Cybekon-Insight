from ipaddress import IPv6Address, ip_address


def canonical_address(token: str) -> str | None:
    """Validate a bare address and normalize its identity without a lookup."""
    if "%" in token:
        return None

    try:
        address = ip_address(token)
    except ValueError:
        return None

    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)
