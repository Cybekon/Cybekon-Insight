from dataclasses import dataclass
from enum import Enum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network

from src.addresses import canonical_address
from src.correlation import ThresholdDecision


POLICY_VERSION = 1
MAX_PROTECTED_NETWORKS = 64
_BROADCAST = IPv4Address("255.255.255.255")


class ResponseMode(str, Enum):
    MONITOR = "monitor"
    SIMULATE = "simulate"


class Attribution(str, Enum):
    UNVERIFIED = "unverified"
    AMBIGUOUS = "ambiguous"
    OPERATOR_ATTESTED = "operator_attested"


class DecisionReason(str, Enum):
    BELOW_THRESHOLD = "below_threshold"
    INVALID_ADDRESS = "invalid_address"
    PROTECTED_ADDRESS = "protected_address"
    MONITOR_ONLY = "monitor_only"
    ATTRIBUTION_UNVERIFIED = "attribution_unverified"
    ATTRIBUTION_AMBIGUOUS = "attribution_ambiguous"
    SIMULATION_ELIGIBLE = "simulation_eligible"


@dataclass(frozen=True)
class ResponseDecision:
    mode: ResponseMode
    attribution: Attribution
    reason: DecisionReason
    address: str | None

    @property
    def eligible_for_simulation(self) -> bool:
        return (
            self.mode is ResponseMode.SIMULATE
            and self.reason is DecisionReason.SIMULATION_ELIGIBLE
        )


def parse_protected_networks(setting: str) -> tuple[IPv4Network | IPv6Network, ...]:
    """Parse bounded literal addresses and strict CIDRs without resolving names."""
    error = (
        f"RESPONSE_PROTECTED_NETWORKS must contain at most {MAX_PROTECTED_NETWORKS} "
        "comma-separated IP addresses or CIDRs with no host bits."
    )
    if len(setting) > 4096:
        raise ValueError(error)
    if not setting.strip():
        return ()
    entries = setting.split(",")
    if len(entries) > MAX_PROTECTED_NETWORKS:
        raise ValueError(error)

    networks = []
    for entry in entries:
        address, slash, prefix = entry.strip().partition("/")
        if "%" in address or (slash and (not prefix.isascii() or not prefix.isdecimal())):
            raise ValueError(error)
        try:
            networks.append(ip_network(entry.strip(), strict=True))
        except ValueError:
            raise ValueError(error) from None
    return tuple(networks)


def is_protected_address(
    address: IPv4Address | IPv6Address,
    networks: tuple[IPv4Network | IPv6Network, ...],
) -> bool:
    """Evaluate protections for a canonical address."""
    if (
        address.is_loopback or address.is_unspecified or address.is_multicast
        or address.is_link_local or address == _BROADCAST
    ):
        return True
    # A configured IPv6 range can protect the mapped spelling of an IPv4 target.
    mapped = IPv6Address(f"::ffff:{address}") if isinstance(address, IPv4Address) else address
    return any(address in network or mapped in network for network in networks)


@dataclass(frozen=True)
class ResponsePolicy:
    mode: ResponseMode = ResponseMode.MONITOR
    protected_networks: tuple[IPv4Network | IPv6Network, ...] = ()
    local_ssh_attested: bool = False

    def evaluate(
        self, source: str, log_source: str, correlation: ThresholdDecision,
    ) -> ResponseDecision:
        """Evaluate a log claim for simulation without granting actual execution."""
        attribution = Attribution.UNVERIFIED
        if log_source == "web_access":
            attribution = Attribution.AMBIGUOUS
        elif log_source == "openssh" and self.local_ssh_attested:
            attribution = Attribution.OPERATOR_ATTESTED

        address = canonical_address(source)
        if not correlation.reached:
            reason = DecisionReason.BELOW_THRESHOLD
        elif address is None:
            reason = DecisionReason.INVALID_ADDRESS
        elif is_protected_address(ip_address(address), self.protected_networks):
            reason = DecisionReason.PROTECTED_ADDRESS
        elif self.mode is not ResponseMode.SIMULATE:
            reason = DecisionReason.MONITOR_ONLY
        elif attribution is Attribution.AMBIGUOUS:
            reason = DecisionReason.ATTRIBUTION_AMBIGUOUS
        elif attribution is Attribution.UNVERIFIED:
            reason = DecisionReason.ATTRIBUTION_UNVERIFIED
        else:
            reason = DecisionReason.SIMULATION_ELIGIBLE
        return ResponseDecision(self.mode, attribution, reason, address)
