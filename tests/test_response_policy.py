import pytest

from src.correlation import ThresholdDecision
from src.detector import DetectionEngine
from src.response_policy import (
    MAX_PROTECTED_NETWORKS, Attribution, DecisionReason, ResponseMode, ResponsePolicy,
    parse_protected_networks,
)


AT_THRESHOLD = ThresholdDecision(2, 2)


@pytest.mark.parametrize(
    ("mode", "source", "attested", "attribution", "reason"),
    [
        (ResponseMode.MONITOR, "openssh", True, Attribution.OPERATOR_ATTESTED, DecisionReason.MONITOR_ONLY),
        (ResponseMode.SIMULATE, "openssh", False, Attribution.UNVERIFIED, DecisionReason.ATTRIBUTION_UNVERIFIED),
        (ResponseMode.SIMULATE, "openssh", True, Attribution.OPERATOR_ATTESTED, DecisionReason.SIMULATION_ELIGIBLE),
        (ResponseMode.SIMULATE, "web_access", True, Attribution.AMBIGUOUS, DecisionReason.ATTRIBUTION_AMBIGUOUS),
        (ResponseMode.SIMULATE, "unknown", True, Attribution.UNVERIFIED, DecisionReason.ATTRIBUTION_UNVERIFIED),
    ],
)
def test_response_authorization_and_attribution_are_independent(mode, source, attested, attribution, reason):
    policy = ResponsePolicy(mode, local_ssh_attested=attested)
    decision = policy.evaluate("192.0.2.10", source, AT_THRESHOLD)

    assert decision.mode is mode
    assert decision.attribution is attribution
    assert decision.reason is reason
    assert decision.eligible_for_simulation is (reason is DecisionReason.SIMULATION_ELIGIBLE)
    assert decision == policy.evaluate("192.0.2.10", source, AT_THRESHOLD)
    assert policy.evaluate("192.0.2.10", source, ThresholdDecision(1, 2)).reason is DecisionReason.BELOW_THRESHOLD


@pytest.mark.parametrize(
    ("source", "canonical"),
    [
        ("192.0.2.10", "192.0.2.10"),
        ("::FFFF:C000:020A", "192.0.2.10"),
        ("2001:0DB8:0000::000A", "2001:db8::a"),
        ("10.0.0.1", "10.0.0.1"),
        ("fd00::1", "fd00::1"),
    ],
)
def test_literal_targets_are_canonical_and_private_space_requires_explicit_protection(source, canonical):
    policy = ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True)
    decision = policy.evaluate(source, "openssh", AT_THRESHOLD)
    assert decision.address == canonical
    assert decision.eligible_for_simulation


@pytest.mark.parametrize(
    "source",
    ["999.0.2.10", "192.000.2.10", "2001:db8::g", "fe80::1%eth0", "127.0.0.1/32", "[::1]", "host.test"],
)
def test_invalid_addresses_are_rejected_at_policy_boundary(source):
    decision = ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True).evaluate(
        source, "openssh", AT_THRESHOLD,
    )
    assert decision.reason is DecisionReason.INVALID_ADDRESS
    assert decision.address is None
    assert not decision.eligible_for_simulation


@pytest.mark.parametrize(
    "source",
    ["127.0.0.2", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "169.254.0.3", "fe80::1",
     "255.255.255.255", "::ffff:127.0.0.4", "::ffff:169.254.0.3"],
)
def test_protected_classes_take_precedence_over_simulation_and_attribution(source):
    for mode in ResponseMode:
        policy = ResponsePolicy(mode, local_ssh_attested=True)
        decision = policy.evaluate(source, "web_access", AT_THRESHOLD)
        assert decision.reason is DecisionReason.PROTECTED_ADDRESS
        assert not decision.eligible_for_simulation


@pytest.mark.parametrize(
    ("source", "protected", "withheld"),
    [
        ("192.0.2.10", "192.0.2.0/24", True),
        ("::ffff:192.0.2.10", "192.0.2.10", True),
        ("192.0.2.10", "::ffff:c000:0200/120", True),
        ("192.0.2.10", "::/0", True),
        ("2001:db8:1::ff", "198.51.100.5, 2001:0DB8:0001::/48", True),
        ("2001:db8:2::ff", "2001:db8:1::/48", False),
        ("192.0.2.11", "::ffff:192.0.2.10", False),
    ],
)
def test_protected_networks_match_normalized_sources(source, protected, withheld):
    policy = ResponsePolicy(ResponseMode.SIMULATE, parse_protected_networks(protected), True)
    assert policy.evaluate(source, "openssh", AT_THRESHOLD).eligible_for_simulation is not withheld


@pytest.mark.parametrize(
    "setting",
    ["192.0.2.1/24", "2001:db8::1/64", "192.0.2.7/255.255.255.255", "fe80::1%eth0",
     "192.0.2.0/33", "::/129", "192.0.2.0/٢٤", "host.test", "192.0.2.10,", ",",
     ",".join(["192.0.2.10"] * (MAX_PROTECTED_NETWORKS + 1)), " " * 4097],
)
def test_protection_list_rejects_malformed_or_oversized_input(setting):
    with pytest.raises(ValueError, match="RESPONSE_PROTECTED_NETWORKS") as error:
        parse_protected_networks(setting)
    assert setting not in str(error.value)


def test_forwarded_address_text_cannot_supply_trusted_source_attribution():
    line = (
        '192.0.2.10 - - [02/Oct/2026:10:11:12 +0000] "GET /a/../b HTTP/1.1" '
        '404 0 "-" "X-Forwarded-For: 198.51.100.7"'
    )
    event = DetectionEngine().detect(line)
    assert event is not None
    policy = ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True)
    decision = policy.evaluate(event.ip, event.log_source, AT_THRESHOLD)
    assert decision.address == "192.0.2.10"
    assert decision.attribution is Attribution.AMBIGUOUS
    assert decision.reason is DecisionReason.ATTRIBUTION_AMBIGUOUS
