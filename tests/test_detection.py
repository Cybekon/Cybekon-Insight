import pytest

from src.blocker import simulate_block
from src.detector import DetectionEngine
from src.log_parser import parse_ssh, parse_web


def access_log(source, target, suffix=""):
    return (
        f'{source} - - [02/Oct/2026:10:11:12 +0000] '
        f'"GET {target} HTTP/1.1" 200 42{suffix}'
    )


@pytest.mark.parametrize(
    ("source", "canonical"),
    [
        ("192.0.2.10", "192.0.2.10"),
        ("2001:db8::10", "2001:db8::10"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0010", "2001:db8::10"),
        ("::ffff:192.0.2.10", "192.0.2.10"),
        ("0:0:0:0:0:FFFF:C000:020A", "192.0.2.10"),
    ],
)
def test_canonical_addresses_in_both_source_layouts(source, canonical):
    ssh = f"Oct  2 10:11:12 test-host sshd[42]: Failed password for alice from {source} port 2200 ssh2"
    web = access_log(source, "/assets/../example.txt")

    engine = DetectionEngine()
    assert engine.analyze(ssh) == {"rule": "ssh_failed_password", "ip": canonical, "message": ssh}
    assert engine.analyze(web) == {"rule": "directory_traversal", "ip": canonical, "message": web}
    assert simulate_block(source) == "simulated"


@pytest.mark.parametrize(
    "source",
    [
        "999.0.2.10",
        "192.0.2",
        "192.000.2.10",
        "192.0.2.10trail",
        "192.0.2.10,",
        "192.0.2.10:2200",
        "2001:db8:::10",
        "2001:db8::10tail",
        "fe80::1%eth0",
        "[2001:db8::10]:2200",
        "192.0.2.10/32",
        "localhost",
        "2130706433",
        "-",
    ],
)
def test_invalid_literals_are_rejected_by_both_parsers_and_simulation(source):
    ssh = f"Invalid user alice from {source} port 2200"
    web = access_log(source, "/assets/../example.txt")

    assert parse_ssh(ssh) is None
    assert parse_web(web) is None
    assert DetectionEngine().analyze(ssh) is None
    assert DetectionEngine().analyze(web) is None
    assert simulate_block(source) == "invalid_address"


@pytest.mark.parametrize(
    ("line", "rule"),
    [
        (
            "2026-10-02T10:11:12.123456+02:00 test-host sshd-session[43]: "
            "Invalid user bob from 192.0.2.10 port 2201 [preauth]",
            "invalid_user",
        ),
        ("Invalid user bob from 192.0.2.10", "invalid_user"),
        (
            "Failed password for invalid user bob from 192.0.2.10 port 2201 ssh2",
            "ssh_failed_password",
        ),
    ],
)
def test_ssh_message_categories(line, rule):
    assert DetectionEngine().analyze(line) == {
        "rule": rule,
        "ip": "192.0.2.10",
        "message": line,
    }


def test_successful_ssh_authentication_is_parsed_but_is_benign():
    line = (
        "Oct  2 10:11:12 test-host sshd[42]: "
        "Accepted publickey for alice from 192.0.2.10 port 2200 ssh2: synthetic fingerprint"
    )
    assert parse_ssh(line).action == "Accepted publickey"
    assert DetectionEngine().analyze(line) is None


@pytest.mark.parametrize(
    "line",
    [
        None,
        "",
        "Oct  2 10:11:12 test-host other[42]: Invalid user bob from 192.0.2.10 port 2201",
        "Oct  2 10:11:12 test-host sshd[42]: note: Invalid user bob from 192.0.2.10 port 2201",
        "Oct  2 10:11:12 test-host sshd[42]: session opened for user alice",
        "Failed password for alice from 192.0.2.10",
        "Invalid user bob from 192.0.2.10 port 65536",
        "Invalid user bob from 192.0.2.10 trailing text",
        "192.0.2.10 arbitrary log text with /etc/passwd",
        '192.0.2.10 - - [02/Oct/2026:10:11:12 +0000] "GET /assets/../example.txt" 200 42',
        access_log("192.0.2.10", "/assets/../example.txt", ' "-"'),
        access_log("192.0.2.10", "/assets/../example.txt", ' "-" "-" "203.0.113.10"'),
    ],
)
def test_unsupported_or_malformed_records_do_not_trigger(line):
    assert DetectionEngine().analyze(line) is None


@pytest.mark.parametrize(
    ("target", "rule"),
    [
        ("/search?q=UnIoN+SELECT+example", "sql_injection_attempt"),
        ("/search?q=UNION%20ALL%20SELECT%20example", "sql_injection_attempt"),
        ("/search?q=or+%271%27%3D%271%27", "sql_injection_attempt"),
        ("/test/%2e%2e/example.txt", "directory_traversal"),
        ("/docs?file=..%5Cexample.txt", "directory_traversal"),
        ("/docs?file=%2Fetc%2Fshadow", "directory_traversal"),
        ("/docs/../example.txt?q=union+select+example", "sql_injection_attempt"),
    ],
)
def test_web_indicators_only_use_request_fields_and_preserve_evidence(target, rule):
    suffix = r' "-" "Synthetic \"agent\" X-Forwarded-For=203.0.113.10"'
    record = access_log("192.0.2.10", target, suffix)
    assert DetectionEngine().analyze(record + "\r\n") == {
        "rule": rule,
        "ip": "192.0.2.10",
        "message": record,
    }


@pytest.mark.parametrize(
    "target",
    [
        "/",
        "/search?q=select+books+from+the+catalog",
        "/search?q=union&verb=select",
        "/search?union+select=example",
        "/reports/passwd-policy",
        "/docs?file=%2Fetc%2Fpasswd-policy",
        "/docs?file=%252e%252e%252fexample.txt",
    ],
)
def test_benign_request_ignores_indicators_in_referer_and_user_agent(target):
    record = access_log(
        "192.0.2.10",
        target,
        ' "https://example.invalid/../etc/passwd" "UNION SELECT X-Forwarded-For=203.0.113.10"',
    )

    assert parse_web(record).target == target
    assert DetectionEngine().analyze(record) is None
