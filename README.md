# Cybekon Insight Community

Cybekon Insight monitors a local log file for suspicious patterns, records
matching events in SQLite, and reports when a source address and rule family
reach a configurable threshold. The heuristics cover some SSH failed
logins, invalid users, SQL injection patterns, and directory traversal patterns.

## Run the monitor

These instructions apply to the `dev` branch. Use Python 3.10 or later.
Run as an unprivileged account with read access to the selected log and
write access to the local working directory.

```bash
git clone --branch dev --single-branch https://github.com/Cybekon/Cybekon-Insight.git
cd Cybekon-Insight
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

Set `LOG_FILE_PATH` in `.env` to a readable log file. The example uses
`/var/log/auth.log` on Linux. Set `THRESHOLD` to a positive integer. The
monitor counts observations per address and rule family in a five-minute
window. The threshold defaults to five.

```bash
python main.py
```

Press Ctrl+C to stop. The monitor reads new lines from the end of the selected
file and saves matching events to `db/security_events.db` relative to the
working directory. Use a working directory with access restricted to the
monitoring account because the database contains the original matching record
text.

## Supported log formats

Set `LOG_FILE_PATH` to the file you want to monitor. The monitor recognizes
the following layouts from their record structure.

- **OpenSSH authentication logs.** Supports classic syslog timestamps or
  ISO 8601 timestamps, followed by a host and the `sshd` or
  `sshd-session` service name with an optional PID. Complete OpenSSH messages
  without a syslog prefix are also supported. The rules report `Failed password`
  and `Invalid user` messages with a single-token username and a literal source
  address. Password failures require a source port. Legacy invalid-user
  messages may omit it. Successful authentication and unrelated SSH messages
  produce no detection event.
- **Apache and Nginx access logs.** Supports Common and Combined layouts with
  the source address first, a bracketed timestamp with a numeric offset, a
  quoted HTTP request with a path starting with `/`, a status code and a
  response size. Combined records also include a quoted
  referrer and user agent. Custom layouts, including added proxy columns, and
  structured JSON or web error logs are outside this format support.

Example records

```text
Oct  2 10:11:12 host sshd[42]: Failed password for alice from 2001:db8::10 port 2200 ssh2
192.0.2.10 - - [02/Oct/2026:10:11:12 +0000] "GET /index HTTP/1.1" 200 42 "-" "Example agent"
```

Web rules check the request path and individual query values after one pass
of URL decoding. They report indicators such as `UNION SELECT`,
`UNION ALL SELECT`, a quoted SQL tautology, a parent-directory segment,
or a reference to `/etc/passwd` or `/etc/shadow`. Referrers, user agents and
query parameter names are excluded. The old whole-line matching and broad
`SELECT … FROM` check were removed. Encodings that need multiple decoding
passes, server-specific log escapes in the target, request bodies and
response contents are outside detection coverage.

## Source addresses and evidence

The monitor validates the complete source field as a bare IPv4 or IPv6
literal. IPv6 is stored in compressed lowercase form. IPv4-mapped IPv6 is
stored as IPv4, so equivalent forms share the same threshold. Scoped IPv6,
hostnames, address lists, brackets, CIDR notation and address-and-port
fields are unsupported. An unbracketed valid IPv6 token is interpreted
as the entire address. The monitor performs no address lookups.

The address comes from the SSH message or the first access log field.
Proxy headers are excluded from attribution. The logged address can belong
to a proxy or reflect how the server rewrites that field. Log parsing
does not authenticate the record, and a parsed address does not establish
attacker identity. A detection is a suspicious indicator for review.

Unsupported, malformed and benign records produce no detection event.
New events keep the source record text as read, with line endings removed
and invalid UTF-8 bytes replaced.

## Correlation and event times

Each observation records the rule, rule family, canonical source address,
log source type, original evidence, UTC ingestion time, and reported
occurrence time when the record provides an unambiguous value.

| Detection rule | Rule family |
| --- | --- |
| `ssh_failed_password`, `invalid_user` | `ssh_authentication` |
| `sql_injection_attempt` | `web_sql_injection` |
| `directory_traversal` | `web_directory_traversal` |

The monitor counts observations for each canonical address and rule family
independently. Each new observation counts in the five-minute window
`(ingested_at - 5 minutes, ingested_at]`. An observation exactly five minutes
old is excluded. The upper endpoint is included. A threshold message means
the configured count was met or exceeded for that family.

The monitor captures ingestion time once per observation from the machine's
UTC wall clock. It records a valid, explicitly offset SSH or access log time
as reported occurrence time in UTC. Bare SSH messages, classic syslog with
an incomplete timestamp, timestamps without a usable offset, and malformed
timestamps in a recognized layout leave occurrence time empty. A negative
zero offset also leaves it empty. New timestamps use microsecond precision.
Delayed, out-of-order and future reported times are evidence only. The source
clock has no role in the count. Local clock adjustments can affect the window.

Identical log messages can represent separate attempts, so each ingestion
counts independently. These formats provide no reliable record identity.
Replayed or reprocessed records can count again. Replay detection will
require a way to identify and track records across reads and restarts.

## Local database compatibility

On startup SQLite adds nullable rule-family, log-source, and occurrence-time
fields and a correlation index to an existing database. Legacy events keep
their IDs, stored timestamps, rules, addresses, and evidence. They are
available for review and excluded from the new threshold because their
correlation metadata is missing. New observations enter the threshold as
they are recorded.

## Response modes

| `RESPONSE_MODE` | Behavior at the threshold |
| --- | --- |
| `monitor` (default when unset) | Report suspicious activity locally and skip firewall action. |
| `simulate` | Validate the detected address again at the response boundary and report a hypothetical block. |

An empty or unsupported value stops startup with a configuration error.
Both modes record the original detection event and report thresholds locally.
Simulation runs without firewall commands or applied rules. Live firewall
enforcement is currently unavailable. Telegram delivery is temporarily
disabled pending notification development and verification. Existing Telegram
settings have no effect on monitoring or simulation.

Older versions could include a configured bot token in notification error
output. Historical exposure is unverified. If you used Telegram with an older
version, revoke the old token through BotFather, generate a replacement, and
update any authorized consumers of that bot. Treat any retained logs that may
contain the old token as sensitive.

## Current limitations

- Linux is the intended deployment platform. Use a log file that matches
  one of the documented layouts.
- Monitoring starts at the end of one file and waits for a line ending
  before processing a new record. Restart the monitor after log rotation.
  Existing lines are skipped at startup.
- The local database retains original matching records and currently has no
  automatic retention policy.

## Run tests

With the runtime dependencies installed in the project virtual environment:

```bash
python -m pip install -r requirements-test.txt
python -m pytest tests
```

The tests use synthetic logs and temporary databases, and guard subprocess,
DNS, socket and HTTP execution. On Windows, use `.\.venv\Scripts\python.exe`
in place of `python` when the environment is inactive.
