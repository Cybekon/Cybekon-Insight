# Cybekon Insight Community

Cybekon Insight monitors a local log file for suspicious patterns, records
matching events in SQLite, and reports when a source address and rule family
reach a configurable threshold. The heuristics cover some SSH failed
logins, invalid users, SQL injection patterns, and directory traversal patterns.

## Install and run

The Community development package targets Linux with Python 3.10 or
later. Windows supports local development and tests. Run the monitor
as an unprivileged user with read access to the selected log and
exclusive control of its local state directory.

From a reviewed Community source revision, build and install into
user-owned virtual environments:

```bash
python3 -m venv "$HOME/.local/venvs/cybekon-build"
python3 -m venv "$HOME/.local/venvs/cybekon-insight"
build_python="$HOME/.local/venvs/cybekon-build/bin/python"
app_bin="$HOME/.local/venvs/cybekon-insight/bin"
"$build_python" -m pip wheel --no-deps --wheel-dir dist .
"$app_bin/python" -m pip install dist/cybekon_insight-1.1.0.dev0-py3-none-any.whl
"$app_bin/python" -m pip check
```

The build backend is setuptools 78.1.1. The runtime dependency is pinned
in `requirements.txt`. For an offline build and installation, use a
reviewed local wheel directory containing the pinned build and runtime
dependencies, and pass `--no-index --find-links /absolute/wheelhouse`
to the pip commands. Record the source revision, tool versions, dependency
hashes and built wheel hash together. The Python wheel includes package
code, dashboard assets, executable metadata and the Apache 2.0 license.
Use the reviewed source revision for the service and configuration examples.

The Apache 2.0 license applies to the source code. The Cybekon Insight
wordmark and favicon have separate [artwork terms](LICENSE-ARTWORK).

Run the installed monitor from any directory:

```bash
export LOG_FILE_PATH=/var/log/cybekon/input.log
state_dir="$HOME/.local/state/cybekon-insight"
mkdir -p -m 700 "$state_dir"
"$app_bin/cybekon-monitor" --state-dir "$state_dir"
```

The command takes its settings from the process environment and requires
absolute log and state paths. It performs no automatic `.env` discovery.
Use [the environment example](examples/monitor.conf) as a settings
reference. `THRESHOLD` defaults to five. `RESPONSE_MODE` defaults to
`monitor`, and `simulate` is available for explicitly eligible events.
`NOTIFICATION_MODE=queue` opts into local notification intents.
Real Telegram delivery and firewall enforcement are unavailable.

The state directory contains `security_events.db` and may contain
SQLite sidecars and notification locks. Keep the directory and its
parents trusted, restrict access to the original matching log records
stored in SQLite, and use one monitor per state database. On Linux,
new state directories and the database use modes 0700 and 0600
respectively. The service example sets a restrictive umask. The response
recovery snapshot has its own separate, mock-only lifecycle and is
outside this state path contract.

Press Ctrl+C or send SIGTERM on Linux before removing or replacing the
package. Check the shutdown result before backing up state. Keep
SQLite state and any sidecars together under a consistent offline
backup or SQLite backup procedure. To reuse an existing state directory,
back it up and explicitly pass its absolute path. Monitor startup
validates state and applies supported schema upgrades to that database.
Use `"$app_bin/python" -m pip uninstall cybekon-insight` to remove the
installed package and commands. Existing configuration and state stay
on disk. Review their retention separately.

### Development checkout

The checkout workflow uses the `dev` branch and writes to the
local working directory.

```bash
git clone --branch dev --single-branch https://github.com/Cybekon/Cybekon-Insight.git
cd Cybekon-Insight
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

Set `LOG_FILE_PATH` in `.env` to a readable log file. The example uses
`/var/log/auth.log` on Linux. The monitor counts observations per address
and rule family in a five-minute window.

```bash
python main.py
```

Press Ctrl+C to stop. The monitor reads new lines from the end of the selected
file on first open and saves matching events to `db/security_events.db`
relative to the working directory. Use a working directory with access
restricted to the monitoring account. The database contains original matching
record text and the local checkpoint.

## Local dashboard and management API

The installed `cybekon-api` command runs separately from the monitor as
an unprivileged Linux process. It listens only on IPv4 loopback at
`127.0.0.1:8765` by default. Choose another local port with `--port`
(1024–65535). The API forwards authenticated data requests to a local
systemd socket-activated reader. The API can serve the sign-in page while
the reader or the monitor database is unavailable.

Use the [candidate socket and service profiles](examples/cybekon-insight-reader.socket)
with the [reader unit](examples/cybekon-insight-reader.service) and
[API unit](examples/cybekon-insight-api.service) as deployment inputs.
The Lane B candidate requires separate accounts and primary groups for
the API, reader and monitor. The monitor owns a dedicated publication
directory at `/run/cybekon-insight-publication` with the reader's group
and mode `2750`. The reader has no supplementary groups. Its unit mounts
the publication read-only and denies access to the private monitor state.
The API cannot open either directory. Systemd owns
`/run/cybekon-insight-reader.sock` and grants connection access to the
API group.

The [Lane B monitor drop-in](examples/cybekon-insight-monitor-lane-b.conf)
enables the publisher for a fresh synthetic state directory. The monitor
connects to the [coordination socket](examples/cybekon-insight-coordinator.socket),
which permits only the monitor group to connect. The reader accepts the
monitor's kernel identity and passes prepared replies through that
connection. The monitor verifies the API connection and enqueues its
reply only while the matching generation is live. HTTP delivery is
qualified separately.

The private database has one supervised monitor writer. The publisher
tracks bounded appends and scheduled maintenance and exposes only
sanitized fields. Unclassified writes, lost authority and expiry fence
replies. The publisher keeps the 64 MiB image limit, one-second
generation age and 100 ms reader deadline. The writer marker persists
across shutdown. A restart can continue monitoring with management data
unavailable pending a verified handoff. This opt-in profile requires
installed qualification before deployment.

Keep the token out of shell tracing, process arguments and URLs.
With that socket and credential provisioned, the command for the API
account is:

```bash
operator_dir=/etc/cybekon-insight-api
"$app_bin/cybekon-api" --reader-socket /run/cybekon-insight-reader.sock --credential-file "$operator_dir/token"
```

Both paths must be absolute. The token must contain 64 lowercase hex
digits with an optional newline. The API requires a regular, singly
linked token file owned by the API account, mode 0600 or 0400, in its
private directory. Keep parent directories trusted. To rotate, atomically
replace the file with a freshly generated private file in the same directory.
The API rechecks the file when processing credentials. A changed token or
an unavailable or unsafe credential file invalidates all sessions.

Open `http://127.0.0.1:8765/` in a current desktop browser on the same host
and enter the provisioned token. Use the exact IP and configured port.
The dashboard works offline with bundled assets. Overview shows counts
for retained histories and the newest observations with their recorded
response decisions when available. It displays the last successful
refresh in UTC and marks a displayed snapshot stale after a failed
refresh. Observations, Response Decisions and Notifications offer filters
and cursor pagination. System Health reports API reachability, database
access, schema and recent timestamps. Monitor liveness is unknown. Live
provider health and actual firewall enforcement are unavailable. The
dashboard refreshes on request. An open page detects credential rotation
on its next request.

Browser sessions expire 15 minutes after sign-in, regardless of activity.
The process keeps at most 16 sessions and removes expired entries on a
successful credential check for sign-in. At capacity, sign out of another
session or wait for expiry. Sign out revokes the current session and clears
its cookie. Restarting the process revokes every session. The operator
token stays out of URLs and browser storage. Browser sign-in and sign-out
use POST, the exact dashboard origin and a custom request header.

Non-browser clients can continue to use `Authorization: Bearer …`. For
example, with shell tracing disabled, pass the header to curl through
standard input:

```bash
{ printf 'Authorization: Bearer '; cat "$operator_dir/token"; } |
  curl --noproxy '*' --header @- http://127.0.0.1:8765/api/v1/health
```

| GET endpoint | Response |
| --- | --- |
| `/api/v1/overview` | `latest_observation`, `latest_decision` and `latest_notification`. Each is the highest-ID retained record or null. |
| `/api/v1/overview?detail=dashboard` | Bounded retained counts, database readability and up to eight recent observations with decisions linked by observation ID. |
| `/api/v1/observations` | Observation ID, ingestion time, rule, rule family, source address and log source. |
| `/api/v1/decisions` | Observation ID, decision time, source address, rule family, threshold context, mode, decision, reason and simulation outcome. |
| `/api/v1/notifications` | Intent and observation IDs, rule family, delivery state, attempt count, timestamps and a known failure category when applicable. |
| `/api/v1/health` | Readable database and schema version. Monitor liveness is unknown. Live provider health and firewall enforcement are unavailable. |

List responses contain `items` and `next_before_id`. Rows are ordered by
descending ID (`observation_id` for decisions). Use `limit` from 1 to 50
(default 25), and pass the previous `next_before_id` as `before_id` to
continue with the same filters. Filter lists by `rule_family`, decision
history by `outcome`, and notifications by `state`. Values use the stored
rule-family and outcome codes. A filtered page examines at most 200
rows plus one lookahead, so it may be empty and still have a continuation.
Null means the end of the currently retained records.
Pages reflect separate snapshots. Inserts and retention can change
the view between requests. The dashboard detail query examines up to
501 of the highest-ID retained records per history in one transaction.
Counts describe retained history when `complete` is true. When a history
reaches the cap, its counts are lower bounds and `complete` is false.
The counts cover no time window and provide no lifetime totals. A failed
snapshot returns a sanitized error with no counts.

The reader shares the trusted monitor identity. Its service mounts the
monitor state read-only and opens a short query-only transaction against
the existing schema 5 rollback-journal database. Keep state and its
parents trusted and give the dedicated API identity access only to the
management socket and its own credential. The reader checks the API
peer's kernel credentials before reading an operation and closes SQLite
before replying. Raw log lines, private paths, credentials and executor
grants are outside the response fields. Source addresses are sensitive.
A simulated decision records no real firewall effect, and provider
acceptance is a historical outcome, not proof of human receipt.

The listener requires the exact loopback Host, rejects a differing
Origin and forwarded headers, and enables no CORS. It closes the
connection after one request, uses non-cacheable responses and writes no
request access log. It serves one connection at a time with a small
listen backlog. Limits are 8 KiB and 32 fields per header block, a 64-byte
login body, about two seconds to receive the headers and body together,
and 32 KiB of response JSON. The local reader handles one connection at
a time, with up to five query starts per second and an initial burst of
two. It uses a 50 ms SQLite busy timeout and a cooperative 100 ms query
budget. The API bounds the local exchange to 300 ms. Filesystem operations
can exceed the query budget. A busy or unavailable source or reader
returns HTTP 503 with `state_unavailable`.
Stop the API with Ctrl+C or Linux SIGTERM. Monitoring continues separately.

The session cookie uses `Secure`, `HttpOnly`, `SameSite=Strict`, host-only
scope and the `/api/v1` path. Sign-in requires a browser that accepts a
Secure cookie on `http://127.0.0.1`. Loopback HTTP has no transport encryption.
Cookies share host and path scope across ports. Other services on 127.0.0.1
can receive the cookie if the browser makes a qualifying request to them.
Use a trusted host, local accounts, browser profile and loopback services.
Local processes can also contend for the single listener. LAN and public
access, proxying, TLS and service-identity confinement require separate review.

## Operational states

- **Initializing** means the configuration passed validation and local state
  is being opened and checked. Invalid configuration exits with status 2.
- **Waiting** means the configured path is missing. The monitor retries
  with a delay, and can finish readable bytes from an old generation.
- **Monitoring ready** means local state is initialized and the configured
  file has a usable, validated position. The monitor reports recovery,
  truncation and replacement separately. The monitor flushes state messages
  even when the console is redirected. Service-manager readiness remains
  a deployment concern.
- **Stopped** means Ctrl+C or a Linux SIGTERM requested a clean shutdown
  with exit status 0. SIGTERM is handled between records, so an in-flight
  local operation can finish. A permission, I/O, state or unexpected
  application failure exits with status 1.

The console reports canonical source addresses and rule families for
observations. Operational diagnostics omit configured paths, raw matching
records, and underlying I/O exception text. Keep console access scoped to
operators because the canonical addresses can still be sensitive.

## Linux service operation

Use a dedicated unprivileged account on a Linux host with Python 3.10 or
later, a compatible systemd version, and a trusted local filesystem for
SQLite and its sidecars. Keep the installed code and Python environment
read-only to the service. Give the account read access only to the selected
log and its rotated files, with traversal access to their parent directories.
Recovery of a previous generation may also need permission to list the log
directory. Arrange for the same access on replacement files. A dedicated
log destination or a narrowly scoped group grant can provide this access.
The account needs write access to its own persistent state directory.
Monitoring requires no sudo, firewall capabilities, or IP connectivity.

The [systemd example](examples/cybekon-insight.service) is for operator
review. It assumes an existing `cybekon-insight` account and group, an
administrator-owned wheel installation with its virtual environment at
`/opt/cybekon-insight/.venv`, and a protected operator-managed environment
file at `/etc/cybekon-insight/monitor.conf`.
[Monitor configuration example](examples/monitor.conf)

Use a source matching a supported format and keep the log outside the
service's private home and temporary directories. The installed command
receives `/var/lib/cybekon-insight/db` explicitly. Its restart policy retries operational failures within
the start limit. Correct invalid configuration before restarting.
`Type=exec` reports successful execution of Python, which can occur while
the application is waiting for its log. Check the application's
`Monitoring ready` message and use restricted access for service logs.

Transient WSL2 user units exercised these sandbox settings with
`ProtectHome=read-only` and an explicitly writable scratch directory.
On the intended host, verify the system unit's dedicated identity,
`ProtectHome=yes`, managed state directory and rotated-log access.
Use a synthetic log to check waiting and readiness, then rotate it and
verify restart from the stored checkpoint. Test exit status 2 for invalid
settings, status 1 for an unreadable log, and clean SIGTERM while waiting
and active.

## Log startup, rotation and restart

- **First open.** Monitoring starts at EOF on the first readable open of a
  configured path, including after waiting for it to appear. Existing bytes
  and any continuation of a line already incomplete at EOF are skipped.
- **Restart.** A valid checkpoint resumes at its committed byte position.
  The reader checks the filesystem's device and file identifiers, creation
  time where available, and a digest of bounded samples at the start of the
  file and before the saved position. When the configured path points to a
  different file, restart recovery can finish the previous generation from
  an uncompressed sibling named `<filename>.*` that matches those checks.
  If the checkpoint is stale or that file is unavailable, the monitor
  reports the condition and reads the configured file from byte zero.
- **Rotation and replacement.** During monitoring a temporarily missing path
  is retried. The reader keeps the old handle, drains it to observed EOF and
  reads the replacement from byte zero. An incomplete line on the old handle
  is discarded with a diagnostic at the switch. A shrink or a change in the
  sampled bytes can trigger a rewind to zero on the same file.
- **File and process limits.** Use a regular file on a local filesystem with
  stable file identifiers and a trusted log directory. On Windows, the reader
  opens with read, write and delete sharing. Some Windows rotation tools
  cannot overwrite an open destination. Rename the old file aside before
  creating its replacement. A missing path is retried with a delay. Log
  permission errors and unexpected file or state errors stop with exit code
  1. Ctrl+C closes the handle and exits normally.

The monitor accepts LF and CRLF records up to 64 KiB, including the line
ending. It waits for a complete line before detection and reports invalid
UTF-8 replacement. An oversized record is skipped through its line ending
with a diagnostic. A line still incomplete at shutdown has no new committed
position. Recovery can complete it if the same file remains readable.

Recovery depends on the bytes still being available. Late writes after
switching away from a rotated file, multiple rotations between polls,
compressed or removed old files, and copy-truncate races can leave gaps.
A rewrite that restores the prior size and sampled bytes can escape
detection. A stale-checkpoint rewind may repeat earlier observations.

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

Identical messages at different byte positions count independently.
Resume from a validated checkpoint skips records already committed in
that generation. Copied records and records revisited after a rewind can
count again.

## Local database compatibility

On startup SQLite adds nullable rule-family, log-source, and occurrence-time
fields and a correlation index to an existing database. Legacy events keep
their IDs, stored timestamps, rules, addresses, and evidence. They are
available for review and excluded from the new threshold because their
correlation metadata is missing. New observations enter the threshold as
they are recorded.

Startup transactionally upgrades supported unversioned and version 1–4
SQLite schemas to version 5. The migration adds response decision
evidence and preserves observations, their IDs, the checkpoint,
notification records, and provider pauses, holds and release evidence.
Older schemas also get the applicable observation indexes and provider
control fields. A migrated hold whose original reason cannot be verified
is labeled `legacy_unknown`. An unsupported newer version or unrecognized
schema stops startup with a diagnostic. Building an index on a large
existing database can take time and available disk space.

SQLite also creates one versioned checkpoint row for the active log path.
It stores file identity, generation, byte offset, the digest and a flag for
an incomplete first-run line. Use one monitor process per database. A
different configured path starts a fresh checkpoint in the same slot. A
malformed checkpoint or unsupported checkpoint version stops monitoring
with an error.

For a suspicious record, SQLite computes correlation and commits the
observation, checkpoint and any admitted queue or response evidence in
one transaction. Benign records advance
the checkpoint without creating an observation. A failed transaction
leaves that record eligible for retry. Console reporting follows the commit,
so an interruption can leave a stored observation without its console message.

## Observation retention

`EVENT_RETENTION_DAYS` accepts whole numbers from 1 to 365 and defaults to
7. A week keeps recent evidence available for local review while limiting
how long raw records remain in active storage. The cutoff uses the local
UTC ingestion clock and 24-hour days. Supported legacy UTC timestamps
are included. Observations strictly older than the cutoff are deleted.
Rows at the cutoff, recent correlation data, and timestamps that cannot
be interpreted safely are preserved. Checkpoints and schema metadata are
outside the deletion query.

The monitor cleans up to 500 expired observations per transaction. It
checks at startup and then about once a minute, including when the log is
idle. If a batch fills, it tries another batch after one second. Expiration
is age-based. Sustained ingestion or a backlog can still grow the database.
SQLite can reuse freed pages. The database file can keep its existing size,
and expiration is outside the scope of secure erasure and backup cleanup.
The monitor runs without automatic `VACUUM` or journal-mode changes.

## Local storage failures and permissions

Use one monitoring process per state database. Inspection from another
SQLite connection can contend for locks, especially if it holds a read
transaction open. The monitor uses short-lived connections and retries
only SQLite lock failures with known transaction outcomes. It allows
three attempts, with a 200 ms SQLite busy timeout per connection and
waits of 50 ms and 100 ms between attempts. Each retry uses a fresh
connection after the failed transaction is rolled back.

An exhausted lock budget, read-only state, disk or I/O failure, invalid
schema, or corrupt database stops monitoring with exit code 1. Storage
failures are separate from zero correlation results. An existing empty
database or orphaned sidecar also requires inspection. The monitor preserves
the state for recovery. On restart it uses the persisted
checkpoint, including after an uncertain commit. Stop the monitor before
copying state for inspection or backup, and keep any SQLite sidecar files
with the database. Existing journal settings remain in effect.

Filesystem space and quota errors get a dedicated diagnostic. The monitor
leaves space alerts and capacity limits to the deployment. Restoring
available space allows a restart from the committed checkpoint when
the database and log generation remain usable.

The database path is `db/security_events.db` under the working directory.
On POSIX, the monitor requests mode `0700` for a new state directory and
`0600` for a new database file. It reports existing group or other access
and leaves existing permissions in place. Windows state inherits access
through the directory ACL. Use a trusted local directory whose permissions
also protect the database's journal and other sidecars. The monitor rejects
linked state files and non-regular database files. Observations retain
original matching text, which can contain sensitive records.

## Resource boundaries

The reader uses 16 KiB chunks, one pending record of at most 64 KiB, and
256-byte file samples for continuity checks. Parser allocations can grow
with the accepted record size. Recovery scans the configured directory for
a matching old file when needed, so a directory with many entries can
delay recovery. Normal polling waits 100 ms at EOF or one second while
the configured path is missing.

Each complete record advances progress in one SQLite transaction. The
transaction cost includes counting matching observations in the active
window and depends on storage and contention. Keep log and database
storage local and verify ingestion lag and growth under the intended
workload.

## Response modes

| `RESPONSE_MODE` | Behavior at the threshold |
| --- | --- |
| `monitor` (default when unset) | Report suspicious activity locally and record a withheld response decision for applicable candidates. |
| `simulate` | Evaluate a threshold candidate and record a hypothetical block only when simulation is eligible. |

An empty or unsupported value stops startup with a configuration error.
Both modes preserve detection, correlation and notification admission.
The threshold supplies a candidate. Explicit `simulate` mode can only
authorize simulation. Actual execution authorization and live firewall
enforcement are unavailable. Simulation runs in memory and never changes
firewall state. Real Telegram delivery remains disabled.

### Source attribution and protection

Leave `RESPONSE_SIMULATE_LOCAL_SSH=0` (the default) for unverified sources.
For simulation only, set it to `1` after confirming the configured file is
a dedicated local OpenSSH feed with trusted write access and direct peer
attribution. Shared, proxied or replayed sources can obscure where the
traffic originated. This setting records an operator assertion about the
feed. The monitor cannot authenticate the file's individual records or
verify that the reported peer identifies a person or attacker. Apache and
Nginx access records remain ambiguous for response, including when a server
rewrites the first address field. Forwarded headers never grant trust.

Every threshold candidate is checked again as a literal source address.
Loopback, unspecified, multicast, link-local and the IPv4 limited
broadcast address are automatically protected, including mapped IPv4
forms. Set `RESPONSE_PROTECTED_NETWORKS` to protect management, proxy,
shared-service or other infrastructure addresses. The setting accepts up
to 64 comma-separated IP addresses or CIDRs with no host bits, optional
spaces around entries, and at most 4,096 characters. A literal matches one
address. IPv4 targets also match IPv6 CIDRs covering their mapped address.
Private address space has no blanket exemption. The monitor performs no
interface discovery and relies on the operator to identify local
infrastructure beyond the automatic protections. Invalid settings stop
startup without echoing their values.

### Local response evidence

Response evidence is stored in the local SQLite `response_decisions`
table. An observation ID also identifies its decision. The row includes
the rule family, canonical target when available, count, threshold and
window, policy version, UTC ingestion time, mode, attribution, decision,
reason and outcome. The authorization field is always
`execution_unavailable`. Evidence retains a compact context after its
observation expires. It contains no copy of the raw log text. Apply the
same access protections as for observations. This data is ordinary
mutable local state.

| Reason | Decision |
| --- | --- |
| `invalid_address` | The response boundary could not validate the target. |
| `protected_address` | Automatic or configured protection takes precedence. |
| `monitor_only` | The configured mode withholds simulation. |
| `attribution_unverified` | The source lacks an operator assertion for this simulation policy. |
| `attribution_ambiguous` | The web record cannot establish a direct peer for response. |
| `simulation_eligible` | The eligible candidate is passed to the in-memory simulator. |

Withheld decisions record `not_run`. An eligible decision records
`simulated` or `simulation_failed`. Outcome messages follow database
commit. Only threshold candidates enter this table. Within the five-minute
correlation window, a repeat with the same canonical target, rule family,
policy version, mode, attribution, threshold and reason reuses the
existing evidence and skips another simulation. Every new observation
still counts and advances the checkpoint.

The table admits up to 4,096 rows. At capacity, it retains existing
evidence and reports degradation for new decisions. Entries strictly
older than seven UTC days are removed in batches of at most 100. Cleanup
runs about once a minute while the monitor is running, or once a second
while a full batch indicates a backlog. Observation retention is
independent. SQLite can reuse pages after cleanup.

Recoverable evidence write errors roll back the decision's savepoint,
leave observation, notification and checkpoint handling intact, and report
evidence degradation. A policy error skips simulation and also reports
degradation. If SQLite loses the outer transaction or cannot confirm
commit, the monitor follows its existing storage failure and restart
behavior. Console output does not claim a committed simulation when
evidence storage fails.

### Mock response lifecycle

The standalone `MockResponseLifecycle` and `MockExecutor` exercise a
scoped ownership and recovery contract with synthetic state. The monitor continues
to use the simulation workflow above. There is no live mode and no real
firewall effect from any mock result.

A mock request has a stable action ID, local decision reference,
canonical target, action kind, policy version, issue time and expiry.
An eligible simulation decision must match the target. An independently
supplied mock permit must match the full request and mock ownership
scope. The executor rechecks authorization, protected ranges and
freshness at application. Requests are eligible for less than 60 seconds
after issue and have a fixed lifetime of 1 to 300 seconds from issue.
An expired, mismatched or missing permit withholds the request.

The mock journal records pending application or removal before the
executor changes synthetic state. Readback checks owner, action ID,
action kind, canonical address and UTC expiry exactly. A duplicate
references the original action and preserves its deadline. A new action
for the same target requires a fresh, independently permitted request
issued after the earlier action became terminal. Conflicts, unexpected
owned entries, and absent or ambiguous state require reconciliation.
Unrelated entries stay intact.

Acknowledgement is followed by exact readback. An unconfirmed write
leaves the pending phase for explicit reconciliation without replay.
If an exact entry remains after an unconfirmed removal, reconciliation
records it as present before a subsequent explicit cleanup request.
Expiry and rollback remove only a verified owned entry, and terminal
outcomes require readback showing absence. Reported outcomes use the
`mock_` prefix.

#### Durable mock journal

The standalone `open_mock_journal` context is for synthetic workflows.
It takes a private local directory and an expected generation. Explicit
initialization creates a snapshot only in unused state. Reopen validates
the version, generation, checksum, record bounds and lifecycle fields.
Both snapshot versions are limited to 128 KiB and 64 total records.
It stores the exact action and deadline, consumed permit scope and
validity, admission time and the current pending or verified mock phase.
The checksum detects accidental damage. Protect the directory from
other writers and keep its lock file stable. On POSIX, the directory
and snapshot must be owned and private to the calling account. On
Windows, directory access depends on its existing ACL.

The journal holds one OS writer lock for its lifetime. Each change
writes and synchronizes a temporary sibling before atomic replacement.
On Linux it also synchronizes the directory. On Windows the implementation
synchronizes the file and uses replacement without a directory flush.
Tests exercise process termination and reopen on local Windows and
WSL2 filesystems. Storage and power-loss guarantees depend on the target
filesystem and hardware and require separate deployment validation.

Pending apply and permit consumption commit together before the fake
mutation. Pending removal uses the same write order. An unconfirmed write
disables the open journal for further lifecycle work. Reopen recovers the
validated primary image, then exact readback resolves pending outcomes.
The fake inventory must be supplied separately. Pending actions are never
replayed, and missing state is never recreated from the journal.
Preserve corrupted or ambiguous files for investigation. A leftover
temporary file is preserved and blocks writes, even when the primary
snapshot is readable. There is no automatic reset or promotion.

Tests supply UTC and monotonic samples. A running coordinator uses both to
detect a due expiry. Reopen keeps the original UTC deadline and computes
the remaining budget using supplied UTC and recorded transition time.
New admissions pause while UTC is behind recorded or observed time.
The IPC service checks for due expiry while it runs. A standalone
coordinator checks when its caller requests cleanup. Cross-process monotonic
continuity and kernel-managed expiry are outside this mock's guarantees.

Version 1 retains every admitted record and reaches capacity after 64
admissions. Version 2 adds bounded compaction. SQLite remains at schema 5
and its historical decision evidence is independent of the journal.

#### Ordered replay protection and compaction

Use `open_mock_journal(..., ordered=True, initialize=True)` with unused
state to create version 2. Use `ordered=True` on ordinary reopen.
For an existing version 1 snapshot, stop its writer and open it once
with `ordered=True, migrate=True`. Migration validates the entire
original image, keeps every record, permit and deadline, and publishes
the new image under the existing lock. The initial decision fence is
the greatest decision ID in the legacy image. This conservatively
retires gaps in that range. The image keeps the exact legacy action IDs
for historical status and closes that namespace to new admissions.

On interrupted migration, inspect which primary version was published
before choosing how to reopen. A valid version 2 primary reopens through
normal ordered mode. A valid version 1 primary can retry migration once
any ambiguous temporary artifact has been reviewed. Startup preserves
damaged or unsupported images, and ordinary ordered reopen rejects a
version 1 primary. Keep lifecycle work paused while storage is uncertain.
The checksum detects corruption. Deliberate offline restore of a valid
older version 2 image can roll back its fence, even when the generation
matches. A suspected restore, missing image or journal generation
change requires independently reviewed recovery before new admissions.

Version 2 uses one trusted, positively increasing decision sequence
for the expected generation. `ordered_action_id(generation, decision_id)`
derives the action ID as the 32 lowercase generation hex digits, a
period, and the decision ID as 16 lowercase hex digits. IDs range from
1 through `2**63 - 1`. The journal must durably reserve a new sequence
above its current fence before a proposal is acknowledged. Gaps are
retired along with used sequences. A live exact reservation can be
approved. After expiry, revocation or restart, previously reserved
sequences stay retired. Exhaustion stops new reservations.

The producer must give each decision one stable sequence in the
configured generation. Recreating the monitor database does not reset
the executor's sequence. Resume only with a verified stream of genuine
new decisions above the fence. Relabelled evidence under a new number
cannot be established by the numeric fence. Independent operator review
and trusted decision provenance remain necessary. The journal records a
UTC floor with its durable changes, and requests cannot recover their
grant window by moving UTC behind committed state.

At capacity, a new eligible admission can retire up to 16 of the oldest
eligible terminal records. The record must show a verified terminal
outcome, have been terminal for at least 60 seconds, and pass a fresh
readback showing absence. Active, pending, uncertain and conflicting
records remain available for recovery. Compaction publishes the
remaining records and replay fence in one image. If space cannot be
reclaimed, admissions pause and recovery and rollback remain available
for records the journal can safely update. This preserves a bounded
window of detailed history. Retired records lose their original result,
target and deadline details from status inspection. The journal is a
recovery store with bounded history.

#### Restricted local mock IPC

`src.mock_response_ipc.open_mock_ipc` opens a standalone Linux endpoint
and its durable journal. Select `ordered=True` for protocol and snapshot
version 2. The default version 1 endpoint remains available for legacy
synthetic fixtures and each mode rejects the other wire version.
Call `service.serve(stop_event)` in the same
thread as the opening context. Set the event to request shutdown and
leave the context to release the writer and remove its socket. The
monitor runs independently and keeps monitoring-only as its default.
Real firewall enforcement and real Telegram delivery remain unavailable.

The service requires an unprivileged Linux account, two distinct
configured non-root UIDs, and separate trusted runtime and private
journal directories. The fixed filesystem endpoint is
`mock-response.sock` with mode `0660`. Assign access through the
runtime directory and its trusted group when needed. The service uses
Linux `SO_PEERCRED` to obtain the peer PID, UID and GID and maps the UID
to one role. Clients should verify the expected service UID on their
connected socket, especially before sending approval. A permitted UID
or a process given its connected descriptor can exercise that role.
The listener uses only filesystem Unix sockets. Startup refuses
occupied paths, including stale socket nodes and symlinks. Review a
stale node and confirm its service has stopped before removing it.
Cleanup checks the inode and preserves a replacement at the same path.

Both protocol versions use one frame per connection. Each frame has a
four-byte unsigned big-endian byte count followed by a UTF-8 JSON object.
The client sends one request and shuts down its write side to delimit it.
Requests are capped at 4 KiB and replies at 2 KiB. Duplicate keys, nested
objects, arrays, extra fields, and trailing data are rejected. Each
request includes `version`, `operation`, `action_id`, and `request_id`
in the form `operation:action_id`. Version 1 accepts 32 lowercase hex
digits as the action ID. Version 2 requires the ordered action ID for
proposal and approval. It also accepts legacy IDs for inspection,
status and scoped recovery of migrated actions.

| Operation | Role | Purpose |
| --- | --- | --- |
| `propose` | Monitor | Register a bounded eligible candidate for operator review. |
| `inspect` | Operator | Read the exact action and its current status by ID. |
| `approve` | Operator | Approve the exact pending action for one fake admission. |
| `status` | Monitor or operator | Read the minimized current status of one action. |
| `reconcile` | Operator | Resolve pending evidence by exact synthetic readback. |
| `rollback` | Operator | Remove a verified synthetic entry for one action. |

`propose` and `approve` additionally require `target` (a canonical bare
IPv4 or IPv6 address), `decision_id` (a positive signed 64-bit reference),
`policy_version` (currently `1`), `issued_at` (UTC in the form
`YYYY-MM-DDTHH:MM:SS.ffffff+00:00`), `lifetime_seconds` (1 to 300),
`scope` (`cybekon-insight-mock`), `source` (`openssh`), and
`decision` (`simulation_eligible`). The source and decision are advisory.
Trusted local settings must explicitly enable simulation and attest the
local SSH source. The operator reviews the action independently and
submits the same action fields and original issue time. The executor
checks protected addresses and admits the action less than 60 seconds
after issue and before expiry. The grant's single-use identity is the
action ID within the configured journal generation. The service issues
and consumes the grant with the durable intent. The snapshot retains
the grant and action. UID authentication happens on the connection.
Forensic operator UID attribution requires a separate durable contract.

Replies carry `mock_only: true`, with a mock status or sanitized error.
Echoed identifiers refer to the request. An equivalent existing action
may appear as `related_action_id`. `mock_proposed` acknowledges live
proposal details, which are kept in memory. In version 2 it also confirms
the durable sequence reservation. `mock_applied` means the journal and exact synthetic
readback support the mock outcome. If a reply is lost, look up the exact
action with `status` and use operator `reconcile` for pending state.
The service can admit a complete frame after the client disconnects.
An incomplete frame has no effect. Repeating approval for an admitted
action provides its current status without reissuing a grant or changing
the deadline. In version 2, `mock_retired` identifies a compacted record
or a sequence fenced by reservation, restart, or a gap. It conveys no
historical outcome. `unknown_action` indicates an identity outside
known records and the retirement fence. Invalid frames receive sanitized
errors and conflicting owned state requires recovery. Restart discards
unapproved proposal details and retains the version 2 fence.

The endpoint retains up to 16 pending proposals and handles one accepted
connection and one mock mutation at a time, with a listen backlog of four.
An absolute one-second budget from accept covers frame reads, dispatch,
and reply. Expiration after durable intent leaves pending evidence.
Storage flushes run synchronously and may outlast that budget. If a fake
mutation has already occurred, the service still attempts to record its
outcome. Shutdown can wait for the in-flight socket or storage operation.
Ordered mode adds a snapshot publication per accepted proposal and
one compaction publication when the admission path reclaims space.
The mock shares one queue across roles. Sustained local contention can
delay operator access.

Unprivileged Linux tests verify real peer credentials and exercise role
separation with injected identities. Dedicated account and filesystem
isolation, operator access under contention, service supervision, and
host-level durability remain deployment requirements.

A future isolated Linux executor requires independent authorization
and validation, dedicated product-owned state, bounded operations,
exact readback, verified rollback, and kernel-managed expiry. It also
requires deployment validation of role-scoped IPC and service identity plus tested
recovery across host restart and power loss. Actual firewall enforcement
remains unavailable.

#### Structured synthetic firewall adapter

The optional `SyntheticFirewall` fixture exercises ordered mock IPC and
the version 2 recovery lifecycle. A Python test harness can pass it to
`open_mock_ipc(..., ordered=True, synthetic_firewall=fixture)`. It uses
fixed, independently testable read, add and remove representations.
The existing monitor continues to run independently.

| Operation | Structured contract |
| --- | --- |
| Observe | Read both expected timeout sets in the fixed `inet cybekon_insight` table. Each reply must identify the synthetic generation and scope instance, with one complete set for each address family. |
| Add | Build one exclusive `create` element projection for a canonical host address in the matching set. Require a confirmed pending admission, a fresh exact permit, an approved policy version, and a protected-address check. Project a whole-second timeout rounded down from the original deadline. |
| Remove | Build one element deletion for an exact, currently observed member after recording pending removal. Match the action, target, ownership marker and original deadline first. Keep unrelated inventory outside the scope. |

The candidate projection uses the documented JSON set and element forms.
The reviewed nftables 1.0.9 source uses an exclusive insertion flag for
`create`. Verify duplicate behavior on the target package and kernel.
[nftables 1.0.9 source](https://netfilter.org/projects/nftables/files/nftables-1.0.9.tar.xz)

The [synthetic observation fixture](tests/fixtures/synthetic_nftables_observation.json)
is hand-authored and adds a synthetic metadata envelope. The parser
expects this exact shape and bounds observations to 16 KiB, eight nesting
levels and 64 combined members. It rejects missing sets, unknown fields,
conflicting members and invalid remaining lifetimes. The fixture treats
element timeout and remaining lifetime as whole seconds, and ties them to
the original UTC deadline. Confirm the units, rounding and output shape
on the supported nftables version before using them on a host.
[libnftables JSON schema](https://manpages.debian.org/bookworm/libnftables1/libnftables-json.5.en.html)

The fixture uses the element comment for an action and deadline marker.
The scope instance and comparison revision are synthetic metadata.
Comments may round-trip through nftables and can be copied by another
capable writer. Kernel ownership and topology require independent
verification. The fake transport checks the expected revision at mutation.
A real transaction can group mutations atomically while a separate
inspection and mutation can still race. Future deployment requires
exclusive management of the owned scope plus exact topology, coexistence
and readback tests. [nftables manual](https://netfilter.org/projects/nftables/manpage.html) · [Atomic rule replacement](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement)

A receipt only acknowledges submission. The lifecycle commits a mock
outcome after independent readback. A missing or malformed receipt,
failed readback or unconfirmed outcome write leaves recovery pending.
Reconcile from the current fixture state before further effects. A
missing historical member is never recreated. The fixture models timeout
expiry at observation and verifies absence after the original deadline
without sending a removal. The relative timeout can end the simulated
effect earlier. Actual autonomous expiry and packet enforcement require
isolated host testing. [nftables element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts)

The optional worker launches one fixed Python receipt child. Its input
and shared result buffer are each bounded to 512 bytes. The parent
reads the result after child exit and uses a monotonic deadline,
with a default of one second and a maximum configurable five seconds.
Cleanup keeps an unconfirmed handle and blocks replacement. Native
process startup, cleanup and synchronous snapshot writes can extend
lifecycle latency. Operator access under contention remains unverified.

#### Response executor deployment review

The disabled [service example](examples/cybekon-response.service.disabled)
and [configuration example](examples/cybekon-response.toml.disabled)
document the proposed boundaries. The service example has no execution
target, install section or capability grants. The configuration is
illustrative and the application has no loader for it.

The future executor needs a dedicated non-root identity, separate
monitor and operator UIDs, a protected executable and import path, and
private state separate from its group-accessible Unix socket directory.
The monitor's SQLite database, logs and notification credentials stay
outside the executor's service boundary. Package the approved entry
point reproducibly, verify the exact artifact and dependencies, and
test startup, shutdown, ownership and recovery with the actual service
configuration. Review the minimum network namespace access separately.
`CAP_NET_ADMIN` covers resources beyond a product-owned table.

Live response remains gated on trusted evidence, restore and host
power-loss handling, service and filesystem isolation, operator
accessibility, exclusive firewall ownership, management reachability,
autonomous expiry, IPv4 and IPv6 packet behavior, and scoped rollback.
Real firewall enforcement and real Telegram delivery remain unavailable.

## Legacy notification credentials

Older versions could include a configured bot token in notification error
output. Historical exposure is unverified. If you used Telegram with an older
version, revoke the old token through BotFather, generate a replacement, and
update any authorized consumers of that bot. Treat any retained logs that may
contain the old token as sensitive.

## Local notification queue

`NOTIFICATION_MODE=disabled` is the default. Set `NOTIFICATION_MODE=queue`
to record notification intents in SQLite. An empty or unsupported value
fails configuration validation. The CLI has no delivery provider or outbound
network path. Both modes maintain existing queue records locally.

An intent is eligible when the count for a canonical source address and rule
family equals the threshold in the five-minute ingestion window. Counts
above the threshold do not create new intents. Each rule family can queue
one intent per five minutes across all addresses, including after restart.
This limits bursts, but separate sources in the same family can suppress
one another's eligible intents. Above-threshold activity continues to
produce local observations and threshold output while remaining ineligible
for additional intents. This trade-off limits alert fatigue and state for
the initial queue-only workflow. Use local observations and the aggregate
cooldown and capacity counts when reviewing coverage. The queue keeps no
per-source cooldown state or per-event suppression record.

The transport payload contains a local notification ID, rule family,
observation count, window duration, and UTC ingestion timestamp. It omits
the source address, original event time, raw evidence, paths, and credentials.
The database separately records the associated observation ID for local review.
Observation history and queue state have independent retention, so a related
observation can expire first. If a provider is later enabled, even the
minimized fields can expose detection activity to the recipient and provider.
Source addresses in local observation history may be sensitive.

The observation, matching intent and checkpoint commit together. When an
intent cannot be stored and SQLite can roll back just the queue write, the
monitor reports degraded notification handling and commits observation
progress. A shared database failure retains the monitor's existing recovery
policy. The cap is 256 nonterminal intents and 8,192 records in total.
Reaching either cap skips new eligible intents with a local degradation
diagnostic and preserves existing records.

Pending and retryable work expires after 24 hours. Terminal records are kept
for seven days from the outcome. Local maintenance runs about once a minute
and explicitly marks up to 100 stale intents as expired and removes up to
100 old terminal records per check. Bounds apply to rows. SQLite can retain
freed pages for reuse.

### Local notification health

The monitor reports a local health summary at startup and when its periodic
check finds a changed snapshot. It shows admission mode, queue saturation,
retained counts by delivery state, expired intents, and the recorded
provider pause or operator hold. Aggregate admission counters distinguish
disabled, threshold-ineligible, cooldown, capacity, and storage-failure
decisions and successful queues. These counters reset on monitor restart.
Queue and outcome counts, expiry evidence, and provider pauses are durable
subject to their retention rules. Throttling pauses dispatch while eligible
local admissions and observation processing can continue.

Health reports delivery as unavailable in the monitor. A persisted
`attempted` row represents a claim, and the provider pause is recorded
local state. Neither requires a network probe or implies provider health.
The summary contains no source addresses, raw evidence, credentials, or
per-event suppression records.

### Telegram transport and isolated delivery

The adapter and supervised loop are verified with mocked HTTPS and synthetic
workers. The monitor CLI remains queue-only and starts no delivery owner.
The supervised entry point runs outside the monitor under a single
delivery owner per state database. OS-backed file locks on a trusted local
filesystem prevent a second delivery owner from dispatching or recovering
the first owner's claim. A separate worker lock protects provider activity
while an owner is exiting. Each attempt starts one disposable, unprivileged
Python process using the standard-library spawn context. The lock files
persist and are reused. Keep them beside the database and leave them in
place, including after a crash. A stale file does not imply a stale lock.
Stop older processes before upgrading the state schema and use matching
versions of the monitor and delivery code. The monitor does not take
delivery locks and can continue writing observations.
A transport's explicit configuration is passed in memory through private
bootstrap IPC. Credentials are excluded from process arguments, temporary
files, diagnostics, and SQLite. The child returns one bounded, sanitized
outcome over an anonymous pipe.

The transport accepts an explicitly supplied bot token and numeric chat
ID. The token must contain a decimal bot ID, a colon, and a bounded
URL-safe suffix. Use a nonzero signed decimal chat ID within Telegram's
52-bit range. Incomplete or invalid input fails before opening HTTPS.
The bot token is used only in the request path and the chat ID is used
only for routing and acknowledgement checks. SQLite and diagnostics keep
neither value. Avoid putting credentials in source files or deployment logs.

The adapter uses standard-library HTTPS to `api.telegram.org:443` with
certificate and hostname verification, five-second connection and socket
operation timeouts, and a 16 KiB response body limit. It does not follow
redirects or emit wire diagnostics. It sends a plain-text alert with only
the fields listed above. HTTP 200 counts as provider acceptance only when
the JSON reports `ok: true` and contains a positive message ID, a positive
message timestamp, and the expected numeric chat ID. The queue stores the
outcome and fixed failure category without keeping the response or remote
message ID. Human receipt and reading remain unverified.

DNS and connection failures before submission can be retried. TLS
failures, authentication and authorization failures, redirects, and
explicit non-retryable rejections are permanent. Interrupted writes,
read timeouts, ambiguous server errors, and malformed acknowledgements
are uncertain and are never automatically resent. HTTP 429 or an explicit
API rate-limit response pauses the whole queue. A valid interval up to
15 minutes can extend the per-intent retry beyond the local 30-second or
two-minute backoff. Missing or invalid intervals use the local backoff.
An interval longer than 15 minutes ends the affected intent. Finite
provider waits up to 30 days are still honored for all other intents.
Valid longer intervals require operator review and create a durable hold.
The three-attempt limit and 24-hour expiry still apply. A provider pause
survives restart, intent expiry, and retry exhaustion. The pause and
delivery outcome are committed together. Finite pauses use UTC and end
when the stored timestamp is reached. Version 2 upgrades preserve known
pending rate-limit waits and hold for retained overlong waits whose
interval is unavailable.

The delivery loop claims at most one due intent per poll and waits one
second between polls. The claim commits before the transport call, which
runs outside a SQLite transaction. The attempt's 15-second monotonic
deadline starts before process creation and covers worker startup,
resolution, TLS, request transmission, response processing, and validation.
At expiry the child is killed and the supervisor allows one second for
cleanup. The child also watches the deadline and the owner process.
If native startup or reaping stalls, the launcher keeps its slot and
excludes replacement workers. A late child checks the deadline before
calling the transport. These boundaries depend on the operating system
scheduling and terminating the process.

A stop request wakes an idle loop and lets an in-flight attempt complete
within its deadline. A canceled owner call also closes a private control
pipe. A late child checks that pipe after acquiring its worker lock and
before transport. An outcome storage error stops the loop. A terminated
worker or abandoned claim is uncertain and is never automatically resent.
When its provider response could have been lost, the queue enters a
durable operator hold so other work cannot bypass a possible rate limit.
Other pending work survives subject to expiry. Provider acceptance and
process termination cannot establish exactly-once delivery.

### Local operator controls

Run these commands using the same trusted state directory as the monitor.
It is the directory containing the existing `security_events.db` file.
Use the current application schema. The commands do not create or migrate
databases, load `.env`, or contact a provider.

```sh
cybekon-notifications --state-dir /var/lib/cybekon-insight/db status
```

`status` is read-only. Its JSON shows any still-active finite pause, the
current hold identifier and reason, whether an attempted intent remains,
and the most recent explicit release. An attempted row can be active or
abandoned. An invalid control record is reported without its contents.
Preserve damaged state for repair. Hold release cannot repair it.

Stop the delivery owner and confirm it is stopped before recovery or
release. The monitor may keep running. If a prior attempt was abandoned,
run `recover` with the same `--state-dir`. Recovery records the attempt
as uncertain and creates a hold. Inspect status again to obtain its current
identifier. Both mutating commands refuse while an owner or worker holds
the lock. Recovery and release never requeue uncertain intents.

Release a hold only after reviewing its reason and independently confirming
that provider requests may resume. An overlong or unknown provider wait
requires particular care because the full interval may be unavailable.
Replace `HOLD_ID` with the identifier from the current status output.

```sh
cybekon-notifications --state-dir /var/lib/cybekon-insight/db \
  release-hold --hold-id HOLD_ID --confirm-provider-clear
```

Release refuses a stale identifier, an attempted intent, an active finite
provider pause, or invalid state. A successful release records the hold
identifier, reason, and UTC timestamp atomically. The last release survives
restart. Exit status 1 reports an operation or state failure, and status 2
reports invalid arguments.

### Linux delivery deployment preparation

The installed `cybekon-delivery` command exits successfully with a
disabled status when `NOTIFICATION_PROVIDER` is unset or set to
`disabled`. It opens no state, reads no credentials and starts no
workers. Other values, including `telegram`, fail with status 2. Its
optional `--state-dir` accepts an absolute path and is unused in disabled
mode. Use `cybekon-notifications` to inspect or recover existing local state.
[Disabled configuration](examples/notification-delivery.conf) · [Disabled unit](examples/cybekon-delivery.service.disabled)

The disabled oneshot unit assumes a separate `cybekon-delivery` user and
group, a protected environment file and the same administrator-owned
installation. It has no install target, access to the monitor database,
credential mounts or IP access requirement. Leave it uninstalled. It
only models a disabled startup check.

For a future systemd delivery owner, review the existing provisioner
for the protected `telegram_token` and `telegram_chat_id` files and
service-scoped `LoadCredential=`
files delivered under `CREDENTIALS_DIRECTORY`. Keep source credentials
under restricted administrative access. Avoid secret values in unit text,
general environment assignments, process arguments, or examples. The owner
holds validated credentials in memory and passes them through private
worker IPC. Rotate the bot token or destination while the owner is stopped,
then restart it with the replaced protected files. Validate the service
credential scope and rotation procedure on the intended host.

Use a distinct service process under a dedicated unprivileged Cybekon
account. Keep monitor egress disabled. Scope delivery egress to the
intended TLS endpoint and its required name resolution, with no firewall
capabilities for either process. The monitor example uses a private
state directory and restrictive SQLite file modes. A separate delivery
identity requires verified shared access to the database, SQLite sidecars,
and both stable lock files without broadening access to credentials or
raw logs. Validate permission, restart, and shutdown behavior on a trusted
local filesystem. Future readiness should follow configuration validation,
state checks, ownership acquisition, and abandoned-claim recovery.

Integration tests on Windows and Ubuntu WSL2 exercise log ingestion,
supervised workers, mocked HTTPS, and persisted outcomes. Transient WSL2
user units also rehearsed monitor restart, synthetic systemd credential
mounts and rotation, and abandoned-owner recovery with IPv4 and IPv6 socket
creation denied. That rehearsal used a synthetic driver. Supervised
delivery is still verified through trusted Python test fixtures. The
installed disabled command does not select a transport. The runnable
owner profile, dedicated identity, shared state and lock permissions,
credentials and provider egress still require separately authorized host
verification before activation.

The generic queue, outcome, and worker interfaces can support other
adapters. This version has one provider throttle per state database.
Any future provider requires its own transport, credential, and
operational validation before use.

## Current limitations

- Linux is the intended deployment platform. Use a log file that matches
  one of the documented layouts.
- The monitor follows one configured path. Multiple files and compressed
  log recovery are outside the supported workflows.

## Run tests

With the runtime dependencies installed in the project virtual environment:

```bash
python -m pip install -r requirements-test.txt
python -m pytest tests
```

The tests use synthetic logs and temporary databases, and guard subprocess,
DNS, socket and HTTP execution. On Windows, use `.\.venv\Scripts\python.exe`
in place of `python` when the environment is inactive.

## Reproduce the bounded monitor benchmark

From the repository root on Linux or Ubuntu WSL2, run each workload in
a fresh process. For persistent-storage measurements, replace the example
directory with an existing writable path on a local persistent Linux
filesystem. Check the filesystem type before running.

```sh
for workload in idle benign mixed suspicious burst sustained; do
    python -B -m benchmarks.monitor_baseline "$workload" --directory /path/to/benchmark-parent
done
```

The harness uses synthetic SSH records and a temporary SQLite database.
It measures two seconds of idle polling, paced 800-record workloads
with 5%, 50% or 100% observations, and a 1,600-record burst with 50%
observations. The sustained workload schedules 100 records every half
second for one minute, with 50% observations. It appends batches during
idle callbacks, so processing delays can defer a scheduled batch. The
output reports the final batch's schedule delay separately from
append-to-commit latency. The mixed run renames the log with 25 unread
records on the old handle. Every run checks record order, persisted
observations and the final checkpoint. The harness requires 64 MiB of
free space and deletes its temporary data after the run.

The output reports wall time, process CPU as a share of one logical CPU,
resident and peak memory, throughput, latency percentiles, free space,
and database growth before a separate 500-row retention sample. The
sustained workload also samples resident memory in its second half.
Repeat runs and compare medians on the same filesystem and machine.
Console output and service-manager overhead are outside the measurement.
Results depend on polling cadence, storage and workload. Use longer
measurements on the intended host to evaluate deployment capacity.

The optional Lane B durable publication handoff uses a separate broker during
explicit cold recovery. See the [handoff deployment example](examples/management-handoff.md).
