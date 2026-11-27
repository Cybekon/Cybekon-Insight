# Cybekon Insight Community

Cybekon Insight monitors a local log file for suspicious patterns, records
matching events in SQLite, and reports when a source address reaches a
configurable threshold. The included heuristics cover some SSH failed logins,
invalid users, SQL injection patterns, and directory traversal patterns.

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
monitor counts matches for one source address within five minutes and reports
when the count reaches that threshold. It defaults to five.

```bash
python main.py
```

Press Ctrl+C to stop. The monitor reads new lines from the end of the selected
file and saves matching events to `db/security_events.db` relative to the
working directory. Use a working directory with access restricted to the
monitoring account because the database contains original matching log lines.

## Response modes

| `RESPONSE_MODE` | Behavior at the threshold |
| --- | --- |
| `monitor` (default when unset) | Report suspicious activity locally and skip firewall action. |
| `simulate` | Check that the detected address is valid and report a hypothetical block. Report an invalid address as an unsuccessful simulation. |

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

- Patterns support specific text layouts and IPv4-shaped source fields. A
  match signals suspicious activity requiring review.
- Monitoring starts at the end of one file. Restart the monitor after log
  rotation. Existing lines are skipped at startup.
- The local database retains original matching records and currently has no
  automatic retention policy.

## Run tests

With the runtime dependencies installed in the project virtual environment:

```bash
python -m pip install -r requirements-test.txt
python -m pytest tests
```

The tests use synthetic logs and temporary databases, and guard subprocess
and HTTP execution. On Windows, use `.\.venv\Scripts\python.exe` in place
of `python` when the environment is inactive.
