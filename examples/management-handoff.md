# Durable Lane B publication handoff

The monitor can adopt a retained Lane B publication during a cold maintenance
window. Linux 64-bit OFD locking, a dedicated unprivileged monitor identity,
and a separate unprivileged broker are required. The monitor opens a relay
connection only during an explicitly requested handoff. Its normal publishing,
monitoring and reply paths use local state and kernel grants.

## Host preparation

Put the broker's SQLite ledger in a private mode-0700 directory on durable
local storage outside the source and guest restore scope. Run
`cybekon-handoff-broker --ledger PATH initialize` once during administrative
provisioning. A ledger whose history is unavailable or may have rolled back
requires operator quarantine and verified forward-only recovery. Treat ledger
backups as evidence during that decision.

For each cold restore, stop ingress, fence the guest or host state, close the
management endpoints and prevent memory-resume restorations. Quarantine the
target with the broker's `quarantine TARGET` operation. After independently
verifying the cold restore and the retained source lineage, use
`enroll TARGET INCARNATION` with a new identifier. All broker subcommands take
`--ledger PATH` before the subcommand. Keep the existing Lane B writer marker.
Pre-marker sources remain ineligible for this retained-source path.

Under cold custody, record the exact artifact manifest digest as `candidate`
and the SHA-256 of the committed source SQLite file as `seal`. Verify the
source checkpoint and retained input file. A ticket is a JSON object with the
five string fields `target`, `incarnation`, `candidate`, `seal`, and
`approval`. Use a unique approval identifier and lowercase hex digests.
Submit that ticket to `approve TICKET` as the broker owner. Use a protected
copy of the same ticket to start the monitor. The monitor adds a transient
attempt nonce. The ledger records it with the allocation before acknowledging
consumption.

## Native and virtualized transport

- For native Linux, the broker's `serve-once TARGET SOCKET SOCKET_GID PEER_UID`
  command listens on a protected Unix stream socket and checks the monitor UID.
  Use a dedicated relay group and a protected socket directory. The monitor
  checks the broker's peer UID on connect.
- For a virtualized environment, an authenticated host-initiated channel can
  forward the Unix stream. For example, a dedicated host SSH client can use
  OpenSSH remote Unix-socket forwarding to a fixed guest pathname. The broker
  pins the host forwarder's local UID and the monitor pins the guest-side
  listener account. Restrict the SSH principal to the intended guest and
  listener path, pin guest host identity, use protected socket directories,
  and independently verify both kernel peer identities. The controller must
  keep the guest and management traffic fenced when the channel or restore
  state is uncertain. This arrangement requires neither a specific hypervisor
  nor guest network egress from the monitor. Platform-specific forwarding and
  enforcement need qualification before use.

## Starting and stopping

Run the monitor with the ordinary Lane B publication options and
`--durable-publication --handoff-ticket TICKET --handoff-relay SOCKET
--handoff-peer-user ACCOUNT`. Keep both management sockets stopped until the
monitor reports that the grant was acquired. A temporary service definition
for the handoff must omit dependencies that would pre-start those sockets.
Keep the existing monitor, reader and API sandbox settings. Disable any service
restart loop for the one-shot handoff attempt. Once the monitor acquires the
grant, close the broker transport, start the usual management endpoints and
verify a fresh coordinated response. Keep `--durable-publication` in the
restore-managed baseline. A start without the one-shot arguments stays
publication-fenced, including against a fresh database.

The monitor rechecks the approved state, confirms the input matches the full
committed checkpoint, and installs the image and authority before exposing an
OFD grant. A failed operation stays fenced. Query `status APPROVAL` on the host
ledger before retrying an ambiguous result. A recorded allocation is spent.
Use a fresh approval for another authorized attempt. Provision room for
private staged and retired artifacts, and remove them only under the site's
retention policy and exclusive custody.

The existing capture, projection, freshness and request limits still apply.
Qualification must measure the whole service gap, including the cold rebuild,
durable host transaction, file sync and endpoint restart. Budget for fencing
when storage is slow, the source is too large or lineage differs.
