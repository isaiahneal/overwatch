# Troubleshooting

Start with:

```bash
overwatch --json doctor
overwatch sensor status
brew services info postgresql@18
overwatch migrate status
overwatch auth status
overwatch dataset list
```

For the isolated development database, use
`docker compose -f deploy/compose/compose.yaml ps` instead.

`doctor` is read-only. It checks platform, typed/redacted config, capture
capability/interfaces, explicit placement and blind spots, Nmap version,
PostgreSQL connectivity, migration state, listen port, spool integrity, disk
headroom, and hostname. A warning is not reported as live capture success.

## Server rejects a non-loopback bind

This is a safe failure. Return to `127.0.0.1:7842`, apply migrations, and run
`overwatch auth set-password`. Then enable `authentication.operator_enabled`,
set one explicit LAN listen address, and set the matching HTTPS
`public_base_url`. `auth status` must report initialized before `server run`
will accept the LAN bind. Wildcard, unspecified, public, and link-local
addresses are always rejected; use the host's explicit RFC1918 or ULA address.

If the password is forgotten, run `auth set-password` from a trusted local
terminal with database access. It replaces the Argon2id credential and revokes
all sessions; there is no recovery email or password stored in configuration.

## Login loops or protected routes return 401

Confirm the browser is using the configured HTTPS origin, accepts the server's
certificate, and permits first-party cookies. The session cookie is Secure and
will not work over HTTP. A changed browser user agent, expiration, password
change, logout, or `auth revoke-sessions` invalidates the session. Clear only
the Overwatch site cookies and log in again; do not weaken cookie flags.

For CLI requests, run `overwatch auth login` against the same configured
`public_base_url`. A 401 includes that recovery instruction. Login rotates the
owner-only per-instance credential atomically. If `auth logout` reports a
network or server failure, the local credential is deliberately retained so
the revocation can be retried.

## Web console is unavailable

Release binaries embed the production console and do not need a sibling
`web/dist` directory. A `web_unavailable` response therefore means a deliberate
development override points at a directory without `index.html`. Clear the
override or rebuild that directory:

```bash
cd web && npm ci && npm run build
cd .. && OVERWATCH_WEB_ROOT="$PWD/web/dist" go run ./cmd/overwatch server run
```

Check `/healthz`, then `/readyz`. Health proves process liveness; readiness also
queries PostgreSQL.

## Browser reports an HTTPS certificate warning

The first server start creates a local certificate in `data/tls`. Trust only the
public `overwatch.crt` on operator devices, or configure a certificate/key pair
issued by a CA those devices already trust. Never distribute the private
`overwatch.key`. A hostname or LAN-address mismatch means the host identity
changed after generation; replace both generated files together and restart to
generate current subject alternative names.

## PostgreSQL connection fails

- Check `/readyz`; `/healthz` only proves that the control-plane process is
  alive and intentionally does not mask a database outage.
- For an independently supervised macOS database, inspect
  `brew services info postgresql@18` and run the PostgreSQL 18 `pg_isready`
  binary against `127.0.0.1:54329`.
- For a development Compose database, confirm both the Docker engine and the
  `overwatch-dev-postgres` container on 127.0.0.1:54330 are healthy. A container
  restart policy cannot recover while the engine is stopped.
- Compare `OVERWATCH_DATABASE_URL` with the redacted effective config.
- Do not use the host's unrelated PostgreSQL 16 client/server as evidence that
  the production database is version 18; query the connected server.
- Never delete the named volume as a first troubleshooting step.

## Live capture is replay-only

This is the correct default build behavior. Install libpcap headers and rebuild
the dedicated sensor with `CGO_ENABLED=1 -tags libpcap`. Then confirm the
interface exists and the service identity has packet capture permission. On macOS, interface
access may require root; on Linux use file capabilities or the dedicated
systemd capability set. A successful live build does not prove capture
permission or coverage. An ordinary host-local capture still cannot reliably
see traffic between other LAN devices.

## Events stay in spool

Verify control-plane URL/readiness, sensor ID, bearer token/hash pairing, clock
skew, and disk permissions. Replay is oldest-first and stops after bounded
retry; it does not delete an event until the server accepts it. Files that fail
JSON validation move to the spool quarantine directory. A full spool rejects
newest evidence rather than deleting older evidence. Sensor health exposes
spool utilization and rejected-event count. The configured disk budget is
limited to 16 GiB and each durable record to 2 MiB. Replay does not follow
symlinks, accepts only a verified regular-file descriptor, and enforces the
record limit while reading; unsafe or oversized entries placed into the spool
externally become metadata-only diagnostics. The target and raw record are
never retained. The queue also rejects new evidence at 65,536 committed files;
interrupted `.pending-*` writes were never acknowledged and are cleaned on
reconciliation. Treat growth or rejection as evidence-loss risk.

## Dataset import or update fails

Run `overwatch dataset status <name>` and read `last_error`. A failed candidate
does not replace the previous valid file. A registry-write failure after file
validation restores the previous file, keeping its version/checksum aligned
with PostgreSQL. Common causes are a file above the configured size cap, an
incompatible ASN MMDB, malformed OUI/PSL data, a cloud document missing one of
the four required providers, a non-HTTPS update source, or a redirect to a
credentialed/non-HTTPS URL.

`stale` means the last successful validation is older than
`enrichment.dataset_max_age`; it remains valid and usable as the
last-known-good copy. Run a successful import/update to refresh the deadline.

`dataset update` does not know how to authenticate to licensed feeds; download
those separately and use `dataset import`. The running server checks ASN, OUI,
managed PSL, and cloud files every 30 seconds and activates them only as a
complete validated generation. A reload error retains the last-known-good
generation. Snapshot reads and parsing are synchronous and byte/entry bounded;
keep managed files on reliable local storage because the database activation
timeout does not interrupt an individual filesystem read or parser call. Run
`overwatch dataset re-enrich` repeatedly with its returned
cursor when retained flow/domain and proven local-OUI asset context should be
updated. A dataset-digest mismatch means the active inputs changed between
pages; discard that cursor and deliberately start a fresh fixed-row-bound run.
The command is not an automatic unlimited history rewrite.

## Scan is rejected

The CIDR must be syntactically valid, wholly inside an enabled configured scope,
private/link-local as permitted, and at most 4096 targets. Loopback is not in the
default allowlist. Public targets are denied even with a `thorough` profile.
Check Nmap availability with `doctor`; passive observations do not imply a real
scan ran. `arp-scan` is considered only for a fast, directly attached IPv4
scope. Unavailable/inapplicable `arp-scan` falls back to Nmap; routed, IPv6,
routine, thorough, and service-detection scans intentionally use Nmap. The scan
record shows the effective backend and version. IPv6 executions require an
authorized IPv6 scope and use Nmap `-6`; mixed-family batches are rejected. On
macOS, also confirm the loaded server launchd service has `/opt/homebrew/bin` or
`/usr/local/bin` in `EnvironmentVariables.PATH`. Neither a per-user LaunchAgent
nor the documented system LaunchDaemon inherits an interactive shell's startup
files.

## Scan cancellation

The API returns `cancelling` immediately. Unix builds kill the whole scanner
process group; the final durable status changes to `cancelled`. If an external
scanner survives, capture the process tree, batch record, and OS because this is
a security defect—not an expected cleanup step.

## Browser mutation returns 403/415

403 means Origin/fetch metadata is cross-site or the CSRF cookie/header pair is
missing or mismatched. 401 means the opaque operator session is absent, expired,
revoked, or no longer matches the browser user agent. 415 means the client
omitted `Content-Type: application/json`. Use the typed UI/CLI client or a
same-origin authenticated JSON request. Do not disable the guards to make a
cross-site integration work.

## Suricata imports report decode failures

Validate the merged Suricata configuration with `suricata -T` and confirm EVE
JSON is one object per line at the configured path. Overwatch accepts `alert`,
`flow`, `dns`, `tls`, `quic`, `anomaly`, `stats`, `dhcp`, and metadata-only
`fileinfo`. Oversized/malformed records increment decode failures and are
quarantined with bounded context; no partial record becomes trusted evidence.
The adapter continues with later valid lines.
