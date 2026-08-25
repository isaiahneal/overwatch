# Troubleshooting

Start with:

```bash
overwatch --json doctor
overwatch sensor status
docker compose -f deploy/compose/compose.yaml ps
overwatch migrate status
```

`doctor` is read-only. It checks platform, typed/redacted config, capture
capability/interfaces, Nmap version, PostgreSQL connectivity, migration state,
listen port, spool integrity, disk headroom, and hostname. A warning is not
reported as live capture success.

## Web console is unavailable

If the API returns `web_unavailable`, build the frontend:

```bash
cd web && npm ci && npm run build
cd .. && go run ./cmd/overwatch server run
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

- Confirm the container is healthy and port 54329 is not occupied.
- Compare `OVERWATCH_DATABASE_URL` with the redacted effective config.
- Do not use the host's unrelated PostgreSQL 16 client/server as evidence that
  the container database is version 18; query the connected server.
- Never delete the named volume as a first troubleshooting step.

## Live capture is fixture-only

This is the correct default build behavior. Install libpcap headers and rebuild
the sensor with `CGO_ENABLED=1 -tags libpcap`. Then confirm the interface exists
and the service identity has packet capture permission. On macOS, interface
access may require root; on Linux use file capabilities or the dedicated
systemd capability set. Hardware behavior was not accepted in the rebuild
environment.

## Events stay in spool

Verify control-plane URL/readiness, sensor ID, bearer token/hash pairing, clock
skew, and disk permissions. Replay is oldest-first and stops after bounded
retry; it does not delete an event until the server accepts it. Files that fail
JSON validation move to the spool quarantine directory. A full spool rejects
newest evidence and stops capture rather than deleting older evidence.

## Scan is rejected

The CIDR must be syntactically valid, wholly inside an enabled configured scope,
private/link-local as permitted, and at most 4096 targets. Loopback is not in the
default allowlist. Public targets are denied even with a `thorough` profile.
Check Nmap availability with `doctor`; passive observations do not imply a real
scan ran. On macOS, also confirm the loaded server LaunchAgent has
`/opt/homebrew/bin` or `/usr/local/bin` in `EnvironmentVariables.PATH`; GUI
shell startup files do not populate a background LaunchAgent's environment.

## Scan cancellation

The API returns `cancelling` immediately. Unix builds kill the whole scanner
process group; the final durable status changes to `cancelled`. If an external
scanner survives, capture the process tree, batch record, and OS because this is
a security defect—not an expected cleanup step.

## Browser mutation returns 403/415

403 means Origin/fetch metadata indicates a cross-site request. 415 means the
client omitted `Content-Type: application/json`. Use the typed UI/CLI client or
send a same-origin JSON request. Do not disable the guard to make a cross-site
integration work.
