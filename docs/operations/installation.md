# Installation

Overwatch is source-distributed alpha software. Run `doctor` before enabling
live capture so the intended interface and privilege boundary are explicit.

## Prerequisites

- Go 1.27.x.
- Node.js 26.7.x and npm 11.x for the web console.
- PostgreSQL 18.6. Compose is provided for development; an always-on
  installation must supervise PostgreSQL independently from the server and
  sensor.
- Nmap 7.9x for active service enrichment. Passive paths do not require it.
- `arp-scan` is optional for fast discovery on one directly attached IPv4
  network.
- `protoc` 36.x only when checking the protobuf contract.
- libpcap headers only for a live sensor build.

## Optional local geography database

Overwatch reads a local MaxMind-compatible city MMDB at
`data/geoip/dbip-city-lite.mmdb` by default. Download the current DB-IP City
Lite MMDB from the official DB-IP download page, verify the checksum published
there, decompress it into that path, and retain the required DB-IP attribution.
Alternatively, configure another compatible database and its source label:

```yaml
enrichment:
  geoip:
    database_path: "/absolute/path/to/city.mmdb"
    source: "Your licensed data source"
```

The server starts safely when the optional file is absent; external endpoints
then show `GeoIP database unavailable` instead of guessing, and watched-country
matching stays inactive because there is no country evidence.

The country list is explicit local policy:

```yaml
threat_intelligence:
  watched_country_codes: ["CN", "HK", "MO", "CU", "IR", "KP", "RU"]
```

Use ISO 3166-1 alpha-2 codes. Empty the list to disable country policy matching;
the `network.watched_country` detection rule can also be disabled independently.

## Local intelligence datasets

The configured paths under `enrichment` are local runtime inputs. Overwatch
does not send observed IPs, MACs, hostnames, or flows to a hosted enrichment
API. Four managed datasets are supported:

| Name | Accepted format | Default path |
|---|---|---|
| `asn` | MaxMind-compatible ASN MMDB | `data/enrichment/asn.mmdb` |
| `oui` | IEEE-compatible registry CSV | `data/enrichment/oui.csv` |
| `public-suffix` | Public Suffix List text | `data/enrichment/public_suffix_list.dat` |
| `cloud-ranges` | `overwatch-cloud-ranges-v1` JSON | `data/enrichment/cloud-ranges.json` |

Import a file from a trusted local path:

```bash
overwatch dataset import asn /path/to/GeoLite2-ASN.mmdb
overwatch dataset import oui /path/to/oui.csv
overwatch dataset import public-suffix /path/to/public_suffix_list.dat
overwatch dataset import cloud-ranges /path/to/cloud-ranges.json
overwatch dataset list
overwatch dataset status asn
```

Imports and updates are bounded by `enrichment.max_dataset_bytes` (256 MiB by
default). A candidate is written to a temporary file, size checked, parsed and
load-tested, checksummed, synced, and atomically renamed. The prior file remains
recoverable until PostgreSQL accepts the matching registry state. If that write
fails, Overwatch restores the prior file (or removes a first-time candidate), so
live bytes and durable version/checksum state do not diverge. Invalid input does
not replace the previous file; the failed attempt and bounded error are retained
in PostgreSQL. The cloud document must contain at least one valid prefix for
each of `aws`, `azure`, `gcp`, and `cloudflare`:

```json
{
  "format": "overwatch-cloud-ranges-v1",
  "version": "2026-08-25",
  "prefixes": [
    {
      "prefix": "203.0.113.0/24",
      "provider": "aws",
      "service": "EC2",
      "region": "us-east-1"
    }
  ]
}
```

The shortened example shows the shape, not a valid complete replacement. Set a
dataset's configured `source` to a credential-free HTTPS URL before using
`dataset update <name>` or `dataset update --all`. Updates have bounded time,
redirect, response-size, and parser limits and are never triggered by server
startup. Use `dataset import` for licensed or authenticated downloads.

Each successful validation sets `expires_at` from
`enrichment.dataset_max_age` (30 days by default). Crossing that deadline marks
the dataset stale in the CLI and API but does not discard the last-known-good
file or make it invalid. A later successful import/update starts a new freshness
window; failed attempts preserve the prior deadline and surface both `stale`
and `last_error` when applicable.

The running control plane checks ASN, OUI, cloud-range, and managed
`public-suffix` files every 30 seconds. It copies each candidate into one
bounded immutable snapshot, hashes and parses the same bytes outside the read
path, and atomically activates the complete generation; malformed, oversized,
or disappeared active files retain the last-known-good generation.
When no managed PSL is configured, normalization uses the pinned local
`golang.org/x/net/publicsuffix` fallback. Ingestion records matched ASN/cloud
provenance and uses OUI only as manufacturer context, never as an
operator-assigned identity.

Dataset replacement does not silently rewrite historical evidence. Apply the
current generation in bounded, resumable pages when desired:

```bash
overwatch dataset re-enrich --limit 500
# Repeat with the exact --cursor printed by the previous batch until complete.
```

The opaque cursor binds every page to fixed row bounds and the active content
digest, so a changed dataset is rejected rather than mixed into the run. This
can replace or clear stale flow enrichment, recompute managed-PSL fields, update
vendors explicitly proven to come from local OUI data, and rebuild affected
search entries. It preserves legacy vendor values with unknown provenance and
does not rewrite occurrence-time detections or claim that a newer dataset
existed when an older event was observed.

Bootstrap and verify:

```bash
make bootstrap
# Enter your local database password. For a new volume, choose a unique one.
printf 'Database password: '
read -r -s PGPASSWORD
printf '\n'
export PGPASSWORD
make db-up
export OVERWATCH_DATABASE_URL='postgres://overwatch@127.0.0.1:54330/overwatch?sslmode=disable'
make migrate
make build
./bin/overwatch --json doctor
```

This source bootstrap uses the isolated `overwatch-dev-postgres` volume on
loopback port 54330. Keep the always-on PostgreSQL 18 service on port 54329 and
never aim development, E2E, integration, or benchmark commands at it.

The built `overwatch` and `overwatch-server` executables contain the optimized
web console and canonical OpenAPI document. They can be launched from an
installation directory without copying `web/dist`, `docs`, or the source
checkout alongside them.

Copy `overwatch.example.yaml` to `overwatch.yaml` only when changing defaults. Do
not commit a real database URL or token. Configuration precedence is: built-in
safe defaults, YAML (`--config`, then `OVERWATCH_CONFIG`, then `./overwatch.yaml`),
specific `OVERWATCH_*` overrides, and CLI command flags. Configuration is
strict; unknown fields are rejected.

## Initialize operator authentication

Loopback access may run without an operator password, but initializing one is
recommended before first use and mandatory before LAN binding:

```bash
./bin/overwatch auth set-password
./bin/overwatch auth status
```

`set-password` reads the password twice from a non-echoing terminal prompt. It
does not accept a password flag or configuration value. The Argon2id encoded
hash is stored in PostgreSQL, the change is audited, and existing sessions are
revoked. Recovery requires database access and setting a new password through
the same command; there is no email-reset path or second user.

The current development policy temporarily accepts operator passwords from 6
through 1,024 bytes. Use a longer unique password outside a short-lived local or
trusted-LAN test, even though the lower bound permits a compact test credential.

## HTTPS and trusted devices

HTTPS is mandatory. On first server start, Overwatch generates
`data/tls/overwatch.crt` and `data/tls/overwatch.key` with `localhost`, loopback,
the current hostname, and current interface addresses in the certificate. The
private key is created with owner-only permissions and both files persist across
restarts. The local CLI and sensor trust the configured certificate file.

For warning-free phone and tablet access, either install the public
`overwatch.crt` as a trusted certificate on each operator device or replace the
generated files with a certificate/key pair issued by a CA those devices
already trust. Never copy or install `overwatch.key` on a client. If the host's
LAN address changes and the old address is embedded in the generated
certificate, replace both generated files together and restart so Overwatch can
generate a certificate for the current interfaces.

The default bind is `127.0.0.1:7842`. For a trusted-LAN console, make all three
changes together after `auth set-password`:

```yaml
server:
  listen_address: "192.168.1.20:7842"
  public_base_url: "https://192.168.1.20:7842"
authentication:
  operator_enabled: true
```

Use the host's static/reserved LAN address and keep the firewall scoped to the
trusted LAN. `config validate` rejects non-loopback without
`operator_enabled`; `server run` also refuses to start until the credential is
initialized. Wildcard, unspecified, and public listen addresses are rejected
even when authentication is enabled. Authentication does not make
public-internet exposure supported.

Browser login creates an expiring opaque session bounded by `session_ttl` and
`max_sessions` (12 hours and eight sessions by default). The session token is
held only in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie. A separate
same-site CSRF cookie/header pair protects mutations. Use logout in the console,
or revoke all sessions locally:

```bash
overwatch auth revoke-sessions
```

For REST-backed CLI work, establish a separate session directly from the CLI:

```bash
overwatch auth login
overwatch assets list
overwatch auth logout
```

`auth login` reads the password without echo and never accepts it through an
argument, configuration value, or environment variable. The opaque session and
CSRF value are written atomically to an instance-specific file beneath the OS
user configuration directory. The containing directory is mode `0700` and the
file is mode `0600`; the CLI rejects symlinks, oversized files, broader modes,
unknown fields, malformed tokens, and credentials for another control plane.
Logging in again atomically rotates the local credential. A failed remote
logout retains it so the operator can retry; a successful logout revokes the
server session before removing the file.

For short-lived automation, `OVERWATCH_SESSION_TOKEN`,
`OVERWATCH_SESSION_USER_AGENT`, and `OVERWATCH_CSRF_TOKEN` remain an explicit
override. Supply the exact bound User-Agent and keep these bearer-equivalent
values out of arguments, logs, and configuration files.

## Persistent PostgreSQL on macOS

The Compose database is convenient for development, but an always-on macOS
installation must not make its durable store depend on the Docker Desktop UI
lifecycle. `restart: unless-stopped` restarts a container only while the Docker
engine itself is available. If Docker Desktop is quit, separately managed
server and sensor LaunchAgents remain alive while every database-backed request
fails and sensor evidence accumulates in the bounded spool.

Install PostgreSQL 18 from a maintained package and run it as its own login or
system service. Homebrew provides the supported major line:

```bash
brew install postgresql@18
```

Configure its dedicated cluster to listen only on `127.0.0.1:54329`, require
SCRAM authentication for TCP roles, and leave any unrelated PostgreSQL major
and data directory untouched. Create the `overwatch` role/database, restore a
verified custom-format dump when migrating an existing installation, and then
enable supervision:

```bash
brew services start postgresql@18
/opt/homebrew/opt/postgresql@18/bin/pg_isready -h 127.0.0.1 -p 54329
```

Intel Homebrew installations use `/usr/local/opt` instead. Confirm the
connected server reports PostgreSQL 18.6, migration status is current, and
`/readyz` succeeds before stopping the old Compose container. Keep its named
volume and the verified migration dump until rollback acceptance is complete.
Never point PostgreSQL 18 directly at a PostgreSQL 16 data directory.

## macOS replay-only and live-capture builds

The normal build is replay-only and reports live capture as unavailable. It can
still import PCAP, Zeek, and Suricata records deterministically:

```bash
make build-sensor-replay
```

Compile the separate libpcap/BPF-capable sensor on macOS with:

```bash
make build-sensor-live
CGO_ENABLED=1 go run -tags libpcap ./cmd/overwatch sensor status
```

Apple ships libpcap; Command Line Tools provide headers/linking. Capturing an
interface normally requires root or an OS-specific packet-capture entitlement.
For a one-time diagnostic:

```bash
./bin/overwatch sensor inspect-host
sudo --preserve-env=OVERWATCH_CONFIG,OVERWATCH_SENSOR_TOKEN \
  ./bin/overwatch-sensor-live --interface en0
```

A successful compile proves the backend is present, not that the process has
permission, the interface exists, or the configured placement sees the whole
LAN. `sensor status` and `doctor` report those separately. For an ordinary Mac
on Wi-Fi or Ethernet, declare `sensor.coverage_mode: host-local`; promiscuous
mode does not justify `gateway` or `mirror-port`.

Live capture defaults to `capture.promiscuous: false`. Enable it deliberately
for a bridge or mirror-port interface that must receive frames not addressed to
the sensor host. Sensor status then reports `promiscuous-capture` separately;
placement coverage remains the operator's explicit declaration.

Host intelligence runs beside live interface capture when enabled. Use
`sensor run --host-only` for a host-only service or `--no-host-monitor` for a
network-only diagnostic. Configure `host_intelligence.watch_paths` narrowly;
an empty list uses bounded persistence and temporary-execution paths for the
current OS.

Do not run the server as root. The sensor process opens libpcap and currently
retains its launch identity; early post-open privilege dropping is not complete
in this release. Prefer a dedicated service account and the smallest viable OS
permission.

`deploy/launchd` contains separate server and sensor plists. Review every path
and interface before copying. The templates rely on the safe loopback default
unless your reviewed configuration opts into authenticated LAN access. The
server LaunchDaemon explicitly runs as the dedicated non-admin `overwatch`
account; it never relies on launchd's root default. The capture daemon requires
the privilege appropriate to the chosen interface.
The server template includes Homebrew and `/usr/local/bin` in its explicit
`PATH` so background discovery can find Nmap on Apple Silicon and Intel Macs.

Create a local non-admin account named `overwatch` with your normal macOS
account-management or fleet-management tooling, disable interactive login when
your policy supports it, and confirm `id overwatch` succeeds. The plist will not
start when that account is absent. Prepare only the state directory and log file
for that identity; keep the binary and reviewed configuration root-owned:

```bash
overwatch_service_group="$(id -gn overwatch)"
sudo install -d -o overwatch -g "$overwatch_service_group" -m 0750 \
  /usr/local/var/lib/overwatch
sudo install -d -o root -g wheel -m 0755 /usr/local/var/log
sudo touch /usr/local/var/log/overwatch-server.log
sudo chown overwatch:"$overwatch_service_group" \
  /usr/local/var/log/overwatch-server.log
sudo chmod 0640 /usr/local/var/log/overwatch-server.log
```

Use absolute PostgreSQL, TLS, and enrichment paths in
`/usr/local/etc/overwatch.yaml`, or place relative `data/...` paths under the
plist's `/usr/local/var/lib/overwatch` working directory. Grant the service
account read access to the configuration and any pre-provisioned certificate,
and write access only to its state and generated TLS-key locations.

```bash
sudo cp deploy/launchd/com.overwatch.server.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.overwatch.server.plist
```

Do not load the sensor plist until the binary was built with `-tags libpcap`,
the interface name is correct, and the spool/config directories are writable by
the service identity. The template deliberately does not embed
`OVERWATCH_SENSOR_TOKEN`; provide the plaintext sensor secret through a local
service-secret mechanism and never commit it to the plist or repository. A
missing token fails closed at ingestion.

## Suricata metadata import

[`deploy/suricata/README.md`](../../deploy/suricata/README.md) contains a
metadata-only EVE override, bounded log rotation, and an explicit ET Open rules
update workflow. It enables the event types Overwatch normalizes and requests
Community ID and JA4 where the installed Suricata version supports them. It
does not enable payload, HTTP body, TLS certificate-body, or file-content
storage.

After validating Suricata's merged configuration, ingest its stable EVE path:

```bash
# One bounded import that exits at EOF:
overwatch sensor run --suricata /var/log/suricata/eve-overwatch.json

# Or a long-running, rotation-aware service input:
overwatch sensor run --suricata-follow /var/log/suricata/eve-overwatch.json
```

Follow mode checkpoints completed records under the configured sensor spool's
`adapter-state` directory. A checkpoint advances only after the event crosses
the durable spool boundary. A crash between that write and the atomic
checkpoint update can replay an event, but deterministic event IDs make the
control-plane write idempotent. The follower retains an incomplete final line
until it receives a newline, drains a renamed inode before opening the new
stable path, and recovers an uncompressed rotated sibling by file identity
after restart. Same-inode truncation is detected by size and a bounded prefix
fingerprint; rename plus reopen remains the loss-resistant rotation method.
If malformed-record quarantine cannot be committed, follow mode stops without
advancing that record's checkpoint instead of silently skipping it.

Install the supplied logrotate profile only after reviewing its Suricata PID
path, user/group, and log path. It renames the file and sends SIGHUP so Suricata
reopens the stable path, following the
[Suricata rotation guidance](https://docs.suricata.io/en/suricata-8.0.2/output/log-rotation.html).
Exercise a real rotation and confirm both the final record in the renamed file
and the first record in the new file arrive before relying on the service.

The adapter supports `alert`, `flow`, `dns`, `tls`, `quic`, `anomaly`, `stats`,
`dhcp`, and metadata-only `fileinfo`. Malformed lines are counted and
quarantined without turning partial fields into trusted evidence; subsequent
valid lines continue. Suricata signatures are evidence that can produce false
positives, not automatic compromise verdicts.

## Linux

Install libpcap development headers (`libpcap-dev` on Debian/Ubuntu), then:

```bash
CGO_ENABLED=1 go build -tags libpcap -o bin/overwatch-sensor ./cmd/overwatch-sensor
sudo install -m 0755 bin/overwatch bin/overwatch-sensor /usr/local/bin/
sudo setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/overwatch-sensor
getcap /usr/local/bin/overwatch-sensor
```

Run `overwatch sensor status` as the final service user before enabling capture.
The provided systemd units use separate `overwatch` and `overwatch-sensor`
identities, a narrow capability bounding set, read-only system paths, and
dedicated writable state. Update `eth0`, config paths, users, and directories.

```bash
sudo cp deploy/systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now overwatch-server.service
sudo systemctl enable --now overwatch-sensor.service
```

Native AF_PACKET/eBPF capture is not implemented; Linux uses the generic
libpcap path. This path compiled in development but was not hardware-tested in
the rebuild environment.

## Sensor authentication

Generate a high-entropy plaintext token using an OS cryptographic tool. Put only
its SHA-256 hash in `authentication.sensor_tokens`:

```yaml
authentication:
  sensor_tokens:
    sensor-local: "sha256:<64 lowercase hex characters>"
```

Provide the plaintext only to the sensor as `OVERWATCH_SENSOR_TOKEN`. If no hash
matches the event's sensor ID, API ingestion is rejected; there is no anonymous
sensor fallback or default credential. Remote sensors over untrusted links are
unsupported until mTLS enrollment ships.

## Container note

The Dockerfile packages the unprivileged control plane and Nmap client. It does
not package privileged packet capture. The control plane defaults to loopback,
so the image is a release artifact rather than a standalone `docker run -p`
appliance. A reachable container deployment must assign a fixed private
RFC1918/ULA address, set `OVERWATCH_LISTEN_ADDRESS` to that exact address, mount
an appropriate configuration/certificate, and use initialized operator
authentication with a matching trusted HTTPS name/address. Wildcard and public
binds are rejected. Keep PostgreSQL private and do not port-forward or publish
the control plane through a public ingress.
