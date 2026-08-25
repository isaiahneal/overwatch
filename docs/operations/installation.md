# Installation

Overwatch is source-distributed alpha software. Run `doctor` before enabling
live capture so the intended interface and privilege boundary are explicit.

## Prerequisites

- Go 1.27.x.
- Node.js 26.7.x and npm 11.x for the web console.
- Docker Desktop/Engine with Compose for PostgreSQL 18.6.
- Nmap 7.9x for active service enrichment. Passive paths do not require it.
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

Bootstrap and verify:

```bash
make bootstrap
# Enter your local database password. For a new volume, choose a unique one.
printf 'Database password: '
read -r -s PGPASSWORD
printf '\n'
export PGPASSWORD
make db-up
make migrate
make build
./bin/overwatch --json doctor
```

Copy `overwatch.example.yaml` to `overwatch.yaml` only when changing defaults. Do
not commit a real database URL or token. Configuration precedence is: built-in
safe defaults, YAML (`--config`, then `OVERWATCH_CONFIG`, then `./overwatch.yaml`),
specific `OVERWATCH_*` overrides, and CLI command flags.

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

## macOS

The normal build supports fixtures and reports live capture as unavailable. To
compile libpcap/BPF capture:

```bash
CGO_ENABLED=1 go build -tags libpcap -o bin/overwatch-sensor ./cmd/overwatch-sensor
./bin/overwatch sensor status
```

Apple ships libpcap; Command Line Tools provide headers/linking. Capturing an
interface normally requires root or an OS-specific packet-capture entitlement.
For a one-time diagnostic:

```bash
./bin/overwatch sensor inspect-host
sudo --preserve-env=OVERWATCH_CONFIG,OVERWATCH_SENSOR_TOKEN \
  ./bin/overwatch sensor run --interface en0
```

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
and interface before copying. The server agent can run as the logged-in user;
the capture daemon requires the privilege appropriate to the chosen interface.
The server template includes Homebrew and `/usr/local/bin` in its explicit
`PATH` so background discovery can find Nmap on Apple Silicon and Intel Macs.

```bash
sudo cp deploy/launchd/com.overwatch.server.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.overwatch.server.plist
```

Do not load the sensor plist until the binary was built with `-tags libpcap`,
the interface name is correct, and the spool/config directories are writable by
the service identity.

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
not package privileged packet capture. The control plane listens on all IPv4
interfaces by default for phone and tablet access on a trusted LAN; restrict
port 7842 with the host/network firewall. Keep PostgreSQL on loopback and do not
port-forward or publish the control plane through a public ingress.
