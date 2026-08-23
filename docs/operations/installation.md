# Installation

Overcast is source-distributed alpha software. Prefer the fixture/demo path first;
enable live capture only after `doctor` identifies the intended interface and
you understand the required privilege boundary.

## Prerequisites

- Go 1.27.x.
- Node.js 26.7.x and npm 11.x for the web console.
- Docker Desktop/Engine with Compose for PostgreSQL 18.6.
- Nmap 7.9x for active service enrichment. Demo/passive paths do not require it.
- `protoc` 36.x only when checking the protobuf contract.
- libpcap headers only for a live sensor build.

## Optional local geography database

Overcast reads a local MaxMind-compatible city MMDB at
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
then show `GeoIP database unavailable` instead of guessing.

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
./bin/overcast --json doctor
```

Copy `overcast.example.yaml` to `overcast.yaml` only when changing defaults. Do
not commit a real database URL or token. Configuration precedence is: built-in
safe defaults, YAML (`--config`, then `OVERCAST_CONFIG`, then `./overcast.yaml`),
specific `OVERCAST_*` overrides, and CLI command flags.

## macOS

The normal build supports fixtures and reports live capture as unavailable. To
compile libpcap/BPF capture:

```bash
CGO_ENABLED=1 go build -tags libpcap -o bin/overcast-sensor ./cmd/overcast-sensor
./bin/overcast sensor status
```

Apple ships libpcap; Command Line Tools provide headers/linking. Capturing an
interface normally requires root or an OS-specific packet-capture entitlement.
For a one-time diagnostic:

```bash
sudo --preserve-env=OVERCAST_CONFIG,OVERCAST_SENSOR_TOKEN \
  ./bin/overcast sensor run --interface en0
```

Do not run the server as root. The sensor process opens libpcap and currently
retains its launch identity; early post-open privilege dropping is not complete
in this release. Prefer a dedicated service account and the smallest viable OS
permission.

`deploy/launchd` contains separate server and sensor plists. Review every path
and interface before copying. The server agent can run as the logged-in user;
the capture daemon requires the privilege appropriate to the chosen interface.

```bash
sudo cp deploy/launchd/com.overcast.server.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.overcast.server.plist
```

Do not load the sensor plist until the binary was built with `-tags libpcap`,
the interface name is correct, and the spool/config directories are writable by
the service identity.

## Linux

Install libpcap development headers (`libpcap-dev` on Debian/Ubuntu), then:

```bash
CGO_ENABLED=1 go build -tags libpcap -o bin/overcast-sensor ./cmd/overcast-sensor
sudo install -m 0755 bin/overcast bin/overcast-sensor /usr/local/bin/
sudo setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/overcast-sensor
getcap /usr/local/bin/overcast-sensor
```

Run `overcast sensor status` as the final service user before enabling capture.
The provided systemd units use separate `overcast` and `overcast-sensor`
identities, a narrow capability bounding set, read-only system paths, and
dedicated writable state. Update `eth0`, config paths, users, and directories.

```bash
sudo cp deploy/systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now overcast-server.service
sudo systemctl enable --now overcast-sensor.service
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

Provide the plaintext only to the sensor as `OVERCAST_SENSOR_TOKEN`. If no hash
matches the event's sensor ID, API ingestion is rejected; there is no anonymous
sensor fallback or default credential. Remote sensors over untrusted links are
unsupported until mTLS enrollment ships.

## Container note

The Dockerfile packages the unprivileged control plane and Nmap client. It does
not package privileged packet capture. Keep PostgreSQL and port 7842 bound to
loopback; do not publish the control plane through a public ingress.
