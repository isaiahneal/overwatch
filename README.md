# Overcast

**Version 1.1.0 — Operational Clarity**

Overcast is a local-first network detection, asset-intelligence, and
observability platform for networks you own or are explicitly authorized to
monitor. It resolves devices and remote domains from evidence, aggregates
communication flows, watches bounded host metadata, tracks changes, performs
bounded active discovery, and explains why each signal fired.

Overcast remains a foundational release, not a production-readiness claim.
Remote sensor mTLS, native Linux AF_PACKET, high-volume table partitioning, and
broader hardware capture acceptance remain explicit follow-up work.

## What it answers

- Which devices exist, and what evidence ties addresses and names together?
- What is communicating, in which direction, and how much?
- Which observed domain maps to a remote IP, and what evidence made that link?
- Do callback cadence, DNS shape, process privilege, persistence files, or
  executable memory mappings deserve investigation?
- Which services and identities changed?
- Which changes are operationally interesting and why?
- What should the operator verify next?

Overcast is not an exploit framework, stealth scanner, credential attack tool,
internet-wide reconnaissance service, generic SIEM, or a decorative dashboard.
Public scanning is denied by default. Packet payloads, credentials, and HTTP
bodies are not retained.

```mermaid
flowchart LR
    P[PCAP or privileged sensor] -->|normalized metadata| S[Authenticated ingest]
    Z[Zeek JSON] --> S
    E[Suricata EVE] --> S
    H[Bounded host metadata] --> S
    S --> I[Identity and flow engine]
    I --> D[Explainable detections]
    D --> PG[(PostgreSQL 18)]
    PG --> API[REST v1 and SSE]
    API --> UI[React console]
    API --> CLI[Go CLI]
    A[Authorized discovery] -->|replaceable backend| N[Bounded Nmap enrichment]
N --> S
```

The console preserves the observed initiator/responder direction for every
conversation, maps passive DNS evidence onto public endpoints, resolves local
device classes into recognizable icons, and uses
an optional local MaxMind-compatible city database for approximate public-IP
geography. No address is sent to a hosted geolocation API.

## Quick start on macOS

Prerequisites: Go 1.27, Node 26/npm 11, Docker Desktop, and optionally Nmap for
active discovery. Live capture additionally needs libpcap headers and elevated
packet-capture permission.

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
./bin/overcast server run
```

Open [https://127.0.0.1:7842](https://127.0.0.1:7842) on the host, or open
`https://<host-LAN-IP>:7842` from a phone or tablet on the same trusted network.
The server listens on all IPv4 interfaces and generates a persistent local HTTPS
certificate on first start. Browsers that do not trust that certificate will
show a warning until you trust it or replace it with a certificate issued by a
CA your devices already trust. A fresh operational database is intentionally
empty. Configure a matching sensor token, start the host or packet sensor, and
the console will populate only from observed evidence.

## Core commands

```bash
overcast version
overcast --json doctor
overcast config validate
overcast migrate status
overcast server run
overcast sensor status
overcast sensor inspect-host
overcast sensor run --host-only
# Configure a matching sensor token hash before API ingestion:
export OVERCAST_SENSOR_TOKEN=...
overcast sensor run --pcap /path/to/authorized-capture.pcap
overcast sensor run --zeek /path/to/conn.log
overcast sensor run --suricata /path/to/eve.json
overcast scan run <authorized-private-cidr> --profile routine
overcast assets list
overcast flows list
overcast alerts list
overcast export assets
overcast retention run --dry-run
overcast completion zsh
```

Global flags (`--config`, `--json`) precede the command. The CLI uses stable
exit codes: 0 success, 2 usage/configuration, 3 unavailable, 4 not found, and 5
unauthorized.

## Why PostgreSQL 18

Overcast targets PostgreSQL **18.6**, the current stable 18 maintenance release,
instead of inheriting a PostgreSQL 16 default from older tooling. PostgreSQL 19
is still a beta line, so it is not an appropriate durable-state default for this
release. Compose pins the exact PostgreSQL 18.6 Alpine image digest and uses the
PostgreSQL 18 volume layout. The schema uses explicit SQL, foreign keys, checks,
indexes, idempotency keys, and auditable migrations—no runtime `create_all()`.

## Discovery backend choice

Overcast is not coupled to Nmap. `scanner.Backend` is the internal boundary;
Nmap is the current service/version enrichment implementation because its XML
output and conservative probe controls are mature. The sensor already performs
passive ARP, IPv6 Neighbor Discovery, DHCP, DNS, mDNS, SSDP, TCP, and UDP/QUIC-
shaped metadata normalization, while Zeek and Suricata adapters provide deeper
telemetry paths. High-rate attack-surface scanners are deliberately not the
default for a calm local NDR product.

Every active target is revalidated against configured scopes immediately before
execution. Targets are passed as an argument vector, grouped into bounded
batches, protected by deadlines, and cancelled by killing the process group.
There is no arbitrary Nmap argument or NSE passthrough.

The console detects attached private IPv4 networks and offers a bounded `/24`
as the one-click fast-discovery scope. The scanner remains replaceable; Nmap is
an implementation behind the backend interface, not the product data model.

## Approximate endpoint geography

Set `enrichment.geoip.database_path` to a local MaxMind-compatible city MMDB.
The default path is `data/geoip/dbip-city-lite.mmdb`. DB-IP Lite is supported
and requires visible DB-IP attribution under its CC BY 4.0 license. Geography
is approximate—especially for VPN, mobile, CDN, and anycast addresses—and never
represents a device's exact physical location.

## Supported paths

| Path | macOS | Linux | Evidence in this alpha |
|---|---:|---:|---|
| PCAP replay | Yes | Yes | Parser, ingestion, and browser E2E tested |
| Zeek/Suricata JSON import | Yes | Yes | Fixture and fuzz tested |
| Passive IP/domain attribution | Yes | Yes | DNS answers and endpoint evidence; optional domain redaction |
| Host process/file monitoring | Yes | Yes | Bounded metadata and hash-only inspection; no arguments or file contents |
| Executable memory mapping | Bounded sample | `/proc` maps | Platform-specific, partial coverage is explicit |
| Live libpcap capture | Build tag | Build tag | Real macOS `en0` path accepted locally; other hosts remain environment-specific |
| Native AF_PACKET/eBPF | No | Deferred | Alpha.2 target |
| Local control plane | Yes | Yes | Tested on macOS; CI matrix defined |
| Remote mTLS sensor | Deferred | Deferred | Protobuf contract exists; JSON bearer transport is local-alpha only |

## Development gates

```bash
make test
make integration
make lint
make check
make e2e
make benchmark
make security
make build
```

Tests require neither root nor a live network. `make integration` uses the local
PostgreSQL container. The E2E suite resets and seeds a dedicated
`overcast_e2e` schema that the operational server never reads, runs desktop and
Pixel-sized Chromium, checks Axe WCAG A/AA rules, exercises the asset evidence
drawer, and fails on uncaught console errors.

## Documentation

- [Architecture and data flow](docs/architecture/overview.md)
- [Measured performance](docs/architecture/performance.md)
- [API](docs/api/README.md) and [OpenAPI](docs/api/openapi.yaml)
- [Threat model](docs/security/threat-model.md)
- [Privacy and retention](docs/security/privacy.md)
- [Installation](docs/operations/installation.md)
- [Development and tests](docs/operations/development.md)
- [Upgrade guide](docs/operations/upgrade.md)
- [Troubleshooting](docs/operations/troubleshooting.md)
- [Known limitations](docs/operations/known-limitations.md)
- [Legacy migration ledger](docs/rebuild/legacy-migration.md)
- [Baseline](docs/rebuild/baseline.md)
- [Changelog](CHANGELOG.md)

## Security boundary

The server binds to `0.0.0.0:7842` by default so the console is available to
trusted devices on the same network. HTTPS is mandatory and the local CLI trusts
the configured certificate, but this release does not have operator login: do
not port-forward it, attach it to a public ingress, or use it on an untrusted
network. Sensor tokens are represented as SHA-256 hashes in config; plaintext
arrives only through the sensor process environment. Browser mutations require
JSON and reject cross-site origins/fetch metadata. The API uses a strict CSP,
bounded bodies, structured errors, request IDs, rate limits, parameterized SQL,
and output encoding through React/JSON serializers.

Only scan networks you own or are explicitly authorized to assess.

## Intelligence boundary

Maxine is the console's hardware and host-intelligence voice. Her deterministic
reads correlate uncommon egress ports, callback periodicity, destination fan-out,
encoded-looking DNS, DNS failures, unusual executable locations, persistence
changes, privilege mismatches, and executable memory mappings. These are
hypotheses with confidence and competing explanations—not malware verdicts or
threat-actor attribution. Nation-state-minded coverage means looking for quiet
tradecraft as well as commodity indicators; it does not mean naming an actor
from a port, filename, or timing pattern.
