# Overwatch

[![Verify](https://github.com/isaiahneal/overwatch/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/isaiahneal/overwatch/actions/workflows/ci.yml)

**Local-first network detection, asset intelligence, and explainable observability for networks you are authorized to monitor.**

[Latest stable: v1.3.1](https://github.com/isaiahneal/overwatch/releases/tag/v1.3.1) ·
[Installation](docs/operations/installation.md) ·
[Architecture](docs/architecture/overview.md) ·
[Security](SECURITY.md) ·
[API](docs/api/README.md) ·
[Contributing](CONTRIBUTING.md)

**Status:** Alpha · **Platforms:** macOS and Linux · **Deployment:** Loopback or
authenticated private LAN

![Overwatch console showing a synthetic network overview](docs/assets/overwatch-console.png)

> The console above is rendered from a deterministic synthetic showcase dataset. It contains no production capture data.

Overwatch turns bounded network and host metadata into a coherent local picture:
devices, conversations, services, changes, detections, and investigations with the
evidence behind each conclusion. It is built for a single operator and a home-lab
or private-network environment—not as an enterprise SIEM or a public internet
service.

## What Overwatch answers

- Which devices exist, and what evidence links their addresses and names?
- What communicated, in which observed direction, and how much?
- Which domains and infrastructure are attributable to a remote endpoint?
- Which services, identities, persistence paths, or traffic patterns changed?
- Which weak signals belong together, and how was the investigation score built?
- What can this sensor placement actually see—and what remains a blind spot?

## At a glance

| Capability            | What ships today                                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Asset intelligence    | Evidence-backed identity resolution across MAC, IP, hostname, service, vendor, and operator-verified role                 |
| Network field         | Initiator/responder-preserving conversations, passive DNS/TLS attribution, topology inspection, and bounded search        |
| Explainable detection | Deterministic rules, persisted score breakdowns, correlated investigations, suppressions, and audit history               |
| Local enrichment      | Optional on-device ASN, OUI, Public Suffix List, cloud-range, and approximate GeoIP datasets—no per-flow hosted lookups   |
| Authorized discovery  | Private-scope validation, bounded Nmap or `arp-scan` execution, normalized results, and comparable scan diffs             |
| Privacy controls      | Metadata-only collection, payload retention forced off, raw advertising identifiers rejected, and explicit retention jobs |
| Operator surfaces     | Go CLI, HTTPS REST v1, SSE, OpenAPI, and a responsive React console                                                       |

## Architecture

```mermaid
flowchart LR
    P[PCAP or privileged sensor] -->|normalized metadata| S[Authenticated ingest]
    Z[Zeek JSON] --> S
    E[Suricata EVE] --> S
    H[Bounded host metadata] --> S
    A[Authorized discovery] --> N[Bounded scan backend]
    N --> S
    S --> I[Identity and flow engine]
    I --> D[Explainable detections]
    D --> C[Correlated investigations]
    C --> PG[(PostgreSQL 18)]
    PG --> API[REST v1 and SSE]
    API --> UI[React console]
    API --> CLI[Go CLI]
```

The durable core is PostgreSQL 18.6 with explicit migrations and constraints.
Go owns collection, normalization, identity, detection, persistence, and APIs;
React and TypeScript provide the operator console. See the
[architecture overview](docs/architecture/overview.md) for runtime paths,
boundaries, and failure behavior.

## Quick start on macOS

Prerequisites: Go 1.27, Node 26/npm 11, Docker Desktop, and optionally Nmap for
active discovery. Live packet capture additionally needs libpcap headers and
elevated capture permission.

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
./bin/overwatch auth set-password
export OVERWATCH_OPERATOR_AUTH_ENABLED=1
./bin/overwatch server run
```

Open [https://127.0.0.1:7842](https://127.0.0.1:7842). The first launch creates
a persistent local TLS certificate. The quick start uses the isolated
`overwatch-dev-postgres` volume on loopback port 54330; the always-on native
service uses port 54329, and development or release tests must never target that
operational database.

A new database is intentionally empty. Configure a matching sensor token and
the sensor's real `coverage_mode`, then replay an authorized capture or start a
supported live sensor build. The UI reports coverage separately from sensor
health; promiscuous mode never turns a host-local sensor into whole-LAN
visibility.

For trusted-LAN access, initialize the operator password first, enable operator
authentication, bind one explicit private address, and set the matching HTTPS
`public_base_url`. Wildcard and public binds are rejected. See
[installation](docs/operations/installation.md) for the complete configuration,
certificate-trust, launchd, and Linux guidance.

## Core CLI

```bash
overwatch --json doctor
overwatch config validate
overwatch migrate status
overwatch server run
overwatch sensor status
overwatch sensor run --pcap /path/to/authorized-capture.pcap
overwatch sensor run --zeek /path/to/conn.log
overwatch sensor run --suricata /path/to/eve.json
overwatch scan run <authorized-private-cidr> --profile routine
overwatch assets list
overwatch flows list
overwatch alerts list
overwatch investigation list
overwatch dataset status asn
overwatch auth status
```

Global flags such as `--config` and `--json` precede the command. With operator
authentication enabled, run `overwatch auth login` before REST-backed CLI
commands. The password is read without echo; the resulting session is bounded,
revocable, and stored in an owner-only file. See
[API authentication](docs/api/README.md) for browser, CLI, and sensor credential
boundaries.

## Supported paths

| Path                          |     macOS |     Linux | Current evidence                                                                |
| ----------------------------- | --------: | --------: | ------------------------------------------------------------------------------- |
| PCAP replay                   |       Yes |       Yes | Parser, ingestion, and browser E2E tested                                       |
| Zeek and Suricata JSON import |       Yes |       Yes | Fixture and fuzz tested; Suricata alert/flow/DNS/TLS/QUIC/anomaly/DHCP paths    |
| Passive endpoint attribution  |       Yes |       Yes | Client-scoped DNS, complete single-segment TLS SNI, and adapter evidence        |
| Host process/file monitoring  |       Yes |       Yes | Bounded metadata and hashes only; no process arguments or file contents         |
| Live libpcap capture          | Build tag | Build tag | Separate artifact; permission and actual visibility remain environment-specific |
| Local control plane           |       Yes |       Yes | macOS operated; CI matrix covers both platforms                                 |
| Native AF_PACKET/eBPF         |        No |  Deferred | Not implemented in v1.3                                                         |
| Remote mTLS sensor            |  Deferred |  Deferred | Protobuf contract exists; current JSON bearer transport is local-alpha only     |

## Security and intelligence boundaries

- Monitor only networks you own or are explicitly authorized to assess.
- Do not port-forward Overwatch or attach it to public ingress. Authentication is
  single-operator protection for loopback or a trusted private LAN, not
  internet-facing hardening.
- Packet payloads, credentials, HTTP bodies, and raw advertising identifiers are
  not retained. Health endpoints disclose only minimal state.
- Geography is approximate routing/registration evidence, especially for VPN,
  mobile, CDN, and anycast addresses. A configured country match is a review
  signal—not a maliciousness verdict.
- Domain, provider, JA4, Community ID, ad-tech, messaging, and host-intelligence
  labels are evidence-scoped hypotheses. Shared or encrypted infrastructure can
  make attribution absent or ambiguous.
- Maxine is deterministic hardware and host intelligence. It explains evidence,
  confidence, score contributions, and competing explanations; it does not name
  an actor or recover encrypted content.

Read the [threat model](docs/security/threat-model.md),
[privacy and retention policy](docs/security/privacy.md), and
[known limitations](docs/operations/known-limitations.md) before operational use.
Report security issues through the private process in [SECURITY.md](SECURITY.md),
never through a public issue.

## Development

```bash
make test
make integration
make lint
make generated-check
make e2e
make security
make build
```

`make check` combines formatting, lint, generated-code drift, unit tests,
production builds, protobuf validation, and Go race tests. `make release-check`
adds PostgreSQL integration, browser accessibility/E2E, dependency checks,
benchmarks, the macOS libpcap build, and both container targets. Tests require
neither root nor a live network; the E2E suite resets and seeds only the
dedicated `overwatch_e2e` schema.

See [CONTRIBUTING.md](CONTRIBUTING.md) for change scope, migration and generated
file rules, and the validation expected in pull requests.

## Documentation

| Area                  | Guides                                                                                                                                                               |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Start and operate     | [Installation](docs/operations/installation.md) · [Troubleshooting](docs/operations/troubleshooting.md) · [Upgrade](docs/operations/upgrade.md)                      |
| Understand the system | [Architecture](docs/architecture/overview.md) · [Measured performance](docs/architecture/performance.md) · [Known limitations](docs/operations/known-limitations.md) |
| Security and privacy  | [Threat model](docs/security/threat-model.md) · [Privacy and retention](docs/security/privacy.md) · [Security policy](SECURITY.md)                                   |
| Intelligence          | [Operator guide](docs/operations/intelligence.md) · [Suricata profile](deploy/suricata/README.md)                                                                    |
| Build and integrate   | [Development strategy](docs/operations/development.md) · [API guide](docs/api/README.md) · [OpenAPI](docs/api/openapi.yaml)                                          |
| Releases              | [Changelog](CHANGELOG.md) · [v1.3.1](docs/releases/1.3.1.md) · [v1.3.0](docs/releases/1.3.0.md)                                                                      |

## Experimental work

[Foundry Lab](experiments/foundry/README.md) exports a bounded local Overwatch
snapshot for manual external evaluation. It includes no Palantir Foundry client,
credentials, automatic upload, synchronization, server integration, or
writeback. Experimental code is kept outside the production runtime unless it
graduates through the normal review and validation path.

## Project policies

- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
- [Support](SUPPORT.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)

## License

No open-source license has been selected. Unless an explicit license is added,
the source is not licensed for copying, modification, or redistribution.
