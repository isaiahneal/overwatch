# Overwatch

**Version 1.3.1 — Resilient Local Runtime**

Overwatch is a local-first network detection, asset-intelligence, and
observability platform for networks you own or are explicitly authorized to
monitor. It resolves devices and remote domains from evidence, aggregates
communication flows, watches bounded host metadata, tracks changes, performs
bounded active discovery, and explains why each signal fired.

Overwatch is intentionally a single-operator home-lab system, not an enterprise
SIEM or an internet-facing service. Remote sensor mTLS, native Linux AF_PACKET,
high-volume table partitioning, and broader hardware capture acceptance remain
explicit follow-up work.

## What it answers

- Which devices exist, and what evidence ties addresses and names together?
- What is communicating, in which direction, and how much?
- Which observed domain maps to a remote IP, and what evidence made that link?
- Which outbound destinations match the locally configured country watchlist?
- How much observed traffic maps to ad delivery, measurement/attribution, or
  messaging infrastructure?
- Has the same one-way advertising-identifier fingerprint appeared across
  distinct device identities?
- Do callback cadence, DNS shape, process privilege, persistence files, or
  executable memory mappings deserve investigation?
- Which services and identities changed?
- Which weak signals belong to one investigation, and how was its risk score
  calculated?
- What changed between comparable discovery scans?
- Which changes are operationally interesting and why?
- What should the operator verify next?

Overwatch is not an exploit framework, stealth scanner, credential attack tool,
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
    D --> C[Correlated investigations]
    C --> PG[(PostgreSQL 18)]
    PG --> API[REST v1 and SSE]
    API --> UI[React console]
    API --> CLI[Go CLI]
    A[Authorized discovery] -->|replaceable backend| N[Bounded discovery]
    N --> S
```

The console preserves the observed initiator/responder direction for every
conversation, maps client-scoped DNS evidence onto public endpoints, resolves local
device classes into recognizable icons, and uses
an optional local MaxMind-compatible city database for approximate public-IP
geography. It classifies narrow ad-tech and messaging infrastructure matches
and exposes their confidence/basis in the Network Field. No address is sent to
a hosted geolocation or reputation API.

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
export OVERWATCH_DATABASE_URL='postgres://overwatch@127.0.0.1:54330/overwatch?sslmode=disable'
make migrate
make build
./bin/overwatch auth set-password
export OVERWATCH_OPERATOR_AUTH_ENABLED=1
./bin/overwatch server run
```

The quick start uses the isolated `overwatch-dev-postgres` Compose volume on
loopback port 54330. The always-on native service uses port 54329; development
and release tests must not target that production database.

Open [https://127.0.0.1:7842](https://127.0.0.1:7842) on the host. Loopback is
the default; the quick start enables the login on that loopback origin. For
trusted-LAN access, first initialize the operator password,
then set `authentication.operator_enabled: true`, bind an explicit LAN address,
and set the matching HTTPS `public_base_url`. Configuration validation and
server startup reject an unauthenticated non-loopback deployment; wildcard and
public listen addresses are rejected even when authentication is enabled. The
server generates a persistent local certificate on first start; trust only its
public certificate or replace the pair with one issued by a CA your devices
trust.

A fresh operational database is intentionally empty. Configure a matching
sensor token, declare the sensor's actual placement with `coverage_mode`, and
start the host or packet sensor. The console populates only from observed
evidence and presents expected visibility and blind spots separately from
sensor health.

## Core commands

```bash
overwatch version
overwatch --json doctor
overwatch config validate
overwatch migrate status
overwatch server run
overwatch sensor status
overwatch sensor inspect-host
overwatch sensor run --host-only
# Configure a matching sensor token hash before API ingestion:
export OVERWATCH_SENSOR_TOKEN=...
overwatch sensor run --pcap /path/to/authorized-capture.pcap
overwatch sensor run --zeek /path/to/conn.log
overwatch sensor run --suricata /path/to/eve.json
overwatch sensor run --suricata-follow /var/log/suricata/eve-overwatch.json
overwatch scan run <authorized-private-cidr> --profile routine
overwatch assets list
overwatch flows list
overwatch alerts list
overwatch export assets
overwatch retention run --dry-run
overwatch auth status
overwatch auth set-password
overwatch auth login
overwatch auth logout
overwatch auth revoke-sessions
overwatch dataset list
overwatch dataset status asn
overwatch dataset import oui /path/to/oui.csv
overwatch dataset update --all
overwatch dataset re-enrich --limit 500
overwatch investigation list
overwatch investigation show <id>
overwatch investigation acknowledge <id>
overwatch asset role set <id> printer --reason "Verified device role"
overwatch asset timeline <id>
overwatch scan diff <id>
overwatch suppressions list
overwatch completion zsh
```

Global flags (`--config`, `--json`) precede the command. The CLI uses stable
exit codes: 0 success, 2 usage/configuration, 3 unavailable, 4 not found, and 5
unauthorized. Dataset update requires a configured credential-free HTTPS source;
use `dataset import` for licensed/authenticated downloads. With operator auth
enabled, run `overwatch auth login` once before REST-backed CLI commands. The
password is read without echo and the resulting per-instance session is stored
as a bounded owner-only file; `auth logout` revokes and removes it. Explicit
session environment variables remain available for ephemeral automation; see
[API authentication](docs/api/README.md).

## Why PostgreSQL 18

Overwatch targets PostgreSQL **18.6**, the current stable 18 maintenance release,
instead of inheriting a PostgreSQL 16 default from older tooling. PostgreSQL 19
is still a beta line, so it is not an appropriate durable-state default for this
release. Compose pins the exact PostgreSQL 18.6 Alpine image digest and uses the
PostgreSQL 18 volume layout. The schema uses explicit SQL, foreign keys, checks,
indexes, idempotency keys, and auditable migrations—no runtime `create_all()`.

## Coverage is a placement claim

Every sensor records one explicit placement: `host-local`, `gateway`, `bridge`,
`mirror-port`, `pcap-replay`, `adapter-import`, or `unknown`. Capabilities such
as live capture, PCAP replay, Suricata import, DNS observation, TLS SNI, and host
inspection are reported separately. Promiscuous mode never upgrades a
`host-local` sensor into whole-LAN coverage.

A host-local macOS capture generally sees traffic to and from that Mac plus
relevant broadcast/multicast traffic. It does not reliably see unicast traffic
between other LAN devices or those devices' internet traffic. Overview,
Sensors, `sensor status`, and `doctor` surface these limitations explicitly.

The ordinary sensor binary is replay-only. The live macOS build is a distinct
libpcap build path; see [Installation](docs/operations/installation.md).

## Discovery backend choice

Overwatch is not coupled to Nmap. `scanner.Backend` is the internal boundary.
For an eligible `fast` scan of one directly attached IPv4 network, Overwatch
prefers an installed `arp-scan` and records its effective backend/version.
Routed, IPv6, service-detection, routine, and thorough work uses Nmap. IPv6
batches explicitly use Nmap's `-6` mode, and one execution never mixes address
families. Missing or inapplicable `arp-scan` falls back to Nmap; an unexpected
execution failure is reported rather than hidden. The sensor also performs
passive ARP, IPv6 Neighbor Discovery, DHCP, DNS, mDNS, SSDP, TCP, and UDP/QUIC-
shaped metadata normalization, while Zeek and Suricata adapters provide deeper
telemetry paths. High-rate attack-surface scanners are deliberately not the
default for a calm local NDR product.

Every active target is revalidated against configured scopes immediately before
execution. Targets are passed as an argument vector, grouped into bounded
batches, protected by deadlines, and cancelled by killing the process group.
There is no arbitrary Nmap argument or NSE passthrough.

Comparable scan results are normalized and diffed as new, missing, or returned
hosts; new or closed ports; service/version/hostname/OS changes; and MAC/vendor
evidence changes. Raw normalized scan findings remain intact.

## Local enrichment and attribution

Overwatch manages four bounded, local intelligence datasets: a
MaxMind-compatible ASN MMDB, an IEEE-compatible OUI registry, the Public Suffix
List, and a normalized cloud-range file containing AWS, Azure, Google Cloud,
and Cloudflare prefixes. `dataset import` stages, size-checks, validates,
checksums, load-tests, and atomically replaces a file; a failed attempt records
the error and retains the last known valid copy. `dataset update` accepts only
credential-free HTTPS sources and never runs at server startup. Runtime
matching does not make per-flow hosted lookups.

ASN, cloud, vendor, and geography matches are context—not benign/malicious
verdicts or asset identity. Registrable domains are derived with Public Suffix
List semantics rather than a last-two-label shortcut. The server hot-loads a
validated managed PSL together with ASN, OUI, and cloud datasets as one atomic
content-checked generation, retaining the last-known-good generation on any
failed reload. Each input is read once into a bounded immutable snapshot, and
the same bytes are hashed and parsed. `dataset re-enrich` applies the current
generation within fixed retained row bounds in digest-bound resumable batches,
can clear proven local matches that no longer exist, and rebuilds affected
search entries.

Domain attribution is evidence-scoped. Exact TLS or QUIC names outrank
client-scoped DNS answers that are still within TTL; expired, cross-client, or
historical shared-IP relationships are not silently promoted into facts.
Attribution may remain absent or ambiguous when encrypted DNS, ECH, incomplete
capture, or shared infrastructure removes the necessary evidence.

## Approximate endpoint geography

Set `enrichment.geoip.database_path` to a local MaxMind-compatible city MMDB.
The default path is `data/geoip/dbip-city-lite.mmdb`. DB-IP Lite is supported
and requires visible DB-IP attribution under its CC BY 4.0 license. Geography
is approximate—especially for VPN, mobile, CDN, and anycast addresses—and never
represents a device's exact physical location.

`threat_intelligence.watched_country_codes` is a local operator policy. The
default country-addressable entries follow the U.S. Commerce ICTS foreign-
adversary determination: CN/HK/MO, CU, IR, KP, and RU. The Maduro regime is an
entity-specific entry and is intentionally not converted into a country-wide
Venezuela rule. Edit or empty this list for your own jurisdiction and risk
model. A match is a review signal, never a maliciousness verdict. See
[15 CFR 791.4](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-E/part-791/subpart-A/section-791.4).

## Investigations and privacy intelligence

Deterministic detections feed bounded investigations keyed by evidence such as
asset, destination, rule family, Community ID, or JA4 and a time window. The
displayed 0–100 score has a persisted additive breakdown; it is an operator
priority, never a probability. Community ID is a cross-source correlation
value, not a database identity. JA4 is evidence supplied by Suricata TLS/QUIC,
not proof of an application.

Scoped suppressions can match an investigation, rule, asset, destination IP,
registrable domain, ASN, JA4, asset/rule pair, or asset/destination pair. They
are audited, may expire, and reduce matched investigation priority without
deleting original evidence. Watched-country evidence is informational policy
context by default and becomes more useful only beside stronger facts.

Privacy classifications have a dedicated console surface rather than being
presented as security incidents by default.

The packet sensor extracts a complete TLS ClientHello SNI when it appears in a
single captured TCP segment, then discards the record bytes. Passive DNS,
cleartext SNI, adapter server names, dedicated provider domains, and narrowly
documented ports feed traffic labels. Exact Apple ESS domains can identify
iMessage-supporting infrastructure; `*.push.apple.com` or TCP 5223 to Apple
networks is labeled Apple Push because APNs also carries notifications for many
other apps. Apple documents the shared hosts and ports in its
[enterprise network guidance](https://support.apple.com/en-us/101555).

Overwatch does not recover messages, ad contents, or identifiers from encrypted
payloads. A privacy-aware upstream adapter may submit
`metadata.advertising_id_hashes` with a supported kind and a one-way
`sha256:<64 lowercase hex>` fingerprint. Raw IDFA, GAID, and AAID metadata is
rejected at both validation and storage boundaries.

## Supported paths

| Path | macOS | Linux | Evidence in this alpha |
|---|---:|---:|---|
| PCAP replay | Yes | Yes | Parser, ingestion, and browser E2E tested |
| Zeek/Suricata JSON import | Yes | Yes | Suricata alert, flow, DNS, TLS, QUIC, anomaly, stats, DHCP, and metadata-only fileinfo; fixture/fuzz tested |
| Passive IP/domain attribution | Yes | Yes | DNS answers, complete single-segment TLS SNI, and endpoint evidence; optional domain redaction |
| Ad-tech/messaging classification | Yes | Yes | Narrow domain and infrastructure matches with confidence/basis; no payload inspection |
| Advertising-ID movement | Adapter-assisted | Adapter-assisted | One-way fingerprints only; raw identifiers are rejected |
| Host process/file monitoring | Yes | Yes | Bounded metadata and hash-only inspection; no arguments or file contents |
| Executable memory mapping | Bounded sample | `/proc` maps | Platform-specific, partial coverage is explicit |
| Live libpcap capture | Build tag | Build tag | Compiled separately; permissions, interface access, and actual visibility remain environment-specific |
| Native AF_PACKET/eBPF | No | Deferred | Not implemented in 1.3 |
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
make build-sensor-replay
make build-sensor-live
make generated-check
make container-build
```

`make release-check` composes the complete local release gate, including
PostgreSQL integration, browser E2E/accessibility, dependency checks,
benchmarks, the macOS libpcap build, and both container targets. A successful
live build proves compilation/linking only; it does not prove packet-capture
permission or interface visibility.

Tests require neither root nor a live network. `make integration` uses the local
PostgreSQL container. The E2E suite resets and seeds a dedicated
`overwatch_e2e` schema that the operational server never reads, runs desktop and
Pixel-sized Chromium, checks Axe WCAG A/AA rules, exercises the asset evidence
drawer, and fails on uncaught console errors.

## Documentation

- [Architecture and data flow](docs/architecture/overview.md)
- [Measured performance](docs/architecture/performance.md)
- [API](docs/api/README.md) and [OpenAPI](docs/api/openapi.yaml)
- [Threat model](docs/security/threat-model.md)
- [Privacy and retention](docs/security/privacy.md)
- [Installation](docs/operations/installation.md)
- [Intelligence operator guide](docs/operations/intelligence.md)
- [Development and tests](docs/operations/development.md)
- [Upgrade guide](docs/operations/upgrade.md)
- [Troubleshooting](docs/operations/troubleshooting.md)
- [Known limitations](docs/operations/known-limitations.md)
- [1.3.1 release notes](docs/releases/1.3.1.md)
- [1.3.0 release notes](docs/releases/1.3.0.md)
- [1.2.0 release notes](docs/releases/1.2.0.md)
- [Suricata deployment profile](deploy/suricata/README.md)
- [Legacy migration ledger](docs/rebuild/legacy-migration.md)
- [Baseline](docs/rebuild/baseline.md)
- [Changelog](CHANGELOG.md)

## Security boundary

The server binds to `127.0.0.1:7842` by default. A deliberate private RFC1918 or
ULA bind requires operator authentication to be enabled and initialized.
Wildcard and public listen addresses are rejected. The single
operator password is stored as an Argon2id encoded hash. Browser login creates
a bounded, expiring opaque session; only token hashes are stored. The session
cookie is `Secure`, `HttpOnly`, path `/`, and `SameSite=Strict`; state-changing
browser requests also require a CSRF token and same-origin checks. Logout,
password changes, and revoke-all are audited. Sensor bearer tokens remain a
separate ingestion credential.

Health endpoints disclose only minimal state. The console, REST API, SSE,
metrics, OpenAPI, configuration, and mutation routes require the operator
session when authentication is enabled. Do not port-forward Overwatch, attach
it to public ingress, or treat single-operator authentication as public-internet
hardening.

Only scan networks you own or are explicitly authorized to assess.

## Intelligence boundary

Maxine is the console's hardware and host-intelligence voice. Her deterministic
reads correlate uncommon egress ports, callback periodicity, destination fan-out,
encoded-looking DNS, DNS failures, configured watched-country matches,
privacy-preserving advertising-identifier movement, unusual executable
locations, persistence changes, privilege mismatches, executable memory
mappings, deterministic baseline novelty, infrastructure identity change,
Suricata evidence, and JA4 context. These are hypotheses with confidence,
score breakdowns, and competing explanations—not malware verdicts or
threat-actor attribution. Nation-state-minded coverage means looking for quiet
tradecraft as well as commodity indicators; it does not mean naming an actor
from a port, filename, or timing pattern.
