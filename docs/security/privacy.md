# Privacy and data lifecycle

Network metadata can reveal people, routines, applications, and relationships
even when no payload is stored. Overwatch therefore treats minimization as an
enforced product boundary rather than a settings slogan.

## Defaults

- No packet payloads, credentials, HTTP bodies, or response bodies.
- DNS question and cleartext TLS-SNI metadata can be replaced by a short SHA-256
  identifier with `privacy.redact_domains`.
- HTTP host/user-agent parsing is disabled and not implemented in this release.
- No cloud telemetry and no external AI provider.
- No process arguments, process environments, file contents, or memory contents.
- Control plane and PostgreSQL are local.
- Observations retain 30 days, flows 14 days, and audit history 365 days by
  default. All windows are typed and bounded.
- External addresses remain exact because flow investigation needs them;
  truncation/anonymization is deferred.
- Optional public-IP geography is resolved against a local MMDB. Addresses are
  not transmitted to DB-IP, MaxMind, or another hosted lookup API.
- Raw advertising identifiers are rejected. Adapter-assisted movement
  correlation stores only an explicit one-way SHA-256 fingerprint, kind,
  attributed asset/address, optional remote domain, and bounded timestamps/count.

The Settings page shows the effective redacted configuration. `overwatch --json
config validate` shows the effective configuration without database credentials,
sensor token hashes, or configured host watch paths.

## What is stored

Normalized observations can include sensor/interface, timestamp, MAC and IP
addresses, ports, transport, VLAN, counters, flags, direction, hostname, bounded
DNS/discovery metadata, source attribution, evidence, and confidence. Derived
tables store asset identity links, flows, services, scan history, detections,
alert transitions, and audits.

Host observations can include usernames/UIDs, PIDs, executable and watched-file
paths, file SHA-256 values, indicator names, bounded inspection counts, and
coverage notes. Passive domain attribution stores the observed domain/IP pair,
sensor, confidence, and first/last observation. Enabling domain redaction keeps
hashed DNS questions but deliberately prevents cleartext endpoint attribution.

City/region/country labels and coordinates are derived data and are explicitly
marked approximate. VPNs, carrier networks, proxies, CDNs, and anycast can make
the registered network location differ substantially from the traffic path or
device location.

Raw malformed JSON may be retained in quarantine up to the 1 MiB ingestion
limit. Quarantine follows the observation retention window. Malformed non-JSON
input stores only its reason because `raw_event` is JSON-typed.

## Retention and deletion

Preview configured deletion:

```bash
overwatch --json retention run --dry-run
```

Apply it:

```bash
overwatch retention run
```

The job transactionally removes expired observations, flows, audit events, and
quarantine records, then records its own outcome and counts. Observation-linked
service/protocol/DNS evidence follows foreign-key cascade rules. Assets and
operator identity actions persist because deleting time-series evidence must not
silently erase durable labels or the accountability trail.

CSV export is available for assets and flows. Exported files are outside
Overwatch retention and must be protected/deleted by the operator.

This release does not yet provide arbitrary time-range deletion or a fully
cascading asset erasure UI. Those operations need previewable impact reports
and explicit handling of immutable audit records; their absence is a documented
limitation, not hidden behavior. Never delete PostgreSQL volumes to approximate
per-asset erasure without a backup.

Advertising-identifier sightings follow the observation retention window and
are included in dry-run and applied retention counts. A stable one-way hash is
still linkable metadata and must be protected accordingly; it is not anonymous.

## AI

AI is disabled at validation time in this Overwatch release. No metadata is
transmitted to an AI provider. Any future provider layer must show a data
preview, support redaction/model/cost/time limits, record an audit event, cite
internal evidence IDs, and retain a deterministic local fallback. It may not
perform remediation or offensive action.
