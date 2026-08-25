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
- ASN, OUI manufacturer, cloud range, and registrable-domain matching is local
  at evaluation time. Dataset updates are explicit bounded operator actions,
  not one-request-per-flow hosted lookups.
- Raw advertising identifiers are rejected. Adapter-assisted movement
  correlation stores only an explicit one-way SHA-256 fingerprint, kind,
  attributed asset/address, optional remote domain, and bounded timestamps/count.

The Settings page shows the effective redacted configuration. `overwatch --json
config validate` shows the effective configuration without database credentials,
sensor token hashes, or configured host watch paths. Browser session tokens are
opaque, hashed server-side, held only in a secure HttpOnly cookie, and never
placed in local storage.

## What is stored

Normalized observations can include sensor/interface, timestamp, MAC and IP
addresses, ports, transport, VLAN, counters, flags, direction, hostname, bounded
DNS/discovery metadata, source attribution, evidence, and confidence. Derived
tables store asset identity links, flows, services, scan history, detections,
alert transitions, investigations, scoped suppressions, scan diffs, and audits.
Sensor state records explicit placement/capability and bounded operational
counters; it does not imply visibility beyond the configured observation point.

Host observations can include usernames/UIDs, PIDs, executable and watched-file
paths, file SHA-256 values, indicator names, bounded inspection counts, and
coverage notes. Flow-domain attribution stores the observed and normalized
hostname, registrable-domain parts, client/sensor identity, resolved IP, DNS TTL
and expiration when known, flow/evidence time, source, basis, confidence,
selection, and shared-destination state. Exact TLS/QUIC naming and client-scoped
DNS history remain distinct evidence. Enabling domain redaction keeps hashed
DNS questions but deliberately prevents cleartext endpoint attribution.

Suricata storage is metadata only: bounded signature fields, endpoints,
protocol, Community ID, references/metadata, time, and sensor. `fileinfo` may
retain bounded file metadata and a digest, never a reconstructed file or its
contents. JA4 stores the fingerprint and bounded endpoint/domain/ASN/time/source
context. Community ID and JA4 are linkable metadata and must be protected even
though neither contains a packet payload.

Local flow enrichment can store ASN, organization, matching prefix, cloud
provider/service/region, dataset/version, confidence, and match basis. OUI
manufacturer evidence does not replace an operator asset name or prove device
identity. The managed Public Suffix List file is validated, tracked, and loaded
locally as part of the server's atomic enrichment generation. The pinned Go
module remains the local fallback when no managed list is configured.

City/region/country labels and coordinates are derived data and are explicitly
marked approximate. VPNs, carrier networks, proxies, CDNs, and anycast can make
the registered network location differ substantially from the traffic path or
device location.

Raw malformed JSON is never retained in quarantine. Only a bounded diagnostic
envelope is stored, capped at 10,000 records per sensor and 100,000 overall.
Quarantine also follows the observation retention window.

## Retention and deletion

Preview configured deletion:

```bash
overwatch --json retention run --dry-run
```

Apply it:

```bash
overwatch retention run
```

The job transactionally removes expired observations, passive domain-resolution
rows, flows and their search registry entries, audit events, and quarantine
records, then records its own outcome and counts. Observation-linked
service/protocol/DNS evidence follows foreign-key cascade rules. Assets and
operator identity actions persist because deleting time-series evidence must
not silently erase durable labels or the accountability trail.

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

Suppression changes are audited and retain their scope, match value, reason,
actor, timestamps, expiration, and match count. A suppression changes future
prioritization; it does not erase the original detection, flow, Suricata
evidence, or investigation evidence.

The Privacy surface aggregates only the current bounded flow query window by
provider/category, asset, and day. Advertising, analytics, attribution, and
messaging infrastructure labels are not message contents and are not promoted
to security incidents unless separate security evidence correlates with them.

## AI

AI is disabled at validation time in this Overwatch release. No metadata is
transmitted to an AI provider. Any future provider layer must show a data
preview, support redaction/model/cost/time limits, record an audit event, cite
internal evidence IDs, and retain a deterministic local fallback. It may not
perform remediation or offensive action.
