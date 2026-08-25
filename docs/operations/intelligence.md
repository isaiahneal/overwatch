# Intelligence operator guide

Overwatch 1.3 groups deterministic evidence into a small investigation queue.
It does not train a model, call an AI provider, or assign statistical
probability. Every operator-facing conclusion should remain traceable to
persisted source, time, confidence, basis, and recommended verification.

## Sensor context comes first

Read coverage before interpreting absence. A healthy `host-local` sensor can
support claims about the monitored host, relevant broadcast traffic, and
relevant multicast traffic. It cannot reliably support claims about traffic
between two other LAN devices. `gateway`, `bridge`, and `mirror-port` mean only
that the operator placed/configured the capture there; the label does not prove
that a switch mirror is complete or that packets were not dropped.

Overview, Sensors, `overwatch sensor status`, and `overwatch doctor` expose the
mode, capabilities, expected visibility, and blind spots. Investigation
confidence should fall when the evidence source lacks the relevant visibility.

## Asset roles and baselines

Supported roles are `workstation`, `phone`, `tablet`, `server`,
`network-device`, `printer`, `television`, `iot`, `gaming-console`, and
`unknown`. Set a role in the asset inspector or CLI:

```bash
overwatch asset role set <asset-id> printer \
  --reason "Verified from chassis label and DHCP reservation"
```

Role changes retain previous/new role, authenticated actor, time, and optional
reason in the asset timeline and audit trail. OUI, ports, and hostnames are
evidence but never overwrite the operator role.

The behavioral baseline keeps at most 128 counted values per asset/dimension for:

- Registrable domains.
- Destination ASNs when local ASN evidence exists.
- Network protocols.
- Remote ports.
- UTC active hours.
- Outbound bytes (the latest 64 samples, with a median/MAD threshold after ten).

The first observation establishes set state. A dimension matures after five
samples. Only a new value after maturity can produce its novelty rule, and the
detection explains the window start, sample count, prior bounded values, new
value, and maturity. Outbound volume matures after ten samples and triggers only
above the greater of 1 MiB or a deterministic `5 × median + 6 × MAD` threshold.

Infrastructure change detection separately compares at most 5,000 observations
from the prior 30 days. After at least three prior samples, a new DHCP server,
DNS server, or IPv6 router identity can produce a coverage-aware detection.
Strong ARP conflicts support asset identity change and gateway/network-device
MAC change; a 30-day absence can produce low-confidence returned-asset context.
Comparable scan diffs drive service-version-change and disappeared-service
rules. These rules explain common reconfiguration, DHCP reuse, sleep,
reachability, and replacement alternatives.

Role mismatch is deliberately narrow: an operator-assigned printer,
television, IoT device, or gaming console initiating traffic to a small set of
external management-oriented ports can be flagged. It is configurable and does
not encode vendor-specific assumptions.

Callback analysis uses observation count/span, median interval, median absolute
deviation, and multi-window consistency. A periodic schedule remains supporting
evidence. Update checks, telemetry, backups, and infrastructure heartbeats are
common benign explanations.

## Attribution and enrichment

Domain attribution follows an evidence hierarchy:

1. Exact TLS or QUIC server name on the flow.
2. Protocol server name supplied directly by an adapter.
3. Responder or endpoint hostname supplied with the event.
4. A single distinct DNS answer from the same sensor/client, before TTL
   expiration and in a bounded temporal window. Multiple eligible names remain
   ambiguous rather than producing a winner.
5. Historical shared-IP relationship, retained only as weak/alternative
   context.

The flow response retains the selected candidate and alternatives with
observed/normalized hostname, public suffix, registrable domain, subdomain,
resolved IP, client, resolution/expiration/flow time, source, confidence, basis,
and shared-destination flag. TLS/QUIC, adapter, and endpoint evidence override
weaker DNS history. Attribution can correctly remain absent.

ASN organization and prefix, OUI manufacturer, cloud provider/service/region,
and approximate GeoIP are local dataset matches. They answer “what network or
manufacturer context matched?” rather than “what application/user is this?” or
“is this malicious?” AWS/Azure/GCP/Cloudflare ranges are especially shared.

The active local-dataset digest and monotonic activation order are coordinated
through PostgreSQL, not a process-local counter. Identical configured bytes
reuse the current order across server and CLI processes; different bytes
advance it. A process retaining an older snapshot can record the ordinary
observation but cannot replace newer flow ASN/cloud context, a local-OUI vendor,
or managed-PSL fields. Activating older bytes deliberately at a later time is a
newer rollback activation and can be followed by explicit bounded historical
re-enrichment; occurrence-time detections are not rewritten.

Community ID links compatible flow evidence across sources but is not globally
unique. Native TCP, UDP, and SCTP five-tuples receive the standard seed-zero v1
hash, matching Suricata and Zeek. Protocols whose mapping needs extra semantics,
notably ICMP, retain a bounded source-provided ID rather than an invented one.
JA4 is retained only when supplied by Suricata TLS/QUIC and can support novelty
context after baseline maturity; it is not application proof.

## Investigation correlation and score

Detections correlate in bounded time windows. Community ID is preferred when
available, then an asset/JA4 key, otherwise asset plus destination plus rule
family. Shared cloud address alone is not treated as identity.

The persisted score breakdown uses centralized additive factors and clamps the
display to 0–100. Current factors include:

| Evidence factor | Points |
|---|---:|
| Linked high-confidence Suricata signature | +45 |
| Strong callback timing periodicity | +20 |
| Host evidence | +20 |
| Large outbound-volume deviation (when produced) | +15 |
| New external ASN for a mature asset | +10 |
| Rare destination | +10 |
| Unusual remote port | +10 |
| New/rare JA4 context | +7 |
| Watched-country policy context | +5 |
| Other explainable deterministic signal | +10 |
| Known cloud-provider context | -15 |
| Matching scoped operator suppression | -100 |

These are prioritization weights, not probability, likelihood, or severity by
themselves. Watched-country context is informational by default and must not be
read as attribution to a country, person, or threat actor. Approximate GeoIP,
VPNs, proxies, mobile networks, CDNs, and anycast all weaken that inference.

Use the Investigations surface or CLI:

```bash
overwatch investigation list
overwatch investigation show <id>
overwatch investigation acknowledge <id>
overwatch investigation resolve <id>
overwatch investigation reopen <id>
```

The detail contract embeds at most 200 supporting-evidence summaries. The
chronological console timeline uses 100-row cursor pages, renders only the
active page, and exposes source, confidence, time, metadata, score breakdown,
and pivots. Browser navigation is capped at 10,000 rows; older retained evidence
remains available through the paginated API. Status changes are audited and do
not alter source evidence.

## Scoped suppressions

Valid scopes are:

```text
investigation
rule
asset
destination-ip
registrable-domain
asn
ja4
asset-rule
asset-destination
```

Create suppressions through the contextual dialog or REST API. A reason is
mandatory. Expiration must be in the future; 24-hour and 7-day choices are
available, while a permanent suppression requires deliberate confirmation.
ASN match values use the numeric value (for example `13335`). Composite match
values use `asset-id|rule-id` or `asset-id|destination`; the contextual dialog
prefills these values when the investigation evidence contains them.
Settings lists active/expired state, match count, last match, reason, actor, and
removal. The CLI currently lists suppressions but does not create them:

```bash
overwatch suppressions list
```

Matching increments the durable count and sets the related investigation's
priority to zero when a direct investigation control or every contributing
signal is suppressed. Direct controls recompute only the identified case.
Creating, removing, or expiring broader scopes selects only investigations whose
indexed evidence can contain that exact scope/value. Candidate IDs are walked in
bounded 200-row keyset pages and rechecked against the canonical Go matcher
before scoring, so unrelated retained history is not touched. Scoring groups
contain at most 16 cases and 257 distinct evidence identities per case; only
policy-relevant metadata is projected. A group joins at most 49,184 deduplicated
scope/value candidates, each capped at 1,024 bytes, rather than loading the
active suppression table. Expiration disables and recomputes at most 200 unique
scope/value changes per loop in the same transaction. Runtime scales with the
matching population, with no investigation-count cutoff or unbounded active-
suppression cache.
Expired/disabled entries stop matching. No suppression deletes flows,
detections, Suricata evidence, or historical investigations.

## Discovery changes

`fast` may select `arp-scan` only when every target is authorized IPv4 on one
directly attached network and the executable/version probe succeeds. Otherwise
Nmap is used. `routine`, `thorough`, routed, IPv6, and service-detection work
always uses Nmap. IPv6 executions include `-6`; mixed IPv4/IPv6 target batches
are rejected rather than passed to one scanner process. The durable scan
includes the effective backend and version.

For the immediately previous comparable sensor/scope/profile scan, Overwatch
persists new/missing/returned hosts, new/closed ports, service and version
changes, hostname/OS evidence changes, and MAC/vendor evidence changes. Inspect
the before/after state without deleting normalized findings:

```bash
overwatch scan diff <scan-id>
```

## Search, timeline, and Privacy

Global search accepts at most 256 characters/eight terms and returns at most 200
indexed resources. It is keyboard accessible on desktop and mobile. Search is
prefix-oriented over a bounded registry, not an unbounded wildcard scan. Each
asset, flow, alert, investigation, or scan result carries a canonical `id`
route. The console resolves exact retained flow, alert, investigation, and scan
detail independently of its bounded latest-items list.

Asset timeline supports cursor pagination, RFC3339 `from`/`to`, and up to 16
types. It currently unifies persisted observations, detections, role changes,
scan changes, and investigation evidence:

```bash
overwatch asset timeline <asset-id>
```

Privacy groups advertising, analytics, attribution, and messaging-support
infrastructure by provider, asset, category, and time in a separate surface.
These labels do not reveal message, advertisement, or analytics content and do
not become security incidents without separate correlated security evidence.
