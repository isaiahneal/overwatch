# Known limitations — 1.3.0

These are release boundaries, not hidden production claims.

1. A host-local sensor observes the host's own traffic plus relevant
   broadcast/multicast traffic; it does not reliably observe unicast traffic
   between other LAN devices or those devices' internet traffic. Gateway,
   bridge, and mirror-port modes are operator-declared placements and are not
   inferred or remotely verified.
2. The macOS libpcap build compiles separately from the replay-only sensor, but
   compilation is not physical-interface acceptance. Packet-capture permission,
   interface availability, Wi-Fi behavior, mirror oversubscription, drops, and
   multi-sensor clock behavior remain environment-specific. Linux still uses
   generic libpcap; native AF_PACKET/eBPF is deferred.
3. Remote sensor mTLS, certificate enrollment/rotation, and Unix-domain socket
   transport are not operational. The v1 protobuf defines a future boundary;
   local HTTPS/JSON bearer transport is implemented. Do not place a bearer-only
   sensor across an untrusted network.
4. Suricata has separate bounded-import and long-running follow modes. The
   follower checkpoints only complete records after their durable spool
   acknowledgement, drains renamed inodes, recovers an uncompressed rotated
   sibling after restart, and detects ordinary same-inode truncation. A
   copytruncate writer can still overwrite unread bytes between polls, so the
   supplied deployment profile uses rename plus Suricata reopen and retains one
   uncompressed rotation. JA4 is accepted only when emitted by a supported
   source; Overwatch does not implement TLS/QUIC fingerprint generation itself.
5. The server content-checks ASN, OUI, managed PSL, and combined cloud-range
   files every 30 seconds and activates one complete last-known-good generation;
   no restart is required. PostgreSQL serializes a monotonic activation order
   across processes so an older snapshot cannot replace newer mutable local
   enrichment, while its ordinary observation is still retained. Identical
   configured digests reuse the current order; a deliberate later rollback is a
   new activation. Snapshot reads and parsing remain synchronous within their
   byte/entry bounds, so slow local storage can delay a reload. Historical
   re-enrichment remains explicit, content-bound,
   fixed-row-bound, resumable, and limited to 500 rows per invocation. It updates
   retained flow/domain context and only OUI vendors already marked with local
   OUI provenance. Legacy vendor values with unknown provenance are preserved
   rather than guessed, and occurrence-time detections are never rewritten.
6. DNS attribution is deliberately incomplete when encrypted DNS, ECH,
   fragmented ClientHello, unavailable SNI, missing client identity, short TTL,
   or shared CDN infrastructure removes evidence. Multiple candidates can
   remain ambiguous. Overwatch does not claim to decrypt DNS, TLS, or QUIC.
7. Behavioral baselines are bounded sets for registrable domains, destination
   ASNs, protocols, remote ports, and UTC active hours, plus a 64-sample
   outbound-volume median/MAD series. Infrastructure changes use at most 5,000
   observations from 30 days, and absence uses a fixed 30-day threshold. These
   are intentionally simple home-lab heuristics: there is no weekly/seasonal
   model, automatic role inference, stable gateway-election model, or full
   service-inventory baseline beyond comparable scan differences. DHCP, DNS,
   IPv6-router, ARP, and role rules can conclude only from metadata visible at
   the configured sensor.
8. Investigation scoring is a fixed centralized heuristic and preserves the
   highest correlated score; it is not probabilistic calibration or learned
   risk. Correlation windows are intentionally coarse and may split one long
   behavior or group closely related evidence. Suppression create, delete, and
   expiration use indexed exact-scope candidate selection in 200-row keyset
   pages; unrelated retained history is not rescored and evidence is never
   erased. Runtime still scales with the number of investigations that actually
   match a broad scope.
9. Global search uses a bounded indexed registry for assets, flows, alerts,
   investigations, and scans. Asset terms cover canonical identity context;
   flow and alert/investigation entries can carry selected domains, ASN/cloud,
   Community ID, JA4, and destination context. Re-enrichment rebuilds affected
   flow/asset entries so removed local context does not remain searchable. This
   is not a general wildcard query across every retained observation or evidence
   row, so unindexed historical context is not guaranteed to be returned.
10. The Privacy view summarizes the current bounded flow query window rather
    than a separately materialized long-term analytics cube. Provider labels
    depend on retained domains, cleartext SNI, ports, and narrow infrastructure
    rules; encrypted or shared infrastructure reduces classification coverage.
11. Single-operator authentication has no users, RBAC, OAuth/OIDC, recovery
    email, or device inventory. Wildcard and public listen addresses are
    rejected; this remains trusted-LAN protection rather than public-internet
    hardening. The CLI can establish and revoke its own owner-only per-instance
    session, while the documented environment bridge remains available for
    explicit ephemeral automation.
12. `arp-scan` is used only for eligible fast scans on one directly attached
    IPv4 network. Nmap remains required as fallback and for routed, IPv6,
    routine, thorough, and service-detection scans. IPv6 executions explicitly
    use Nmap `-6`, and mixed-family batches are rejected before execution.
    Neither backend accepts arbitrary operator flags.
13. High-volume PostgreSQL tables are indexed and retained but not time
    partitioned. Ingestion commits one transaction per aggregate event; there
    is no Redis, external queue, or COPY/batch writer. Local benchmarks cover
    sensor aggregation, indexed search and maintenance plans, and opt-in
    production control-plane ingestion at 1k/10k/100k events; they do not model
    every disk, WAL, retention, or concurrent mixed-source condition. The
    investigation console intentionally renders one 100-row page at a time and
    caps browser cursor navigation at 10,000 rows; all-at-once 1k/10k/100k DOM
    rendering is not supported or claimed.
14. Arbitrary time-range deletion, fully cascading per-asset erasure preview,
    external-IP anonymization, automatic remediation, notifications, provider
    AI execution, signer reputation, and full endpoint process auditing remain
    absent. Suppressions are prioritization controls, not deletion.
