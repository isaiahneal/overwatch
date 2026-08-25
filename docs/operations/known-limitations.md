# Known limitations — 1.2.0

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
4. Suricata ingestion imports the bounded EVE file supplied to the command; it
   is not a file-following daemon and does not coordinate rotation. Arrange
   deliberate imports around rotation without replaying arbitrary historical
   archives. JA4 is accepted only when emitted by a supported source; Overwatch
   does not implement TLS/QUIC fingerprint generation itself.
5. ASN, OUI, and combined cloud-range data are loaded at server startup, so a
   successful replacement requires a restart. There is no bounded historical
   re-enrichment command in 1.2. The managed PSL file is validated and tracked,
   but runtime registrable-domain normalization uses the PSL embedded in the
   pinned `x/net/publicsuffix` dependency rather than hot-loading that file.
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
   behavior or group closely related evidence. Suppression changes recompute
   the complete retained investigation set in bounded 200-row keyset batches
   within one transaction; evidence is never erased. Very large histories can
   therefore make a suppression change or the first read after expiration take
   longer, although query and process memory stay bounded.
9. Global search uses a bounded indexed registry for assets, alerts,
   investigations, and scans. Asset terms cover names, addresses, MACs,
   hostnames, vendor, type, and role; alert/investigation terms can carry
   Community ID, JA4, and destination context. It is not a general wildcard
   query across every flow/enrichment row, so a domain, ASN, cloud provider, or
   process path with no indexed parent resource may not be returned.
10. The Privacy view summarizes the current bounded flow query window rather
    than a separately materialized long-term analytics cube. Provider labels
    depend on retained domains, cleartext SNI, ports, and narrow infrastructure
    rules; encrypted or shared infrastructure reduces classification coverage.
11. Single-operator authentication has no users, RBAC, OAuth/OIDC, recovery
    email, device inventory, or public-internet hardening. CLI auth management
    is a local database operation. Protected REST/SSE CLI commands require an
    existing session, its exact bound User-Agent, and CSRF value through the
    documented environment bridge; the CLI does not perform an interactive
    browser login.
12. `arp-scan` is used only for eligible fast scans on one directly attached
    IPv4 network. Nmap remains required as fallback and for routed, IPv6,
    routine, thorough, and service-detection scans. Neither backend accepts
    arbitrary operator flags.
13. High-volume PostgreSQL tables are indexed and retained but not time
    partitioned. Ingestion commits one transaction per aggregate event; there
    is no Redis, external queue, or COPY/batch writer. Local v1.2 benchmarks
    cover sensor aggregation through 100k records, indexed global search through
    100k rows, and DNS/evidence/timeline reads through 10k rows. End-to-end
    control-plane ingestion at 100k flows, peak database memory/WAL behavior,
    and longer mixed-source timelines remain to be captured before making
    larger-scale claims. The investigation console intentionally renders one
    100-row page at a time and caps browser cursor navigation at 10,000 rows;
    all-at-once 1k/10k/100k DOM rendering is not supported or claimed.
14. Arbitrary time-range deletion, fully cascading per-asset erasure preview,
    external-IP anonymization, automatic remediation, notifications, provider
    AI execution, signer reputation, and full endpoint process auditing remain
    absent. Suppressions are prioritization controls, not deletion.
