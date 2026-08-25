# Known limitations — 1.1.0

These are release boundaries, not hidden production claims.

1. Remote sensor mTLS, certificate enrollment/rotation, and Unix-domain socket
   transport are not operational. The v1 protobuf defines the future boundary;
   local HTTP/JSON bearer transport is the implemented path.
2. Linux uses the generic libpcap build tag. Native AF_PACKET/eBPF, fanout, and
   hardware performance/packet-drop acceptance are not complete.
3. The rebuild environment did not validate a physical interface, root/capability
   installation, launchd/systemd activation, or multi-sensor clock behavior.
4. Active discovery uses a replaceable Nmap enrichment backend. Native staged
   route/interface-aware ARP/ND probing, responsive-host TTL cache, adaptive
   batch sizing from historical runtime, and an alternate enrichment backend
   remain.
5. High-volume PostgreSQL tables are indexed and retained but not time
   partitioned. Database ingestion is transactional per aggregate event, not a
   tuned COPY/batch writer.
6. Deterministic detections cover new assets, IP conflicts, new services,
   sensor packet drops, suspicious egress ports, callback cadence, destination
   fan-out, DNS shape/failures, configured watched-country matches,
   privacy-preserving advertising-identifier movement, privilege mismatches,
   suspicious executables, persistence changes, and executable memory mappings. Per-asset learned
   baselines, allowlists, signer reputation, and actor attribution remain
   incomplete.
7. Manual merge/split is reversible and audited through API/CLI, but candidate
   scoring, a UI merge workbench, arbitrary observation reassignment, vendor/OUI
   enrichment, and full classification are incomplete.
8. Asset detail focuses on retained identity evidence, current addresses,
   services, and presence. Alias editing and full DNS/peer/scan-history/note/tag
   workflows are incomplete.
9. The Network Field is evidence-backed, directional, independently filterable,
   graph/list accessible, and deliberately samples the top ranked conversations
   in graph view. Operator-authored layouts, very-large-graph clustering, and
   active internet-hop route probes remain. GeoIP is approximate and can show
   registration locations for VPN, CDN, mobile, or anycast endpoints.
   Application labels rely on retained DNS, complete single-segment TLS SNI,
   adapter server names, or narrow port/infrastructure combinations. Encrypted
   DNS, fragmented ClientHello, ECH, QUIC, relays, and shared APNs prevent full
   or definitive iMessage/ad-tech identification.
10. Arbitrary time-range deletion, per-asset erasure preview, external-IP
    anonymization, notifications, and provider-neutral AI execution are absent.
11. OpenAPI is checked in and served but client/server code generation and a
    schema-drift generator gate are not yet wired.
12. CI is defined but was not executed by a remote CI provider in this local
    rebuild. Docker image build and service activation must be revalidated on a
    clean Linux host.
13. Host inspection is intentionally bounded. macOS samples a small number of
    eligible processes with `vmmap`; Linux reads accessible `/proc` maps. OS
    permissions, protected processes, normal JIT regions, configured path caps,
    and scan intervals create explicit visibility gaps. Overwatch retains no
    process arguments or file contents.
