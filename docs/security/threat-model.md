# Threat model

## Scope and trust boundaries

Overwatch handles security-sensitive network metadata. This release assumes one
operator on a trusted private network, a host firewall that limits the control
plane to that network, PostgreSQL on a trusted host/network, and sensors running
only on networks the operator owns or is authorized to monitor. A compromised
host, same-network client, or database administrator is outside the protection
provided by the application itself.

The privileged capture/host-inspection process, unprivileged control plane,
PostgreSQL, browser, scanner subprocess, and optional external telemetry
adapters are separate trust zones. Packet, XML, JSON, CIDR, hostname, service
fingerprint, host metadata, and API input are untrusted.

## Threats and controls

| Threat | Overwatch control | Residual risk / status |
|---|---|---|
| Privileged capture compromise | Sensor is a separate binary/process; server never needs root; sensor accepts no arbitrary command channel; systemd capability set is bounded | Runtime privilege dropping after opening libpcap is not yet implemented; hardware acceptance pending |
| Malicious packet input | gopacket parsing, hard 1 MiB packet rejection in replay, fuzz tests, metadata-only output | Parser/library vulnerabilities remain dependency risk |
| Host-inspection overreach | Bounded process/file counts, shallow watched paths, hash size caps, no process arguments, no environments, no file contents | Paths, hashes, usernames, PIDs, and privilege metadata remain sensitive; protected processes create blind spots |
| Host detector false attribution | Rules describe observed behavior, confidence, competing explanations, and next checks; Maxine never assigns an actor | Skilled tradecraft can look normal and normal JIT/update/admin behavior can look suspicious |
| Memory inspection abuse | Linux reads accessible `/proc` maps; macOS runs bounded, timed `vmmap` samples with output caps | Inspection may require elevated rights, miss protected/inactive processes, or add measurable host load |
| Packet payload leakage | Payload bytes are never copied into normalized events; config rejects payload retention | DNS names and network relationships remain sensitive metadata |
| Application over-attribution | Narrow domain matches carry confidence/basis; APNs is labeled as shared push infrastructure rather than definitive iMessage; opaque HTTPS is not classified | Domains and infrastructure change; VPN/CDN/proxy paths and shared services can still mislead |
| Country over-attribution | Country policy requires local MMDB evidence, is labeled approximate, and recommends domain/process/CDN/VPN verification before action | IP registration is not endpoint ownership, route path, user nationality, or malicious intent |
| Advertising-ID privacy leakage | Raw IDFA/GAID/AAID fields are rejected at validation and storage; only bounded one-way fingerprints from an upstream adapter are correlated and retained | Stable hashes remain linkable and can reflect adapter error, shared/restored profiles, or asset misattribution |
| Malformed Nmap XML | 16 MiB stdout cap, 64 KiB stderr cap, only Nmap's exact inert `DOCTYPE nmaprun` is stripped, every other DTD/entity is rejected, strict XML parser, address/port validation, fuzz fixtures | Nmap itself remains a privileged external dependency if deployed incorrectly |
| Malformed Zeek/Suricata JSON | 1 MiB record cap, typed parsers, required fields, version/source attribution, unknown-field tolerance, fixtures and fuzzing | File import currently stops on the first malformed line; batch quarantine UX remains future work |
| Sensor impersonation | HTTPS transport plus optional per-sensor high-entropy bearer token; only SHA-256 token hashes in config; constant-time comparison | The locally trusted server certificate does not provide sensor identity; per-sensor mTLS is deferred and untrusted remote use is unsupported |
| Replay attacks | Unique event ID and idempotency key make replay state-safe | A captured bearer token can submit new unique events until revoked; certificate enrollment/expiry is deferred |
| Enrollment token abuse | Schema requires enrollment expiration and one-time consumption fields | Enrollment API and certificate issuance are not implemented in this release |
| API token theft | No default token; plaintext sensor token is environment-only and logs redact config | OS process/environment access can reveal a token; use host permissions and rotate on suspicion |
| CSRF | Unsafe methods reject cross-site fetch metadata and mismatched Origin; JSON content type required | Non-browser clients without Origin are allowed by design; trusted-network clients can reach the unauthenticated operator API |
| XSS via hostnames/banners | React escapes text; JSON encoding; no raw HTML rendering; strict self-only CSP and `nosniff` | Future rich rendering must retain this boundary |
| SQL injection | All runtime values are pgx parameters; migration/retention identifiers are static code constants | Review any future dynamic report/query builder carefully |
| Command injection | Scanner uses `exec.CommandContext` argument vectors; targets are parsed IP values; no shell or raw-argument passthrough | The configured executable path is administrator-controlled configuration |
| Scanner orphaning | Unix process group, SIGKILL cancellation, two-second wait delay, lifecycle test | Non-Unix fallback has only bounded wait and needs platform-specific acceptance |
| Unauthorized scope | Parse and allowlist validation before queueing and immediately before every batch; public addresses denied; maximum target expansion; complete scan/batch record | Route/interface-aware active host discovery is not yet implemented |
| Path traversal | Static handler cleans paths and rejects parent traversal; spool owns generated filenames | Administrator-supplied config/spool paths remain trusted local input |
| Unbounded ingestion | Request/body caps, token bucket, schema/time validation, bounded SSE, bounded scanner queue, bounded sensor flow/spool state | Rate limiter is process-local and not a distributed quota (appropriate for one local server) |
| Storage exhaustion | Spool byte maximum rejects newest evidence; output caps; retention job; disk warning in doctor | PostgreSQL disk quota/monitoring is an operator responsibility |
| Log injection and secret leakage | Structured slog fields, sanitized request IDs, no request bodies/tokens logged, redacted config endpoint | External dependency logs must be reviewed separately |
| Public control-plane exposure | Listen addresses must be explicit; documentation requires trusted-LAN firewalling and prohibits public ingress | The default wildcard bind has no operator authentication; a firewall or network misconfiguration can expose sensitive metadata and mutation endpoints |
| Sensitive metadata leakage | Local storage, conservative extraction, domain redaction option, no cloud telemetry, AI disabled | Exports are plaintext and inherit destination filesystem permissions |
| AI-provider leakage | AI configuration is rejected when enabled in this release; deterministic summaries only | Provider-neutral audited/redacted transmission is future work |
| Dependency compromise | Exact Go/npm versions and npm lock; pinned PostgreSQL digest; CI audit and local govulncheck command; minimal container user | Container base image tags are not digest-pinned yet; SBOM tool unavailable in this environment |

## HTTPS security posture

The server requires TLS and generates a persistent local certificate when no
configured pair exists. Responses include HSTS, request IDs, CSP,
`X-Content-Type-Options: nosniff`, frame denial, no-referrer policy, and a
restrictive Permissions Policy. Request IDs containing newlines or outside the
length bounds are replaced. The server uses header/read/idle limits; SSE
intentionally has no global write timeout and owns its heartbeat/cancellation
lifecycle.

There is no cookie/session authentication in this release. The wildcard bind is
for a single operator's trusted private network and must be paired with host or
network firewalling. Internet-facing or multi-user control-plane deployment
requires a publicly trusted certificate, real principal authentication, secure
sessions, authorization, and CSRF tokens and is not supported by this release.

## Scanner safety invariants

- Public destinations are denied even if they appear inside user text.
- The safe profile schema is the only operator control surface.
- `thorough` is conspicuous, slower, single-process, and rate capped.
- NSE scripts, OS exploitation, credentials, spoofing, stealth/evasion, decoys,
  fragmentation, and arbitrary flags do not exist in the interface.
- Exit status, bounded stderr, warnings, runtime, and actual targets are durable.

## Incident response

If a sensor token may be compromised, remove its hash from configuration,
restart the control plane, replace the plaintext environment secret, and inspect
`observations`, `ingestion_failures`, `audit_events`, and sensor timestamps for
unexpected IDs or volume. Preserve the PostgreSQL volume before destructive
analysis. Browser-test records are confined to a separate `overwatch_e2e`
schema and must never be used as an incident cleanup mechanism.
