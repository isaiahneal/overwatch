# API overview

The Overwatch control plane exposes a REST API at
`https://127.0.0.1:7842/api/v1` by default, plus a server-sent event stream at
`/api/v1/events/stream`. A trusted-LAN address is available only after the
single operator credential is initialized and authentication is enabled. The
canonical checked contract is [`openapi.yaml`](openapi.yaml); it generates the
low-level TypeScript schema used by the web client.

Core resources are summary, assets, flows, alerts, investigations, scans,
sensors, suppressions, local datasets, privacy summaries, redacted
configuration, normalized event ingestion, and identity actions. List limits
are capped at 200. Asset and flow continuation tokens are opaque, URL-safe
cursors based on stable `(timestamp,id)` ordering. Timeline and search inputs
have their own explicit caps.

Flow responses expose Community ID, partial/capture-complete state, flush
reason, selected and alternative domain attribution, and local ASN/cloud
enrichment when those facts exist. Domain attribution is client/sensor scoped
and TTL aware; exact TLS/QUIC naming outranks DNS history. Flows also contain
zero or more traffic classifications with category, service/provider,
confidence, and an explicit evidence basis. GeoIP responses mark configured
country-watchlist matches as approximate policy context.

Alerts may include bounded metadata with Maxine's surface, threat lens,
subject, and factual indicators. Sensor responses expose placement,
capabilities, expected visibility, blind spots, flow-table/queue/spool
utilization, delivery lag, drop/decode counters, host-monitor state, and bounded
process/file/memory counts. `host.observation` events contain no process
arguments or file contents.

Investigations expose a 0–100 prioritization score with its persisted additive
breakdown, confidence, correlation key, time range, evidence timeline, and
recommended actions. The score is not a probability. Suppressions are durable,
audited controls over specific scopes; disabling one does not delete evidence.

Important v1.2 routes are:

```text
GET    /api/v1/search?q=...&limit=...
GET    /api/v1/investigations
GET    /api/v1/investigations/{id}
POST   /api/v1/investigations/{id}/acknowledge|resolve|reopen
GET    /api/v1/assets/{id}/timeline
PATCH  /api/v1/assets/{id}/role
GET    /api/v1/suppressions
POST   /api/v1/suppressions
DELETE /api/v1/suppressions/{id}
GET    /api/v1/datasets
GET    /api/v1/scans/{id}/diff
GET    /api/v1/privacy
GET    /api/v1/auth/session
POST   /api/v1/auth/login
POST   /api/v1/auth/logout
```

The exact request/response schemas, enum values, limits, and error responses are
authoritative in OpenAPI. Errors use a stable envelope:

```json
{
  "error": {
    "code": "invalid_event",
    "message": "schema_version must be 1",
    "request_id": "..."
  }
}
```

An upstream privacy-aware adapter may include up to 16
`metadata.advertising_id_hashes` objects with `kind`, `hash`, optional `domain`,
and optional `source`. The hash must be `sha256:` plus 64 lowercase hex
characters. Raw `advertising_id`, `idfa`, `gaid`, and `aaid` metadata is
rejected and never enters PostgreSQL.

HTTPS is mandatory. When operator authentication is enabled, all sensitive API,
SSE, metrics, OpenAPI, configuration, scan, and console routes require the
opaque session cookie. The cookie is `Secure`, `HttpOnly`, path `/`, and
`SameSite=Strict`; it is not stored in browser local storage. Authenticated
mutation requests require `Content-Type: application/json`, a matching
`X-CSRF-Token`, and a same-origin HTTPS context. Login has no pre-existing CSRF
token but still requires the same-origin HTTPS context. Cross-site origins and
`Sec-Fetch-Site: cross-site` are rejected.

Sensor ingestion remains a separate trust boundary. `POST /api/v1/events`
requires `Authorization: Bearer <token>` and a matching SHA-256 token hash for
the event's sensor ID; it does not use the operator session. Missing mappings
and missing/incorrect tokens are rejected. There is no default token.

The local `auth status`, `auth set-password`, and `auth revoke-sessions`
commands operate directly against configured PostgreSQL. Other CLI commands use
the REST API. When operator auth is enabled, that client recognizes
`OVERWATCH_SESSION_TOKEN` as the `overwatch_session` cookie value and
`OVERWATCH_CSRF_TOKEN` for unsafe methods. Because sessions are client-bound,
set `OVERWATCH_SESSION_USER_AGENT` to the exact User-Agent that created that
session. These are short-lived bearer-equivalent
secrets: pass them only through a protected process environment, never shell
arguments/logs/configuration, and revoke them after use. The CLI does not
perform interactive login or print browser HttpOnly cookies in v1.2.

SSE messages are authenticated and invalidation-oriented: clients receive an
event type and bounded JSON envelope, then refetch the canonical REST resource.
A heartbeat is sent every 15 seconds; slow subscribers are disconnected.

The protobuf contract in `proto/overwatch/v1/events.proto` reserves a compatible
remote streaming boundary. Generated gRPC transport and mTLS enrollment are not
operational in this release and should not be inferred from the contract file.
