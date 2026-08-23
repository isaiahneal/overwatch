# API overview

The Overcast control plane exposes a local REST API at
`http://127.0.0.1:7842/api/v1` and a server-sent event stream at
`/api/v1/events/stream`. The checked contract is
[`openapi.yaml`](openapi.yaml).

Core resources are summary, assets, flows, alerts, scans, sensors, redacted
configuration, normalized event ingestion, and identity actions. List limits
are capped at 200. Asset and flow continuation tokens are opaque, URL-safe
cursors based on stable `(timestamp,id)` ordering.

Errors are JSON:

```json
{
  "error": {
    "code": "invalid_event",
    "message": "schema_version must be 1",
    "request_id": "..."
  }
}
```

Mutation requests require `Content-Type: application/json`. Browser cross-site
origins and `Sec-Fetch-Site: cross-site` are rejected. Sensor ingestion requires
`Authorization: Bearer <token>` and a matching SHA-256 token hash for that sensor
ID. Missing mappings and missing/incorrect tokens are rejected. There is no
default token.

SSE messages are invalidation-oriented: clients receive an event type and
bounded JSON envelope, then refetch the canonical REST resource. A heartbeat is
sent every 15 seconds; slow subscribers are disconnected.

The protobuf contract in `proto/overcast/v1/events.proto` reserves a compatible
remote streaming boundary. Generated gRPC transport and mTLS enrollment are not
operational in this release and should not be inferred from the contract file.
