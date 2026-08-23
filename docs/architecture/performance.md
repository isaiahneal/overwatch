# Performance notes

## Benchmark environment

- Date: 2026-08-23.
- Host: Apple M3 Max, macOS arm64.
- Go: 1.27.0.
- Command: `go test -run '^$' -bench 'Benchmark(Aggregator|Aggregate|Synthetic)' -benchmem ./internal/flows ./internal/capture`.
- Capture backend: deterministic 928-byte, eight-packet synthetic PCAP through
  `pcapgo` and the production metadata decoder; no live NIC or root.

## Measured results

| Benchmark | Result | Allocations |
|---|---:|---:|
| Flow lookup/update, one hot flow | 3,009 ns/op | 116 B/op, 7 allocs/op |
| JSON serialization, 256 aggregate events | 190,213 ns/op | 91,196 B/op, 3 allocs/op |
| Open/read/decode eight-packet synthetic PCAP | 24,069 ns/op | 18,400 B/op, 169 allocs/op |

These are synthetic microbenchmarks, not marketing throughput numbers. The PCAP
case reopens the file each iteration and therefore measures file/setup overhead
as well as eight decodes. No packet-loss, kernel buffer, database saturation,
or end-to-end live-sensor rate should be inferred.

## Bounded design

- Sensor flow table capacity defaults to 2,048 entries and is configurable with
  an upper validation bound. Idle timeout is 30 seconds; active timeout is five
  minutes. Saturation rejects the new flow explicitly.
- Canonical keys include sensor, protocol, endpoints/ports, and VLAN. Forward
  and reverse counters share one entry; flush IDs are deterministic.
- Disk spool defaults to 64 MiB, writes atomically, replays oldest-first, and
  rejects newest on overflow.
- Scan queue capacity is eight. Per-profile batches/process workers are bounded;
  thorough inspection uses one process and 32-target batches.
- API collection limit is 200 and request body default is 1 MiB.
- SSE subscriptions have bounded channels; slow clients disconnect.
- PostgreSQL pool defaults to 2 minimum and 12 maximum connections.

## Database behavior

The PostgreSQL 18 integration test measured correctness, not a stable throughput
number. It applies the empty schema, performs idempotent and concurrent asset
updates, creates flows/services/detections, merges/splits identity, and exercises
retention in an isolated schema in about 0.23 seconds on the development host.
That timing is not published as an ingestion benchmark because Docker cache,
connection setup, DDL, and test scheduling dominate it.

Phoenix reduces write frequency by aggregating packet metadata before transport,
but the control plane currently commits one transaction per aggregate event.
Prepared pgx protocols and indexes keep the path simple; a measured batch/COPY
writer and partition strategy are alpha.2 work before high-rate claims.

## UI dataset behavior

Inventory is cursor-paginated at the API and rendered with React Virtual. The
topology collapses external destinations instead of rendering a node per public
peer. Production JavaScript from the verified build was 304.25 kB (91.96 kB
gzip) and CSS 37.55 kB (8.89 kB gzip). E2E covered the deterministic six-
asset/seven-flow dataset on 1440x1000 and 390x844 viewports; 10k+ asset/edge
interaction has not been benchmarked.

## Next measurements

1. Live libpcap replay with fixed capture files already in memory to isolate
   decoder rate and memory growth.
2. PostgreSQL batched write sizes (32/128/512), WAL pressure, and dashboard
   `EXPLAIN (ANALYZE, BUFFERS)` at representative retention volumes.
3. Flow-table saturation under mixed cardinality and forced/idle flush.
4. Nmap batch runtime history and dead-host cache hit rate on an explicitly
   authorized lab.
5. Browser interaction and topology degradation at 1k, 10k, and 100k rows.
