# Performance notes

## 1.1 baseline benchmark environment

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

These are the preserved pre-1.2 baseline measurements, not marketing throughput
numbers or a claim about the new investigation/enrichment queries. The PCAP
case reopens the file each iteration and therefore measures file/setup overhead
as well as eight decodes. No packet-loss, kernel buffer, database saturation,
or end-to-end live-sensor rate should be inferred.

## 1.2 representative measurements

These local results were captured on 2026-08-25 on the same Apple M3 Max with
Go 1.27.0 and PostgreSQL 18.6. Flow workloads use distinct canonical keys and
the production 2,048-entry cap, so 10k and 100k runs include deterministic
capacity flushing. Allocation totals cover the complete batch; they are not a
peak-resident-memory measurement, and the resident table remains capped.

| Flow workload | Batch time | Effective rate | Total Go allocations |
|---|---:|---:|---:|
| 1,000 flow records | 21.589 ms | 46,320 records/s | 5.07 MiB, 43,047 allocs |
| 10,000 flow records | 713.878 ms | 14,008 records/s | 53.24 MiB, 446,083 allocs |
| 100,000 flow records | 8.720 s | 11,468 records/s | 539.67 MiB, 4,497,249 allocs |
| One add at steady 2,048-entry capacity | 578.792 us | 1,728 adds/s | 5,760 B, 46 allocs |

The fixed-scale flow command uses one timed batch per size so it cannot hide
the 100k cost behind an average hot-flow update:

```bash
go test -run '^$' -bench '^(BenchmarkFlowAggregationWorkload|BenchmarkFlowTableCapacityPressure)$' -benchmem -benchtime=1x ./internal/flows
go test -run '^$' -bench '^BenchmarkFlowTableCapacityPressure$' -benchmem -benchtime=100x ./internal/flows
```

The PostgreSQL cases create and migrate isolated schemas, bulk-load synthetic
metadata, analyze the tables, and time production query methods over a local
loopback connection. `B/op` is Go client allocation, not PostgreSQL server
memory.

| Bounded query | 1k rows | 10k rows | 100k rows | Returned limit |
|---|---:|---:|---:|---:|
| Client-scoped DNS attribution | 1.013 ms | 1.455 ms | — | 8 |
| Investigation evidence page | 2.332 ms | 2.000 ms | — | 100 |
| Second asset-timeline page | 2.769 ms | 11.069 ms | — | 100 |
| Global search | 1.848 ms | 3.205 ms | 11.872 ms | 50 |

```bash
OVERWATCH_TEST_DATABASE_URL="$OVERWATCH_TEST_DATABASE_URL" \
  go test -run '^$' -bench '^BenchmarkV12' -benchmem -benchtime=1x ./internal/storage/postgres
```

`EXPLAIN (ANALYZE, BUFFERS)` recorded 0.065 ms for the 10k-row DNS lookup using
`domain_attribution_client_ip_time_idx`, 0.050 ms for the 10k-row bounded
evidence read using `investigation_evidence_case_time_idx`, and 0.270 ms for a
two-minute timeline page using the observation, role-change, and evidence time
indexes. A selective search over 100k entries took 1.015 ms and used a bitmap
scan on `search_entries_vector_idx`. Each plan retained a top-level limit; the
unfiltered and deliberately high-match query costs remain recorded in the table
above rather than being hidden by the selective plan fixtures. The test logs all
four plans with:

```bash
OVERWATCH_TEST_DATABASE_URL="$OVERWATCH_TEST_DATABASE_URL" \
  go test -run '^TestV12RepresentativeQueryPlans$' -v ./internal/storage/postgres
```

Suricata parser-only throughput, measured over 100 iterations per checked-in
synthetic fixture, ranged from 4.400 us/event for stats records to 11.314
us/event for TLS records. Flow was 5.408 us/event, alert 10.318, DNS 8.773,
QUIC 5.948, anomaly 4.686, DHCP 5.838, and fileinfo 7.522. This excludes file following,
database ingestion, and investigation correlation.

```bash
go test -run '^$' -bench '^BenchmarkSuricataEVEParsing$' -benchmem -benchtime=100x ./internal/adapters
```

## 1.3 control-plane ingestion measurements

These results were captured on 2026-08-25 on the Apple M3 Max/macOS arm64
development host with Go 1.27.0 and PostgreSQL 18.6. Each sub-benchmark used
`b.N=1` and called the production `Store.Ingest` path sequentially over a local
loopback database connection.

| Production-path events | Timed batch | Effective rate | Go client allocation |
|---:|---:|---:|---:|
| 1,000 | 10.977 s | 91.10 events/s | 42,386,368 B/op, 756,826 allocs/op |
| 10,000 | 2m15.884s | 73.59 events/s | 469,765,512 B/op, 8,200,485 allocs/op |
| 100,000 | 58m30.489s | 28.49 events/s | 4,757,438,392 B/op, 82,719,494 allocs/op |

```bash
make benchmark-db-full
```

The timer includes validation, identity resolution, individual PostgreSQL
transactions, flow/search persistence, baseline evaluation, detection
deduplication, and investigation correlation. Schema reset and post-batch row,
flow-key, recurring-detection, and correlation verification are outside the
timer. The complete three-scale test took 60m58.626s on this host.

This is not an HTTP or sensor-transport benchmark, a concurrent-sensor test, a
sustained-rate claim, or a measurement of WAL volume, database RSS, checkpoint
pressure, or retention work. It deliberately exposes the cost of the current
one-transaction-per-aggregate control-plane path rather than extrapolating the
much faster bounded sensor-aggregation benchmark.

## Bounded design

- Sensor flow table capacity defaults to 2,048 entries and is configurable with
  an upper validation bound. Idle timeout is 30 seconds; active timeout is five
  minutes. Saturation flushes the least-recently-active aggregate as explicitly
  partial and continues; the capacity-flush counter is bounded-cardinality.
- Canonical keys include sensor, protocol, endpoints/ports, and VLAN. Forward
  and reverse counters share one entry; flush IDs are deterministic.
- Disk spool defaults to 64 MiB, is configurable from 1 MiB through 16 GiB,
  writes atomically, replays oldest-first, and rejects newest on overflow.
  Individual durable event records are capped at 2 MiB. Replay opens one
  no-follow, nonblocking regular-file descriptor, verifies its identity and
  size, and reads through a hard limit; symlinks, non-regular entries, and
  oversized manual/corrupt records become metadata-only quarantine diagnostics
  without following or loading their targets. The root queue is capped at
  65,536 committed events, newly committed files are sealed read-only through
  their open descriptor, and directory reconciliation is amortized at powers of
  two rather than rescanning per enqueue or replayed item. Crash-left pending
  writes are removed before they can drift outside the byte budget. File
  contents and the containing directory are both synced before enqueue reports
  the atomic rename as durable.
- Scan queue capacity is eight. Per-profile batches/process workers are bounded;
  thorough inspection uses one process and 32-target batches.
- API collection limit is 200 and request body default is 1 MiB.
- Global search accepts at most 256 characters/eight terms and returns at most
  200 indexed resources. Investigation detail embeds at most 200 evidence
  summaries; the chronological evidence endpoint returns 100-row cursor pages.
  The console retains only its active 100-row investigation page and caps
  navigation at 100 pages. Asset-timeline pages accept at most 16 types and the
  console retains at most eight 25-row pages.
- Scan comparison accepts at most 4,096 hosts, 65,536 services, and 32,768 diff
  items. Comparable database snapshots are independently bounded.
- OUI/PSL/cloud dataset parsers cap bytes and entries; ASN validation caps the
  MMDB traversal at 4,000,000 networks. Dataset HTTP updates have 30-second,
  redirect, response-size, and credential-free HTTPS limits.
- SSE subscriptions have bounded channels; slow clients disconnect.
- Suppression create/delete/expiry recomputation selects only investigations
  whose indexed evidence can contain the exact changed scope/value, then
  rechecks the canonical composite match in Go. Candidate IDs are keyset-paged
  200 at a time and scores are processed 16 cases at a time. Each scoring group
  projects at most 257 distinct evidence identities per case and 49,184
  deduplicated scope/value pairs. Per-query and process memory remain bounded;
  total maintenance time scales with the matching population, not unrelated
  retained history.
- PostgreSQL pool defaults to 2 minimum and 12 maximum connections.

## Database behavior

The PostgreSQL 18 integration test measured correctness, not a stable throughput
number. It applies the empty schema, performs idempotent and concurrent asset
updates, creates flows/services/detections, merges/splits identity, and exercises
retention in an isolated schema in about 0.23 seconds on the development host.
That timing is not published as an ingestion benchmark because Docker cache,
connection setup, DDL, and test scheduling dominate it.

Overwatch reduces write frequency by aggregating packet metadata before transport,
but the control plane currently commits one transaction per aggregate event.
Prepared pgx protocols and indexes keep the path simple; a measured batch/COPY
writer and partition strategy are alpha.2 work before high-rate claims.

## UI dataset behavior

Inventory is cursor-paginated at the API and rendered with React Virtual. The
Network Field renders distinct endpoints for the current bounded API window;
very-large-graph sampling remains future work. E2E covers the deterministic
six-asset/seven-flow dataset on desktop and mobile viewports; 10k+ asset/edge
interaction has not been benchmarked.

Investigations, search, asset timeline, scan diff, and Privacy render bounded
API pages. The browser E2E fixture presents 100 investigation evidence rows,
navigates to a second 100-row page, and asserts that the DOM remains at 100
rows rather than accumulating history. The Privacy summary currently analyzes
at most the current 200-flow window. This keeps one-operator use predictable
but is not a historical analytics-scale benchmark.

## Next measurements

1. Live libpcap replay with fixed capture files already in memory to isolate
   decoder rate and memory growth.
2. PostgreSQL batched write sizes (32/128/512), WAL pressure, and dashboard
   `EXPLAIN (ANALYZE, BUFFERS)` at representative retention volumes.
3. Flow-table saturation under mixed update locality and idle/active timeout
   patterns, including peak RSS and capacity-flush counter rate.
4. Nmap batch runtime history and dead-host cache hit rate on an explicitly
   authorized lab.
5. Browser interaction and topology degradation at 1k, 10k, and 100k rows.
6. Concurrent multi-sensor control-plane ingestion with transaction/WAL, disk
   latency, checkpoint, and retention pressure at representative sustained
   rates rather than one sequential benchmark stream.

The recorded v1.3 sequential control-plane measurements support only the small
trusted-home-network scope. Index/query and measured batching work come before
partitioning or new infrastructure.
