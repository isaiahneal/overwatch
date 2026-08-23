import { useMemo, useState } from 'react';
import { ArrowRight, Info, MapPin, Network, TableProperties } from 'lucide-react';
import type { Flow, FlowEndpoint } from '../lib/api';
import { formatBytes } from '../lib/api';
import { busiestUniqueLinks } from '../lib/topology';
import { DeviceIcon } from './DeviceIcon';
import { ThisDeviceBadge } from './ThisDeviceBadge';

interface TopologyProps {
  flows: Flow[];
  onSelectAsset: (id: string) => void;
}

interface Node {
  id: string;
  endpoint: FlowEndpoint;
  x: number;
  y: number;
}

type TrafficFilter = string;

export function Topology({ flows, onSelectAsset }: TopologyProps) {
  const [filter, setFilter] = useState<TrafficFilter>('all');
  const protocols = useMemo(() => [...new Set(flows.map((flow) => flow.protocol))].sort(), [flows]);
  const filtered = useMemo(
    () =>
      flows.filter((flow) => {
        if (filter === 'external') return !flow.initiator.local || !flow.responder.local;
        if (filter === 'local') return flow.initiator.local && flow.responder.local;
        if (!['all', 'external', 'local'].includes(filter)) return flow.protocol === filter;
        return true;
      }),
    [filter, flows],
  );
  const fieldFlows = useMemo(() => busiestUniqueLinks(filtered), [filtered]);
  const [selectedID, setSelectedID] = useState<string>();
  const selected = filtered.find((flow) => flow.id === selectedID) ?? fieldFlows[0] ?? filtered[0];
  const { nodes, edges, height } = useMemo(() => buildField(fieldFlows), [fieldFlows]);
  const externalBytes = filtered.reduce(
    (sum, flow) =>
      sum +
      (!flow.initiator.local || !flow.responder.local
        ? flow.initiator_bytes + flow.responder_bytes
        : 0),
    0,
  );

  if (flows.length === 0) {
    return (
      <div className="empty-visual traffic-empty">
        <Network aria-hidden="true" />
        <strong>No observed conversations yet</strong>
        <span>Start a sensor or run discovery to build this field from real metadata.</span>
      </div>
    );
  }

  return (
    <div className="traffic-field">
      <div className="traffic-toolbar">
        <div className="traffic-filters" aria-label="Filter network field">
          {(['all', 'external', 'local', ...protocols] as const).map((value) => (
            <button
              type="button"
              className={filter === value ? 'active' : ''}
              key={value}
              onClick={() => setFilter(value)}
            >
              {value === 'all' ? 'All conversations' : value}
            </button>
          ))}
        </div>
        <div className="traffic-stats" aria-label="Field totals">
          <span>
            <b>{fieldFlows.length}</b> busiest links shown
          </span>
          <span>
            <b>{filtered.length}</b> conversations total
          </span>
          <span>
            <b>{formatBytes(externalBytes)}</b> external
          </span>
        </div>
      </div>

      <div
        className="topology-wrap"
        style={{ height: `${String(height)}px` }}
        aria-label="Observed endpoint traffic graph"
      >
        <div className="field-column-label local">Local network</div>
        <div className="field-column-label external">Internet endpoints</div>
        <svg
          viewBox={`0 0 1000 ${String(height)}`}
          preserveAspectRatio="none"
          role="group"
          aria-labelledby="topology-title topology-desc"
        >
          <title id="topology-title">Observed endpoint-to-endpoint traffic</title>
          <desc id="topology-desc">
            Each line is the highest-volume persisted flow for one unique endpoint pair. Line width
            reflects observed bytes and the moving dash follows that exact line toward the
            responder.
          </desc>
          <defs>
            <linearGradient id="edge-gradient" x1="0" x2="1">
              <stop offset="0" stopColor="#76e4c3" stopOpacity="0.35" />
              <stop offset="1" stopColor="#89aaff" stopOpacity="0.88" />
            </linearGradient>
            <marker
              id="flow-arrow"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="4"
              orient="auto"
              markerUnits="strokeWidth"
            >
              <path d="M0,0 L8,4 L0,8 z" fill="#89aaff" />
            </marker>
          </defs>
          {edges.map(({ flow, source, destination }) => {
            const curve = pathFor(source, destination);
            const active = selected?.id === flow.id;
            const width = Math.min(
              6,
              1.5 + Math.log10(Math.max(10, flow.initiator_bytes + flow.responder_bytes)) / 2.2,
            );
            return (
              <g key={flow.id} className={active ? 'traffic-edge active' : 'traffic-edge'}>
                <path className="edge-hit" d={curve} onClick={() => setSelectedID(flow.id)} />
                <path
                  className="edge-base"
                  d={curve}
                  strokeWidth={width}
                  markerEnd="url(#flow-arrow)"
                />
                <path className="edge-motion" d={curve} strokeWidth={Math.max(1, width - 0.5)} />
              </g>
            );
          })}
        </svg>
        {nodes.map((node) => (
          <button
            type="button"
            className={`field-node ${node.endpoint.local ? 'local' : 'external'}${node.endpoint.this_device ? ' this-device' : ''}`}
            style={{ left: `${String(node.x / 10)}%`, top: `${String((node.y / height) * 100)}%` }}
            key={node.id}
            onClick={() => node.endpoint.asset_id && onSelectAsset(node.endpoint.asset_id)}
            disabled={!node.endpoint.asset_id}
            aria-label={
              node.endpoint.asset_id
                ? `Inspect ${node.endpoint.this_device ? 'this device, ' : ''}${node.endpoint.name}`
                : node.endpoint.name
            }
          >
            <span className="field-node-icon">
              <DeviceIcon type={node.endpoint.device_type} aria-hidden="true" />
            </span>
            <strong>
              {node.endpoint.this_device ? 'This device' : shortLabel(node.endpoint.name)}
            </strong>
            {node.endpoint.local ? (
              (node.endpoint.this_device || node.endpoint.name !== node.endpoint.ip) && (
                <small>{node.endpoint.ip}</small>
              )
            ) : (
              <small>{geoLabel(node.endpoint)}</small>
            )}
          </button>
        ))}
      </div>

      {selected && <TraceInspector flow={selected} />}

      <details className="table-alternative">
        <summary>
          <TableProperties aria-hidden="true" /> Relationship table
        </summary>
        <div className="data-table traffic-table">
          <div className="table-head">
            <span>Initiator</span>
            <span>Responder</span>
            <span>Volume</span>
          </div>
          {filtered.map((flow) => (
            <button
              type="button"
              className="table-row"
              key={`table-${flow.id}`}
              onClick={() => setSelectedID(flow.id)}
            >
              <span>
                {endpointName(flow.initiator)} · {formatEndpoint(flow.initiator)}
              </span>
              <span>
                {endpointName(flow.responder)} · {formatEndpoint(flow.responder)}
              </span>
              <span>{formatBytes(flow.initiator_bytes + flow.responder_bytes)}</span>
            </button>
          ))}
        </div>
      </details>
    </div>
  );
}

function TraceInspector({ flow }: { flow: Flow }) {
  const duration = Math.max(
    0,
    (new Date(flow.last_seen).getTime() - new Date(flow.first_seen).getTime()) / 1000,
  );
  return (
    <article className="trace-inspector" aria-label="Selected traffic trace">
      <div className="trace-heading">
        <span>Endpoint trace</span>
        <b>{flow.protocol.toUpperCase()}</b>
        {flow.initiator_inferred && <em>initiator inferred from the first observed packet</em>}
      </div>
      <div className="trace-route">
        <TraceEndpoint
          label="Initiator"
          endpoint={flow.initiator}
          bytes={flow.initiator_bytes}
          packets={flow.initiator_packets}
        />
        <div className="trace-arrow">
          <span>{formatBytes(flow.initiator_bytes)}</span>
          <ArrowRight aria-hidden="true" />
          <small>{duration < 1 ? '<1s' : `${duration.toFixed(0)}s`} observed</small>
        </div>
        <TraceEndpoint
          label="Responder"
          endpoint={flow.responder}
          bytes={flow.responder_bytes}
          packets={flow.responder_packets}
        />
      </div>
      <footer>
        <Info aria-hidden="true" /> This is endpoint metadata from {flow.sensor_id}; routers, NAT,
        and intermediate internet hops are not visible. GeoIP is approximate and may show a
        registration location for anycast or CDN addresses.
        {(flow.initiator.geo.source || flow.responder.geo.source) && (
          <a href="https://db-ip.com" target="_blank" rel="noreferrer">
            Geolocation by DB-IP Lite
          </a>
        )}
      </footer>
    </article>
  );
}

function TraceEndpoint({
  label,
  endpoint,
  bytes,
  packets,
}: {
  label: string;
  endpoint: FlowEndpoint;
  bytes: number;
  packets: number;
}) {
  return (
    <div className="trace-endpoint">
      <span className="trace-device">
        <DeviceIcon type={endpoint.device_type} aria-hidden="true" />
      </span>
      <div>
        <small className="trace-endpoint-label">
          {label}
          {endpoint.this_device && <ThisDeviceBadge compact />}
        </small>
        <strong>{endpoint.name}</strong>
        <code>{formatEndpoint(endpoint)}</code>
        <span>
          {formatPackets(packets)} · {formatBytes(bytes)}
        </span>
        {!endpoint.local && (
          <em>
            <MapPin aria-hidden="true" />
            {geoLabel(endpoint)}
            {endpoint.geo.approximate ? ' · approximate' : ''}
          </em>
        )}
      </div>
    </div>
  );
}

function buildField(flows: Flow[]) {
  const endpoints = new Map<string, FlowEndpoint>();
  for (const flow of flows) {
    endpoints.set(flow.initiator.ip, flow.initiator);
    endpoints.set(flow.responder.ip, flow.responder);
  }
  const locals = [...endpoints.entries()]
    .filter(([, endpoint]) => endpoint.local)
    .sort((left, right) => {
      const devicePriority = Number(right[1].this_device) - Number(left[1].this_device);
      return devicePriority || left[0].localeCompare(right[0]);
    });
  const external = [...endpoints.entries()].filter(([, endpoint]) => !endpoint.local);
  const height = Math.max(
    460,
    180 + Math.max(0, Math.ceil(locals.length / 2) - 1) * 110,
    180 + Math.max(0, external.length - 1) * 100,
  );
  const nodes: Node[] = [...positionLocals(locals), ...positionColumn(external, 830, 100)];
  const nodeByID = new Map(nodes.map((node) => [node.id, node]));
  const edges = flows.flatMap((flow) => {
    const source = nodeByID.get(flow.initiator.ip);
    const destination = nodeByID.get(flow.responder.ip);
    return source && destination && source.id !== destination.id
      ? [{ flow, source, destination }]
      : [];
  });
  return { nodes, edges, height };
}

function positionLocals(entries: [string, FlowEndpoint][]): Node[] {
  return entries.map(([id, endpoint], index) => ({
    id,
    endpoint,
    x: index % 2 === 0 ? 110 : 330,
    y: 90 + Math.floor(index / 2) * 110,
  }));
}

function positionColumn(entries: [string, FlowEndpoint][], x: number, spacing: number): Node[] {
  return entries.map(([id, endpoint], index) => ({
    id,
    endpoint,
    x,
    y: 90 + index * spacing,
  }));
}

function pathFor(source: Node, destination: Node): string {
  const bend = (source.x + destination.x) / 2;
  return `M ${String(source.x)} ${String(source.y)} C ${String(bend)} ${String(source.y)}, ${String(bend)} ${String(destination.y)}, ${String(destination.x)} ${String(destination.y)}`;
}

function geoLabel(endpoint: FlowEndpoint): string {
  const parts = [
    endpoint.geo.city,
    endpoint.geo.region,
    endpoint.geo.country_code ?? endpoint.geo.country,
  ].filter(Boolean);
  if (parts.length > 0) return parts.join(', ');
  return endpoint.geo.database_available ? 'Location unavailable' : 'GeoIP database unavailable';
}

function shortLabel(label: string): string {
  return label.length > 23 ? `${label.slice(0, 20)}…` : label;
}

function endpointName(endpoint: FlowEndpoint): string {
  return endpoint.this_device ? `This device (${endpoint.name})` : endpoint.name;
}

function formatEndpoint(endpoint: FlowEndpoint): string {
  if (endpoint.port === 0) return endpoint.ip;
  const address = endpoint.ip.includes(':') ? `[${endpoint.ip}]` : endpoint.ip;
  return `${address}:${String(endpoint.port)}`;
}

function formatPackets(count: number): string {
  return `${count.toLocaleString()} ${count === 1 ? 'packet' : 'packets'}`;
}
