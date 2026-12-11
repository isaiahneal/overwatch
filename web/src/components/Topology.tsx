import { Fragment, useMemo, useState, type ReactNode } from 'react';
import {
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  CircleDot,
  Info,
  MapPin,
  Network,
  RadioTower,
  Router,
  Waypoints,
  X,
} from 'lucide-react';
import type { Flow, FlowEndpoint } from '../lib/api';
import { exactTime, formatBytes } from '../lib/api';
import {
  busiestUniqueLinks,
  endpointKind,
  endpointLabel,
  flowPackets,
  flowVolume,
  middleEllipsis,
  observedDirection,
  type EndpointKind,
  type FlowMetric,
} from '../lib/topology';
import { CopyValue } from './CopyValue';
import { DeviceIcon } from './DeviceIcon';
import { ThisDeviceBadge } from './ThisDeviceBadge';

interface TopologyProps {
  flows: Flow[];
  topN?: number;
  metric?: FlowMetric;
  selectedID?: string | undefined;
  onSelectFlow?: ((id: string | undefined) => void) | undefined;
  onSelectAsset: (id: string) => void;
  onIsolateEndpoint?: ((ip: string) => void) | undefined;
  onFilterProtocol?: ((protocol: string) => void) | undefined;
  compact?: boolean;
}

interface Node {
  id: string;
  endpoint: FlowEndpoint;
  addresses: string[];
  kind: EndpointKind;
  x: number;
  y: number;
}

export function Topology({
  flows,
  topN = 6,
  metric = 'bytes',
  selectedID,
  onSelectFlow,
  onSelectAsset,
  onIsolateEndpoint,
  onFilterProtocol,
  compact = false,
}: TopologyProps) {
  const fieldFlows = useMemo(() => busiestUniqueLinks(flows, topN, metric), [flows, metric, topN]);
  const [selectedNodeID, setSelectedNodeID] = useState<string>();
  const selectedFlow = flows.find((flow) => flow.id === selectedID);
  const { nodes, edges, height } = useMemo(() => buildField(fieldFlows), [fieldFlows]);
  const selectedNode = nodes.find((node) => node.id === selectedNodeID);
  const nodeFlows = selectedNode
    ? flows.filter(
        (flow) =>
          selectedNode.addresses.includes(flow.initiator.ip) ||
          selectedNode.addresses.includes(flow.responder.ip),
      )
    : [];

  if (flows.length === 0) {
    return (
      <div className="empty-visual traffic-empty">
        <Network aria-hidden="true" />
        <strong>No matching conversations</strong>
        <span>Adjust the scope, protocol, direction, time, or asset filters.</span>
      </div>
    );
  }

  const clearSelection = () => {
    setSelectedNodeID(undefined);
    onSelectFlow?.(undefined);
  };

  return (
    <div className={`traffic-field${compact ? ' compact' : ''}`}>
      <div
        className="topology-wrap"
        style={{ height: `${String(height)}px` }}
        aria-label="Observed endpoint traffic graph"
      >
        <div className="field-column-label local">Local assets</div>
        <div className="field-column-label context">Network context</div>
        <div className="field-column-label special">Multicast</div>
        <div className="field-column-label external">Remote endpoints</div>
        <svg
          viewBox={`0 0 1000 ${String(height)}`}
          preserveAspectRatio="none"
          role="group"
          aria-labelledby="topology-title topology-desc"
        >
          <title id="topology-title">Observed endpoint-to-endpoint conversations</title>
          <desc id="topology-desc">
            Each edge directly connects the observed initiator and responder. Width represents the
            selected ranking metric and arrows point toward the responder. No routing path is
            inferred.
          </desc>
          <defs>
            <marker
              id="flow-arrow"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="4"
              orient="auto"
              markerUnits="strokeWidth"
            >
              <path d="M0,0 L8,4 L0,8 z" fill="context-stroke" />
            </marker>
          </defs>
          {edges.map(({ flow, source, destination }) => {
            const curve = pathFor(source, destination);
            const active = selectedFlow?.id === flow.id;
            const related = Boolean(
              selectedNode && [source.id, destination.id].includes(selectedNode.id),
            );
            const muted = Boolean((selectedFlow || selectedNode) && !active && !related);
            const width = edgeWidth(flow, fieldFlows, metric);
            return (
              <g
                key={flow.id}
                className={`traffic-edge ${edgeScope(flow)}${active ? ' active' : ''}${muted ? ' muted' : ''}`}
              >
                <path
                  className="edge-hit"
                  d={curve}
                  role="button"
                  tabIndex={0}
                  aria-label={`${endpointLabel(flow.initiator)} to ${endpointLabel(flow.responder)}, ${flow.protocol.toUpperCase()}, ${formatBytes(flowVolume(flow))}`}
                  onClick={() => {
                    setSelectedNodeID(undefined);
                    onSelectFlow?.(flow.id);
                  }}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault();
                      setSelectedNodeID(undefined);
                      onSelectFlow?.(flow.id);
                    }
                  }}
                />
                <path
                  className="edge-base"
                  d={curve}
                  strokeWidth={width}
                  markerEnd="url(#flow-arrow)"
                />
              </g>
            );
          })}
        </svg>
        {nodes.map((node) => {
          const related = Boolean(
            selectedFlow &&
            node.addresses.some((address) =>
              [selectedFlow.initiator.ip, selectedFlow.responder.ip].includes(address),
            ),
          );
          const muted = Boolean(
            (selectedFlow || selectedNode) && !related && selectedNode?.id !== node.id,
          );
          return (
            <button
              type="button"
              className={`field-node ${node.kind}${selectedNode?.id === node.id ? ' selected' : ''}${related ? ' related' : ''}${muted ? ' muted' : ''}`}
              style={{
                left: `${String(node.x / 10)}%`,
                top: `${String((node.y / height) * 100)}%`,
              }}
              key={node.id}
              onClick={() => {
                onSelectFlow?.(undefined);
                setSelectedNodeID(node.id);
              }}
              aria-pressed={selectedNode?.id === node.id}
              aria-label={`Inspect ${endpointLabel(node.endpoint)}, ${kindLabel(node.kind)}, ${node.endpoint.ip}`}
              title={node.endpoint.ip}
            >
              <span className="field-node-icon">
                <NodeIcon node={node} />
              </span>
              <span className="field-node-label">
                <strong title={endpointLabel(node.endpoint)}>
                  {breakableLabel(endpointLabel(node.endpoint))}
                </strong>
                <small>{nodeMetadata(node.endpoint, node.kind, node.addresses.length)}</small>
              </span>
            </button>
          );
        })}
      </div>

      <div className="graph-legend" aria-label="Network Field legend">
        <span>
          <i className="legend-node local" /> Local asset
        </span>
        <span>
          <i className="legend-node external" /> Remote endpoint
        </span>
        <span>
          <i className="legend-node special" /> Multicast or broadcast
        </span>
        <span>
          <ArrowRight aria-hidden="true" /> Arrow: initiator to responder
        </span>
        <span>
          <i className="legend-line" /> Width: {metricLabel(metric)}
        </span>
      </div>

      {selectedNode && (
        <NodeInspector
          node={selectedNode}
          flows={nodeFlows}
          onClear={clearSelection}
          onSelectAsset={onSelectAsset}
          onIsolateEndpoint={onIsolateEndpoint}
        />
      )}
      {selectedFlow && !selectedNode && (
        <ConversationInspector
          flow={selectedFlow}
          onClear={clearSelection}
          onFilterProtocol={onFilterProtocol}
          onSelectAsset={onSelectAsset}
        />
      )}
      {!selectedFlow && !selectedNode && !compact && (
        <div className="selection-hint">
          <CircleDot aria-hidden="true" /> Select a node or conversation edge to inspect its
          retained evidence.
        </div>
      )}
    </div>
  );
}

function NodeInspector({
  node,
  flows,
  onClear,
  onSelectAsset,
  onIsolateEndpoint,
}: {
  node: Node;
  flows: Flow[];
  onClear: () => void;
  onSelectAsset: (id: string) => void;
  onIsolateEndpoint?: ((ip: string) => void) | undefined;
}) {
  const protocols = [...new Set(flows.map((flow) => flow.protocol.toUpperCase()))].sort();
  const ports = [
    ...new Set(
      flows.flatMap((flow) => [
        node.addresses.includes(flow.initiator.ip) ? flow.initiator.port : undefined,
        node.addresses.includes(flow.responder.ip) ? flow.responder.port : undefined,
      ]),
    ),
  ].filter((port): port is number => port !== undefined && port > 0);
  const lastSeen = flows
    .map((flow) => flow.last_seen)
    .sort((left, right) => new Date(right).getTime() - new Date(left).getTime())[0];

  return (
    <article className="graph-inspector" aria-label="Selected endpoint detail">
      <header>
        <div>
          <span>{kindLabel(node.kind)}</span>
          <h3>{endpointLabel(node.endpoint)}</h3>
        </div>
        <button
          type="button"
          className="icon-button"
          onClick={onClear}
          aria-label="Clear selection"
        >
          <X aria-hidden="true" />
        </button>
      </header>
      <div className="inspector-facts">
        <div>
          <span>{node.addresses.length === 1 ? 'Address' : 'Addresses'}</span>
          {node.addresses.map((address) => (
            <CopyValue value={address} key={address} />
          ))}
        </div>
        <div>
          <span>Organization or vendor</span>
          <strong>{node.endpoint.vendor || 'Unknown'}</strong>
        </div>
        <div>
          <span>Protocols</span>
          <strong>{protocols.join(', ') || 'None in current view'}</strong>
        </div>
        <div>
          <span>Observed ports</span>
          <strong>{ports.join(', ') || 'No port metadata'}</strong>
        </div>
        <div>
          <span>Related conversations</span>
          <strong>{flows.length.toLocaleString()}</strong>
        </div>
        <div>
          <span>Last observed</span>
          <strong>{lastSeen ? exactTime(lastSeen) : 'Unavailable'}</strong>
        </div>
      </div>
      {!node.endpoint.local && (
        <p className="inspector-note">
          <MapPin aria-hidden="true" /> {geoLabel(node.endpoint)}. IP geography is approximate and
          may represent registration, VPN, mobile, CDN, or anycast infrastructure.
        </p>
      )}
      <footer className="inspector-actions">
        {onIsolateEndpoint && (
          <button type="button" onClick={() => onIsolateEndpoint(node.endpoint.ip)}>
            <Waypoints aria-hidden="true" /> Isolate endpoint
          </button>
        )}
        {node.endpoint.asset_id && (
          <button type="button" onClick={() => onSelectAsset(node.endpoint.asset_id ?? '')}>
            <ArrowUpRight aria-hidden="true" /> Open asset detail
          </button>
        )}
      </footer>
    </article>
  );
}

function ConversationInspector({
  flow,
  onClear,
  onFilterProtocol,
  onSelectAsset,
}: {
  flow: Flow;
  onClear: () => void;
  onFilterProtocol?: ((protocol: string) => void) | undefined;
  onSelectAsset: (id: string) => void;
}) {
  const duration = Math.max(
    0,
    (new Date(flow.last_seen).getTime() - new Date(flow.first_seen).getTime()) / 1000,
  );
  return (
    <article
      className="graph-inspector conversation-inspector"
      aria-label="Selected conversation detail"
    >
      <header>
        <div>
          <span>Observed conversation</span>
          <h3>
            {flow.protocol.toUpperCase()} · {observedDirection(flow)}
          </h3>
        </div>
        <button
          type="button"
          className="icon-button"
          onClick={onClear}
          aria-label="Clear selection"
        >
          <X aria-hidden="true" />
        </button>
      </header>
      <div className="conversation-route">
        <InspectorEndpoint
          endpoint={flow.initiator}
          label="Initiator"
          onSelectAsset={onSelectAsset}
        />
        <div>
          <ArrowRight aria-hidden="true" />
          <strong>{formatBytes(flowVolume(flow))}</strong>
          <span>{flowPackets(flow).toLocaleString()} packets</span>
        </div>
        <InspectorEndpoint
          endpoint={flow.responder}
          label="Responder"
          onSelectAsset={onSelectAsset}
        />
      </div>
      <div className="inspector-facts conversation-facts">
        <div>
          <span>First observed</span>
          <strong>{exactTime(flow.first_seen)}</strong>
        </div>
        <div>
          <span>Last observed</span>
          <strong>{exactTime(flow.last_seen)}</strong>
        </div>
        <div>
          <span>Duration</span>
          <strong>{duration < 1 ? '<1 second' : `${duration.toFixed(0)} seconds`}</strong>
        </div>
        <div>
          <span>Sensor</span>
          <strong>{flow.sensor_id}</strong>
        </div>
      </div>
      {flow.intelligence.length > 0 && (
        <div className="inspector-intelligence" aria-label="Conversation traffic intelligence">
          {flow.intelligence.map((classification) => (
            <div
              className={`inspector-intelligence-item ${classification.category}`}
              key={`${classification.category}:${classification.service}:${classification.domain ?? ''}`}
            >
              <span>{classification.category.replace('-', ' ')}</span>
              <strong>{classification.service}</strong>
              <small>
                {Math.round(classification.confidence * 100)}% confidence · {classification.basis}
              </small>
            </div>
          ))}
        </div>
      )}
      <p className="inspector-note">
        <Info aria-hidden="true" /> This edge records endpoint metadata only. It does not imply that
        traffic passed through another displayed node.
        {flow.initiator_inferred
          ? ' The initiator was inferred from the first observed packet.'
          : ''}
      </p>
      <footer className="inspector-actions">
        {onFilterProtocol && (
          <button type="button" onClick={() => onFilterProtocol(flow.protocol)}>
            <RadioTower aria-hidden="true" /> Filter to {flow.protocol.toUpperCase()}
          </button>
        )}
      </footer>
    </article>
  );
}

function InspectorEndpoint({
  endpoint,
  label,
  onSelectAsset,
}: {
  endpoint: FlowEndpoint;
  label: string;
  onSelectAsset: (id: string) => void;
}) {
  return (
    <div className="inspector-endpoint">
      <small>
        {label}
        {endpoint.this_device && <ThisDeviceBadge compact />}
      </small>
      <strong>{endpointLabel(endpoint)}</strong>
      <CopyValue value={formatEndpoint(endpoint)} />
      {endpoint.asset_id && (
        <button type="button" onClick={() => onSelectAsset(endpoint.asset_id ?? '')}>
          Open asset
        </button>
      )}
    </div>
  );
}

function NodeIcon({ node }: { node: Node }) {
  if (node.kind === 'gateway') return <Router aria-hidden="true" />;
  if (node.kind === 'multicast') return <RadioTower aria-hidden="true" />;
  if (node.kind === 'broadcast') return <ArrowDownLeft aria-hidden="true" />;
  return <DeviceIcon type={node.endpoint.device_type} aria-hidden="true" />;
}

function buildField(flows: Flow[]) {
  const endpoints = new Map<string, { endpoint: FlowEndpoint; addresses: Set<string> }>();
  for (const flow of flows) {
    for (const endpoint of [flow.initiator, flow.responder]) {
      const id = endpointNodeID(endpoint);
      const current = endpoints.get(id);
      if (current) {
        current.addresses.add(endpoint.ip);
        if (current.endpoint.name === current.endpoint.ip && endpoint.name !== endpoint.ip) {
          current.endpoint = endpoint;
        }
      } else {
        endpoints.set(id, { endpoint, addresses: new Set([endpoint.ip]) });
      }
    }
  }
  const grouped = new Map<number, [string, FlowEndpoint, EndpointKind, string[]][]>();
  for (const [id, entry] of endpoints) {
    const endpoint = entry.endpoint;
    const kind = endpointKind(endpoint);
    const x = laneX(kind);
    const lane = grouped.get(x) ?? [];
    lane.push([id, endpoint, kind, [...entry.addresses].sort()]);
    grouped.set(x, lane);
  }
  for (const lane of grouped.values()) {
    lane.sort(([leftID, leftEndpoint], [rightID, rightEndpoint]) => {
      return (
        Number(rightEndpoint.this_device) - Number(leftEndpoint.this_device) ||
        leftID.localeCompare(rightID)
      );
    });
  }
  const maximumLane = Math.max(1, ...[...grouped.values()].map((lane) => lane.length));
  const height = Math.max(430, 180 + (maximumLane - 1) * 96);
  const nodes: Node[] = [];
  for (const [x, lane] of grouped) {
    lane.forEach(([id, endpoint, kind, addresses], index) => {
      const spacing = lane.length === 1 ? 0 : (height - 190) / (lane.length - 1);
      nodes.push({
        id,
        endpoint,
        addresses,
        kind,
        x,
        y: lane.length === 1 ? height / 2 : 100 + index * spacing,
      });
    });
  }
  const nodeByID = new Map(nodes.map((node) => [node.id, node]));
  const edges = flows.flatMap((flow) => {
    const source = nodeByID.get(endpointNodeID(flow.initiator));
    const destination = nodeByID.get(endpointNodeID(flow.responder));
    return source && destination && source.id !== destination.id
      ? [{ flow, source, destination }]
      : [];
  });
  return { nodes, edges, height };
}

function endpointNodeID(endpoint: FlowEndpoint): string {
  return endpoint.asset_id ? `asset:${endpoint.asset_id}` : `address:${endpoint.ip}`;
}

function laneX(kind: EndpointKind): number {
  if (kind === 'this-device' || kind === 'local' || kind === 'unknown') return 120;
  if (kind === 'gateway') return 360;
  if (kind === 'multicast' || kind === 'broadcast') return 600;
  return 860;
}

function pathFor(source: Node, destination: Node): string {
  if (source.x === destination.x) {
    const bend = Math.min(940, source.x + 95);
    return `M ${String(source.x)} ${String(source.y)} C ${String(bend)} ${String(source.y)}, ${String(bend)} ${String(destination.y)}, ${String(destination.x)} ${String(destination.y)}`;
  }
  const bend = (source.x + destination.x) / 2;
  return `M ${String(source.x)} ${String(source.y)} C ${String(bend)} ${String(source.y)}, ${String(bend)} ${String(destination.y)}, ${String(destination.x)} ${String(destination.y)}`;
}

function edgeWidth(flow: Flow, flows: Flow[], metric: FlowMetric): number {
  const value =
    metric === 'packets' ? flowPackets(flow) : metric === 'recency' ? 1 : flowVolume(flow);
  const maximum = Math.max(
    1,
    ...flows.map((candidate) =>
      metric === 'packets'
        ? flowPackets(candidate)
        : metric === 'recency'
          ? 1
          : flowVolume(candidate),
    ),
  );
  return 1 + Math.sqrt(value / maximum) * 2.5;
}

/** Offers a line break after each dot so long hostnames wrap at label boundaries. */
function breakableLabel(label: string): ReactNode {
  const parts = label.split(/(?<=\.)/);
  if (parts.length < 2) return label;
  return parts.map((part, index) => (
    <Fragment key={index}>
      {part}
      {index < parts.length - 1 && <wbr />}
    </Fragment>
  ));
}

function edgeScope(flow: Flow): string {
  if (
    [flow.initiator, flow.responder].some((endpoint) =>
      ['multicast', 'broadcast'].includes(endpointKind(endpoint)),
    )
  ) {
    return ' special';
  }
  return flow.initiator.local && flow.responder.local ? ' local' : ' external';
}

function kindLabel(kind: EndpointKind): string {
  const labels: Record<EndpointKind, string> = {
    'this-device': 'This device',
    gateway: 'Gateway or router',
    local: 'Local asset',
    multicast: 'Multicast endpoint',
    broadcast: 'Broadcast endpoint',
    external: 'Remote internet endpoint',
    unknown: 'Unclassified local endpoint',
  };
  return labels[kind];
}

function nodeMetadata(endpoint: FlowEndpoint, kind: EndpointKind, addressCount: number): string {
  if (addressCount > 1) return `${addressCount.toLocaleString()} observed addresses`;
  if (kind === 'external') {
    return endpoint.name !== endpoint.ip ? middleEllipsis(endpoint.ip, 24) : geoLabel(endpoint);
  }
  if (kind === 'multicast' || kind === 'broadcast') return middleEllipsis(endpoint.ip, 24);
  return endpoint.vendor || middleEllipsis(endpoint.ip, 24);
}

function geoLabel(endpoint: FlowEndpoint): string {
  const parts = [
    endpoint.geo.city,
    endpoint.geo.region,
    endpoint.geo.country_code ?? endpoint.geo.country,
  ].filter(Boolean);
  if (parts.length > 0) {
    return `${parts.join(', ')} · approximate${endpoint.geo.country_watched ? ' · watched jurisdiction' : ''}`;
  }
  return endpoint.geo.database_available ? 'Approximate location unavailable' : 'GeoIP unavailable';
}

function metricLabel(metric: FlowMetric): string {
  if (metric === 'packets') return 'packet count';
  if (metric === 'recency') return 'uniform for recency ranking';
  return 'observed bytes';
}

function formatEndpoint(endpoint: FlowEndpoint): string {
  if (endpoint.port === 0) return endpoint.ip;
  const address = endpoint.ip.includes(':') ? `[${endpoint.ip}]` : endpoint.ip;
  return `${address}:${String(endpoint.port)}`;
}
