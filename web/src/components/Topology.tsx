import { useMemo } from 'react';
import { Network, TableProperties } from 'lucide-react';
import type { Asset, Flow } from '../lib/api';
import { formatBytes } from '../lib/api';

interface TopologyProps {
  assets: Asset[];
  flows: Flow[];
  onSelectAsset: (id: string) => void;
}

interface Node {
  id: string;
  label: string;
  x: number;
  y: number;
  external: boolean;
  assetID?: string;
}

export function Topology({ assets, flows, onSelectAsset }: TopologyProps) {
  const { nodes, edges } = useMemo(() => {
    const positioned: Node[] = assets.slice(0, 8).map((asset, index) => {
      const angle = (Math.PI * 2 * index) / Math.max(assets.slice(0, 8).length, 1) - Math.PI / 2;
      const radiusX = index === 0 ? 0 : 210;
      const radiusY = index === 0 ? 0 : 112;
      return {
        id: asset.ips[0] ?? asset.id,
        label: asset.display_name,
        x: 340 + Math.cos(angle) * radiusX,
        y: 177 + Math.sin(angle) * radiusY,
        external: false,
        assetID: asset.id,
      };
    });
    const byIP = new Map<string, Node>();
    for (const node of positioned) byIP.set(node.id, node);
    const external: Node = { id: 'external', label: 'External', x: 625, y: 52, external: true };
    const edgeMap = new Map<string, { source: Node; destination: Node; bytes: number }>();
    for (const flow of flows.slice(0, 30)) {
      const source = byIP.get(flow.source_ip) ?? external;
      const destination = byIP.get(flow.destination_ip) ?? external;
      if (source.id === destination.id) continue;
      const key = [source.id, destination.id].sort().join('|');
      const existing = edgeMap.get(key);
      const bytes = flow.bytes_forward + flow.bytes_reverse;
      if (existing) existing.bytes += bytes;
      else edgeMap.set(key, { source, destination, bytes });
    }
    if ([...edgeMap.values()].some((edge) => edge.source.external || edge.destination.external)) {
      positioned.push(external);
    }
    return { nodes: positioned, edges: [...edgeMap.values()] };
  }, [assets, flows]);

  if (assets.length === 0) {
    return (
      <div className="empty-visual">
        <Network aria-hidden="true" />
        <strong>No topology yet</strong>
        <span>Load demo data or connect a sensor to build the evidence graph.</span>
      </div>
    );
  }

  return (
    <>
      <div className="topology-wrap" aria-label="Network topology graph">
        <svg viewBox="0 0 680 355" role="group" aria-labelledby="topology-title topology-desc">
          <title id="topology-title">Observed network relationships</title>
          <desc id="topology-desc">
            Local assets and aggregated external traffic derived from persisted flow evidence.
          </desc>
          <defs>
            <linearGradient id="edge-gradient" x1="0" x2="1">
              <stop offset="0" stopColor="#6ae6c5" stopOpacity="0.15" />
              <stop offset="1" stopColor="#80aaff" stopOpacity="0.55" />
            </linearGradient>
            <filter id="node-glow" x="-100%" y="-100%" width="300%" height="300%">
              <feGaussianBlur stdDeviation="5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>
          {edges.map((edge) => (
            <g key={`${edge.source.id}-${edge.destination.id}`}>
              <line
                x1={edge.source.x}
                y1={edge.source.y}
                x2={edge.destination.x}
                y2={edge.destination.y}
                stroke="url(#edge-gradient)"
                strokeWidth={Math.min(5, 1 + Math.log10(Math.max(10, edge.bytes)) / 2)}
                strokeLinecap="round"
              />
              <circle r="2.5" fill="#89f4d8">
                <animateMotion
                  dur={`${String(4 + (edge.bytes % 4))}s`}
                  repeatCount="indefinite"
                  path={`M ${String(edge.source.x)} ${String(edge.source.y)} L ${String(edge.destination.x)} ${String(edge.destination.y)}`}
                />
              </circle>
            </g>
          ))}
          {nodes.map((node, index) => (
            <g
              key={node.id}
              className={node.external ? 'topology-node external' : 'topology-node'}
              transform={`translate(${String(node.x)} ${String(node.y)})`}
              role={node.assetID ? 'button' : undefined}
              tabIndex={node.assetID ? 0 : undefined}
              onClick={() => node.assetID && onSelectAsset(node.assetID)}
              onKeyDown={(event) => {
                if (node.assetID && (event.key === 'Enter' || event.key === ' ')) {
                  onSelectAsset(node.assetID);
                }
              }}
            >
              <circle className="node-halo" r={node.external ? 24 : index === 0 ? 27 : 21} />
              <circle
                className="node-core"
                r={node.external ? 12 : index === 0 ? 14 : 10}
                filter={index === 0 ? 'url(#node-glow)' : undefined}
              />
              <text y={node.external ? 38 : 33} textAnchor="middle">
                {node.label.length > 22 ? `${node.label.slice(0, 19)}…` : node.label}
              </text>
            </g>
          ))}
        </svg>
        <div className="topology-legend">
          <span>
            <i className="legend-dot local" /> Local asset
          </span>
          <span>
            <i className="legend-dot external" /> Collapsed external
          </span>
          <span>Edge weight = observed bytes</span>
        </div>
      </div>
      <details className="table-alternative">
        <summary>
          <TableProperties aria-hidden="true" /> Accessible relationship table
        </summary>
        <div className="data-table compact">
          <div className="table-head">
            <span>Source</span>
            <span>Destination</span>
            <span>Observed</span>
          </div>
          {edges.map((edge) => (
            <div className="table-row" key={`table-${edge.source.id}-${edge.destination.id}`}>
              <span>{edge.source.label}</span>
              <span>{edge.destination.label}</span>
              <span>{formatBytes(edge.bytes)}</span>
            </div>
          ))}
        </div>
      </details>
    </>
  );
}
