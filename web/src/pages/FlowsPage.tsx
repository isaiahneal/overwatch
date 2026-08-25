import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowDownToLine,
  CirclePause,
  CirclePlay,
  Flag,
  List,
  MessageCircle,
  Network,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import { CopyValue } from '../components/CopyValue';
import { DeviceIcon } from '../components/DeviceIcon';
import { ThisDeviceBadge } from '../components/ThisDeviceBadge';
import { Topology } from '../components/Topology';
import type { Flow, FlowEndpoint, TrafficClassification } from '../lib/api';
import { api, compactTime, exactTime, formatBytes } from '../lib/api';
import { flowAttributionCopy } from '../lib/flowAttribution';
import { queryKeys } from '../lib/queries';
import {
  busiestUniqueLinks,
  endpointLabel,
  flowMatches,
  flowPackets,
  flowVolume,
  observedDirection,
  rankFlows,
  type FlowDirection,
  type FlowMetric,
  type NetworkScope,
  type TimeWindow,
} from '../lib/topology';
import { InlineError, PageIntro } from './AssetsPage';

interface FlowsPageProps {
  assetID?: string | undefined;
  initialQuery?: string | undefined;
  selectedID?: string | undefined;
  onClearAssetFilter: () => void;
  onSelect: (id: string | undefined) => void;
  onSelectAsset: (id: string) => void;
}

type NetworkView = 'graph' | 'list';
type TrafficLens = 'all' | 'ad-tech' | 'messaging' | 'destination-risk';

export function FlowsPage({
  assetID,
  initialQuery,
  selectedID,
  onClearAssetFilter,
  onSelect,
  onSelectAsset,
}: FlowsPageProps) {
  const flows = useQuery({ queryKey: queryKeys.flows, queryFn: api.flows });
  const selectedFlow = useQuery({
    queryKey: queryKeys.flow(selectedID ?? ''),
    queryFn: () => api.flow(selectedID ?? ''),
    enabled: Boolean(selectedID),
  });
  const [scope, setScope] = useState<NetworkScope>('all');
  const [protocols, setProtocols] = useState<Set<string>>(new Set());
  const [direction, setDirection] = useState<FlowDirection>('all');
  const [timeWindow, setTimeWindow] = useState<TimeWindow>('24h');
  const [metric, setMetric] = useState<FlowMetric>('bytes');
  const [topN, setTopN] = useState(12);
  const [query, setQuery] = useState(initialQuery ?? '');
  const [view, setView] = useState<NetworkView>('graph');
  const [trafficLens, setTrafficLens] = useState<TrafficLens>('all');
  const [pausedSnapshot, setPausedSnapshot] = useState<Flow[]>();
  const activeView: NetworkView =
    selectedID &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(max-width: 740px)').matches
      ? 'list'
      : view;
  const sourceItems = useMemo(() => {
    const listed = pausedSnapshot ?? flows.data?.items ?? [];
    if (!selectedFlow.data || listed.some((flow) => flow.id === selectedFlow.data?.id)) {
      return listed;
    }
    return [selectedFlow.data, ...listed];
  }, [flows.data?.items, pausedSnapshot, selectedFlow.data]);
  const availableProtocols = useMemo(
    () => [...new Set(sourceItems.map((flow) => flow.protocol.toLowerCase()))].sort(),
    [sourceItems],
  );
  const baseItems = useMemo(
    () =>
      sourceItems.filter(
        (flow) =>
          flow.id === selectedID ||
          flowMatches(flow, { scope, protocols, direction, timeWindow, query, assetID }),
      ),
    [assetID, direction, protocols, query, scope, selectedID, sourceItems, timeWindow],
  );
  const items = useMemo(
    () => baseItems.filter((flow) => flow.id === selectedID || trafficMatches(flow, trafficLens)),
    [baseItems, selectedID, trafficLens],
  );
  const intelligenceStats = useMemo(() => summarizeTrafficIntelligence(baseItems), [baseItems]);
  const rankedItems = useMemo(() => rankFlows(items, metric), [items, metric]);
  const visibleLinks = useMemo(
    () => busiestUniqueLinks(items, topN, metric).length,
    [items, metric, topN],
  );
  const externalBytes = items.reduce(
    (sum, flow) => sum + (flow.initiator.local && flow.responder.local ? 0 : flowVolume(flow)),
    0,
  );

  const effectiveSelectedID =
    selectedID && items.some((flow) => flow.id === selectedID) ? selectedID : undefined;

  const toggleProtocol = (protocol: string) => {
    setProtocols((current) => {
      const next = new Set(current);
      if (next.has(protocol)) next.delete(protocol);
      else next.add(protocol);
      return next;
    });
  };

  return (
    <div className="page-stack network-field-page">
      <PageIntro
        eyebrow="Communication evidence"
        title="Network Field"
        detail="Explore observed conversations, protocols, direction, and remote endpoints without inferring unseen routes."
        action={
          <button
            type="button"
            className="secondary-button"
            onClick={() => window.location.assign('/api/v1/flows?limit=200')}
          >
            <ArrowDownToLine aria-hidden="true" /> Open JSON
          </button>
        }
      />

      <section className="panel network-workspace">
        <div className="network-primary-controls">
          <div className="control-group">
            <span>Scope</span>
            <div className="segmented-control" aria-label="Conversation scope">
              {(['all', 'external', 'local'] as const).map((value) => (
                <button
                  type="button"
                  key={value}
                  className={scope === value ? 'active' : ''}
                  aria-pressed={scope === value}
                  onClick={() => setScope(value)}
                >
                  {value === 'all' ? 'All' : value === 'external' ? 'External' : 'Local'}
                </button>
              ))}
            </div>
          </div>
          <div className="control-group protocol-control">
            <span>Protocols</span>
            <div className="protocol-filters" aria-label="Protocol filters">
              {availableProtocols.map((protocol) => (
                <button
                  type="button"
                  key={protocol}
                  className={protocols.has(protocol) ? 'active' : ''}
                  aria-pressed={protocols.has(protocol)}
                  onClick={() => toggleProtocol(protocol)}
                >
                  {protocol.toUpperCase()}
                </button>
              ))}
              {availableProtocols.length === 0 && <small>No protocols observed</small>}
            </div>
          </div>
          <div className="view-switcher" aria-label="Network Field view">
            <button
              type="button"
              className={activeView === 'graph' ? 'active' : ''}
              aria-pressed={activeView === 'graph'}
              onClick={() => setView('graph')}
            >
              <Network aria-hidden="true" /> Graph
            </button>
            <button
              type="button"
              className={activeView === 'list' ? 'active' : ''}
              aria-pressed={activeView === 'list'}
              onClick={() => setView('list')}
            >
              <List aria-hidden="true" /> List
            </button>
          </div>
        </div>

        <div className="network-secondary-controls">
          <label className="flow-search">
            <Search aria-hidden="true" />
            <span className="sr-only">Search conversations</span>
            <input
              value={query}
              placeholder="Search endpoint, address, port, or protocol"
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <ControlSelect
            label="Time window"
            value={timeWindow}
            onChange={(value) => setTimeWindow(value as TimeWindow)}
          >
            <option value="15m">Last 15 minutes</option>
            <option value="1h">Last hour</option>
            <option value="24h">Last 24 hours</option>
            <option value="all">All retained</option>
          </ControlSelect>
          <ControlSelect
            label="Direction"
            value={direction}
            onChange={(value) => setDirection(value as FlowDirection)}
          >
            <option value="all">All directions</option>
            <option value="outbound">Outbound</option>
            <option value="inbound">Inbound</option>
          </ControlSelect>
          <ControlSelect
            label="Rank graph by"
            value={metric}
            onChange={(value) => setMetric(value as FlowMetric)}
          >
            <option value="bytes">Observed bytes</option>
            <option value="packets">Packet count</option>
            <option value="recency">Most recent</option>
          </ControlSelect>
          <ControlSelect
            label="Graph limit"
            value={String(topN)}
            onChange={(value) => setTopN(Number(value))}
          >
            <option value="6">Top 6</option>
            <option value="12">Top 12</option>
            <option value="25">Top 25</option>
          </ControlSelect>
          <button
            type="button"
            className={`live-view-control${pausedSnapshot ? ' paused' : ''}`}
            onClick={() =>
              setPausedSnapshot((current) => (current ? undefined : [...(flows.data?.items ?? [])]))
            }
          >
            {pausedSnapshot ? (
              <CirclePlay aria-hidden="true" />
            ) : (
              <CirclePause aria-hidden="true" />
            )}
            {pausedSnapshot ? 'Resume live view' : 'Pause view'}
          </button>
        </div>

        <div className="traffic-intelligence-strip" aria-label="Observed traffic intelligence">
          <TrafficLensButton
            active={trafficLens === 'ad-tech'}
            icon={<ShieldCheck aria-hidden="true" />}
            label="Ad-tech traffic"
            detail={`${intelligenceStats.adTech.flows.toLocaleString()} flows · ${formatBytes(intelligenceStats.adTech.bytes)}`}
            onClick={() => setTrafficLens((current) => (current === 'ad-tech' ? 'all' : 'ad-tech'))}
          />
          <TrafficLensButton
            active={trafficLens === 'messaging'}
            icon={<MessageCircle aria-hidden="true" />}
            label="Messaging services"
            detail={`${intelligenceStats.messaging.flows.toLocaleString()} flows · ${formatBytes(intelligenceStats.messaging.bytes)}`}
            onClick={() =>
              setTrafficLens((current) => (current === 'messaging' ? 'all' : 'messaging'))
            }
          />
          <TrafficLensButton
            active={trafficLens === 'destination-risk'}
            icon={<Flag aria-hidden="true" />}
            label="Watched jurisdictions"
            detail={`${intelligenceStats.destinationRisk.flows.toLocaleString()} flows · ${formatBytes(intelligenceStats.destinationRisk.bytes)}`}
            onClick={() =>
              setTrafficLens((current) =>
                current === 'destination-risk' ? 'all' : 'destination-risk',
              )
            }
          />
        </div>

        {(assetID ||
          protocols.size > 0 ||
          query ||
          scope !== 'all' ||
          direction !== 'all' ||
          trafficLens !== 'all') && (
          <div className="network-active-filters" aria-label="Active conversation filters">
            {assetID && (
              <button type="button" onClick={onClearAssetFilter}>
                Related asset <X aria-hidden="true" />
              </button>
            )}
            {protocols.size > 0 && (
              <button type="button" onClick={() => setProtocols(new Set())}>
                {protocols.size} protocol{protocols.size === 1 ? '' : 's'} <X aria-hidden="true" />
              </button>
            )}
            {query && (
              <button type="button" onClick={() => setQuery('')}>
                Search: {query} <X aria-hidden="true" />
              </button>
            )}
            {scope !== 'all' && (
              <button type="button" onClick={() => setScope('all')}>
                Scope: {scope} <X aria-hidden="true" />
              </button>
            )}
            {direction !== 'all' && (
              <button type="button" onClick={() => setDirection('all')}>
                Direction: {direction} <X aria-hidden="true" />
              </button>
            )}
            {trafficLens !== 'all' && (
              <button type="button" onClick={() => setTrafficLens('all')}>
                Traffic: {trafficLensLabel(trafficLens)} <X aria-hidden="true" />
              </button>
            )}
          </div>
        )}

        <div className="network-summary" aria-live="polite">
          <span>
            {activeView === 'graph' ? (
              <>
                <b>{visibleLinks}</b> of {items.length.toLocaleString()} conversations shown in
                graph by{' '}
                {metric === 'bytes'
                  ? 'observed bytes'
                  : metric === 'packets'
                    ? 'packet count'
                    : 'recency'}
              </>
            ) : (
              <>
                <b>{items.length.toLocaleString()}</b> conversations in the current list
              </>
            )}
          </span>
          <span>
            <b>{formatBytes(externalBytes)}</b> external traffic
          </span>
          <span className={pausedSnapshot ? 'paused' : 'live'}>
            <i /> {pausedSnapshot ? 'View paused' : 'Live view'}
          </span>
        </div>

        {flows.isError && <InlineError message={flows.error.message} />}
        {selectedFlow.isError && <InlineError message={selectedFlow.error.message} />}
        {(flows.isLoading || selectedFlow.isLoading) && (
          <div className="network-loading" aria-label="Loading conversations">
            <span />
            <span />
            <span />
            <span />
          </div>
        )}
        {!flows.isLoading && !selectedFlow.isLoading && activeView === 'graph' && (
          <div className="network-graph-view">
            <div className="narrow-network-fallback">
              <Network aria-hidden="true" />
              <strong>Graph condensed at this width</strong>
              <span>Use the conversation list for a readable narrow-screen investigation.</span>
              <button type="button" className="secondary-button" onClick={() => setView('list')}>
                Open conversation list
              </button>
            </div>
            <Topology
              flows={items}
              topN={topN}
              metric={metric}
              selectedID={effectiveSelectedID}
              onSelectFlow={onSelect}
              onSelectAsset={onSelectAsset}
              onIsolateEndpoint={setQuery}
              onFilterProtocol={(protocol) => setProtocols(new Set([protocol.toLowerCase()]))}
            />
          </div>
        )}
        {!flows.isLoading && !selectedFlow.isLoading && activeView === 'list' && (
          <ConversationList
            flows={rankedItems}
            selectedID={effectiveSelectedID}
            onSelect={onSelect}
            onSelectAsset={onSelectAsset}
          />
        )}
      </section>
    </div>
  );
}

function ControlSelect({
  label,
  value,
  onChange,
  children,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  children: React.ReactNode;
}) {
  return (
    <label className="control-select">
      <span>{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)}>
        {children}
      </select>
    </label>
  );
}

function ConversationList({
  flows,
  selectedID,
  onSelect,
  onSelectAsset,
}: {
  flows: Flow[];
  selectedID?: string | undefined;
  onSelect: (id: string | undefined) => void;
  onSelectAsset: (id: string) => void;
}) {
  if (flows.length === 0) {
    return (
      <div className="empty-visual">
        <Network aria-hidden="true" />
        <strong>No matching conversations</strong>
        <span>Adjust the current filters to inspect retained traffic metadata.</span>
      </div>
    );
  }
  return (
    <div className="conversation-table" role="table" aria-label="All matching conversations">
      <div className="conversation-table-head" role="row">
        <span role="columnheader">Protocol</span>
        <span role="columnheader">Initiator</span>
        <span role="columnheader">Responder</span>
        <span role="columnheader">Direction</span>
        <span role="columnheader">Volume</span>
        <span role="columnheader">Last seen</span>
      </div>
      <div role="rowgroup">
        {flows.map((flow) => {
          const selected = selectedID === flow.id;
          const attributionCopy = flowAttributionCopy(flow);
          return (
            <article className={`conversation-row${selected ? ' selected' : ''}`} key={flow.id}>
              <button
                type="button"
                className="conversation-row-main"
                role="row"
                aria-expanded={selected}
                onClick={() => onSelect(selected ? undefined : flow.id)}
              >
                <span role="cell" className="conversation-protocol-cell">
                  <span className={`protocol-badge ${flow.protocol}`}>
                    {flow.protocol.toUpperCase()}
                  </span>
                  <TrafficBadges intelligence={flow.intelligence} />
                </span>
                <EndpointSummary endpoint={flow.initiator} />
                <EndpointSummary endpoint={flow.responder} />
                <span role="cell" className="direction-cell">
                  {observedDirection(flow)}
                </span>
                <span role="cell" className="volume-cell">
                  <strong>{formatBytes(flowVolume(flow))}</strong>
                  <small>{flowPackets(flow).toLocaleString()} packets</small>
                </span>
                <span role="cell" className="conversation-time" title={exactTime(flow.last_seen)}>
                  {compactTime(flow.last_seen)}
                </span>
              </button>
              {selected && (
                <div className="conversation-row-detail">
                  <div>
                    <span>Initiator</span>
                    <CopyValue value={formatEndpoint(flow.initiator)} />
                  </div>
                  <div>
                    <span>Responder</span>
                    <CopyValue value={formatEndpoint(flow.responder)} />
                  </div>
                  <div>
                    <span>Observed remote domains</span>
                    <strong>{attributionCopy.primary}</strong>
                    {attributionCopy.detail && <small>{attributionCopy.detail}</small>}
                  </div>
                  <div>
                    <span>First observed</span>
                    <strong>{exactTime(flow.first_seen)}</strong>
                  </div>
                  <div>
                    <span>Last observed</span>
                    <strong>{exactTime(flow.last_seen)}</strong>
                  </div>
                  <div>
                    <span>Sensor</span>
                    <strong>{flow.sensor_id}</strong>
                  </div>
                  <div>
                    <span>Capture direction</span>
                    <strong>{flow.direction || 'Unknown'}</strong>
                  </div>
                  {flow.intelligence.length > 0 && (
                    <div className="conversation-intelligence-detail">
                      <span>Traffic intelligence</span>
                      <div>
                        {flow.intelligence.map((classification) => (
                          <article
                            key={`${classification.category}:${classification.service}:${classification.domain ?? ''}`}
                          >
                            <TrafficBadge classification={classification} />
                            <strong>{classification.service}</strong>
                            <small>
                              {Math.round(classification.confidence * 100)}% ·{' '}
                              {classification.basis}
                            </small>
                          </article>
                        ))}
                      </div>
                    </div>
                  )}
                  <p>
                    This is endpoint-to-endpoint metadata. Intermediate hops and NAT paths are not
                    represented.
                  </p>
                  <div className="conversation-detail-actions">
                    {flow.initiator.asset_id && (
                      <button
                        type="button"
                        onClick={() => onSelectAsset(flow.initiator.asset_id ?? '')}
                      >
                        Open initiator asset
                      </button>
                    )}
                    {flow.responder.asset_id && (
                      <button
                        type="button"
                        onClick={() => onSelectAsset(flow.responder.asset_id ?? '')}
                      >
                        Open responder asset
                      </button>
                    )}
                  </div>
                </div>
              )}
            </article>
          );
        })}
      </div>
    </div>
  );
}

function EndpointSummary({ endpoint }: { endpoint: FlowEndpoint }) {
  return (
    <span role="cell" className="conversation-endpoint">
      <span className="endpoint-device">
        <DeviceIcon type={endpoint.device_type} aria-hidden="true" />
      </span>
      <span>
        <strong>{endpointLabel(endpoint)}</strong>
        <code title={endpoint.ip}>{formatEndpoint(endpoint)}</code>
        {!endpoint.local && (endpoint.domains ?? []).length === 0 && (
          <small className="domain-evidence-missing">No observed DNS</small>
        )}
        {endpoint.geo.country_watched && (
          <small className="country-watch">
            <Flag aria-hidden="true" /> {endpoint.geo.country ?? endpoint.geo.country_code} ·
            watched
          </small>
        )}
        {endpoint.this_device && <ThisDeviceBadge compact />}
      </span>
    </span>
  );
}

function TrafficLensButton({
  active,
  icon,
  label,
  detail,
  onClick,
}: {
  active: boolean;
  icon: React.ReactNode;
  label: string;
  detail: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      className={active ? 'active' : ''}
      aria-pressed={active}
      onClick={onClick}
    >
      <span>{icon}</span>
      <span>
        <strong>{label}</strong>
        <small>{detail}</small>
      </span>
    </button>
  );
}

function TrafficBadges({ intelligence }: { intelligence: TrafficClassification[] }) {
  if (intelligence.length === 0) return null;
  return (
    <span className="traffic-badges">
      {intelligence.slice(0, 2).map((classification) => (
        <TrafficBadge
          classification={classification}
          key={`${classification.category}:${classification.service}`}
        />
      ))}
    </span>
  );
}

function TrafficBadge({ classification }: { classification: TrafficClassification }) {
  return (
    <span
      className={`traffic-badge ${classification.category}`}
      title={`${classification.service}: ${classification.basis}`}
    >
      {classification.category === 'destination-risk'
        ? 'Watched'
        : classification.service === 'Apple Push Notifications'
          ? 'Apple Push'
          : classification.service}
    </span>
  );
}

function trafficMatches(flow: Flow, lens: TrafficLens): boolean {
  if (lens === 'all') return true;
  const categories = new Set<string>(flow.intelligence.map(({ category }) => category));
  if (lens === 'ad-tech') {
    return ['advertising', 'analytics', 'attribution'].some((category) => categories.has(category));
  }
  return categories.has(lens);
}

function summarizeTrafficIntelligence(flows: Flow[]) {
  const result = {
    adTech: { flows: 0, bytes: 0 },
    messaging: { flows: 0, bytes: 0 },
    destinationRisk: { flows: 0, bytes: 0 },
  };
  for (const flow of flows) {
    const bytes = flowVolume(flow);
    const categories = new Set<string>(flow.intelligence.map(({ category }) => category));
    if (['advertising', 'analytics', 'attribution'].some((category) => categories.has(category))) {
      result.adTech.flows++;
      result.adTech.bytes += bytes;
    }
    if (categories.has('messaging')) {
      result.messaging.flows++;
      result.messaging.bytes += bytes;
    }
    if (categories.has('destination-risk')) {
      result.destinationRisk.flows++;
      result.destinationRisk.bytes += bytes;
    }
  }
  return result;
}

function trafficLensLabel(lens: TrafficLens): string {
  if (lens === 'ad-tech') return 'ad tech';
  if (lens === 'destination-risk') return 'watched jurisdiction';
  return lens;
}

function formatEndpoint(endpoint: FlowEndpoint): string {
  if (endpoint.port === 0) return endpoint.ip;
  const address = endpoint.ip.includes(':') ? `[${endpoint.ip}]` : endpoint.ip;
  return `${address}:${String(endpoint.port)}`;
}
