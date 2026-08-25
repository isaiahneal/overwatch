import type { Asset, Flow, FlowEndpoint } from './api';

export type ConfidenceTier = 'high' | 'medium' | 'low';
export type NetworkScope = 'all' | 'external' | 'local';
export type FlowDirection = 'all' | 'inbound' | 'outbound';
export type FlowMetric = 'bytes' | 'packets' | 'recency';
export type TimeWindow = '15m' | '1h' | '24h' | 'all';
export type EndpointKind =
  'this-device' | 'gateway' | 'local' | 'multicast' | 'broadcast' | 'external' | 'unknown';

export interface FlowFilters {
  scope: NetworkScope;
  protocols: Set<string>;
  direction: FlowDirection;
  timeWindow: TimeWindow;
  query: string;
  assetID?: string | undefined;
}

export function confidenceTier(score: number): ConfidenceTier {
  if (score >= 0.8) return 'high';
  if (score >= 0.6) return 'medium';
  return 'low';
}

export function identityName(asset: Asset): { primary: string; secondary: string } {
  const primary =
    asset.user_label ||
    asset.hostnames.find((hostname) => hostname.trim().length > 0) ||
    (asset.display_name !== asset.ips[0] ? asset.display_name : '') ||
    asset.vendor ||
    asset.ips[0] ||
    'Unknown asset';
  const secondaryParts = [
    asset.device_type !== 'unknown' ? asset.device_type : 'Unclassified device',
    asset.vendor && asset.vendor !== primary ? asset.vendor : '',
  ].filter(Boolean);
  return { primary, secondary: secondaryParts.join(' · ') };
}

export function middleEllipsis(value: string, maximum = 28): string {
  if (value.length <= maximum) return value;
  const available = Math.max(8, maximum - 1);
  const start = Math.ceil(available * 0.56);
  const end = available - start;
  return `${value.slice(0, start)}…${value.slice(-end)}`;
}

export function isIPv6(value: string): boolean {
  return value.includes(':');
}

export function isMulticastAddress(value: string): boolean {
  if (value.toLowerCase().startsWith('ff')) return true;
  const firstOctet = Number(value.split('.')[0]);
  return Number.isInteger(firstOctet) && firstOctet >= 224 && firstOctet <= 239;
}

export function isBroadcastAddress(value: string): boolean {
  return value === '255.255.255.255';
}

export function endpointKind(endpoint: FlowEndpoint): EndpointKind {
  if (endpoint.this_device) return 'this-device';
  if (isBroadcastAddress(endpoint.ip)) return 'broadcast';
  if (isMulticastAddress(endpoint.ip)) return 'multicast';
  if (endpoint.device_type.toLowerCase() === 'gateway') return 'gateway';
  if (endpoint.local) return endpoint.asset_id ? 'local' : 'unknown';
  return 'external';
}

export function endpointLabel(endpoint: FlowEndpoint): string {
  const kind = endpointKind(endpoint);
  if (kind === 'this-device') return 'This device';
  if (kind === 'multicast') return 'Multicast group';
  if (kind === 'broadcast') return 'Broadcast';
  if (endpoint.name && endpoint.name !== endpoint.ip) return endpoint.name;
  return middleEllipsis(endpoint.ip, 25);
}

export function flowVolume(flow: Flow): number {
  return flow.initiator_bytes + flow.responder_bytes;
}

export function flowPackets(flow: Flow): number {
  return flow.initiator_packets + flow.responder_packets;
}

export function flowMatches(flow: Flow, filters: FlowFilters, now = Date.now()): boolean {
  const bothLocal = flow.initiator.local && flow.responder.local;
  if (filters.scope === 'local' && !bothLocal) return false;
  if (filters.scope === 'external' && bothLocal) return false;
  if (filters.protocols.size > 0 && !filters.protocols.has(flow.protocol.toLowerCase()))
    return false;
  if (filters.direction !== 'all' && observedDirection(flow) !== filters.direction) return false;
  if (
    filters.assetID &&
    ![flow.initiator.asset_id, flow.responder.asset_id].includes(filters.assetID)
  ) {
    return false;
  }
  const cutoff = windowCutoff(filters.timeWindow, now);
  if (cutoff !== undefined && new Date(flow.last_seen).getTime() < cutoff) return false;
  const query = filters.query.trim().toLowerCase();
  if (!query) return true;
  return [
    flow.initiator.name,
    flow.initiator.ip,
    flow.initiator.vendor,
    ...(flow.initiator.domains ?? []),
    flow.responder.name,
    flow.responder.ip,
    flow.responder.vendor,
    ...(flow.responder.domains ?? []),
    flow.protocol,
    flow.initiator_port,
    flow.responder_port,
    ...(flow.intelligence ?? []).flatMap((classification) => [
      classification.category,
      classification.service,
      classification.provider ?? '',
      classification.domain ?? '',
      classification.basis,
    ]),
    flow.initiator.geo.country,
    flow.initiator.geo.country_code,
    flow.responder.geo.country,
    flow.responder.geo.country_code,
  ]
    .join(' ')
    .toLowerCase()
    .includes(query);
}

export function rankFlows(flows: Flow[], metric: FlowMetric): Flow[] {
  return [...flows].sort((left, right) => {
    let difference = 0;
    if (metric === 'bytes') difference = flowVolume(right) - flowVolume(left);
    if (metric === 'packets') difference = flowPackets(right) - flowPackets(left);
    if (metric === 'recency') {
      difference = new Date(right.last_seen).getTime() - new Date(left.last_seen).getTime();
    }
    if (difference !== 0) return difference;
    return left.id.localeCompare(right.id);
  });
}

export function busiestUniqueLinks(flows: Flow[], limit = 6, metric: FlowMetric = 'bytes'): Flow[] {
  const ranked = rankFlows(flows, metric);
  const selected: Flow[] = [];
  const pairs = new Set<string>();
  for (const flow of ranked) {
    const pair = endpointPair(flow);
    if (pairs.has(pair)) continue;
    pairs.add(pair);
    selected.push(flow);
    if (selected.length === limit) break;
  }
  if (selected.some(involvesThisDevice) || !ranked.some(involvesThisDevice)) return selected;

  const localHostFlow = ranked.find(
    (flow) => involvesThisDevice(flow) && !pairs.has(endpointPair(flow)),
  );
  if (!localHostFlow) return selected;
  if (selected.length >= limit) selected.pop();
  selected.push(localHostFlow);
  return rankFlows(selected, metric);
}

export function observedDirection(flow: Flow): 'inbound' | 'outbound' | 'east-west' | 'unknown' {
  if (flow.initiator.this_device) return 'outbound';
  if (flow.responder.this_device) return 'inbound';
  const normalized = flow.direction.toLowerCase();
  if (normalized === 'inbound' || normalized === 'outbound' || normalized === 'east-west') {
    return normalized;
  }
  return 'unknown';
}

function windowCutoff(window: TimeWindow, now: number): number | undefined {
  if (window === '15m') return now - 15 * 60_000;
  if (window === '1h') return now - 60 * 60_000;
  if (window === '24h') return now - 24 * 60 * 60_000;
  return undefined;
}

function endpointPair(flow: Flow): string {
  return [flow.initiator.ip, flow.responder.ip].sort().join('\u0000');
}

function involvesThisDevice(flow: Flow): boolean {
  return flow.initiator.this_device || flow.responder.this_device;
}
