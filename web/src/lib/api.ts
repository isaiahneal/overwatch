export interface Evidence {
  id: string;
  source: string;
  summary: string;
  confidence: number;
}

export interface Service {
  port: number;
  protocol: string;
  name: string;
  product?: string;
  version?: string;
  extra_info?: string;
  confidence?: number;
}

export interface Asset {
  id: string;
  display_name: string;
  user_label?: string;
  device_type: string;
  this_device: boolean;
  vendor?: string;
  identity_confidence: number;
  confidence_reason: string;
  identity_evidence: Evidence[];
  first_seen: string;
  last_seen: string;
  macs: string[];
  ips: string[];
  hostnames: string[];
  services: Service[];
  tags: string[];
}

export interface Flow {
  id: string;
  sensor_id: string;
  protocol: string;
  source_ip: string;
  source_port: number;
  destination_ip: string;
  destination_port: number;
  packets_forward: number;
  packets_reverse: number;
  bytes_forward: number;
  bytes_reverse: number;
  first_seen: string;
  last_seen: string;
  direction: string;
  initiator_ip: string;
  initiator_port: number;
  responder_ip: string;
  responder_port: number;
  initiator_packets: number;
  responder_packets: number;
  initiator_bytes: number;
  responder_bytes: number;
  initiator_inferred: boolean;
  initiator: FlowEndpoint;
  responder: FlowEndpoint;
  intelligence: TrafficClassification[];
}

export interface TrafficClassification {
  category: 'advertising' | 'analytics' | 'attribution' | 'messaging' | 'destination-risk';
  service: string;
  provider?: string;
  domain?: string;
  confidence: number;
  basis: string;
}

export interface FlowEndpoint {
  ip: string;
  port: number;
  asset_id?: string;
  name: string;
  device_type: string;
  vendor?: string;
  domains: string[];
  local: boolean;
  this_device: boolean;
  geo: GeoLocation;
}

export interface GeoLocation {
  scope: 'local' | 'external' | 'special' | 'unknown';
  city?: string;
  region?: string;
  country?: string;
  country_code?: string;
  continent_code?: string;
  latitude?: number;
  longitude?: number;
  approximate: boolean;
  source?: string;
  database_available: boolean;
  country_watched: boolean;
  watchlist_reason?: string;
}

export interface NetworkSuggestion {
  interface: string;
  address: string;
  cidr: string;
}

export interface Alert {
  id: string;
  rule_id: string;
  title: string;
  severity: 'informational' | 'low' | 'medium' | 'high' | 'critical';
  confidence: number;
  status: 'open' | 'acknowledged' | 'resolved' | 'suppressed';
  asset_id?: string;
  why: string;
  recommendation: string;
  evidence: Evidence[];
  first_occurrence: string;
  last_occurrence: string;
  occurrence_count: number;
  metadata?: {
    analyst?: string;
    surface?: string;
    threat_lens?: string;
    subject?: string;
    indicators?: string[];
    pid?: number;
    uid?: number;
    sensor_id?: string;
    country?: string;
    country_code?: string;
    destination_ip?: string;
    identifier_kind?: string;
    identity_count?: number;
    remote_domain?: string;
  };
}

export interface ScanRun {
  id: string;
  sensor_id: string;
  initiator: string;
  profile: string;
  authorized_scope: string;
  actual_targets: string[];
  exclusions: string[];
  scanner_version?: string;
  status: 'queued' | 'running' | 'completed' | 'partial' | 'failed' | 'cancelled';
  started_at: string;
  finished_at?: string;
  target_count: number;
  batch_count: number;
  discovered_assets: number;
  warnings: string[];
  errors: string[];
  effective_options: Record<string, unknown>;
}

export interface Sensor {
  id: string;
  name: string;
  version: string;
  host: string;
  capture_state: string;
  last_heartbeat?: string;
  packet_rate: number;
  packet_drops: number;
  spool_bytes: number;
  clock_drift_ms: number;
  host_monitor_state: 'unknown' | 'running' | 'partial' | 'unavailable' | 'stopped';
  last_host_scan?: string;
  host_processes_inspected: number;
  host_files_inspected: number;
  host_memory_regions_inspected: number;
  host_coverage: string[];
}

export interface Summary {
  active_assets: number;
  new_assets: number;
  open_alerts: number;
  critical_alerts: number;
  recent_scans: number;
  sensor_packet_drops: number;
  generated_at: string;
}

export interface Page<T> {
  items: T[];
  next_cursor?: string;
}

export interface PublicConfig {
  config_version: number;
  authorized_scopes: string[];
  retention: { observations_days: number; flows_days: number; audit_days: number };
  privacy: {
    retain_payloads: boolean;
    retain_http_metadata: boolean;
    redact_domains: boolean;
  };
  ai: { enabled: boolean; provider: string; model: string };
  threat_intelligence?: { watched_country_codes: string[] };
}

interface APIErrorBody {
  error?: { code?: string; message?: string; request_id?: string };
}

export class APIError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly requestID?: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...init?.headers },
  });
  if (!response.ok) {
    let body: APIErrorBody = {};
    try {
      body = (await response.json()) as APIErrorBody;
    } catch {
      // A structured fallback below still includes the HTTP status.
    }
    throw new APIError(
      body.error?.message ?? `Request failed with HTTP ${String(response.status)}`,
      response.status,
      body.error?.request_id,
    );
  }
  return (await response.json()) as T;
}

export const api = {
  summary: () => request<Summary>('/api/v1/summary'),
  assets: (query = '') =>
    request<Page<Asset>>(`/api/v1/assets?limit=100&q=${encodeURIComponent(query)}`),
  asset: (id: string) => request<Asset>(`/api/v1/assets/${encodeURIComponent(id)}`),
  flows: () => request<Page<Flow>>('/api/v1/flows?limit=100'),
  discoverySuggestions: () =>
    request<{ items: NetworkSuggestion[] }>('/api/v1/discovery/suggestions'),
  alerts: () => request<Page<Alert>>('/api/v1/alerts?limit=100'),
  scans: () => request<Page<ScanRun>>('/api/v1/scans?limit=100'),
  sensors: () => request<{ items: Sensor[] }>('/api/v1/sensors'),
  config: () => request<PublicConfig>('/api/v1/config'),
  updateAlert: (id: string, action: 'acknowledge' | 'resolve' | 'suppress' | 'reopen') =>
    request<Alert>(`/api/v1/alerts/${encodeURIComponent(id)}/${action}`, {
      method: 'POST',
      body: JSON.stringify({ actor: 'local-operator', reason: 'Updated in web console' }),
    }),
  scheduleScan: (cidr: string, profile: string) =>
    request<ScanRun>('/api/v1/scans', {
      method: 'POST',
      body: JSON.stringify({ cidr, profile }),
    }),
  cancelScan: (id: string) =>
    request<{ status: string }>(`/api/v1/scans/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
      body: '{}',
    }),
};

export function formatBytes(value: number): string {
  if (value < 1024) return `${String(value)} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KB`;
  if (value < 1024 ** 3) return `${(value / 1024 ** 2).toFixed(1)} MB`;
  return `${(value / 1024 ** 3).toFixed(1)} GB`;
}

export function relativeTime(input: string): string {
  const difference = Date.now() - new Date(input).getTime();
  const minutes = Math.max(0, Math.floor(difference / 60_000));
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${String(minutes)}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${String(hours)}h ago`;
  return `${String(Math.floor(hours / 24))}d ago`;
}

export function exactTime(input: string): string {
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'medium',
  }).format(new Date(input));
}

export function compactTime(input: string): string {
  const date = new Date(input);
  const difference = Date.now() - date.getTime();
  if (difference < 60_000) return 'Now';
  if (difference < 24 * 60 * 60_000) return relativeTime(input);
  const yesterday = new Date();
  yesterday.setDate(yesterday.getDate() - 1);
  if (date.toDateString() === yesterday.toDateString()) return 'Yesterday';
  return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' }).format(date);
}
