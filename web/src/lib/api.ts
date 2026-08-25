import type { components as OpenAPIComponents } from './api.generated';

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
  role: AssetRole;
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

export type AssetRole = OpenAPIComponents['schemas']['AssetRole'] | (string & {});

export type Flow = OpenAPIComponents['schemas']['Flow'];

export type DomainAttribution = OpenAPIComponents['schemas']['DomainAttribution'];

export type FlowEnrichment = OpenAPIComponents['schemas']['FlowEnrichment'];

export type TrafficClassification = OpenAPIComponents['schemas']['TrafficClassification'];

export type FlowEndpoint = OpenAPIComponents['schemas']['FlowEndpoint'];

export type GeoLocation = OpenAPIComponents['schemas']['GeoLocation'];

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

export type ScanRun = OpenAPIComponents['schemas']['ScanRun'];

export type Sensor = OpenAPIComponents['schemas']['Sensor'];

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

export type AuthSession = OpenAPIComponents['schemas']['AuthSession'];

export type InvestigationEvidence = OpenAPIComponents['schemas']['InvestigationEvidence'] & {
  title?: string;
  occurred_at?: string;
};

export type Investigation = OpenAPIComponents['schemas']['Investigation'];

export type SearchResult = OpenAPIComponents['schemas']['SearchResult'];

export type TimelineEntry = OpenAPIComponents['schemas']['TimelineEntry'];

export type Suppression = OpenAPIComponents['schemas']['Suppression'];

export type CreateSuppressionInput = OpenAPIComponents['schemas']['CreateSuppressionInput'];

export type ScanDiffItem = OpenAPIComponents['schemas']['ScanDifference'];

export type ScanDiff = OpenAPIComponents['schemas']['ScanDiff'];

export type PrivacyProvider = OpenAPIComponents['schemas']['PrivacyProvider'] & {
  name?: string;
  flow_count?: number;
  count?: number;
  first_seen?: string;
  last_seen?: string;
};

export type PrivacyAssetSummary = OpenAPIComponents['schemas']['PrivacyAsset'] & {
  provider?: string;
  category?: string;
  flow_count?: number;
  count?: number;
};

export type PrivacyTrend = OpenAPIComponents['schemas']['PrivacyTrend'] & {
  period?: string;
  provider?: string;
  count?: number;
  flow_count?: number;
};

export type PrivacySummary = Omit<
  OpenAPIComponents['schemas']['PrivacySummary'],
  'providers' | 'by_asset' | 'trends'
> & {
  providers: PrivacyProvider[];
  by_asset: PrivacyAssetSummary[];
  trends: PrivacyTrend[];
};

export type DatasetState = OpenAPIComponents['schemas']['DatasetState'] & {
  status?: string;
  last_successful_validation?: string;
};

interface APIErrorBody {
  error?: { code?: string; message?: string; request_id?: string };
}

export class APIError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
    readonly requestID?: string,
  ) {
    super(message);
    this.name = 'APIError';
  }
}

let csrfToken: string | undefined;

export function setCSRFToken(value?: string): void {
  csrfToken = value;
}

function isMutation(method?: string): boolean {
  const normalized = (method ?? 'GET').toUpperCase();
  return !['GET', 'HEAD', 'OPTIONS'].includes(normalized);
}

function notifyUnauthorized(): void {
  window.dispatchEvent(new Event('overwatch:unauthorized'));
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (isMutation(init?.method) && csrfToken) headers.set('X-CSRF-Token', csrfToken);
  const response = await fetch(path, {
    ...init,
    credentials: 'same-origin',
    headers,
  });
  if (!response.ok) {
    let body: APIErrorBody = {};
    try {
      body = (await response.json()) as APIErrorBody;
    } catch {
      // A structured fallback below still includes the HTTP status.
    }
    const error = new APIError(
      body.error?.message ?? `Request failed with HTTP ${String(response.status)}`,
      response.status,
      body.error?.code,
      body.error?.request_id ?? response.headers.get('X-Request-ID') ?? undefined,
    );
    if (response.status === 401 && path !== '/api/v1/auth/login') notifyUnauthorized();
    throw error;
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

function queryString(values: Record<string, string | number | undefined>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && String(value) !== '') params.set(key, String(value));
  }
  const query = params.toString();
  return query ? `?${query}` : '';
}

export const api = {
  session: (signal?: AbortSignal) =>
    request<AuthSession>('/api/v1/auth/session', signal ? { signal } : undefined),
  login: (password: string) =>
    request<AuthSession>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),
  logout: () => request<void>('/api/v1/auth/logout', { method: 'POST', body: '{}' }),
  summary: () => request<Summary>('/api/v1/summary'),
  assets: (query = '') =>
    request<Page<Asset>>(`/api/v1/assets?limit=100&q=${encodeURIComponent(query)}`),
  asset: (id: string) => request<Asset>(`/api/v1/assets/${encodeURIComponent(id)}`),
  flows: () => request<Page<Flow>>('/api/v1/flows?limit=100'),
  flow: (id: string) => request<Flow>(`/api/v1/flows/${encodeURIComponent(id)}`),
  discoverySuggestions: () =>
    request<{ items: NetworkSuggestion[] }>('/api/v1/discovery/suggestions'),
  alerts: (status = '') =>
    request<Page<Alert>>(
      `/api/v1/alerts${queryString({ limit: 100, status: status || undefined })}`,
    ),
  alert: (id: string) => request<Alert>(`/api/v1/alerts/${encodeURIComponent(id)}`),
  scans: () => request<Page<ScanRun>>('/api/v1/scans?limit=100'),
  scan: (id: string) => request<ScanRun>(`/api/v1/scans/${encodeURIComponent(id)}`),
  sensors: () => request<{ items: Sensor[] }>('/api/v1/sensors'),
  config: () => request<PublicConfig>('/api/v1/config'),
  investigations: (status = 'open') =>
    request<Page<Investigation>>(
      `/api/v1/investigations${queryString({ limit: 100, status: status === 'all' ? undefined : status })}`,
    ),
  investigation: (id: string) =>
    request<Investigation>(`/api/v1/investigations/${encodeURIComponent(id)}`),
  investigationEvidence: (id: string, cursor?: string, signal?: AbortSignal) =>
    request<Page<InvestigationEvidence>>(
      `/api/v1/investigations/${encodeURIComponent(id)}/evidence${queryString({ limit: 100, cursor })}`,
      signal ? { signal } : undefined,
    ),
  updateInvestigation: (id: string, action: 'acknowledge' | 'resolve' | 'reopen') =>
    request<Investigation>(
      `/api/v1/investigations/${encodeURIComponent(id)}/${encodeURIComponent(action)}`,
      { method: 'POST', body: '{}' },
    ),
  search: (query: string, limit = 20, signal?: AbortSignal) =>
    request<{ items: SearchResult[] }>(
      `/api/v1/search${queryString({ q: query, limit: Math.min(Math.max(limit, 1), 50) })}`,
      signal ? { signal } : undefined,
    ),
  assetTimeline: (
    id: string,
    options: {
      limit?: number;
      cursor?: string | undefined;
      from?: string | undefined;
      to?: string | undefined;
    } = {},
  ) =>
    request<Page<TimelineEntry>>(
      `/api/v1/assets/${encodeURIComponent(id)}/timeline${queryString({
        limit: options.limit ?? 25,
        cursor: options.cursor,
        from: options.from,
        to: options.to,
      })}`,
    ),
  updateAssetRole: (id: string, role: AssetRole, reason: string) =>
    request<Asset>(`/api/v1/assets/${encodeURIComponent(id)}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role, reason }),
    }),
  suppressions: () => request<Page<Suppression>>('/api/v1/suppressions?limit=100'),
  createSuppression: (input: CreateSuppressionInput) =>
    request<Suppression>('/api/v1/suppressions', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  deleteSuppression: (id: string) =>
    request<void>(`/api/v1/suppressions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  scanDiff: (id: string) => request<ScanDiff>(`/api/v1/scans/${encodeURIComponent(id)}/diff`),
  privacy: () => request<PrivacySummary>('/api/v1/privacy'),
  datasets: () => request<{ items: DatasetState[] }>('/api/v1/datasets'),
  updateAlert: (id: string, action: 'acknowledge' | 'resolve' | 'suppress' | 'reopen') =>
    request<Alert>(`/api/v1/alerts/${encodeURIComponent(id)}/${action}`, {
      method: 'POST',
      body: JSON.stringify({ reason: 'Updated in web console' }),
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
