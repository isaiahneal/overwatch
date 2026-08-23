import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ArrowDownToLine, ArrowRight, Info, MapPin, Network, Search } from 'lucide-react';
import { DeviceIcon } from '../components/DeviceIcon';
import { ThisDeviceBadge } from '../components/ThisDeviceBadge';
import type { FlowEndpoint } from '../lib/api';
import { api, formatBytes, relativeTime } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

type Filter = string;

export function FlowsPage() {
  const flows = useQuery({ queryKey: queryKeys.flows, queryFn: api.flows });
  const [filter, setFilter] = useState<Filter>('all');
  const [query, setQuery] = useState('');
  const [selectedID, setSelectedID] = useState<string>();
  const protocols = useMemo(
    () => [...new Set((flows.data?.items ?? []).map((flow) => flow.protocol))].sort(),
    [flows.data?.items],
  );
  const items = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return (flows.data?.items ?? []).filter((flow) => {
      if (filter === 'local' && (!flow.initiator.local || !flow.responder.local)) return false;
      if (filter === 'external' && flow.initiator.local && flow.responder.local) return false;
      if (!['all', 'local', 'external'].includes(filter) && flow.protocol !== filter) return false;
      return (
        !normalized ||
        [
          flow.initiator.name,
          flow.initiator.ip,
          flow.responder.name,
          flow.responder.ip,
          flow.protocol,
        ]
          .join(' ')
          .toLowerCase()
          .includes(normalized)
      );
    });
  }, [filter, flows.data?.items, query]);

  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Communication evidence"
        title="Endpoint traces"
        detail="See who started each conversation, where it went, and what came back. Payloads are never collected."
        action={
          <button
            type="button"
            className="secondary-button"
            onClick={() => window.location.assign('/api/v1/flows?limit=200')}
          >
            <ArrowDownToLine aria-hidden="true" /> Export JSON
          </button>
        }
      />
      <section className="panel flows-panel">
        <div className="flow-controls">
          <div className="filter-rail" aria-label="Filter traffic">
            {(['all', 'local', 'external', ...protocols] as const).map((value) => (
              <button
                type="button"
                className={filter === value ? 'active' : ''}
                key={value}
                onClick={() => setFilter(value)}
              >
                {value === 'all' ? 'All traffic' : value === 'local' ? 'Local only' : value}
              </button>
            ))}
          </div>
          <label className="flow-search">
            <Search aria-hidden="true" />
            <span className="sr-only">Search endpoints</span>
            <input
              value={query}
              placeholder="Search endpoint or IP"
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
        </div>
        {flows.isError && <InlineError message={flows.error.message} />}
        {flows.isLoading && (
          <div className="table-skeleton">
            <span />
            <span />
            <span />
            <span />
          </div>
        )}
        <div className="flow-list">
          {items.map((flow) => {
            const expanded = selectedID === flow.id;
            return (
              <article className={expanded ? 'flow-row expanded' : 'flow-row'} key={flow.id}>
                <button
                  type="button"
                  className="flow-row-main"
                  onClick={() => setSelectedID(expanded ? undefined : flow.id)}
                >
                  <span className={`protocol-badge ${flow.protocol}`}>
                    {flow.protocol.toUpperCase()}
                  </span>
                  <EndpointSummary endpoint={flow.initiator} label="Initiator" />
                  <div className="flow-path">
                    <i />
                    <ArrowRight aria-hidden="true" />
                    <i />
                  </div>
                  <EndpointSummary endpoint={flow.responder} label={geoLabel(flow.responder)} />
                  <div className="flow-volume">
                    <strong>{formatBytes(flow.initiator_bytes + flow.responder_bytes)}</strong>
                    <span>{formatPackets(flow.initiator_packets + flow.responder_packets)}</span>
                    <small>{relativeTime(flow.last_seen)}</small>
                  </div>
                </button>
                {expanded && (
                  <div className="flow-trace-detail">
                    <div>
                      <span>
                        <b>{formatBytes(flow.initiator_bytes)}</b> sent
                      </span>
                      <span>
                        <b>{formatBytes(flow.responder_bytes)}</b> returned
                      </span>
                      <span>
                        <b>{flow.sensor_id}</b> sensor
                      </span>
                      <span>
                        <b>{flow.direction}</b> capture direction
                      </span>
                    </div>
                    <p>
                      <Info aria-hidden="true" /> Endpoint-to-endpoint metadata; NAT and
                      intermediate hops are outside this sensor’s view.
                    </p>
                    {(!flow.initiator.local || !flow.responder.local) && (
                      <p className="geo-attribution">
                        <MapPin aria-hidden="true" /> Geographic locations are approximate.{' '}
                        {flow.responder.geo.source ? (
                          <a href="https://db-ip.com" target="_blank" rel="noreferrer">
                            Geolocation by DB-IP Lite.
                          </a>
                        ) : (
                          'Install the local GeoIP database to resolve public endpoints.'
                        )}
                      </p>
                    )}
                  </div>
                )}
              </article>
            );
          })}
          {!flows.isLoading && items.length === 0 && (
            <div className="empty-visual">
              <Network aria-hidden="true" />
              <strong>No matching traffic</strong>
              <span>Try another filter, or wait for sensor metadata to arrive.</span>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

function EndpointSummary({ endpoint, label }: { endpoint: FlowEndpoint; label: string }) {
  return (
    <div className="endpoint">
      <span className="endpoint-device">
        <DeviceIcon type={endpoint.device_type} aria-hidden="true" />
      </span>
      <span>
        <small className="endpoint-label">
          {label}
          {endpoint.this_device && <ThisDeviceBadge compact />}
        </small>
        <strong>{endpoint.name}</strong>
        <code>{formatEndpoint(endpoint)}</code>
      </span>
    </div>
  );
}

function formatEndpoint(endpoint: FlowEndpoint): string {
  if (endpoint.port === 0) return endpoint.ip;
  const address = endpoint.ip.includes(':') ? `[${endpoint.ip}]` : endpoint.ip;
  return `${address}:${String(endpoint.port)}`;
}

function formatPackets(count: number): string {
  return `${count.toLocaleString()} ${count === 1 ? 'packet' : 'packets'}`;
}

function geoLabel(endpoint: FlowEndpoint): string {
  if (endpoint.local) return 'Local responder';
  return (
    [endpoint.geo.city, endpoint.geo.region, endpoint.geo.country_code ?? endpoint.geo.country]
      .filter(Boolean)
      .join(', ') || (endpoint.geo.database_available ? 'External endpoint' : 'GeoIP unavailable')
  );
}
