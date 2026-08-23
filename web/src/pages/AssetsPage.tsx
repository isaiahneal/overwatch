import { useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Box, Filter, Search, SlidersHorizontal } from 'lucide-react';
import { DeviceIcon } from '../components/DeviceIcon';
import { ThisDeviceBadge } from '../components/ThisDeviceBadge';
import { api, relativeTime } from '../lib/api';
import { queryKeys } from '../lib/queries';

interface AssetsPageProps {
  onSelectAsset: (id: string) => void;
}

export function AssetsPage({ onSelectAsset }: AssetsPageProps) {
  const [query, setQuery] = useState('');
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [deviceType, setDeviceType] = useState('all');
  const [confidence, setConfidence] = useState('all');
  const [servicesOnly, setServicesOnly] = useState(false);
  const [addressMode, setAddressMode] = useState<'ip' | 'mac'>('ip');
  const scrollRef = useRef<HTMLDivElement>(null);
  const assets = useQuery({ queryKey: queryKeys.assets(query), queryFn: () => api.assets(query) });
  const availableRows = useMemo(() => assets.data?.items ?? [], [assets.data?.items]);
  const deviceTypes = useMemo(
    () => [...new Set(availableRows.map((asset) => asset.device_type))].sort(),
    [availableRows],
  );
  const rows = useMemo(
    () =>
      availableRows.filter((asset) => {
        if (deviceType !== 'all' && asset.device_type !== deviceType) return false;
        if (confidence === 'high' && asset.identity_confidence < 0.8) return false;
        if (confidence === 'review' && asset.identity_confidence >= 0.8) return false;
        return !servicesOnly || asset.services.length > 0;
      }),
    [availableRows, confidence, deviceType, servicesOnly],
  );
  // TanStack Virtual intentionally owns mutable measurement functions.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 73,
    overscan: 8,
  });

  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Identity engine"
        title="Asset inventory"
        detail="Every row is a resolved identity with confidence and supporting address evidence."
      />
      <section className="panel inventory-panel">
        <div className="inventory-toolbar">
          <label className="search-field">
            <Search aria-hidden="true" />
            <span className="sr-only">Search assets</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search name or address…"
            />
          </label>
          <div className="toolbar-actions">
            <button
              type="button"
              aria-expanded={filtersOpen}
              aria-controls="asset-filters"
              className={filtersOpen ? 'active' : undefined}
              onClick={() => setFiltersOpen((open) => !open)}
            >
              <Filter aria-hidden="true" /> Filters
            </button>
            <button
              type="button"
              aria-pressed={addressMode === 'mac'}
              title={`Show ${addressMode === 'ip' ? 'MAC' : 'IP'} address first`}
              onClick={() => setAddressMode((mode) => (mode === 'ip' ? 'mac' : 'ip'))}
            >
              <SlidersHorizontal aria-hidden="true" />{' '}
              {addressMode === 'ip' ? 'IP first' : 'MAC first'}
            </button>
          </div>
        </div>
        {filtersOpen && (
          <div className="inventory-filters" id="asset-filters">
            <label>
              <span>Device type</span>
              <select value={deviceType} onChange={(event) => setDeviceType(event.target.value)}>
                <option value="all">All types</option>
                {deviceTypes.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
            </label>
            <label>
              <span>Identity confidence</span>
              <select value={confidence} onChange={(event) => setConfidence(event.target.value)}>
                <option value="all">Any confidence</option>
                <option value="high">High · 80%+</option>
                <option value="review">Needs review · below 80%</option>
              </select>
            </label>
            <label className="filter-check">
              <input
                type="checkbox"
                checked={servicesOnly}
                onChange={(event) => setServicesOnly(event.target.checked)}
              />
              <span>Observed services only</span>
            </label>
            <button
              type="button"
              onClick={() => {
                setDeviceType('all');
                setConfidence('all');
                setServicesOnly(false);
              }}
            >
              Reset
            </button>
          </div>
        )}
        <div className="inventory-head" aria-hidden="true">
          <span>Asset</span>
          <span>Identity</span>
          <span>Addresses</span>
          <span>Services</span>
          <span>Last observed</span>
        </div>
        {assets.isLoading && <TableSkeleton />}
        {assets.isError && <InlineError message={assets.error.message} />}
        {!assets.isLoading && rows.length === 0 && (
          <div className="empty-visual">
            <Box aria-hidden="true" />
            <strong>No assets match</strong>
            <span>Try a different search or connect a sensor.</span>
          </div>
        )}
        <div className="virtual-table" ref={scrollRef} role="table" aria-label="Asset inventory">
          <div
            role="rowgroup"
            style={{ height: `${String(virtualizer.getTotalSize())}px`, position: 'relative' }}
          >
            {virtualizer.getVirtualItems().map((virtualRow) => {
              const asset = rows[virtualRow.index];
              if (!asset) return null;
              return (
                <button
                  type="button"
                  role="row"
                  className="inventory-row"
                  key={asset.id}
                  style={{
                    transform: `translateY(${String(virtualRow.start)}px)`,
                    height: `${String(virtualRow.size)}px`,
                  }}
                  onClick={() => onSelectAsset(asset.id)}
                >
                  <span role="cell" className="asset-cell">
                    <i>
                      <DeviceIcon type={asset.device_type} aria-hidden="true" />
                    </i>
                    <span>
                      <span className="asset-name-line">
                        <strong>{asset.display_name}</strong>
                        {asset.this_device && <ThisDeviceBadge compact />}
                      </span>
                      <small>{asset.device_type}</small>
                    </span>
                  </span>
                  <span role="cell" className="confidence-cell">
                    <b>{Math.round(asset.identity_confidence * 100)}%</b>
                    <span>
                      <i style={{ width: `${String(asset.identity_confidence * 100)}%` }} />
                    </span>
                  </span>
                  <span role="cell" className="address-cell">
                    <strong>
                      {addressMode === 'ip'
                        ? (asset.ips[0] ?? 'Pending IP')
                        : (asset.macs[0] ?? 'Pending MAC')}
                    </strong>
                    <small>
                      {addressMode === 'ip'
                        ? (asset.macs[0] ?? 'No MAC evidence')
                        : (asset.ips[0] ?? 'No IP evidence')}
                    </small>
                  </span>
                  <span role="cell" className="service-cell">
                    {asset.services.length ? (
                      asset.services.map((service) => (
                        <i key={`${service.protocol}-${String(service.port)}`}>{service.port}</i>
                      ))
                    ) : (
                      <small>Not enriched</small>
                    )}
                  </span>
                  <span role="cell" className="last-cell">
                    <strong>{relativeTime(asset.last_seen)}</strong>
                    <small>{new Date(asset.last_seen).toLocaleDateString()}</small>
                  </span>
                </button>
              );
            })}
          </div>
        </div>
        <footer className="inventory-footer">
          <span>
            {rows.length.toLocaleString()} of {availableRows.length.toLocaleString()} resolved
            identities
          </span>
          <span>Cursor pagination · virtualized rendering</span>
        </footer>
      </section>
    </div>
  );
}

export function PageIntro({
  eyebrow,
  title,
  detail,
  action,
}: {
  eyebrow: string;
  title: string;
  detail: string;
  action?: React.ReactNode;
}) {
  return (
    <header className="page-intro">
      <div>
        <span className="eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        <p>{detail}</p>
      </div>
      {action}
    </header>
  );
}

export function InlineError({ message }: { message: string }) {
  return (
    <div className="inline-error">
      <strong>Evidence unavailable</strong>
      <span>{message}</span>
    </div>
  );
}

function TableSkeleton() {
  return (
    <div className="table-skeleton" aria-label="Loading inventory">
      {Array.from({ length: 6 }, (_, index) => (
        <span key={index} />
      ))}
    </div>
  );
}
