import { useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDownAZ, Box, Filter, RefreshCw, Search, SlidersHorizontal, X } from 'lucide-react';
import { CopyValue } from '../components/CopyValue';
import { DeviceIcon } from '../components/DeviceIcon';
import { ThisDeviceBadge } from '../components/ThisDeviceBadge';
import type { Asset } from '../lib/api';
import { api, compactTime, exactTime } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { confidenceTier, identityName, isIPv6 } from '../lib/topology';

interface AssetsPageProps {
  onSelectAsset: (id: string) => void;
  selectedAssetID?: string | undefined;
}

type ConfidenceFilter = 'all' | 'high' | 'medium' | 'low';
type IPFamilyFilter = 'all' | 'ipv4' | 'ipv6';
type SortKey = 'identity' | 'confidence' | 'last-seen';

export function AssetsPage({ onSelectAsset, selectedAssetID }: AssetsPageProps) {
  const [query, setQuery] = useState('');
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [deviceType, setDeviceType] = useState('all');
  const [confidence, setConfidence] = useState<ConfidenceFilter>('all');
  const [ipFamily, setIPFamily] = useState<IPFamilyFilter>('all');
  const [servicesOnly, setServicesOnly] = useState(false);
  const [thisDeviceOnly, setThisDeviceOnly] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>('identity');
  const scrollRef = useRef<HTMLDivElement>(null);
  const assets = useQuery({ queryKey: queryKeys.assets(query), queryFn: () => api.assets(query) });
  const availableRows = useMemo(() => assets.data?.items ?? [], [assets.data?.items]);
  const deviceTypes = useMemo(
    () => [...new Set(availableRows.map((asset) => asset.device_type))].sort(),
    [availableRows],
  );
  const rows = useMemo(
    () =>
      sortAssets(
        availableRows.filter((asset) => {
          if (deviceType !== 'all' && asset.device_type !== deviceType) return false;
          if (confidence !== 'all' && confidenceTier(asset.identity_confidence) !== confidence) {
            return false;
          }
          if (ipFamily === 'ipv4' && !asset.ips.some((ip) => !isIPv6(ip))) return false;
          if (ipFamily === 'ipv6' && !asset.ips.some(isIPv6)) return false;
          if (servicesOnly && asset.services.length === 0) return false;
          if (thisDeviceOnly && !asset.this_device) return false;
          return true;
        }),
        sortKey,
      ),
    [availableRows, confidence, deviceType, ipFamily, servicesOnly, sortKey, thisDeviceOnly],
  );
  const summary = useMemo(() => summarizeAssets(availableRows), [availableRows]);
  const activeFilters = [
    deviceType !== 'all' ? { key: 'device', label: `Type: ${deviceType}` } : undefined,
    confidence !== 'all' ? { key: 'confidence', label: `Confidence: ${confidence}` } : undefined,
    ipFamily !== 'all' ? { key: 'family', label: ipFamily.toUpperCase() } : undefined,
    servicesOnly ? { key: 'services', label: 'Services observed' } : undefined,
    thisDeviceOnly ? { key: 'this-device', label: 'This device' } : undefined,
  ].filter((item): item is { key: string; label: string } => Boolean(item));

  const clearFilters = () => {
    setDeviceType('all');
    setConfidence('all');
    setIPFamily('all');
    setServicesOnly(false);
    setThisDeviceOnly(false);
  };

  const removeFilter = (key: string) => {
    if (key === 'device') setDeviceType('all');
    if (key === 'confidence') setConfidence('all');
    if (key === 'family') setIPFamily('all');
    if (key === 'services') setServicesOnly(false);
    if (key === 'this-device') setThisDeviceOnly(false);
  };

  // TanStack Virtual intentionally owns mutable measurement functions.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 74,
    overscan: 10,
  });

  return (
    <div className="page-stack inventory-page">
      <PageIntro
        eyebrow="Identity engine"
        title="Asset inventory"
        detail="Observed devices and the persisted evidence used to identify them."
      />

      <section className="inventory-summary" aria-label="Asset inventory summary">
        <SummaryFact label="Observed assets" value={summary.total} />
        <SummaryFact label="High-confidence identity" value={summary.highConfidence} />
        <SummaryFact label="Needs more evidence" value={summary.needsEvidence} />
        <SummaryFact label="Discovered in 24h" value={summary.recentlyDiscovered} />
        <SummaryFact label="Latest observation" value={summary.latest || 'Unavailable'} text />
      </section>

      <section className="panel inventory-panel">
        <div className="inventory-toolbar">
          <label className="search-field">
            <Search aria-hidden="true" />
            <span className="sr-only">Search assets</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search name, address, vendor, type, or service…"
            />
          </label>
          <span className="result-count" aria-live="polite">
            {rows.length.toLocaleString()} result{rows.length === 1 ? '' : 's'}
          </span>
          <div className="toolbar-actions">
            <label className="toolbar-select">
              <ArrowDownAZ aria-hidden="true" />
              <span className="sr-only">Sort assets</span>
              <select
                value={sortKey}
                onChange={(event) => setSortKey(event.target.value as SortKey)}
              >
                <option value="identity">Identity A–Z</option>
                <option value="confidence">Confidence high–low</option>
                <option value="last-seen">Last seen</option>
              </select>
            </label>
            <button
              type="button"
              aria-expanded={filtersOpen}
              aria-controls="asset-filters"
              className={filtersOpen || activeFilters.length > 0 ? 'active' : undefined}
              onClick={() => setFiltersOpen((open) => !open)}
            >
              <Filter aria-hidden="true" /> Filters
              {activeFilters.length > 0 && <b>{activeFilters.length}</b>}
            </button>
            <button
              type="button"
              aria-label="Refresh asset inventory"
              disabled={assets.isFetching}
              onClick={() => void assets.refetch()}
            >
              <RefreshCw className={assets.isFetching ? 'spin' : ''} aria-hidden="true" />
              Refresh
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
              <select
                value={confidence}
                onChange={(event) => setConfidence(event.target.value as ConfidenceFilter)}
              >
                <option value="all">Any tier</option>
                <option value="high">High · 80%+</option>
                <option value="medium">Medium · 60–79%</option>
                <option value="low">Low · below 60%</option>
              </select>
            </label>
            <label>
              <span>IP family</span>
              <select
                value={ipFamily}
                onChange={(event) => setIPFamily(event.target.value as IPFamilyFilter)}
              >
                <option value="all">IPv4 and IPv6</option>
                <option value="ipv4">IPv4</option>
                <option value="ipv6">IPv6</option>
              </select>
            </label>
            <label className="filter-check">
              <input
                type="checkbox"
                checked={servicesOnly}
                onChange={(event) => setServicesOnly(event.target.checked)}
              />
              <span>Services observed</span>
            </label>
            <label className="filter-check">
              <input
                type="checkbox"
                checked={thisDeviceOnly}
                onChange={(event) => setThisDeviceOnly(event.target.checked)}
              />
              <span>This device</span>
            </label>
            <button type="button" onClick={clearFilters} disabled={activeFilters.length === 0}>
              Clear all
            </button>
          </div>
        )}

        {activeFilters.length > 0 && (
          <div className="active-filter-row" aria-label="Active asset filters">
            <SlidersHorizontal aria-hidden="true" />
            {activeFilters.map((filter) => (
              <button type="button" key={filter.key} onClick={() => removeFilter(filter.key)}>
                {filter.label} <X aria-hidden="true" />
              </button>
            ))}
            <button type="button" className="clear-filter-link" onClick={clearFilters}>
              Clear all
            </button>
          </div>
        )}

        {assets.isLoading && <TableSkeleton />}
        {assets.isError && <InlineError message={assets.error.message} />}
        {!assets.isLoading && rows.length === 0 && (
          <div className="empty-visual">
            <Box aria-hidden="true" />
            <strong>
              {activeFilters.length || query
                ? 'No assets match these filters'
                : 'No assets observed'}
            </strong>
            <span>
              {activeFilters.length || query
                ? 'Clear filters or broaden the search.'
                : 'Connect a sensor to begin collecting identity evidence.'}
            </span>
            {(activeFilters.length > 0 || query) && (
              <button
                type="button"
                className="secondary-button"
                onClick={() => {
                  clearFilters();
                  setQuery('');
                }}
              >
                Clear filters
              </button>
            )}
          </div>
        )}
        <div className="inventory-table-shell" role="table" aria-label="Asset inventory">
          <div className="inventory-head" role="row" aria-label="Asset inventory columns">
            <span role="columnheader">Identity</span>
            <span role="columnheader">Confidence</span>
            <span role="columnheader">Addresses</span>
            <span role="columnheader">Observed services</span>
            <span role="columnheader">Last seen</span>
          </div>
          <div className="virtual-table" ref={scrollRef}>
            <div
              role="rowgroup"
              style={{ height: `${String(virtualizer.getTotalSize())}px`, position: 'relative' }}
            >
              {virtualizer.getVirtualItems().map((virtualRow) => {
                const asset = rows[virtualRow.index];
                if (!asset) return null;
                return (
                  <AssetRow
                    key={asset.id}
                    asset={asset}
                    selected={selectedAssetID === asset.id}
                    onSelect={() => onSelectAsset(asset.id)}
                    style={{
                      transform: `translateY(${String(virtualRow.start)}px)`,
                      height: `${String(virtualRow.size)}px`,
                    }}
                  />
                );
              })}
            </div>
          </div>
        </div>
        <footer className="inventory-footer">
          <span>
            Showing {rows.length.toLocaleString()} of {availableRows.length.toLocaleString()} loaded
            assets
          </span>
          <span>
            {assets.data?.next_cursor
              ? 'More assets available through the API'
              : 'Virtualized rendering'}
          </span>
        </footer>
      </section>
    </div>
  );
}

function AssetRow({
  asset,
  selected,
  onSelect,
  style,
}: {
  asset: Asset;
  selected: boolean;
  onSelect: () => void;
  style: React.CSSProperties;
}) {
  const name = identityName(asset);
  const tier = confidenceTier(asset.identity_confidence);
  const evidenceCount = asset.identity_evidence?.length ?? 0;
  const primaryIP = asset.ips[0];
  const identityUsesIP = Boolean(primaryIP && name.primary === primaryIP);

  return (
    <div
      role="row"
      tabIndex={0}
      aria-selected={selected}
      className={`inventory-row${selected ? ' selected' : ''}`}
      style={style}
      onClick={onSelect}
      onKeyDown={(event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          onSelect();
        }
      }}
    >
      <span role="cell" className="asset-cell">
        <i className={`device-tone ${asset.device_type}`}>
          <DeviceIcon type={asset.device_type} aria-hidden="true" />
        </i>
        <span>
          <span className="asset-name-line">
            <strong title={name.primary}>{name.primary}</strong>
            {asset.this_device && <ThisDeviceBadge compact />}
          </span>
          <small>{name.secondary}</small>
        </span>
      </span>
      <span
        role="cell"
        className={`confidence-cell ${tier}`}
        title={`${asset.confidence_reason} ${evidenceCount.toLocaleString()} persisted evidence item${evidenceCount === 1 ? '' : 's'}. Identity confidence is not a security verdict.`}
      >
        <span className="confidence-label">
          <b>{tier}</b>
          <em>{Math.round(asset.identity_confidence * 100)}%</em>
        </span>
        <span className="confidence-track" aria-hidden="true">
          <i style={{ width: `${String(asset.identity_confidence * 100)}%` }} />
        </span>
        <small>{evidenceCount} evidence</small>
      </span>
      <span role="cell" className="address-cell">
        {identityUsesIP ? (
          <>
            {asset.macs[0] ? (
              <CopyValue value={asset.macs[0]} compact />
            ) : (
              <strong>No MAC observed</strong>
            )}
            <small>
              {asset.ips.length} IP {asset.ips.length === 1 ? 'address' : 'addresses'} observed
            </small>
          </>
        ) : (
          <>
            {primaryIP ? <CopyValue value={primaryIP} compact /> : <strong>No IP observed</strong>}
            <small>{asset.macs[0] || 'No MAC observed'}</small>
          </>
        )}
      </span>
      <span role="cell" className="service-cell">
        {asset.services.length ? (
          <>
            {asset.services.slice(0, 2).map((service) => (
              <i key={`${service.protocol}-${String(service.port)}`}>
                {(service.name || service.protocol).toUpperCase()} · {service.port}
              </i>
            ))}
            {asset.services.length > 2 && <small>+{asset.services.length - 2} more</small>}
          </>
        ) : (
          <small>No services observed</small>
        )}
      </span>
      <span role="cell" className="last-cell" title={exactTime(asset.last_seen)}>
        <strong>{compactTime(asset.last_seen)}</strong>
        <small>{exactTime(asset.last_seen)}</small>
      </span>
    </div>
  );
}

function SummaryFact({
  label,
  value,
  text = false,
}: {
  label: string;
  value: number | string;
  text?: boolean;
}) {
  return (
    <div>
      <span>{label}</span>
      <strong className={text ? 'text-value' : undefined}>
        {typeof value === 'number' ? value.toLocaleString() : value}
      </strong>
    </div>
  );
}

function summarizeAssets(assets: Asset[]) {
  const latest = assets.reduce<string | undefined>((value, asset) => {
    if (!value || new Date(asset.last_seen).getTime() > new Date(value).getTime())
      return asset.last_seen;
    return value;
  }, undefined);
  return {
    total: assets.length,
    highConfidence: assets.filter((asset) => confidenceTier(asset.identity_confidence) === 'high')
      .length,
    needsEvidence: assets.filter((asset) => confidenceTier(asset.identity_confidence) !== 'high')
      .length,
    recentlyDiscovered: assets.filter(
      (asset) => Date.now() - new Date(asset.first_seen).getTime() <= 24 * 60 * 60_000,
    ).length,
    latest: latest ? compactTime(latest) : '',
  };
}

function sortAssets(assets: Asset[], sortKey: SortKey): Asset[] {
  return [...assets].sort((left, right) => {
    if (sortKey === 'confidence') {
      return (
        right.identity_confidence - left.identity_confidence || left.id.localeCompare(right.id)
      );
    }
    if (sortKey === 'last-seen') {
      return (
        new Date(right.last_seen).getTime() - new Date(left.last_seen).getTime() ||
        left.id.localeCompare(right.id)
      );
    }
    return (
      identityName(left).primary.localeCompare(identityName(right).primary) ||
      left.id.localeCompare(right.id)
    );
  });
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
    <div className="inline-error" role="alert">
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
