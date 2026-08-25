import { useEffect, useMemo, useRef, useState } from 'react';
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowUpRight,
  Clock3,
  Fingerprint,
  Info,
  LoaderCircle,
  Network,
  Save,
  Server,
  Tag,
  Waypoints,
  X,
} from 'lucide-react';
import { api, compactTime, exactTime, type Asset, type AssetRole } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { confidenceTier, identityName } from '../lib/topology';
import { CopyValue } from './CopyValue';
import { DeviceIcon } from './DeviceIcon';
import { ThisDeviceBadge } from './ThisDeviceBadge';

interface AssetDrawerProps {
  assetID: string | undefined;
  onClose: () => void;
  onOpenNetwork: (assetID: string) => void;
}

export function AssetDrawer({ assetID, onClose, onOpenNetwork }: AssetDrawerProps) {
  const [timeRange, setTimeRange] = useState('7d');
  const drawerRef = useRef<HTMLElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const asset = useQuery({
    queryKey: queryKeys.asset(assetID ?? ''),
    queryFn: () => api.asset(assetID ?? ''),
    enabled: Boolean(assetID),
  });
  const from = useMemo(() => timelineStart(timeRange), [timeRange]);
  const timeline = useInfiniteQuery({
    queryKey: queryKeys.assetTimeline(assetID ?? '', from ?? '', ''),
    queryFn: ({ pageParam }) =>
      api.assetTimeline(assetID ?? '', {
        limit: 25,
        cursor: pageParam || undefined,
        from,
      }),
    initialPageParam: '',
    getNextPageParam: (lastPage) => lastPage.next_cursor || undefined,
    maxPages: 8,
    enabled: Boolean(assetID),
  });

  useEffect(() => {
    if (!assetID) return;
    previousFocus.current = document.activeElement as HTMLElement | null;
    document.body.classList.add('asset-drawer-open');
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      }
      if (event.key !== 'Tab' || !drawerRef.current) return;
      const items = [
        ...drawerRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), input:not(:disabled), select:not(:disabled)',
        ),
      ];
      const first = items[0];
      const last = items.at(-1);
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last?.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.classList.remove('asset-drawer-open');
      window.removeEventListener('keydown', onKeyDown);
      previousFocus.current?.focus();
    };
  }, [assetID, onClose]);

  if (!assetID) return null;

  const name = asset.data ? identityName(asset.data) : undefined;
  const tier = asset.data ? confidenceTier(asset.data.identity_confidence) : undefined;

  return (
    <div className="drawer-backdrop" role="presentation" onMouseDown={onClose}>
      <aside
        ref={drawerRef}
        className="asset-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="asset-detail-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <button
          type="button"
          className="icon-button drawer-close"
          onClick={onClose}
          aria-label="Close asset detail"
          autoFocus
        >
          <X aria-hidden="true" />
        </button>
        {asset.isLoading && <DrawerSkeleton />}
        {asset.isError && (
          <div className="inline-error" role="alert">
            <strong>Asset detail unavailable</strong>
            <span>{asset.error.message}</span>
          </div>
        )}
        {asset.data && name && tier && (
          <>
            <div className="drawer-hero">
              <div className={`device-orbit ${asset.data.device_type}`}>
                <DeviceIcon type={asset.data.device_type} aria-hidden="true" />
              </div>
              <p className="eyebrow">Observed asset</p>
              <h2 id="asset-detail-title">{name.primary}</h2>
              <p className="drawer-subtitle">{name.secondary}</p>
              <div className="chip-row">
                {asset.data.this_device && <ThisDeviceBadge />}
                <span className="chip">{asset.data.device_type}</span>
                <span className={`chip confidence ${tier}`}>
                  {tier} confidence · {Math.round(asset.data.identity_confidence * 100)}%
                </span>
              </div>
              <p className="confidence-disclaimer">
                <Info aria-hidden="true" /> Identity confidence describes attribution evidence, not
                security risk.
              </p>
              <button
                type="button"
                className="primary-button drawer-primary-action"
                onClick={() => onOpenNetwork(asset.data.id)}
              >
                <Waypoints aria-hidden="true" /> View in Network Field
                <ArrowUpRight aria-hidden="true" />
              </button>
            </div>

            <RoleEditor
              key={`${asset.data.id}-${asset.data.role ?? 'unknown'}`}
              asset={asset.data}
            />

            <section className="drawer-section evidence-block">
              <div className="section-label">
                <Fingerprint aria-hidden="true" /> Confidence and evidence
              </div>
              <p>{asset.data.confidence_reason}</p>
              {asset.data.identity_evidence.length > 0 ? (
                <div className="evidence-list">
                  {asset.data.identity_evidence.map((evidence) => (
                    <article key={`${evidence.id}-${evidence.source}`}>
                      <span>{evidence.source || 'Observed signal'}</span>
                      <strong>{evidence.summary}</strong>
                      <small>{Math.round(evidence.confidence * 100)}% source confidence</small>
                    </article>
                  ))}
                </div>
              ) : (
                <p className="muted">
                  No itemized evidence remains in the current retention window.
                </p>
              )}
            </section>

            <section className="drawer-section">
              <div className="section-label">
                <Network aria-hidden="true" /> Addresses and names
              </div>
              <div className="identity-grid">
                <div>
                  <span>IP addresses</span>
                  {asset.data.ips.length ? (
                    asset.data.ips.map((ip) => <CopyValue value={ip} key={ip} />)
                  ) : (
                    <strong>Not observed</strong>
                  )}
                </div>
                <div>
                  <span>MAC addresses</span>
                  {asset.data.macs.length ? (
                    asset.data.macs.map((mac) => <CopyValue value={mac} key={mac} />)
                  ) : (
                    <strong>Not observed</strong>
                  )}
                </div>
                <div>
                  <span>Observed hostnames</span>
                  <strong>{asset.data.hostnames.join(', ') || 'Not observed'}</strong>
                </div>
                <div>
                  <span>Vendor</span>
                  <strong>{asset.data.vendor || 'Unknown'}</strong>
                </div>
              </div>
            </section>

            <section className="drawer-section">
              <div className="section-label">
                <Server aria-hidden="true" /> Observed services
              </div>
              {asset.data.services.length === 0 ? (
                <p className="muted">
                  No listening services have been observed. This does not prove that none exist.
                </p>
              ) : (
                <div className="service-list">
                  {asset.data.services.map((service) => (
                    <div
                      className="service-item"
                      key={`${service.protocol}-${String(service.port)}`}
                    >
                      <span className="port-badge">{service.port}</span>
                      <div>
                        <strong>{service.name || service.protocol.toUpperCase()}</strong>
                        <span>
                          {[service.product, service.version].filter(Boolean).join(' ') ||
                            service.protocol.toUpperCase()}
                        </span>
                      </div>
                      <span className="confidence-mini">
                        {service.confidence
                          ? `${String(service.confidence)}% evidence`
                          : 'Observed'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="drawer-section asset-timeline-section">
              <div className="asset-timeline-heading">
                <div className="section-label">
                  <Clock3 aria-hidden="true" /> Persisted asset timeline
                </div>
                <label>
                  <span className="sr-only">Timeline range</span>
                  <select value={timeRange} onChange={(event) => setTimeRange(event.target.value)}>
                    <option value="24h">24 hours</option>
                    <option value="7d">7 days</option>
                    <option value="30d">30 days</option>
                    <option value="all">All retained</option>
                  </select>
                </label>
              </div>
              <div className="asset-presence-window">
                <span>
                  First observed <strong>{exactTime(asset.data.first_seen)}</strong>
                </span>
                <span>
                  Last observed <strong>{compactTime(asset.data.last_seen)}</strong>
                </span>
              </div>
              {timeline.isLoading && (
                <div className="timeline-loading" aria-label="Loading asset timeline">
                  <span />
                  <span />
                  <span />
                </div>
              )}
              {timeline.isError && (
                <div className="inline-error" role="alert">
                  <strong>Timeline unavailable</strong>
                  <span>{timeline.error.message}</span>
                </div>
              )}
              <div className="asset-timeline-list">
                {(timeline.data?.pages.flatMap((page) => page.items) ?? []).map((entry) => (
                  <article key={entry.id}>
                    <span className={`asset-timeline-icon ${entry.type}`}>
                      <Clock3 aria-hidden="true" />
                    </span>
                    <div>
                      <span>
                        <em>{entry.source}</em>
                        {entry.confidence !== undefined && (
                          <small>{Math.round(entry.confidence * 100)}% confidence</small>
                        )}
                      </span>
                      <strong>{entry.title}</strong>
                      <p>{entry.summary}</p>
                      <time title={exactTime(entry.occurred_at)}>
                        {relativeTimelineTime(entry.occurred_at)}
                      </time>
                    </div>
                  </article>
                ))}
              </div>
              {!timeline.isLoading &&
                !timeline.isError &&
                (timeline.data?.pages[0]?.items.length ?? 0) === 0 && (
                  <p className="muted">No timeline entries fall within this bounded time range.</p>
                )}
              {timeline.hasNextPage && (
                <button
                  type="button"
                  className="secondary-button timeline-load-more"
                  disabled={timeline.isFetchingNextPage}
                  onClick={() => void timeline.fetchNextPage()}
                >
                  {timeline.isFetchingNextPage && (
                    <LoaderCircle className="spin" aria-hidden="true" />
                  )}
                  {timeline.isFetchingNextPage ? 'Loading…' : 'Load earlier evidence'}
                </button>
              )}
            </section>

            <footer className="drawer-footer">
              <Info aria-hidden="true" /> Names, addresses, services, and timestamps shown here come
              from retained observations. Unknown values remain explicitly unknown.
            </footer>
          </>
        )}
      </aside>
    </div>
  );
}

const roles: AssetRole[] = [
  'workstation',
  'phone',
  'tablet',
  'server',
  'network-device',
  'printer',
  'television',
  'iot',
  'gaming-console',
  'unknown',
];

function RoleEditor({ asset }: { asset: Asset }) {
  const queryClient = useQueryClient();
  const originalRole = asset.role || 'unknown';
  const [role, setRole] = useState<AssetRole>(originalRole);
  const [reason, setReason] = useState('');
  const update = useMutation({
    mutationFn: () => api.updateAssetRole(asset.id, role, reason.trim()),
    onSuccess: (next) => {
      queryClient.setQueryData(queryKeys.asset(asset.id), next);
      void queryClient.invalidateQueries({ queryKey: ['assets'] });
      void queryClient.invalidateQueries({ queryKey: ['asset-timeline', asset.id] });
    },
  });
  const changed = role !== originalRole;
  return (
    <section className="drawer-section asset-role-editor">
      <div className="section-label">
        <Tag aria-hidden="true" /> Operator-assigned role
      </div>
      <p>
        Role adds conservative behavioral context. It remains separate from inferred device type and
        vendor.
      </p>
      <div>
        <label>
          Role
          <select value={role} onChange={(event) => setRole(event.target.value)}>
            {roles.map((value) => (
              <option value={value} key={value}>
                {roleLabel(value)}
              </option>
            ))}
          </select>
        </label>
        <label>
          Reason <small>optional</small>
          <input
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            placeholder="Operator context for the audit trail"
            maxLength={500}
          />
        </label>
        <button
          type="button"
          className="secondary-button"
          disabled={!changed || update.isPending}
          onClick={() => update.mutate()}
        >
          {update.isPending ? (
            <LoaderCircle className="spin" aria-hidden="true" />
          ) : (
            <Save aria-hidden="true" />
          )}
          {update.isPending ? 'Saving…' : 'Save role'}
        </button>
      </div>
      {update.isError && (
        <div className="inline-error" role="alert">
          <strong>Role could not be saved</strong>
          <span>{update.error.message}</span>
        </div>
      )}
    </section>
  );
}

function timelineStart(range: string): string | undefined {
  if (range === 'all') return undefined;
  const duration =
    range === '24h'
      ? 24 * 60 * 60_000
      : range === '30d'
        ? 30 * 24 * 60 * 60_000
        : 7 * 24 * 60 * 60_000;
  return new Date(Date.now() - duration).toISOString();
}

function relativeTimelineTime(value: string): string {
  const date = new Date(value);
  const days = Math.floor((Date.now() - date.getTime()) / (24 * 60 * 60_000));
  return days < 7 ? compactTime(value) : exactTime(value);
}

function roleLabel(role: AssetRole): string {
  return role
    .split('-')
    .map((part) => `${part.charAt(0).toUpperCase()}${part.slice(1)}`)
    .join(' ');
}

function DrawerSkeleton() {
  return (
    <div className="drawer-skeleton" aria-label="Loading asset detail">
      <span />
      <span />
      <span />
      <span />
    </div>
  );
}
