import { useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowUpRight,
  Clock3,
  Fingerprint,
  Info,
  Network,
  Server,
  Waypoints,
  X,
} from 'lucide-react';
import { api, compactTime, exactTime } from '../lib/api';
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
  const asset = useQuery({
    queryKey: queryKeys.asset(assetID ?? ''),
    queryFn: () => api.asset(assetID ?? ''),
    enabled: Boolean(assetID),
  });

  useEffect(() => {
    if (!assetID) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [assetID, onClose]);

  if (!assetID) return null;

  const name = asset.data ? identityName(asset.data) : undefined;
  const tier = asset.data ? confidenceTier(asset.data.identity_confidence) : undefined;

  return (
    <div className="drawer-backdrop" role="presentation" onMouseDown={onClose}>
      <aside
        className="asset-drawer"
        aria-label="Asset detail"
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
              <h2>{name.primary}</h2>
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

            <section className="drawer-section timeline-mini">
              <div className="section-label">
                <Clock3 aria-hidden="true" /> Observation history
              </div>
              <div>
                <span className="timeline-dot" />
                <p>
                  <strong>Last observed · {compactTime(asset.data.last_seen)}</strong>
                  <span>{exactTime(asset.data.last_seen)}</span>
                </p>
              </div>
              <div>
                <span className="timeline-dot quiet" />
                <p>
                  <strong>First observed</strong>
                  <span>{exactTime(asset.data.first_seen)}</span>
                </p>
              </div>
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
