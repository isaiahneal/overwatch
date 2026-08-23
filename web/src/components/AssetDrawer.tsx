import { useQuery } from '@tanstack/react-query';
import { CircleGauge, Clock3, Fingerprint, Server, X } from 'lucide-react';
import { api, relativeTime } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { DeviceIcon } from './DeviceIcon';
import { ThisDeviceBadge } from './ThisDeviceBadge';

interface AssetDrawerProps {
  assetID: string | undefined;
  onClose: () => void;
}

export function AssetDrawer({ assetID, onClose }: AssetDrawerProps) {
  const asset = useQuery({
    queryKey: queryKeys.asset(assetID ?? ''),
    queryFn: () => api.asset(assetID ?? ''),
    enabled: Boolean(assetID),
  });

  if (!assetID) return null;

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
        >
          <X aria-hidden="true" />
        </button>
        {asset.isLoading && <DrawerSkeleton />}
        {asset.isError && (
          <div className="inline-error">
            <strong>Asset detail unavailable</strong>
            <span>{asset.error.message}</span>
          </div>
        )}
        {asset.data && (
          <>
            <div className="drawer-hero">
              <div className="device-orbit">
                <span />
                <DeviceIcon type={asset.data.device_type} aria-hidden="true" />
              </div>
              <p className="eyebrow">Observed asset</p>
              <h2>{asset.data.display_name}</h2>
              <div className="chip-row">
                {asset.data.this_device && <ThisDeviceBadge />}
                <span className="chip">{asset.data.device_type}</span>
                <span className="chip confidence">
                  {Math.round(asset.data.identity_confidence * 100)}% identity
                </span>
              </div>
            </div>
            <section className="drawer-section evidence-block">
              <div className="section-label">
                <Fingerprint aria-hidden="true" /> Identity evidence
              </div>
              <p>{asset.data.confidence_reason}</p>
              <div className="identity-grid">
                <div>
                  <span>MAC addresses</span>
                  <strong>{asset.data.macs.join(', ') || 'Not observed'}</strong>
                </div>
                <div>
                  <span>{asset.data.this_device ? 'This device IPs' : 'Current IPs'}</span>
                  <strong>{asset.data.ips.join(', ') || 'Not observed'}</strong>
                </div>
                <div>
                  <span>Hostnames</span>
                  <strong>{asset.data.hostnames.join(', ') || 'Not observed'}</strong>
                </div>
                <div>
                  <span>Vendor</span>
                  <strong>{asset.data.vendor || 'Unresolved'}</strong>
                </div>
              </div>
            </section>
            <section className="drawer-section">
              <div className="section-label">
                <Server aria-hidden="true" /> Active services
              </div>
              {asset.data.services.length === 0 ? (
                <p className="muted">No listening services have been enriched yet.</p>
              ) : (
                <div className="service-list">
                  {asset.data.services.map((service) => (
                    <div
                      className="service-item"
                      key={`${service.protocol}-${String(service.port)}`}
                    >
                      <span className="port-badge">{service.port}</span>
                      <div>
                        <strong>{service.name}</strong>
                        <span>
                          {[service.product, service.version].filter(Boolean).join(' ') ||
                            service.protocol.toUpperCase()}
                        </span>
                      </div>
                      <span className="confidence-mini">{service.confidence ?? 0}%</span>
                    </div>
                  ))}
                </div>
              )}
            </section>
            <section className="drawer-section timeline-mini">
              <div className="section-label">
                <Clock3 aria-hidden="true" /> Presence
              </div>
              <div>
                <span className="timeline-dot" />
                <p>
                  <strong>Last observed</strong>
                  <span>{relativeTime(asset.data.last_seen)}</span>
                </p>
              </div>
              <div>
                <span className="timeline-dot quiet" />
                <p>
                  <strong>First observed</strong>
                  <span>{new Date(asset.data.first_seen).toLocaleString()}</span>
                </p>
              </div>
            </section>
            <footer className="drawer-footer">
              <CircleGauge aria-hidden="true" /> Every attribution shown here is backed by persisted
              observation evidence.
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
