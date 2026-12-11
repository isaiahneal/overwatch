import type { LucideIcon } from 'lucide-react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, ArrowUpRight, CircleAlert, Radar, Radio, ShieldCheck, Box } from 'lucide-react';
import type { Asset, Flow, Investigation, ScanRun, Sensor, Summary } from '../lib/api';
import { api, relativeTime } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { Topology } from '../components/Topology';
import { DeviceIcon } from '../components/DeviceIcon';
import { ThisDeviceBadge } from '../components/ThisDeviceBadge';
import { CoverageBanner } from '../components/CoverageBanner';

type PageName = 'overview' | 'investigations' | 'assets' | 'flows' | 'alerts' | 'scans' | 'sensors';

interface OverviewProps {
  summary: Summary;
  assets: Asset[];
  flows: Flow[];
  investigations: Investigation[];
  scans: ScanRun[];
  sensors: Sensor[];
  navigate: (page: PageName, params?: Record<string, string>) => void;
  moreInvestigations: boolean;
  moreFlows: boolean;
  onSelectAsset: (id: string) => void;
}

export function Overview({
  summary,
  moreInvestigations,
  moreFlows,
  assets,
  flows,
  investigations,
  scans,
  sensors,
  navigate,
  onSelectAsset,
}: OverviewProps) {
  const queryClient = useQueryClient();
  const suggestions = useQuery({
    queryKey: queryKeys.discoverySuggestions,
    queryFn: api.discoverySuggestions,
  });
  const suggestedNetwork = suggestions.data?.items[0];
  const discovery = useMutation({
    mutationFn: () => api.scheduleScan(suggestedNetwork?.cidr ?? '', 'fast'),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.scans });
      navigate('scans');
    },
  });
  const latestScan = scans[0];
  const sensor = sensors[0];
  const queue = investigations
    .filter((item) => !item.suppressed)
    .sort(
      (a, b) => b.risk_score - a.risk_score || Date.parse(b.last_seen) - Date.parse(a.last_seen),
    );
  return (
    <div className="page-stack overview-page">
      <section className="welcome-band">
        <div>
          <h1>Network overview</h1>
          <p>
            {sensor
              ? `Evidence from ${sensors.length.toLocaleString()} registered sensor${sensors.length === 1 ? '' : 's'}.`
              : 'Waiting for a sensor heartbeat. Replay the sample capture to see your first devices and connections.'}
          </p>
        </div>
        <button
          type="button"
          className="primary-button scan-now"
          disabled={discovery.isPending}
          onClick={() => (suggestedNetwork ? discovery.mutate() : navigate('scans'))}
        >
          <Radar className={discovery.isPending ? 'spin' : ''} aria-hidden="true" />
          {discovery.isPending ? 'Discovering…' : 'Run discovery'}
          {suggestedNetwork && <small>{suggestedNetwork.cidr}</small>}
          <ArrowUpRight aria-hidden="true" />
        </button>
      </section>
      {discovery.isError && (
        <div className="discovery-error" role="alert">
          Discovery could not start: {discovery.error.message}
        </div>
      )}

      <section className="metrics-grid" aria-label="Network summary">
        <Metric
          icon={NetworkIcon}
          label="Active assets"
          value={summary.active_assets}
          detail={`${String(summary.new_assets)} new in 24 hours`}
          onClick={() => navigate('assets')}
        />
        <Metric
          icon={CircleAlert}
          label="Open investigations"
          value={investigations.length}
          hasMore={moreInvestigations}
          detail={
            queue.some((item) => item.risk_score >= 80)
              ? `${String(queue.filter((item) => item.risk_score >= 80).length)} critical priority`
              : `${String(summary.open_alerts)} open signals`
          }
          tone={queue.some((item) => item.risk_score >= 80) ? 'critical' : undefined}
          onClick={() => navigate('investigations')}
        />
        <Metric
          icon={Activity}
          label="Observed flows"
          value={flows.length}
          hasMore={moreFlows}
          detail="Recent conversations"
          onClick={() => navigate('flows')}
        />
        <Metric
          icon={Radio}
          label="Sensor drops"
          value={summary.sensor_packet_drops}
          detail={sensor ? 'Cumulative across sensors' : 'Awaiting sensor data'}
          tone={summary.sensor_packet_drops > 0 ? 'warning' : undefined}
          onClick={() => navigate('sensors')}
        />
      </section>

      <section className="overview-grid network-first-grid">
        <article className="panel signal-panel">
          <PanelHeader
            eyebrow="Correlated evidence"
            title="Investigations requiring attention"
            action="View all"
            onAction={() => navigate('investigations')}
          />
          <div className="signal-list">
            {queue.slice(0, 5).map((investigation) => (
              <button
                type="button"
                className="signal-row"
                key={investigation.id}
                onClick={() => navigate('investigations', { id: investigation.id })}
              >
                <span
                  className={`severity-bar ${investigation.risk_score >= 80 ? 'critical' : investigation.risk_score >= 60 ? 'high' : investigation.risk_score >= 35 ? 'medium' : 'low'}`}
                />
                <span className="signal-copy">
                  <strong>{investigation.title}</strong>
                  <span>{investigation.summary}</span>
                </span>
                <span className="signal-meta">
                  risk {investigation.risk_score}
                  <small>{relativeTime(investigation.last_seen)}</small>
                </span>
              </button>
            ))}
            {queue.length === 0 && (
              <EmptyLine
                icon={ShieldCheck}
                text={
                  investigations.length
                    ? 'All open investigations in this view are suppressed.'
                    : summary.open_alerts
                      ? `${String(summary.open_alerts)} open signals are available for review.`
                      : 'No open investigations in this view.'
                }
              />
            )}
          </div>
        </article>
      </section>

      <CoverageBanner sensors={sensors} compact />

      <section className="overview-grid network-first-grid">
        <article className="panel topology-panel traffic-field-panel">
          <PanelHeader
            eyebrow="Observed relationships"
            title="Network field"
            action="Explore flows"
            onAction={() => navigate('flows')}
          />
          <Topology flows={flows} onSelectAsset={onSelectAsset} topN={6} compact />
          <div className="overview-mobile-network">
            <strong>{flows.length.toLocaleString()} observed conversations</strong>
            <span>Open Network Field for a readable, filterable conversation list.</span>
            <button type="button" className="secondary-button" onClick={() => navigate('flows')}>
              Explore network traffic <ArrowUpRight aria-hidden="true" />
            </button>
          </div>
        </article>
      </section>

      <section className="triple-grid">
        <article className="panel compact-panel">
          <PanelHeader
            eyebrow="Identity engine"
            title="Recently resolved"
            action="Inventory"
            onAction={() => navigate('assets')}
          />
          <div className="mini-asset-list">
            {!assets.length && (
              <EmptyLine icon={Box} text="Devices appear here after a sensor observes them." />
            )}
            {assets.slice(0, 4).map((asset, index) => (
              <button type="button" key={asset.id} onClick={() => onSelectAsset(asset.id)}>
                <span className={`device-glyph glyph-${String((index % 4) + 1)}`}>
                  <DeviceIcon type={asset.device_type} aria-hidden="true" />
                </span>
                <span>
                  <span className="asset-name-line">
                    <strong>{asset.display_name}</strong>
                    {asset.this_device && <ThisDeviceBadge compact />}
                  </span>
                  <small>{asset.ips[0] ?? 'Address pending'}</small>
                </span>
                <em>{Math.round(asset.identity_confidence * 100)}%</em>
              </button>
            ))}
          </div>
        </article>
        <article className="panel compact-panel scan-card">
          <PanelHeader
            eyebrow="Authorized discovery"
            title="Latest scan"
            action="History"
            onAction={() => navigate('scans')}
          />
          {latestScan ? (
            <div className="scan-summary">
              <div className={`scan-ring ${latestScan.status}`}>
                <Radar aria-hidden="true" />
                <span>{latestScan.status}</span>
              </div>
              <div className="scan-facts">
                <div>
                  <strong>{latestScan.authorized_scope}</strong>
                  <span>{latestScan.profile} profile</span>
                </div>
                <div>
                  <strong>{latestScan.discovered_assets}</strong>
                  <span>assets found</span>
                </div>
                <div>
                  <strong>{latestScan.batch_count}</strong>
                  <span>bounded batches</span>
                </div>
              </div>
            </div>
          ) : (
            <EmptyLine
              icon={Radar}
              text="No discovery runs yet. Open Discovery to review authorized scopes."
            />
          )}
        </article>
        <article className="panel compact-panel sensor-card">
          <PanelHeader
            eyebrow="Maxine · hardware watch"
            title="Host & sensor posture"
            action="Details"
            onAction={() => navigate('sensors')}
          />
          {sensor ? (
            <div className="sensor-summary">
              <div className="sensor-wave">
                <i />
                <i />
                <i />
                <i />
                <i />
                <i />
              </div>
              <div className="sensor-title">
                <span className={`status-light ${sensor.capture_state}`} />
                <strong>{sensor.name}</strong>
                <span>{sensor.capture_state}</span>
              </div>
              <div className="sensor-facts">
                <span>
                  <b>{sensor.packet_rate.toLocaleString()}</b> pkt/s
                </span>
                <span>
                  <b>{sensor.packet_drops.toLocaleString()}</b> drops
                </span>
                <span>
                  <b>{sensor.clock_drift_ms}</b> ms drift
                </span>
              </div>
            </div>
          ) : (
            <EmptyLine icon={Radio} text="No sensor heartbeat has arrived yet." />
          )}
        </article>
      </section>
    </div>
  );
}

const NetworkIcon = Radar;

function Metric({
  icon: Icon,
  label,
  value,
  detail,
  tone,
  hasMore = false,
  onClick,
}: {
  icon: LucideIcon;
  label: string;
  value: number;
  detail: string;
  tone?: 'warning' | 'critical' | undefined;
  hasMore?: boolean;
  onClick: () => void;
}) {
  return (
    <button type="button" className={`metric-card${tone ? ` ${tone}` : ''}`} onClick={onClick}>
      <span className="metric-icon">
        <Icon aria-hidden="true" />
      </span>
      <span className="metric-copy">
        <small>{label}</small>
        <strong>
          {value.toLocaleString()}
          {hasMore ? '+' : ''}
        </strong>
        <em>{detail}</em>
      </span>
      <span className="metric-arrow">
        <ArrowUpRight aria-hidden="true" />
      </span>
    </button>
  );
}

function PanelHeader({
  eyebrow,
  title,
  action,
  onAction,
}: {
  eyebrow: string;
  title: string;
  action: string;
  onAction: () => void;
}) {
  return (
    <header className="panel-header">
      <div>
        <span>{eyebrow}</span>
        <h2>{title}</h2>
      </div>
      <button type="button" onClick={onAction}>
        {action}
        <ArrowUpRight aria-hidden="true" />
      </button>
    </header>
  );
}

function EmptyLine({ icon: Icon, text }: { icon: LucideIcon; text: string }) {
  return (
    <div className="empty-line">
      <Icon aria-hidden="true" />
      <span>{text}</span>
    </div>
  );
}
