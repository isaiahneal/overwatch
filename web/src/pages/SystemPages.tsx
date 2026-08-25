import { useQuery } from '@tanstack/react-query';
import {
  BotOff,
  CheckCircle2,
  Clock3,
  Database,
  EyeOff,
  HardDrive,
  Radio,
  ShieldCheck,
  TerminalSquare,
  Waves,
} from 'lucide-react';
import { api, formatBytes, relativeTime } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

export function SensorsPage() {
  const sensors = useQuery({ queryKey: queryKeys.sensors, queryFn: api.sensors });
  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Maxine · hardware watch"
        title="Sensors"
        detail="Packet health, process privilege, persistence paths, and available memory coverage are explicit—never inferred from silence."
      />
      {sensors.isError && <InlineError message={sensors.error.message} />}
      <section className="sensor-grid">
        {(sensors.data?.items ?? []).map((sensor) => (
          <article className="panel sensor-detail-card" key={sensor.id}>
            <header>
              <span className="sensor-orb">
                <Radio aria-hidden="true" />
              </span>
              <div>
                <span className="eyebrow">{sensor.id}</span>
                <h2>{sensor.name}</h2>
              </div>
              <span className={`status-pill ${sensor.capture_state}`}>{sensor.capture_state}</span>
            </header>
            <div className="sensor-wave large">
              <i />
              <i />
              <i />
              <i />
              <i />
              <i />
              <i />
              <i />
              <i />
              <i />
            </div>
            <div className="sensor-metrics">
              <div>
                <Waves aria-hidden="true" />
                <span>
                  <strong>{sensor.packet_rate.toLocaleString()}</strong> packets / second
                </span>
              </div>
              <div>
                <ShieldCheck aria-hidden="true" />
                <span>
                  <strong>{sensor.packet_drops.toLocaleString()}</strong> packet drops
                </span>
              </div>
              <div>
                <HardDrive aria-hidden="true" />
                <span>
                  <strong>{formatBytes(sensor.spool_bytes)}</strong> durable spool
                </span>
              </div>
              <div>
                <Clock3 aria-hidden="true" />
                <span>
                  <strong>{sensor.clock_drift_ms} ms</strong> clock drift
                </span>
              </div>
              <div>
                <ShieldCheck aria-hidden="true" />
                <span>
                  <strong>{sensor.host_monitor_state}</strong> Maxine host watch
                </span>
              </div>
              <div>
                <HardDrive aria-hidden="true" />
                <span>
                  <strong>{sensor.host_files_inspected.toLocaleString()}</strong> files inspected
                </span>
              </div>
              <div>
                <TerminalSquare aria-hidden="true" />
                <span>
                  <strong>{sensor.host_processes_inspected.toLocaleString()}</strong> processes
                  inspected
                </span>
              </div>
              <div>
                <Waves aria-hidden="true" />
                <span>
                  <strong>{sensor.host_memory_regions_inspected.toLocaleString()}</strong> memory
                  regions inspected
                </span>
              </div>
            </div>
            {sensor.host_coverage.length > 0 && (
              <div className="host-coverage">
                <strong>Current coverage</strong>
                <span>{sensor.host_coverage.join(' · ')}</span>
              </div>
            )}
            <footer>
              Last heartbeat{' '}
              {sensor.last_heartbeat ? relativeTime(sensor.last_heartbeat) : 'not yet observed'} ·{' '}
              {sensor.last_host_scan ? `host scan ${relativeTime(sensor.last_host_scan)} · ` : ''}
              version {sensor.version || 'not reported'}
            </footer>
          </article>
        ))}
      </section>
    </div>
  );
}

export function SettingsPage() {
  const config = useQuery({ queryKey: queryKeys.config, queryFn: api.config });
  const sensors = useQuery({ queryKey: queryKeys.sensors, queryFn: api.sensors });
  if (config.isError) return <InlineError message={config.error.message} />;
  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Local-first controls"
        title="Privacy & retention"
        detail="What Overwatch does not collect is as important as what it observes."
      />
      <section className="panel readiness-panel">
        <header>
          <div>
            <span className="eyebrow">Operator readiness</span>
            <h2>Bring the network into focus</h2>
          </div>
          <span className="readiness-count">
            {sensors.data?.items.length ? '5 / 5' : '3 / 5'} checks
          </span>
        </header>
        <div className="readiness-grid">
          <article className="ready">
            <CheckCircle2 aria-hidden="true" />
            <span>
              <strong>Database</strong>API queries are ready
            </span>
          </article>
          <article className="ready">
            <CheckCircle2 aria-hidden="true" />
            <span>
              <strong>Privacy defaults</strong>Payload retention enforced off
            </span>
          </article>
          <article className="ready">
            <CheckCircle2 aria-hidden="true" />
            <span>
              <strong>Authorized scope</strong>
              {config.data?.authorized_scopes.length ?? 0} private ranges configured
            </span>
          </article>
          <article className={sensors.data?.items.length ? 'ready' : ''}>
            <Radio aria-hidden="true" />
            <span>
              <strong>Sensor evidence</strong>
              {sensors.data?.items.length
                ? `${String(sensors.data.items.length)} sensor observed`
                : 'Run sensor status, then select an interface'}
            </span>
          </article>
          <article className={sensors.data?.items.length ? 'ready' : ''}>
            <TerminalSquare aria-hidden="true" />
            <span>
              <strong>Environment check</strong>Run overwatch --json doctor before live capture
            </span>
          </article>
        </div>
      </section>
      <section className="settings-grid">
        <article className="panel setting-card">
          <span>
            <EyeOff aria-hidden="true" />
          </span>
          <div>
            <h2>Packet payloads</h2>
            <p>Application payloads and request bodies are not retained.</p>
          </div>
          <em className="safe-toggle">Off · enforced</em>
        </article>
        <article className="panel setting-card">
          <span>
            <BotOff aria-hidden="true" />
          </span>
          <div>
            <h2>External AI</h2>
            <p>Deterministic summaries remain available without a provider.</p>
          </div>
          <em className="safe-toggle">Disabled</em>
        </article>
        <article className="panel setting-card">
          <span>
            <Database aria-hidden="true" />
          </span>
          <div>
            <h2>Retention windows</h2>
            <p>
              Observations {config.data?.retention.observations_days ?? '—'} days · flows{' '}
              {config.data?.retention.flows_days ?? '—'} days · audit{' '}
              {config.data?.retention.audit_days ?? '—'} days.
            </p>
          </div>
          <em>Local PostgreSQL</em>
        </article>
      </section>
      <section className="panel privacy-manifest">
        <div>
          <span className="eyebrow">Privacy manifest</span>
          <h2>Current metadata policy</h2>
        </div>
        <dl>
          <div>
            <dt>Payload retention</dt>
            <dd>{config.data?.privacy.retain_payloads ? 'Enabled' : 'Disabled'}</dd>
          </div>
          <div>
            <dt>HTTP metadata</dt>
            <dd>{config.data?.privacy.retain_http_metadata ? 'Enabled' : 'Disabled'}</dd>
          </div>
          <div>
            <dt>Domain redaction</dt>
            <dd>{config.data?.privacy.redact_domains ? 'Enabled' : 'Disabled'}</dd>
          </div>
          <div>
            <dt>Configuration schema</dt>
            <dd>v{config.data?.config_version ?? 1}</dd>
          </div>
        </dl>
      </section>
    </div>
  );
}
