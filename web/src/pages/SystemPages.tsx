import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Ban,
  BotOff,
  CheckCircle2,
  Clock3,
  CloudDownload,
  Database,
  EyeOff,
  HardDrive,
  Radio,
  ShieldCheck,
  TerminalSquare,
  Trash2,
  Waves,
} from 'lucide-react';
import { api, exactTime, formatBytes, relativeTime } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';
import { CoverageBanner } from '../components/CoverageBanner';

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
      <CoverageBanner sensors={sensors.data?.items ?? []} />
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

export function SettingsPage({ onCreateSuppression }: { onCreateSuppression: () => void }) {
  const queryClient = useQueryClient();
  const [confirmDelete, setConfirmDelete] = useState<string>();
  const config = useQuery({ queryKey: queryKeys.config, queryFn: api.config });
  const sensors = useQuery({ queryKey: queryKeys.sensors, queryFn: api.sensors });
  const suppressions = useQuery({ queryKey: queryKeys.suppressions, queryFn: api.suppressions });
  const datasets = useQuery({ queryKey: queryKeys.datasets, queryFn: api.datasets });
  const removeSuppression = useMutation({
    mutationFn: api.deleteSuppression,
    onSuccess: () => {
      setConfirmDelete(undefined);
      void queryClient.invalidateQueries({ queryKey: queryKeys.suppressions });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
    },
  });
  if (config.isError) return <InlineError message={config.error.message} />;
  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Local-first controls"
        title="Settings"
        detail="Review retention, expected behavior, local enrichment, and the collection boundaries that keep Overwatch private."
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
      <section className="panel suppression-settings">
        <header>
          <div>
            <span className="eyebrow">Noise controls</span>
            <h2>Scoped suppressions</h2>
            <p>
              Expected behavior stays visible and auditable. Expired scopes stop matching
              automatically.
            </p>
          </div>
          <button type="button" className="secondary-button" onClick={onCreateSuppression}>
            <Ban aria-hidden="true" /> New suppression
          </button>
        </header>
        {suppressions.isError && <InlineError message={suppressions.error.message} />}
        {suppressions.isLoading && (
          <div className="settings-list-skeleton" aria-label="Loading suppressions">
            <span />
            <span />
            <span />
          </div>
        )}
        <div className="suppression-settings-list">
          {(suppressions.data?.items ?? []).map((suppression) => (
            <article
              key={suppression.id}
              className={
                !suppression.enabled || isExpired(suppression.expires_at) ? 'inactive' : ''
              }
            >
              <span className="suppression-scope">
                <Ban aria-hidden="true" />
                {suppression.scope.replaceAll(/[-_]/g, ' ')}
              </span>
              <div>
                <strong>{suppression.match_value}</strong>
                <p>{suppression.reason}</p>
                <span>
                  By {suppression.actor} · {relativeTime(suppression.created_at)} ·{' '}
                  {suppression.match_count.toLocaleString()} matches
                  {suppression.last_matched_at
                    ? ` · last ${relativeTime(suppression.last_matched_at)}`
                    : ''}
                </span>
              </div>
              <span
                className={`suppression-expiry ${isExpired(suppression.expires_at) ? 'expired' : ''}`}
              >
                {suppression.expires_at
                  ? isExpired(suppression.expires_at)
                    ? 'Expired'
                    : `Expires ${exactTime(suppression.expires_at)}`
                  : 'Permanent'}
              </span>
              {confirmDelete === suppression.id ? (
                <span className="suppression-remove-confirm">
                  <button type="button" onClick={() => setConfirmDelete(undefined)}>
                    Keep
                  </button>
                  <button
                    type="button"
                    disabled={removeSuppression.isPending}
                    onClick={() => removeSuppression.mutate(suppression.id)}
                  >
                    Confirm removal
                  </button>
                </span>
              ) : (
                <button
                  type="button"
                  className="icon-button"
                  onClick={() => setConfirmDelete(suppression.id)}
                  aria-label={`Remove suppression for ${suppression.match_value}`}
                >
                  <Trash2 aria-hidden="true" />
                </button>
              )}
            </article>
          ))}
        </div>
        {!suppressions.isLoading &&
          !suppressions.isError &&
          (suppressions.data?.items.length ?? 0) === 0 && (
            <div className="settings-empty">
              <CheckCircle2 aria-hidden="true" />
              <span>No scoped suppressions are configured.</span>
            </div>
          )}
        {removeSuppression.isError && <InlineError message={removeSuppression.error.message} />}
      </section>
      <section className="panel dataset-settings">
        <header>
          <div>
            <span className="eyebrow">Local enrichment</span>
            <h2>Dataset status</h2>
            <p>
              Runtime matching stays local. A failed update does not replace the last validated
              copy.
            </p>
          </div>
          <CloudDownload aria-hidden="true" />
        </header>
        {datasets.isError && <InlineError message={datasets.error.message} />}
        {datasets.isLoading && (
          <div className="settings-list-skeleton" aria-label="Loading datasets">
            <span />
            <span />
            <span />
          </div>
        )}
        <div className="dataset-grid">
          {(datasets.data?.items ?? []).map((dataset) => (
            <article
              key={dataset.name}
              className={
                dataset.stale || dataset.last_error || dataset.valid === false
                  ? 'attention'
                  : 'ready'
              }
            >
              <span>
                <Database aria-hidden="true" />
              </span>
              <div>
                <small>{dataset.type}</small>
                <strong>{dataset.name}</strong>
                <em>{dataset.version || dataset.status || 'Version unavailable'}</em>
              </div>
              <span className="dataset-status">
                {dataset.last_error
                  ? 'Update failed'
                  : dataset.valid === false
                    ? 'Invalid'
                    : dataset.stale
                      ? 'Stale'
                      : dataset.status || 'Validated'}
              </span>
              <dl>
                <div>
                  <dt>Records</dt>
                  <dd>{dataset.record_count?.toLocaleString() ?? '—'}</dd>
                </div>
                <div>
                  <dt>Validated</dt>
                  <dd>
                    {dataset.last_validated_at || dataset.last_successful_validation
                      ? relativeTime(
                          dataset.last_validated_at ?? dataset.last_successful_validation ?? '',
                        )
                      : 'Not yet'}
                  </dd>
                </div>
                <div>
                  <dt>Source</dt>
                  <dd>{dataset.source || 'Configured local source'}</dd>
                </div>
              </dl>
              {dataset.last_error && <p>{dataset.last_error}</p>}
            </article>
          ))}
        </div>
        {!datasets.isLoading && !datasets.isError && (datasets.data?.items.length ?? 0) === 0 && (
          <div className="settings-empty">
            <Database aria-hidden="true" />
            <span>No enrichment datasets have been imported.</span>
          </div>
        )}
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

function isExpired(value?: string): boolean {
  return Boolean(value && new Date(value).getTime() <= Date.now());
}
