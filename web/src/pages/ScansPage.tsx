import { useMemo, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowRight,
  Ban,
  Box,
  CircleCheck,
  CircleDashed,
  GitCompareArrows,
  Minus,
  Plus,
  Radar,
  ShieldAlert,
  Square,
} from 'lucide-react';
import { api, exactTime, relativeTime, type ScanDiff } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

export function ScansPage({
  selectedID,
  onSelect,
}: {
  selectedID?: string | undefined;
  onSelect: (id: string | undefined) => void;
}) {
  const queryClient = useQueryClient();
  const scans = useQuery({ queryKey: queryKeys.scans, queryFn: api.scans });
  const selectedScan = useQuery({
    queryKey: queryKeys.scan(selectedID ?? ''),
    queryFn: () => api.scan(selectedID ?? ''),
    enabled: Boolean(selectedID),
  });
  const items = useMemo(() => {
    const listed = scans.data?.items ?? [];
    if (!selectedScan.data) return listed;
    return [selectedScan.data, ...listed.filter((scan) => scan.id !== selectedScan.data?.id)];
  }, [scans.data?.items, selectedScan.data]);
  const config = useQuery({ queryKey: queryKeys.config, queryFn: api.config });
  const suggestions = useQuery({
    queryKey: queryKeys.discoverySuggestions,
    queryFn: api.discoverySuggestions,
  });
  const diff = useQuery({
    queryKey: queryKeys.scanDiff(selectedID ?? ''),
    queryFn: () => api.scanDiff(selectedID ?? ''),
    enabled:
      Boolean(selectedID) &&
      (selectedScan.data?.status === 'completed' || selectedScan.data?.status === 'partial'),
  });
  const [cidr, setCIDR] = useState('');
  const [profile, setProfile] = useState('fast');
  const effectiveCIDR = cidr || suggestions.data?.items[0]?.cidr || '';
  const schedule = useMutation({
    mutationFn: () => api.scheduleScan(effectiveCIDR, profile),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: queryKeys.scans }),
  });
  const cancel = useMutation({
    mutationFn: api.cancelScan,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: queryKeys.scans }),
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    schedule.mutate();
  };
  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Controlled active discovery"
        title="Discovery"
        detail="Every target is validated against the allowlist immediately before a bounded scanner process starts."
      />
      <section className="scan-layout">
        <form className="panel scan-composer" onSubmit={submit}>
          <span className="composer-icon">
            <Radar aria-hidden="true" />
          </span>
          <h2>Schedule discovery</h2>
          <p>
            Select an authorized private scope and a constrained profile. Public destinations remain
            denied.
          </p>
          <label>
            Network scope
            <input
              value={effectiveCIDR}
              onChange={(event) => setCIDR(event.target.value)}
              spellCheck={false}
            />
          </label>
          {(suggestions.data?.items.length ?? 0) > 0 && (
            <div className="detected-networks">
              <span>Detected on this Mac</span>
              {suggestions.data?.items.map((suggestion) => (
                <button
                  type="button"
                  className={effectiveCIDR === suggestion.cidr ? 'active' : ''}
                  key={`${suggestion.interface}-${suggestion.cidr}`}
                  onClick={() => setCIDR(suggestion.cidr)}
                >
                  <strong>{suggestion.cidr}</strong>
                  <small>
                    {suggestion.interface} · {suggestion.address}
                  </small>
                </button>
              ))}
            </div>
          )}
          <label>
            Inspection profile
            <select value={profile} onChange={(event) => setProfile(event.target.value)}>
              <option value="fast">Fast · host presence only</option>
              <option value="routine">Routine · safe service enrichment</option>
              <option value="thorough">Thorough · explicit broader inspection</option>
            </select>
          </label>
          {profile === 'thorough' && (
            <div className="scope-preview">
              <ShieldAlert aria-hidden="true" />
              <span>
                <strong>Broader authorized inspection</strong>This conspicuous profile uses tighter
                batching and a longer deadline. Confirm intent before scheduling.
              </span>
            </div>
          )}
          <div className="scope-preview">
            <ShieldAlert aria-hidden="true" />
            <span>
              <strong>Authorization required</strong>You affirm that you own or are explicitly
              authorized to scan this network.
            </span>
          </div>
          {schedule.isError && <InlineError message={schedule.error.message} />}
          {schedule.isSuccess && (
            <div className="schedule-success" role="status">
              <CircleCheck aria-hidden="true" /> Discovery scheduled. Live status appears below.
            </div>
          )}
          <button
            className="primary-button"
            type="submit"
            disabled={schedule.isPending || !effectiveCIDR}
          >
            {schedule.isPending ? (
              <CircleDashed className="spin" aria-hidden="true" />
            ) : (
              <Radar aria-hidden="true" />
            )}
            {schedule.isPending ? 'Validating scope…' : 'Validate & schedule'}
          </button>
        </form>
        <article className="panel scope-panel">
          <span className="eyebrow">Configured boundary</span>
          <h2>Authorized scopes</h2>
          <div className="scope-list">
            {config.data?.authorized_scopes.map((scope) => (
              <div key={scope}>
                <i />
                <strong>{scope}</strong>
                <span>private · enabled</span>
              </div>
            ))}
          </div>
          <footer>
            <Ban aria-hidden="true" /> Public scanning denied by default
          </footer>
        </article>
      </section>
      <section className="panel scan-history">
        <header>
          <div>
            <span className="eyebrow">Audit history</span>
            <h2>Scan runs</h2>
          </div>
          <span>{items.length} runs</span>
        </header>
        {scans.isError && <InlineError message={scans.error.message} />}
        {selectedScan.isError && <InlineError message={selectedScan.error.message} />}
        {items.map((scan) => (
          <div
            className={`scan-history-item ${scan.status}${selectedID === scan.id ? ' selected' : ''}`}
            aria-current={selectedID === scan.id}
            key={scan.id}
          >
            <article>
              <span className={`scan-status-icon ${scan.status}`}>
                {scan.status === 'completed' ? (
                  <CircleCheck aria-hidden="true" />
                ) : scan.status === 'running' ? (
                  <CircleDashed className="spin" aria-hidden="true" />
                ) : (
                  <Radar aria-hidden="true" />
                )}
              </span>
              <div className="scan-main">
                <strong>{scan.authorized_scope}</strong>
                <span>
                  {scan.profile} · {scan.target_count} targets · {scan.batch_count} batches
                </span>
              </div>
              <div className="scan-result">
                <strong>{scan.discovered_assets}</strong>
                <span>assets</span>
              </div>
              <div className="scan-time">
                <strong>{scan.status}</strong>
                <span>{relativeTime(scan.started_at)}</span>
              </div>
              {(scan.status === 'running' || scan.status === 'queued') && (
                <button
                  type="button"
                  className="icon-button"
                  onClick={() => cancel.mutate(scan.id)}
                  aria-label={`Cancel scan ${scan.id}`}
                >
                  <Square aria-hidden="true" />
                </button>
              )}
              {(scan.status === 'completed' || scan.status === 'partial') && (
                <button
                  type="button"
                  className="scan-diff-trigger"
                  aria-expanded={selectedID === scan.id}
                  onClick={() => onSelect(selectedID === scan.id ? undefined : scan.id)}
                >
                  <GitCompareArrows aria-hidden="true" />
                  {selectedID === scan.id ? 'Hide changes' : 'View changes'}
                </button>
              )}
            </article>
            <details className="scan-metadata">
              <summary>Execution details</summary>
              <div>
                <span>
                  <b>Backend</b>
                  {scan.scanner_version ?? 'version unavailable'}
                </span>
                <span>
                  <b>Validated targets</b>
                  {scan.actual_targets.length}
                </span>
                <span>
                  <b>Profile</b>
                  {scan.profile}
                </span>
              </div>
            </details>
            {scan.errors.length > 0 && (
              <details className="scan-error" open>
                <summary>Scanner reported an error</summary>
                <pre>{scan.errors.join('\n')}</pre>
              </details>
            )}
            {scan.warnings.length > 0 && (
              <details className="scan-warning">
                <summary>
                  {scan.warnings.length} scanner warning{scan.warnings.length === 1 ? '' : 's'}
                </summary>
                <pre>{scan.warnings.join('\n')}</pre>
              </details>
            )}
            {selectedID === scan.id && (
              <ScanDiffPanel
                diff={diff.data}
                loading={diff.isLoading}
                error={diff.isError ? diff.error.message : undefined}
              />
            )}
          </div>
        ))}
      </section>
    </div>
  );
}

function ScanDiffPanel({
  diff,
  loading,
  error,
}: {
  diff?: ScanDiff | undefined;
  loading: boolean;
  error?: string | undefined;
}) {
  if (loading) {
    return (
      <div className="scan-diff-loading" aria-label="Loading scan changes">
        <span />
        <span />
        <span />
      </div>
    );
  }
  if (error) return <InlineError message={error} />;
  if (!diff) return null;
  const groups = new Map<string, ScanDiff['items']>();
  for (const item of diff.items ?? []) {
    const group = groups.get(item.type) ?? [];
    group.push(item);
    groups.set(item.type, group);
  }
  return (
    <section className="scan-diff-panel" aria-label="Changes since previous scan">
      <header>
        <span>
          <GitCompareArrows aria-hidden="true" />
        </span>
        <div>
          <span className="eyebrow">Differential discovery</span>
          <h3>Changes since the previous comparable scan</h3>
        </div>
        <em>{diff.items.length} changes</em>
      </header>
      {diff.previous_scan_id ? (
        <div className="scan-comparison-id">
          <code>{diff.previous_scan_id}</code>
          <ArrowRight aria-hidden="true" />
          <code>{diff.scan_id}</code>
        </div>
      ) : (
        <p className="muted">
          This is the first comparable scan, so every finding establishes inventory.
        </p>
      )}
      {diff.items.length === 0 ? (
        <div className="scan-diff-empty">
          <CircleCheck aria-hidden="true" />
          <span>No normalized inventory changes were observed.</span>
        </div>
      ) : (
        <div className="scan-diff-groups">
          {[...groups.entries()].map(([type, items]) => (
            <section key={type}>
              <h4>
                {changeIcon(type)}
                {changeLabel(type)} <span>{items.length}</span>
              </h4>
              {items.map((item, index) => (
                <article key={`${item.asset_id ?? item.address ?? item.summary}-${String(index)}`}>
                  <span className={`change-mark ${changeTone(type)}`}>{changeIcon(type)}</span>
                  <div>
                    <strong>{item.summary}</strong>
                    <span>{item.address || item.asset_id || 'Normalized scan evidence'}</span>
                    {(item.before !== undefined || item.after !== undefined) && (
                      <code>
                        {formatChangeValue(item.before)} <ArrowRight aria-hidden="true" />{' '}
                        {formatChangeValue(item.after)}
                      </code>
                    )}
                  </div>
                  <time title={exactTime(item.observed_at)}>{relativeTime(item.observed_at)}</time>
                </article>
              ))}
            </section>
          ))}
        </div>
      )}
      <footer>
        Underlying normalized findings remain retained; this view only highlights change.
      </footer>
    </section>
  );
}

function changeIcon(type: string) {
  const normalizedType = normalizeChangeType(type);
  if (normalizedType.startsWith('new-') || normalizedType === 'returned-host')
    return <Plus aria-hidden="true" />;
  if (normalizedType.startsWith('missing-') || normalizedType.startsWith('closed-'))
    return <Minus aria-hidden="true" />;
  return normalizedType.includes('host') ? (
    <Box aria-hidden="true" />
  ) : (
    <GitCompareArrows aria-hidden="true" />
  );
}

function changeTone(type: string): string {
  const normalizedType = normalizeChangeType(type);
  if (normalizedType.startsWith('new-') || normalizedType === 'returned-host') return 'added';
  if (normalizedType.startsWith('missing-') || normalizedType.startsWith('closed-'))
    return 'removed';
  return 'changed';
}

function changeLabel(type: string): string {
  return normalizeChangeType(type)
    .replaceAll('-', ' ')
    .replace(/^./, (value) => value.toUpperCase());
}

function normalizeChangeType(type: string): string {
  return type.replaceAll('_', '-');
}

function formatChangeValue(value: unknown): string {
  if (value === undefined || value === null || value === '') return 'none';
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')
    return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return 'structured evidence';
  }
}
