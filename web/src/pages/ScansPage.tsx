import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Ban, CircleCheck, CircleDashed, Radar, ShieldAlert, Square } from 'lucide-react';
import { api, relativeTime } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

export function ScansPage() {
  const queryClient = useQueryClient();
  const scans = useQuery({ queryKey: queryKeys.scans, queryFn: api.scans });
  const config = useQuery({ queryKey: queryKeys.config, queryFn: api.config });
  const suggestions = useQuery({
    queryKey: queryKeys.discoverySuggestions,
    queryFn: api.discoverySuggestions,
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
          <span>{scans.data?.items.length ?? 0} runs</span>
        </header>
        {scans.isError && <InlineError message={scans.error.message} />}
        {(scans.data?.items ?? []).map((scan) => (
          <div className={`scan-history-item ${scan.status}`} key={scan.id}>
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
          </div>
        ))}
      </section>
    </div>
  );
}
