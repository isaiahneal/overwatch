import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, ChevronRight, CircleAlert, Eye, Sparkles } from 'lucide-react';
import { api, relativeTime, type Alert } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

export function AlertsPage({
  selectedID,
  onSelect,
}: {
  selectedID?: string | undefined;
  onSelect: (id: string | undefined) => void;
}) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState('open');
  const alerts = useQuery({
    queryKey: queryKeys.alertList(status),
    queryFn: () => api.alerts(status === 'all' ? '' : status),
  });
  const selectedAlert = useQuery({
    queryKey: queryKeys.alert(selectedID ?? ''),
    queryFn: () => api.alert(selectedID ?? ''),
    enabled: Boolean(selectedID),
  });
  const items = useMemo(() => {
    const listed = alerts.data?.items ?? [];
    if (!selectedAlert.data) return listed;
    return [selectedAlert.data, ...listed.filter((alert) => alert.id !== selectedAlert.data?.id)];
  }, [alerts.data?.items, selectedAlert.data]);
  const update = useMutation({
    mutationFn: ({ id, action }: { id: string; action: 'acknowledge' | 'resolve' | 'suppress' }) =>
      api.updateAlert(id, action),
    onSuccess: (alert) => {
      queryClient.setQueryData(queryKeys.alert(alert.id), alert);
      void queryClient.invalidateQueries({ queryKey: queryKeys.alerts });
    },
  });
  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Explainable detections"
        title="Signals"
        detail="Novelty is not a verdict. Every signal states why it fired, its confidence, and what to inspect next."
      />
      {alerts.isError && <InlineError message={alerts.error.message} />}
      {selectedAlert.isError && <InlineError message={selectedAlert.error.message} />}
      <section className="alerts-layout">
        <div className="panel alert-list-panel">
          <div className="filter-rail">
            {['open', 'acknowledged', 'resolved', 'suppressed', 'all'].map((value) => (
              <button
                type="button"
                key={value}
                className={status === value ? 'active' : ''}
                aria-pressed={status === value}
                onClick={() => setStatus(value)}
              >
                {value.charAt(0).toUpperCase() + value.slice(1)}
              </button>
            ))}
          </div>
          {items.map((alert) => (
            <AlertCard
              key={alert.id}
              alert={alert}
              selected={selectedID === alert.id}
              onSelect={() => onSelect(selectedID === alert.id ? undefined : alert.id)}
              onAction={(action) => update.mutate({ id: alert.id, action })}
              pending={update.isPending}
            />
          ))}
          {!alerts.isLoading &&
            !selectedAlert.isLoading &&
            !alerts.isError &&
            !selectedAlert.isError &&
            items.length === 0 && (
              <div className="empty-visual">
                <Check aria-hidden="true" />
                <strong>No {status === 'all' ? '' : status} signals</strong>
                <span>
                  Signals remain supporting evidence; correlated operator work is prioritized in
                  Investigations.
                </span>
              </div>
            )}
        </div>
        <aside className="panel detection-principles">
          <span className="principle-icon">
            <Sparkles aria-hidden="true" />
          </span>
          <p className="eyebrow">Maxine · hardware intelligence</p>
          <h2>Think like an intruder. Conclude like an analyst.</h2>
          <p>
            Maxine correlates network cadence, remote infrastructure, process privilege, persistence
            paths, and memory anomalies. She frames hypotheses without pretending a heuristic
            identifies an actor.
          </p>
          <ul>
            <li>
              <Check aria-hidden="true" /> Commodity and advanced tradecraft
            </li>
            <li>
              <Check aria-hidden="true" /> Confidence and competing explanations
            </li>
            <li>
              <Check aria-hidden="true" /> Evidence before attribution
            </li>
          </ul>
        </aside>
      </section>
    </div>
  );
}

function AlertCard({
  alert,
  selected,
  onSelect,
  onAction,
  pending,
}: {
  alert: Alert;
  selected: boolean;
  onSelect: () => void;
  onAction: (action: 'acknowledge' | 'resolve' | 'suppress') => void;
  pending: boolean;
}) {
  return (
    <article className={`alert-card${selected ? ' selected' : ''}`} aria-current={selected}>
      <div className="alert-card-top">
        <span className={`severity-icon ${alert.severity}`}>
          <CircleAlert aria-hidden="true" />
        </span>
        <div>
          <span className="eyebrow">{alert.rule_id}</span>
          <h3>
            <button
              type="button"
              className="alert-title-button"
              onClick={onSelect}
              aria-expanded={selected}
            >
              {alert.title}
            </button>
          </h3>
        </div>
        <span className={`status-pill ${alert.status}`}>{alert.status}</span>
      </div>
      <p>{alert.why}</p>
      {alert.metadata?.analyst === 'Maxine' && (
        <div className="maxine-read">
          <Sparkles aria-hidden="true" />
          <span>
            <strong>Maxine’s read</strong>
            {alert.metadata.threat_lens ?? 'behavior requiring context'}
            {alert.metadata.subject && <code>{alert.metadata.subject}</code>}
          </span>
        </div>
      )}
      <div className="alert-evidence">
        <Eye aria-hidden="true" />
        <span>
          <strong>Evidence</strong>
          {alert.evidence[0]?.summary ?? 'Persisted detector evidence'}
        </span>
        <em>{Math.round(alert.confidence * 100)}%</em>
      </div>
      <div className="alert-recommendation">
        <strong>Investigate next</strong>
        <span>{alert.recommendation}</span>
      </div>
      <footer>
        <span>
          {relativeTime(alert.last_occurrence)} · {alert.occurrence_count} occurrence
          {alert.occurrence_count === 1 ? '' : 's'}
        </span>
        <div>
          {alert.status === 'open' && (
            <button type="button" disabled={pending} onClick={() => onAction('acknowledge')}>
              Acknowledge
            </button>
          )}
          <button type="button" disabled={pending} onClick={() => onAction('resolve')}>
            Resolve <ChevronRight aria-hidden="true" />
          </button>
        </div>
      </footer>
    </article>
  );
}
