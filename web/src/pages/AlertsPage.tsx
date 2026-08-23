import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, ChevronRight, CircleAlert, Eye, ShieldX } from 'lucide-react';
import { api, relativeTime, type Alert } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

export function AlertsPage() {
  const queryClient = useQueryClient();
  const alerts = useQuery({ queryKey: queryKeys.alerts, queryFn: api.alerts });
  const update = useMutation({
    mutationFn: ({ id, action }: { id: string; action: 'acknowledge' | 'resolve' | 'suppress' }) =>
      api.updateAlert(id, action),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: queryKeys.alerts }),
  });
  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Explainable detections"
        title="Signals"
        detail="Novelty is not a verdict. Every signal states why it fired, its confidence, and what to inspect next."
      />
      {alerts.isError && <InlineError message={alerts.error.message} />}
      <section className="alerts-layout">
        <div className="panel alert-list-panel">
          <div className="filter-rail">
            <span className="active">Open</span>
            <span>Acknowledged</span>
            <span>Resolved</span>
            <span>Suppressed</span>
          </div>
          {(alerts.data?.items ?? []).map((alert) => (
            <AlertCard
              key={alert.id}
              alert={alert}
              onAction={(action) => update.mutate({ id: alert.id, action })}
              pending={update.isPending}
            />
          ))}
        </div>
        <aside className="panel detection-principles">
          <span className="principle-icon">
            <ShieldX aria-hidden="true" />
          </span>
          <p className="eyebrow">Operator principle</p>
          <h2>Evidence before adjectives.</h2>
          <p>
            Overcast labels statistical novelty as operationally interesting—not malicious. The
            operator owns the conclusion.
          </p>
          <ul>
            <li>
              <Check aria-hidden="true" /> Deterministic detector ID
            </li>
            <li>
              <Check aria-hidden="true" /> Confidence and evidence
            </li>
            <li>
              <Check aria-hidden="true" /> Audited lifecycle
            </li>
          </ul>
        </aside>
      </section>
    </div>
  );
}

function AlertCard({
  alert,
  onAction,
  pending,
}: {
  alert: Alert;
  onAction: (action: 'acknowledge' | 'resolve' | 'suppress') => void;
  pending: boolean;
}) {
  return (
    <article className="alert-card">
      <div className="alert-card-top">
        <span className={`severity-icon ${alert.severity}`}>
          <CircleAlert aria-hidden="true" />
        </span>
        <div>
          <span className="eyebrow">{alert.rule_id}</span>
          <h3>{alert.title}</h3>
        </div>
        <span className={`status-pill ${alert.status}`}>{alert.status}</span>
      </div>
      <p>{alert.why}</p>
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
