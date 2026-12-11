import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowUpRight,
  Ban,
  Box,
  CheckCircle2,
  ChevronRight,
  CircleDot,
  Clock3,
  Eye,
  Fingerprint,
  Flag,
  LoaderCircle,
  Network,
  RotateCcw,
  Sparkles,
} from 'lucide-react';
import {
  api,
  exactTime,
  relativeTime,
  type Investigation,
  type InvestigationEvidence,
} from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

type InvestigationStatus = 'open' | 'acknowledged' | 'resolved' | 'all';

const investigationEvidencePageSize = 100;
const maximumInvestigationEvidencePages = 100;

export function InvestigationsPage({
  selectedID,
  onSelect,
  onPivot,
  onCreateSuppression,
}: {
  selectedID?: string | undefined;
  onSelect: (id: string | undefined) => void;
  onPivot: (route: string) => void;
  onCreateSuppression: (investigation: Investigation) => void;
}) {
  const [status, setStatus] = useState<InvestigationStatus>('open');
  const investigations = useQuery({
    queryKey: queryKeys.investigations(status),
    queryFn: () => api.investigations(status),
  });
  const items = investigations.data?.items ?? [];
  const effectiveID = selectedID ?? items[0]?.id;
  const detail = useQuery({
    queryKey: queryKeys.investigation(effectiveID ?? ''),
    queryFn: () => api.investigation(effectiveID ?? ''),
    enabled: Boolean(effectiveID),
  });
  const [evidenceNavigation, setEvidenceNavigation] = useState({
    investigationID: '',
    cursor: '',
    page: 1,
  });
  const evidenceWindow =
    evidenceNavigation.investigationID === effectiveID
      ? evidenceNavigation
      : { investigationID: effectiveID ?? '', cursor: '', page: 1 };
  const evidence = useQuery({
    queryKey: [...queryKeys.investigationEvidence(effectiveID ?? ''), evidenceWindow.cursor],
    queryFn: ({ signal }) =>
      api.investigationEvidence(effectiveID ?? '', evidenceWindow.cursor, signal),
    enabled: Boolean(effectiveID),
    // A page that is no longer visible is discarded immediately. Even a
    // 10,000-row investigation keeps only the active 100-row browser window.
    gcTime: 0,
  });
  const nextEvidenceCursor = evidence.data?.next_cursor;
  const evidenceAtNavigationLimit =
    Boolean(nextEvidenceCursor) && evidenceWindow.page >= maximumInvestigationEvidencePages;

  return (
    <div className="page-stack investigations-page">
      <PageIntro
        eyebrow="Correlated evidence"
        title="Investigations"
        detail="Weak signals are grouped into explainable cases. Scores prioritize attention; they are not probabilities."
      />
      <section className="investigation-summary" aria-label="Investigation queue summary">
        <SummaryMetric label="In current view" value={items.length} />
        <SummaryMetric
          label="High priority"
          value={items.filter((item) => item.risk_score >= 70).length}
          tone={items.some((item) => item.risk_score >= 70) ? 'risk' : undefined}
        />
        <SummaryMetric label="Suppressed" value={items.filter((item) => item.suppressed).length} />
        <SummaryMetric
          label="Evidence linked"
          value={items.reduce((total, item) => total + item.evidence_count, 0)}
        />
      </section>
      <section className="investigations-workspace">
        <div className="panel investigation-queue">
          <header>
            <div>
              <span className="eyebrow">Priority queue</span>
              <h2>Evidence requiring review</h2>
            </div>
            <span>{items.length} cases</span>
          </header>
          <div className="investigation-filters" aria-label="Investigation status">
            {(['open', 'acknowledged', 'resolved', 'all'] as const).map((value) => (
              <button
                type="button"
                key={value}
                className={status === value ? 'active' : ''}
                aria-pressed={status === value}
                onClick={() => {
                  setStatus(value);
                  onSelect(undefined);
                }}
              >
                {humanize(value)}
              </button>
            ))}
          </div>
          {investigations.isLoading && <InvestigationSkeleton />}
          {investigations.isError && <InlineError message={investigations.error.message} />}
          {!investigations.isLoading && !investigations.isError && items.length === 0 && (
            <div className="investigation-empty">
              <CheckCircle2 aria-hidden="true" />
              <strong>No {status === 'all' ? '' : status} investigations</strong>
              <span>
                New correlated evidence will appear here without turning routine novelty into alarm.
              </span>
            </div>
          )}
          <div className="investigation-list">
            {items.map((item) => (
              <button
                type="button"
                key={item.id}
                className={effectiveID === item.id ? 'active' : ''}
                aria-pressed={effectiveID === item.id}
                onClick={() => onSelect(item.id)}
              >
                <RiskGauge score={item.risk_score} compact />
                <span className="investigation-list-copy">
                  <span>
                    <strong>{item.title}</strong>
                    {item.suppressed && <em className="suppressed-pill">expected</em>}
                  </span>
                  <small>
                    {item.primary_asset_name || 'Unresolved asset'}
                    {item.primary_destination ? ` → ${item.primary_destination}` : ''}
                  </small>
                  <span className="investigation-list-meta">
                    <em>{Math.round(item.confidence * 100)}% confidence</em>
                    <em>{item.evidence_count} evidence</em>
                    <em>{relativeTime(item.last_seen)}</em>
                  </span>
                </span>
                <ChevronRight aria-hidden="true" />
              </button>
            ))}
          </div>
        </div>
        <div className="panel investigation-detail-shell">
          {detail.isLoading && <InvestigationDetailSkeleton />}
          {detail.isError && <InlineError message={detail.error.message} />}
          {!effectiveID && !detail.isLoading && (
            <div className="investigation-detail-empty">
              <Sparkles aria-hidden="true" />
              <strong>Select an investigation</strong>
              <span>
                Its score, competing context, and chronological evidence will appear here.
              </span>
            </div>
          )}
          {detail.data && (
            <InvestigationDetail
              investigation={detail.data}
              evidence={evidence.data?.items ?? []}
              evidenceError={evidence.isError ? evidence.error.message : undefined}
              evidenceLoading={evidence.isLoading || evidence.isFetching}
              evidencePage={evidenceWindow.page}
              evidenceAtNavigationLimit={evidenceAtNavigationLimit}
              hasMoreEvidence={Boolean(nextEvidenceCursor) && !evidenceAtNavigationLimit}
              onLoadMoreEvidence={() => {
                if (!nextEvidenceCursor) return;
                setEvidenceNavigation({
                  investigationID: effectiveID ?? '',
                  cursor: nextEvidenceCursor,
                  page: evidenceWindow.page + 1,
                });
              }}
              onReturnToNewestEvidence={() =>
                setEvidenceNavigation({
                  investigationID: effectiveID ?? '',
                  cursor: '',
                  page: 1,
                })
              }
              onPivot={onPivot}
              onCreateSuppression={onCreateSuppression}
            />
          )}
        </div>
      </section>
    </div>
  );
}

function InvestigationDetail({
  investigation,
  evidence,
  evidenceError,
  evidenceLoading,
  evidencePage,
  evidenceAtNavigationLimit,
  hasMoreEvidence,
  onLoadMoreEvidence,
  onReturnToNewestEvidence,
  onPivot,
  onCreateSuppression,
}: {
  investigation: Investigation;
  evidence: InvestigationEvidence[];
  evidenceError?: string | undefined;
  evidenceLoading: boolean;
  evidencePage: number;
  evidenceAtNavigationLimit: boolean;
  hasMoreEvidence: boolean;
  onLoadMoreEvidence: () => void;
  onReturnToNewestEvidence: () => void;
  onPivot: (route: string) => void;
  onCreateSuppression: (investigation: Investigation) => void;
}) {
  const queryClient = useQueryClient();
  const update = useMutation({
    mutationFn: (action: 'acknowledge' | 'resolve' | 'reopen') =>
      api.updateInvestigation(investigation.id, action),
    onSuccess: (next) => {
      queryClient.setQueryData(queryKeys.investigation(investigation.id), next);
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: queryKeys.summary });
    },
  });
  const orderedEvidence = useMemo(
    () =>
      [...evidence].sort(
        (left, right) =>
          new Date(evidenceTime(right, investigation.last_seen)).getTime() -
          new Date(evidenceTime(left, investigation.last_seen)).getTime(),
      ),
    [evidence, investigation.last_seen],
  );

  return (
    <article className="investigation-detail" aria-label="Investigation detail">
      <header className="investigation-hero">
        <div className="investigation-title-block">
          <code
            className="investigation-key"
            title={investigation.correlation_key || investigation.id}
          >
            {investigation.correlation_key || investigation.id}
          </code>
          <h2>{investigation.title}</h2>
          <p>{investigation.summary}</p>
          <div className="investigation-chips">
            <span className={`status-pill ${investigation.status}`}>{investigation.status}</span>
            <span>{Math.round(investigation.confidence * 100)}% confidence</span>
            <span>{investigation.occurrence_count} occurrences</span>
            {investigation.suppressed && (
              <span className="expected">Scoped suppression matched</span>
            )}
          </div>
        </div>
        <RiskGauge score={investigation.risk_score} />
      </header>

      <div className="investigation-context">
        <div>
          <Box aria-hidden="true" />
          <span>
            <small>Primary asset</small>
            <strong>
              {investigation.primary_asset_name || investigation.primary_asset_id || 'Unresolved'}
            </strong>
          </span>
          {investigation.primary_asset_id && (
            <button
              type="button"
              onClick={() =>
                onPivot(`#assets?id=${encodeURIComponent(investigation.primary_asset_id ?? '')}`)
              }
            >
              Open <ArrowUpRight aria-hidden="true" />
            </button>
          )}
        </div>
        <div>
          <Network aria-hidden="true" />
          <span>
            <small>Destination or behavior</small>
            <strong>{investigation.primary_destination || 'Behavioral correlation'}</strong>
          </span>
          {investigation.primary_destination && (
            <button
              type="button"
              onClick={() =>
                onPivot(
                  `#flows?query=${encodeURIComponent(investigation.primary_destination ?? '')}`,
                )
              }
            >
              Pivot <ArrowUpRight aria-hidden="true" />
            </button>
          )}
        </div>
        <div>
          <Clock3 aria-hidden="true" />
          <span>
            <small>Evidence window</small>
            <strong>
              {relativeTime(investigation.first_seen)} – {relativeTime(investigation.last_seen)}
            </strong>
          </span>
        </div>
      </div>

      <section className="score-breakdown">
        <header>
          <div>
            <span className="eyebrow">Deterministic prioritization</span>
            <h3>Score breakdown</h3>
          </div>
          <span>Visible factors · capped 0–100</span>
        </header>
        {(investigation.score_breakdown ?? []).length ? (
          <div>
            {investigation.score_breakdown.map((factor, index) => (
              <article
                key={`${factor.factor}-${String(index)}`}
                className={factor.points < 0 ? 'reducing' : 'raising'}
              >
                <span className="score-points">
                  {factor.points > 0 ? '+' : ''}
                  {factor.points}
                </span>
                <span>
                  <strong>{factor.factor}</strong>
                  <small>{factor.reason}</small>
                </span>
                <i style={{ width: `${String(Math.min(100, Math.abs(factor.points) * 2))}%` }} />
              </article>
            ))}
          </div>
        ) : (
          <p className="muted">
            No score factors were returned. The displayed score is not treated as a probability.
          </p>
        )}
      </section>

      <section className="investigation-timeline">
        <header>
          <div>
            <span className="eyebrow">Chronological evidence</span>
            <h3>{investigation.evidence_count} linked observations</h3>
          </div>
        </header>
        {evidenceError && <InlineError message={evidenceError} />}
        {evidenceLoading ? (
          <div className="timeline-loading" aria-label="Loading investigation evidence">
            <span />
            <span />
            <span />
          </div>
        ) : orderedEvidence.length ? (
          <div>
            {orderedEvidence.map((item, index) => (
              <EvidenceItem
                key={`${item.id}-${String(index)}`}
                item={item}
                fallbackTime={investigation.last_seen}
                onPivot={onPivot}
              />
            ))}
          </div>
        ) : (
          <p className="muted">
            Supporting evidence is retained, but no timeline entries were returned in this view.
          </p>
        )}
        <div className="investigation-evidence-navigation">
          <small>
            Page {evidencePage.toLocaleString()} · at most{' '}
            {investigationEvidencePageSize.toLocaleString()} records rendered
          </small>
          {evidencePage > 1 && (
            <button type="button" className="secondary-button" onClick={onReturnToNewestEvidence}>
              Return to newest evidence
            </button>
          )}
          {hasMoreEvidence && (
            <button
              type="button"
              className="secondary-button investigation-evidence-more"
              onClick={onLoadMoreEvidence}
            >
              Load older evidence
            </button>
          )}
        </div>
        {evidenceAtNavigationLimit && (
          <p className="muted">
            Browser navigation is capped at 10,000 evidence rows. Narrow the investigation or use
            the paginated API for older retained evidence.
          </p>
        )}
      </section>

      <section className="recommended-actions">
        <header>
          <Flag aria-hidden="true" />
          <div>
            <span className="eyebrow">Operator next steps</span>
            <h3>Recommended actions</h3>
          </div>
        </header>
        <ol>
          {(investigation.recommended_actions ?? []).map((action) => (
            <li key={action}>{action}</li>
          ))}
          {!investigation.recommended_actions?.length && (
            <li>Review the linked evidence and compare it with expected asset behavior.</li>
          )}
        </ol>
      </section>

      {update.isError && <InlineError message={update.error.message} />}
      <footer className="investigation-actions">
        <button
          type="button"
          onClick={() => onCreateSuppression(investigation)}
          disabled={update.isPending}
        >
          <Ban aria-hidden="true" /> Mark expected
        </button>
        {investigation.status === 'open' && (
          <button
            type="button"
            onClick={() => update.mutate('acknowledge')}
            disabled={update.isPending}
          >
            <Eye aria-hidden="true" /> Acknowledge
          </button>
        )}
        {investigation.status !== 'resolved' ? (
          <button
            type="button"
            className="primary-button"
            onClick={() => update.mutate('resolve')}
            disabled={update.isPending}
          >
            {update.isPending ? (
              <LoaderCircle className="spin" aria-hidden="true" />
            ) : (
              <CheckCircle2 aria-hidden="true" />
            )}
            Resolve
          </button>
        ) : (
          <button
            type="button"
            className="primary-button"
            onClick={() => update.mutate('reopen')}
            disabled={update.isPending}
          >
            <RotateCcw aria-hidden="true" /> Reopen
          </button>
        )}
      </footer>
    </article>
  );
}

function EvidenceItem({
  item,
  fallbackTime,
  onPivot,
}: {
  item: InvestigationEvidence;
  fallbackTime: string;
  onPivot: (route: string) => void;
}) {
  const pivot = evidencePivot(item);
  const occurredAt = evidenceTime(item, fallbackTime);
  return (
    <article className="evidence-timeline-item">
      <span className="timeline-source-icon">
        <CircleDot aria-hidden="true" />
      </span>
      <time title={exactTime(occurredAt)}>{relativeTime(occurredAt)}</time>
      <div>
        <span>
          <em>{item.source || item.type || 'Persisted evidence'}</em>
          {item.confidence !== undefined && (
            <small>{Math.round(item.confidence * 100)}% confidence</small>
          )}
        </span>
        <strong>{item.title || item.summary}</strong>
        {item.title && <p>{item.summary}</p>}
      </div>
      {pivot && (
        <button type="button" onClick={() => onPivot(pivot.route)} title={pivot.label}>
          <Fingerprint aria-hidden="true" /> {pivot.label}
        </button>
      )}
    </article>
  );
}

function evidenceTime(item: InvestigationEvidence, fallbackTime: string): string {
  return item.occurred_at || item.observed_at || fallbackTime;
}

function evidencePivot(item: InvestigationEvidence): { label: string; route: string } | undefined {
  const metadata = item.metadata ?? {};
  const route = stringValue(metadata.route);
  if (route?.startsWith('#') || route?.startsWith('/#')) return { label: 'Open related', route };
  const communityID = stringValue(metadata.community_id);
  if (communityID)
    return { label: 'Community ID', route: `#flows?query=${encodeURIComponent(communityID)}` };
  const ja4 = stringValue(metadata.ja4);
  if (ja4) return { label: 'JA4', route: `#flows?query=${encodeURIComponent(ja4)}` };
  const domain = stringValue(metadata.registrable_domain) ?? stringValue(metadata.domain);
  if (domain) return { label: 'Domain', route: `#flows?query=${encodeURIComponent(domain)}` };
  const asn = stringValue(metadata.asn);
  if (asn) return { label: 'ASN', route: `#flows?query=${encodeURIComponent(asn)}` };
  return undefined;
}

function stringValue(value: unknown): string | undefined {
  return typeof value === 'string' && value ? value : undefined;
}

function RiskGauge({ score, compact = false }: { score: number; compact?: boolean }) {
  const bounded = Math.max(0, Math.min(100, Math.round(score)));
  return (
    <div
      className={`risk-gauge ${riskBand(bounded)}${compact ? ' compact' : ''}`}
      aria-label={`Risk score ${String(bounded)} out of 100`}
    >
      <svg viewBox="0 0 44 44" aria-hidden="true">
        <circle cx="22" cy="22" r="18" pathLength="100" />
        <circle
          cx="22"
          cy="22"
          r="18"
          pathLength="100"
          style={{ strokeDasharray: `${String(bounded)} 100` }}
        />
      </svg>
      <span>
        <strong>{bounded}</strong>
        {!compact && <small>risk</small>}
      </span>
    </div>
  );
}

function SummaryMetric({
  label,
  value,
  tone,
}: {
  label: string;
  value: number;
  tone?: string | undefined;
}) {
  return (
    <div className={tone}>
      <span>{label}</span>
      <strong>{value.toLocaleString()}</strong>
    </div>
  );
}

function InvestigationSkeleton() {
  return (
    <div className="investigation-skeleton" aria-label="Loading investigations">
      <span />
      <span />
      <span />
    </div>
  );
}

function InvestigationDetailSkeleton() {
  return (
    <div className="investigation-detail-skeleton" aria-label="Loading investigation detail">
      <span />
      <span />
      <span />
      <span />
    </div>
  );
}

function riskBand(score: number): string {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 35) return 'medium';
  return 'low';
}

function humanize(value: string): string {
  return `${value.charAt(0).toUpperCase()}${value.slice(1)}`;
}
