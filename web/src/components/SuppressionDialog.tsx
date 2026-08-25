import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Ban, CalendarClock, LoaderCircle, ShieldAlert, X } from 'lucide-react';
import { api, type Investigation, type Suppression } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { suggestedMatch, type SuppressionScope } from '../lib/suppression';

const scopes = [
  ['investigation', 'Specific investigation'],
  ['rule', 'Specific rule'],
  ['asset', 'Specific asset'],
  ['destination-ip', 'Destination IP'],
  ['registrable-domain', 'Registrable domain'],
  ['asn', 'ASN'],
  ['ja4', 'JA4 fingerprint'],
  ['asset-rule', 'Asset plus rule'],
  ['asset-destination', 'Asset plus destination'],
] as const;

export function SuppressionDialog({
  open,
  investigation,
  onClose,
  onCreated,
}: {
  open: boolean;
  investigation?: Investigation | undefined;
  onClose: () => void;
  onCreated?: ((suppression: Suppression) => void) | undefined;
}) {
  const queryClient = useQueryClient();
  const dialogRef = useRef<HTMLDivElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const [scope, setScope] = useState<SuppressionScope>('investigation');
  const [matchValue, setMatchValue] = useState(investigation?.id ?? '');
  const [reason, setReason] = useState('');
  const [duration, setDuration] = useState('24h');
  const [confirmed, setConfirmed] = useState(false);

  useEffect(() => {
    if (!open) return;
    previousFocus.current = document.activeElement as HTMLElement | null;
    document.body.classList.add('modal-open');
    const keydown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== 'Tab' || !dialogRef.current) return;
      const items = [
        ...dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled)',
        ),
      ];
      const first = items[0];
      const last = items.at(-1);
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last?.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first?.focus();
      }
    };
    window.addEventListener('keydown', keydown);
    return () => {
      document.body.classList.remove('modal-open');
      window.removeEventListener('keydown', keydown);
      previousFocus.current?.focus();
    };
  }, [onClose, open]);

  const create = useMutation({
    mutationFn: api.createSuppression,
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.suppressions });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      if (investigation) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.investigation(investigation.id) });
      }
      onCreated?.(created);
      onClose();
    },
  });

  if (!open) return null;
  const permanentGlobal =
    duration === 'permanent' &&
    !['investigation', 'asset-rule', 'asset-destination'].includes(scope);
  const expiresAt = expiration(duration);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!matchValue.trim() || !reason.trim() || (permanentGlobal && !confirmed)) return;
    create.mutate({
      scope,
      match_value: matchValue.trim(),
      reason: reason.trim(),
      ...(expiresAt ? { expires_at: expiresAt } : {}),
      confirm_permanent: permanentGlobal ? confirmed : false,
    });
  };

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        ref={dialogRef}
        className="suppression-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="suppression-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <header>
          <span className="modal-icon">
            <Ban aria-hidden="true" />
          </span>
          <div>
            <span className="eyebrow">Expected behavior</span>
            <h2 id="suppression-title">Create a scoped suppression</h2>
          </div>
          <button
            type="button"
            className="icon-button"
            onClick={onClose}
            aria-label="Close suppression dialog"
            autoFocus
          >
            <X aria-hidden="true" />
          </button>
        </header>
        <p>
          Suppression changes prioritization only. Original evidence remains retained and auditable.
        </p>
        <form onSubmit={submit}>
          <label>
            Scope
            <select
              value={scope}
              onChange={(event) => {
                const nextScope = event.target.value as SuppressionScope;
                setScope(nextScope);
                const suggestion = suggestedMatch(nextScope, investigation);
                if (suggestion) setMatchValue(suggestion);
                setConfirmed(false);
              }}
            >
              {scopes.map(([value, label]) => (
                <option value={value} key={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label>
            Match value
            <input
              value={matchValue}
              onChange={(event) => setMatchValue(event.target.value)}
              placeholder={matchPlaceholder(scope)}
              spellCheck={false}
            />
          </label>
          <label>
            Duration
            <span className="duration-select">
              <CalendarClock aria-hidden="true" />
              <select value={duration} onChange={(event) => setDuration(event.target.value)}>
                <option value="24h">24 hours</option>
                <option value="7d">7 days</option>
                <option value="permanent">Permanent</option>
              </select>
            </span>
          </label>
          <label>
            Reason
            <textarea
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              placeholder="Why is this behavior expected?"
              rows={3}
              maxLength={500}
            />
          </label>
          {permanentGlobal && (
            <label className="suppression-confirmation">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(event) => setConfirmed(event.target.checked)}
              />
              <span>
                <ShieldAlert aria-hidden="true" />I understand this broad permanent rule can hide
                future matches from the priority queue.
              </span>
            </label>
          )}
          {create.isError && (
            <div className="inline-error" role="alert">
              <strong>Suppression could not be created</strong>
              <span>{create.error.message}</span>
            </div>
          )}
          <footer>
            <button type="button" className="secondary-button" onClick={onClose}>
              Cancel
            </button>
            <button
              type="submit"
              className="primary-button"
              disabled={
                create.isPending ||
                !matchValue.trim() ||
                !reason.trim() ||
                (permanentGlobal && !confirmed)
              }
            >
              {create.isPending ? (
                <LoaderCircle className="spin" aria-hidden="true" />
              ) : (
                <Ban aria-hidden="true" />
              )}
              {create.isPending
                ? 'Creating…'
                : duration === 'permanent'
                  ? 'Create permanent suppression'
                  : 'Mark expected'}
            </button>
          </footer>
        </form>
      </div>
    </div>
  );
}

function expiration(duration: string): string | undefined {
  if (duration === 'permanent') return undefined;
  const milliseconds = duration === '7d' ? 7 * 24 * 60 * 60_000 : 24 * 60 * 60_000;
  return new Date(Date.now() + milliseconds).toISOString();
}

function matchPlaceholder(scope: string): string {
  if (scope === 'asn') return '13335';
  if (scope === 'destination-ip') return '203.0.113.8';
  if (scope === 'registrable-domain') return 'example.com';
  if (scope === 'asset-rule') return 'asset-id|rule-id';
  if (scope === 'asset-destination') return 'asset-id|destination';
  return `${scope.replaceAll(/[-_]/g, ' ')} identifier`;
}
