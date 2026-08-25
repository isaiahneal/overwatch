import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Bell,
  Box,
  Database,
  Fingerprint,
  LoaderCircle,
  Network,
  Radar,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api, compactTime, type SearchResult } from '../lib/api';
import { queryKeys } from '../lib/queries';

export function GlobalSearchDialog({
  open,
  onClose,
  onNavigate,
}: {
  open: boolean;
  onClose: () => void;
  onNavigate: (route: string) => void;
}) {
  const [input, setInput] = useState('');
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const dialogRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setQuery(input.trim()), 180);
    return () => window.clearTimeout(timer);
  }, [input]);

  const results = useQuery({
    queryKey: queryKeys.search(query),
    queryFn: ({ signal }) => api.search(query, 20, signal),
    enabled: open && query.length >= 2,
    staleTime: 10_000,
  });
  const items = useMemo(() => results.data?.items ?? [], [results.data?.items]);

  useEffect(() => {
    if (!open) return;
    previousFocus.current = document.activeElement as HTMLElement | null;
    document.body.classList.add('search-dialog-open');
    requestAnimationFrame(() => inputRef.current?.focus());
    const keydown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== 'Tab' || !dialogRef.current) return;
      const focusable = [
        ...dialogRef.current.querySelectorAll<HTMLElement>('button:not(:disabled), input'),
      ];
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable.at(-1);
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
      document.body.classList.remove('search-dialog-open');
      window.removeEventListener('keydown', keydown);
      previousFocus.current?.focus();
    };
  }, [onClose, open]);

  if (!open) return null;

  const select = (result: SearchResult) => {
    onNavigate(result.route);
    onClose();
    setInput('');
    setQuery('');
  };

  return (
    <div className="search-dialog-backdrop" onMouseDown={onClose}>
      <div
        ref={dialogRef}
        className="search-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="global-search-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <header>
          <div>
            <span className="eyebrow">Global search</span>
            <h2 id="global-search-title">Find retained evidence</h2>
          </div>
          <button type="button" className="icon-button" onClick={onClose} aria-label="Close search">
            <X aria-hidden="true" />
          </button>
        </header>
        <label className="global-search-input">
          <Search aria-hidden="true" />
          <span className="sr-only">Search all Overwatch evidence</span>
          <input
            ref={inputRef}
            value={input}
            onChange={(event) => {
              setInput(event.target.value);
              setActiveIndex(0);
            }}
            placeholder="IP, MAC, domain, ASN, Community ID, JA4…"
            autoComplete="off"
            spellCheck={false}
            role="combobox"
            aria-expanded={items.length > 0}
            aria-controls="global-search-results"
            aria-activedescendant={
              items[activeIndex] ? `search-result-${items[activeIndex].id}` : undefined
            }
            onKeyDown={(event) => {
              if (event.key === 'ArrowDown') {
                event.preventDefault();
                setActiveIndex((index) => Math.min(index + 1, Math.max(0, items.length - 1)));
              } else if (event.key === 'ArrowUp') {
                event.preventDefault();
                setActiveIndex((index) => Math.max(0, index - 1));
              } else if (event.key === 'Enter' && items[activeIndex]) {
                event.preventDefault();
                select(items[activeIndex]);
              }
            }}
          />
          {results.isFetching && <LoaderCircle className="spin" aria-label="Searching" />}
          <kbd>esc</kbd>
        </label>
        <div id="global-search-results" className="global-search-results" role="listbox">
          {query.length < 2 && (
            <div className="search-guidance">
              <Fingerprint aria-hidden="true" />
              <strong>Search across the evidence model</strong>
              <span>
                Enter at least two characters. Results are bounded and grouped by stable type.
              </span>
              <div>
                <span>Asset name</span>
                <span>Domain</span>
                <span>ASN</span>
                <span>JA4</span>
                <span>Investigation ID</span>
              </div>
            </div>
          )}
          {results.isError && (
            <div className="search-empty" role="alert">
              <ShieldAlert aria-hidden="true" />
              <strong>Search is unavailable</strong>
              <span>{results.error.message}</span>
            </div>
          )}
          {!results.isFetching && query.length >= 2 && !results.isError && items.length === 0 && (
            <div className="search-empty">
              <Search aria-hidden="true" />
              <strong>No retained evidence matched “{query}”</strong>
              <span>Try an exact address, identifier, provider, or shorter hostname.</span>
            </div>
          )}
          {items.map((result, index) => (
            <button
              type="button"
              id={`search-result-${result.id}`}
              role="option"
              aria-selected={index === activeIndex}
              className={index === activeIndex ? 'active' : ''}
              key={`${result.type}-${result.id}`}
              onMouseEnter={() => setActiveIndex(index)}
              onClick={() => select(result)}
            >
              <span className={`search-result-icon ${result.type}`}>{resultIcon(result.type)}</span>
              <span>
                <small>{humanize(result.type)}</small>
                <strong>{result.title}</strong>
                {result.subtitle && <em>{result.subtitle}</em>}
              </span>
              {result.occurred_at && <time>{compactTime(result.occurred_at)}</time>}
            </button>
          ))}
        </div>
        <footer>
          <span>
            <kbd>↑</kbd>
            <kbd>↓</kbd> navigate
          </span>
          <span>
            <kbd>enter</kbd> open
          </span>
          <span>
            {items.length ? `${String(items.length)} bounded results` : 'Local metadata only'}
          </span>
        </footer>
      </div>
    </div>
  );
}

function resultIcon(type: string) {
  if (type.includes('asset')) return <Box aria-hidden="true" />;
  if (type.includes('investigation')) return <ShieldAlert aria-hidden="true" />;
  if (type.includes('scan')) return <Radar aria-hidden="true" />;
  if (type.includes('alert')) return <Bell aria-hidden="true" />;
  if (type.includes('dataset')) return <Database aria-hidden="true" />;
  return <Network aria-hidden="true" />;
}

function humanize(value: string): string {
  return value.replaceAll(/[-_.]/g, ' ');
}
