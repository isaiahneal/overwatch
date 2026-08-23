import { Check, Copy } from 'lucide-react';
import { useEffect, useState } from 'react';
import { middleEllipsis } from '../lib/topology';

export function CopyValue({ value, compact = false }: { value: string; compact?: boolean }) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1_600);
    return () => window.clearTimeout(timer);
  }, [copied]);

  return (
    <button
      type="button"
      className={`copy-value${compact ? ' compact' : ''}`}
      title={value}
      aria-label={`${copied ? 'Copied' : 'Copy'} ${value}`}
      onClick={(event) => {
        event.stopPropagation();
        void navigator.clipboard.writeText(value).then(() => setCopied(true));
      }}
    >
      <code>{compact ? middleEllipsis(value, 24) : value}</code>
      {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
      <span className="sr-only" aria-live="polite">
        {copied ? `${value} copied` : ''}
      </span>
    </button>
  );
}
