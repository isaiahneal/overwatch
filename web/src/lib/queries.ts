import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';

export const queryKeys = {
  summary: ['summary'] as const,
  assets: (query = '') => ['assets', query] as const,
  asset: (id: string) => ['asset', id] as const,
  flows: ['flows'] as const,
  alerts: ['alerts'] as const,
  scans: ['scans'] as const,
  sensors: ['sensors'] as const,
  config: ['config'] as const,
  discoverySuggestions: ['discovery-suggestions'] as const,
};

export function useLiveUpdates(): 'connected' | 'reconnecting' | 'offline' {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<'connected' | 'reconnecting' | 'offline'>('reconnecting');

  useEffect(() => {
    let source: EventSource | undefined;
    let retryTimer: number | undefined;
    let closed = false;

    const connect = () => {
      if (closed) return;
      setStatus('reconnecting');
      source = new EventSource('/api/v1/events/stream');
      source.onopen = () => setStatus('connected');
      source.addEventListener('update', () => {
        void queryClient.invalidateQueries();
      });
      source.onerror = () => {
        source?.close();
        if (closed) return;
        setStatus(navigator.onLine ? 'reconnecting' : 'offline');
        retryTimer = window.setTimeout(connect, 2_500);
      };
    };

    connect();
    return () => {
      closed = true;
      source?.close();
      if (retryTimer !== undefined) window.clearTimeout(retryTimer);
    };
  }, [queryClient]);

  return status;
}
