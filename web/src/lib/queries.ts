import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api } from './api';

export const queryKeys = {
  summary: ['summary'] as const,
  assets: (query = '') => ['assets', query] as const,
  asset: (id: string) => ['asset', id] as const,
  flows: ['flows'] as const,
  flow: (id: string) => ['flow', id] as const,
  alerts: ['alerts'] as const,
  alertList: (status: string) => ['alerts', status] as const,
  alert: (id: string) => ['alert', id] as const,
  scans: ['scans'] as const,
  scan: (id: string) => ['scan', id] as const,
  scanDiff: (id: string) => ['scan-diff', id] as const,
  sensors: ['sensors'] as const,
  config: ['config'] as const,
  discoverySuggestions: ['discovery-suggestions'] as const,
  session: ['auth-session'] as const,
  investigations: (status = 'open') => ['investigations', status] as const,
  investigation: (id: string) => ['investigation', id] as const,
  investigationEvidence: (id: string) => ['investigation-evidence', id] as const,
  search: (query: string) => ['search', query] as const,
  assetTimeline: (id: string, from = '', to = '') => ['asset-timeline', id, from, to] as const,
  suppressions: ['suppressions'] as const,
  privacy: ['privacy'] as const,
  datasets: ['datasets'] as const,
};

interface LiveMessage {
  type?: string;
}

export function useLiveUpdates(enabled = true): 'connected' | 'reconnecting' | 'offline' {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<'connected' | 'reconnecting' | 'offline'>(
    enabled ? 'reconnecting' : 'offline',
  );

  useEffect(() => {
    if (!enabled) {
      return;
    }
    let source: EventSource | undefined;
    let retryTimer: number | undefined;
    let sessionProbe: AbortController | undefined;
    let closed = false;
    let retryCount = 0;

    const invalidate = (type = '') => {
      const tasks: Array<Promise<unknown>> = [];
      if (type.startsWith('investigation.') || type.startsWith('detection.')) {
        tasks.push(queryClient.invalidateQueries({ queryKey: ['investigations'] }));
        tasks.push(queryClient.invalidateQueries({ queryKey: ['investigation'] }));
        tasks.push(queryClient.invalidateQueries({ queryKey: ['investigation-evidence'] }));
      } else if (type.startsWith('asset.')) {
        tasks.push(queryClient.invalidateQueries({ queryKey: ['assets'] }));
        tasks.push(queryClient.invalidateQueries({ queryKey: ['asset'] }));
        tasks.push(queryClient.invalidateQueries({ queryKey: ['asset-timeline'] }));
      } else if (type.startsWith('scan.')) {
        tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.scans }));
        tasks.push(queryClient.invalidateQueries({ queryKey: ['scan-diff'] }));
      } else if (type.startsWith('suppression.')) {
        tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.suppressions }));
        tasks.push(queryClient.invalidateQueries({ queryKey: ['investigations'] }));
      } else if (type.startsWith('dataset.')) {
        tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.datasets }));
      } else if (type.startsWith('privacy.')) {
        tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.privacy }));
      } else {
        tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.summary }));
        tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.flows }));
        tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.alerts }));
        tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.sensors }));
      }
      void Promise.all(tasks);
    };

    const clearRetry = () => {
      if (retryTimer !== undefined) {
        window.clearTimeout(retryTimer);
        retryTimer = undefined;
      }
    };

    const abortSessionProbe = () => {
      sessionProbe?.abort();
      sessionProbe = undefined;
    };

    const closeSource = () => {
      const closingSource = source;
      source = undefined;
      closingSource?.close();
    };

    const scheduleReconnect = () => {
      if (closed || retryTimer !== undefined || sessionProbe !== undefined) return;
      if (!navigator.onLine) {
        setStatus('offline');
        return;
      }
      setStatus('reconnecting');
      const probe = new AbortController();
      sessionProbe = probe;
      const enqueue = () => {
        if (closed || probe.signal.aborted || sessionProbe !== probe) return;
        sessionProbe = undefined;
        if (!navigator.onLine) {
          setStatus('offline');
          return;
        }
        const delay = Math.min(30_000, 1_500 * 2 ** Math.min(retryCount, 4));
        retryCount++;
        retryTimer = window.setTimeout(() => {
          retryTimer = undefined;
          connect();
        }, delay);
      };
      void api
        .session(probe.signal)
        .then((session) => {
          if (closed || probe.signal.aborted || sessionProbe !== probe) return;
          if (session.enabled && !session.authenticated) {
            sessionProbe = undefined;
            window.dispatchEvent(new Event('overwatch:unauthorized'));
            return;
          }
          enqueue();
        })
        .catch((error: unknown) => {
          if (error instanceof DOMException && error.name === 'AbortError') return;
          enqueue();
        });
    };

    const connect = () => {
      if (
        closed ||
        source !== undefined ||
        retryTimer !== undefined ||
        sessionProbe !== undefined
      ) {
        return;
      }
      if (!navigator.onLine) {
        setStatus('offline');
        return;
      }
      setStatus('reconnecting');
      const connectedSource = new EventSource('/api/v1/events/stream');
      source = connectedSource;
      connectedSource.onopen = () => {
        if (closed || source !== connectedSource) return;
        retryCount = 0;
        setStatus('connected');
      };
      connectedSource.addEventListener('update', (event) => {
        if (closed || source !== connectedSource) return;
        try {
          invalidate((JSON.parse((event as MessageEvent<string>).data) as LiveMessage).type);
        } catch {
          invalidate();
        }
      });
      connectedSource.onerror = () => {
        if (closed || source !== connectedSource) return;
        closeSource();
        scheduleReconnect();
      };
    };

    const onOffline = () => {
      closeSource();
      clearRetry();
      abortSessionProbe();
      setStatus('offline');
    };
    const onOnline = () => {
      if (closed || source !== undefined) return;
      clearRetry();
      abortSessionProbe();
      connect();
    };

    connect();
    window.addEventListener('offline', onOffline);
    window.addEventListener('online', onOnline);
    return () => {
      closed = true;
      closeSource();
      clearRetry();
      abortSessionProbe();
      window.removeEventListener('offline', onOffline);
      window.removeEventListener('online', onOnline);
    };
  }, [enabled, queryClient]);

  return enabled ? status : 'offline';
}
