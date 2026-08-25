import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from './api';
import { useLiveUpdates } from './queries';

class FakeEventSource {
  static instances: FakeEventSource[] = [];

  readonly url: string;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  close = vi.fn();

  constructor(url: string) {
    this.url = url;
    FakeEventSource.instances.push(this);
  }

  addEventListener(): void {}
}

function createWrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return function Wrapper({ children }: { children: ReactNode }) {
    return <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>;
  };
}

function firstEventSource(): FakeEventSource {
  const source = FakeEventSource.instances[0];
  if (!source) throw new Error('live-update hook did not open an EventSource');
  return source;
}

async function settle(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
  });
}

describe('live update reconnect lifecycle', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    FakeEventSource.instances = [];
    vi.stubGlobal('EventSource', FakeEventSource);
    Object.defineProperty(navigator, 'onLine', { configurable: true, value: true });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('coalesces duplicate errors and clears the pending retry when connectivity changes', async () => {
    const session = vi
      .spyOn(api, 'session')
      .mockResolvedValue({ enabled: true, authenticated: true });
    const { result, unmount } = renderHook(() => useLiveUpdates(), {
      wrapper: createWrapper(),
    });
    const first = firstEventSource();

    act(() => {
      first.onerror?.();
      first.onerror?.();
    });
    expect(session).toHaveBeenCalledOnce();
    await settle();
    expect(vi.getTimerCount()).toBe(1);

    act(() => {
      window.dispatchEvent(new Event('offline'));
    });
    expect(result.current).toBe('offline');
    expect(vi.getTimerCount()).toBe(0);

    act(() => {
      window.dispatchEvent(new Event('online'));
    });
    expect(FakeEventSource.instances).toHaveLength(2);
    expect(result.current).toBe('reconnecting');
    act(() => {
      window.dispatchEvent(new Event('online'));
    });
    expect(FakeEventSource.instances).toHaveLength(2);
    act(() => first.onerror?.());
    expect(session).toHaveBeenCalledOnce();

    act(() => {
      vi.advanceTimersByTime(60_000);
    });
    expect(FakeEventSource.instances).toHaveLength(2);
    unmount();
  });

  it('aborts an in-flight session probe and cannot retry after the hook closes', () => {
    let signal: AbortSignal | undefined;
    const session = vi.spyOn(api, 'session').mockImplementation((candidate) => {
      signal = candidate;
      return new Promise(() => undefined);
    });
    const { unmount } = renderHook(() => useLiveUpdates(), { wrapper: createWrapper() });
    const first = firstEventSource();

    act(() => first.onerror?.());
    expect(session).toHaveBeenCalledOnce();
    expect(signal?.aborted).toBe(false);
    unmount();
    expect(signal?.aborted).toBe(true);

    act(() => {
      first.onerror?.();
      vi.advanceTimersByTime(60_000);
    });
    expect(session).toHaveBeenCalledOnce();
    expect(FakeEventSource.instances).toHaveLength(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('ignores a session probe that resolves after the browser goes offline', async () => {
    let resolveSession: ((value: { enabled: boolean; authenticated: boolean }) => void) | undefined;
    vi.spyOn(api, 'session').mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveSession = resolve;
        }),
    );
    const { result, unmount } = renderHook(() => useLiveUpdates(), {
      wrapper: createWrapper(),
    });
    const first = firstEventSource();

    act(() => first.onerror?.());
    act(() => {
      window.dispatchEvent(new Event('offline'));
    });
    act(() => resolveSession?.({ enabled: true, authenticated: true }));
    await settle();

    expect(result.current).toBe('offline');
    expect(vi.getTimerCount()).toBe(0);
    expect(FakeEventSource.instances).toHaveLength(1);
    unmount();
  });
});
