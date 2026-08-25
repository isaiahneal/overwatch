import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, formatBytes, relativeTime, setCSRFToken } from './api';
import type { APIError } from './api';

afterEach(() => {
  setCSRFToken(undefined);
  vi.unstubAllGlobals();
});

describe('operator formatting', () => {
  it('formats bounded byte values', () => {
    expect(formatBytes(999)).toBe('999 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB');
  });

  it('never reports a future event as negative time', () => {
    expect(relativeTime(new Date(Date.now() + 60_000).toISOString())).toBe('just now');
  });
});

describe('authenticated request behavior', () => {
  it('adds the in-memory CSRF token to mutations without exposing it in storage', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          id: 'inv-1',
          title: 'Fixture',
          status: 'acknowledged',
          risk_score: 42,
          confidence: 0.8,
          first_seen: '2026-08-24T12:00:00Z',
          last_seen: '2026-08-24T12:10:00Z',
          occurrence_count: 1,
          correlation_key: 'fixture',
          summary: 'fixture',
          score_breakdown: [],
          evidence_count: 0,
          suppressed: false,
          supporting_evidence: [],
          recommended_actions: [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);
    setCSRFToken('csrf-fixture');

    await api.updateInvestigation('inv-1', 'acknowledge');

    const init = fetchMock.mock.calls[0]?.[1];
    expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('csrf-fixture');
    expect(init?.credentials).toBe('same-origin');
  });

  it('accepts an empty successful logout response', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(api.logout()).resolves.toBeUndefined();
  });

  it('announces an expired session when a protected request returns 401', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify({ error: { message: 'unauthorized' } }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const unauthorized = vi.fn();
    window.addEventListener('overwatch:unauthorized', unauthorized, { once: true });

    await expect(api.summary()).rejects.toMatchObject({ status: 401 });
    expect(unauthorized).toHaveBeenCalledOnce();
  });

  it('preserves structured error codes and request IDs', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          error: {
            code: 'internal_error',
            message: 'request failed',
            request_id: 'body-request-id',
          },
        }),
        {
          status: 503,
          headers: { 'Content-Type': 'application/json', 'X-Request-ID': 'header-request-id' },
        },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    await expect(api.session()).rejects.toEqual(
      expect.objectContaining<Partial<APIError>>({
        name: 'APIError',
        status: 503,
        code: 'internal_error',
        requestID: 'body-request-id',
      }),
    );
  });

  it('uses the response request ID when an error body is unavailable', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response('upstream unavailable', {
        status: 503,
        headers: { 'X-Request-ID': 'header-request-id' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    await expect(api.session()).rejects.toMatchObject({
      status: 503,
      requestID: 'header-request-id',
    });
  });
});

describe('exact retained resource requests', () => {
  it('uses encoded id routes for flows, alerts, and scans', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () =>
      Promise.resolve(
        new Response(JSON.stringify({ id: 'fixture' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    await api.flow('flow/retained');
    await api.alert('alert/retained');
    await api.scan('scan/retained');

    expect(fetchMock.mock.calls.map(([path]) => path)).toEqual([
      '/api/v1/flows/flow%2Fretained',
      '/api/v1/alerts/alert%2Fretained',
      '/api/v1/scans/scan%2Fretained',
    ]);
  });
});
