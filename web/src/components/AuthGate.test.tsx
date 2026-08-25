import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { APIError, api } from '../lib/api';
import { AuthGate, useAuth } from './AuthGate';

function AuthenticatedFixture() {
  const { logout } = useAuth();
  return (
    <section>
      <p>Authenticated console</p>
      <button type="button" onClick={() => void logout().catch(() => undefined)}>
        Log out
      </button>
    </section>
  );
}

describe('AuthGate logout lifecycle', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('keeps the authenticated UI and CSRF state when durable revocation fails', async () => {
    vi.spyOn(api, 'session').mockResolvedValue({
      enabled: true,
      authenticated: true,
      csrf_token: 'csrf-fixture',
    });
    vi.spyOn(api, 'logout').mockRejectedValue(new Error('revocation unavailable'));
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <AuthGate>
          <AuthenticatedFixture />
        </AuthGate>
      </QueryClientProvider>,
    );

    await screen.findByText('Authenticated console');
    fireEvent.click(screen.getByRole('button', { name: 'Log out' }));

    expect(await screen.findByText('Authenticated console')).toBeInTheDocument();
    expect(api.logout).toHaveBeenCalledOnce();
  });

  it('retries a transient session outage and displays the request ID', async () => {
    const session = vi
      .spyOn(api, 'session')
      .mockRejectedValue(
        new APIError('request failed', 503, 'internal_error', 'session-request-id'),
      );
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <AuthGate>
          <AuthenticatedFixture />
        </AuthGate>
      </QueryClientProvider>,
    );

    expect(
      await screen.findByText('session-request-id', {}, { timeout: 4_000 }),
    ).toBeInTheDocument();
    expect(screen.getByText('The local data service is not ready.')).toBeInTheDocument();
    expect(session).toHaveBeenCalledTimes(3);
  });

  it('recovers automatically when a transient session retry succeeds', async () => {
    const session = vi
      .spyOn(api, 'session')
      .mockRejectedValueOnce(new APIError('request failed', 503, 'internal_error', 'transient-id'))
      .mockResolvedValueOnce({ enabled: true, authenticated: false });
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <AuthGate>
          <AuthenticatedFixture />
        </AuthGate>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('Unlock your console.')).toBeInTheDocument();
    expect(session).toHaveBeenCalledTimes(2);
    expect(screen.queryByText('transient-id')).not.toBeInTheDocument();
  });

  it('disables duplicate retries while a manual reconnect is pending', async () => {
    let resolveSession: ((value: { enabled: true; authenticated: false }) => void) | undefined;
    vi.spyOn(api, 'session')
      .mockRejectedValueOnce(new APIError('bad request', 400, 'bad_request', 'request-id'))
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveSession = resolve;
          }),
      );
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <AuthGate>
          <AuthenticatedFixture />
        </AuthGate>
      </QueryClientProvider>,
    );

    fireEvent.click(await screen.findByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('button', { name: 'Reconnecting…' })).toBeDisabled();
    resolveSession?.({ enabled: true, authenticated: false });
    expect(await screen.findByText('Unlock your console.')).toBeInTheDocument();
  });

  it('replaces a stale request ID when a manual reconnect also fails', async () => {
    const session = vi
      .spyOn(api, 'session')
      .mockRejectedValueOnce(new APIError('bad request', 400, 'bad_request', 'first-request-id'))
      .mockRejectedValueOnce(
        new APIError('still unavailable', 400, 'bad_request', 'next-request-id'),
      );
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <AuthGate>
          <AuthenticatedFixture />
        </AuthGate>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('first-request-id')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('next-request-id')).toBeInTheDocument();
    expect(screen.queryByText('first-request-id')).not.toBeInTheDocument();
    expect(session).toHaveBeenCalledTimes(2);
  });

  it('does not mislabel a control-plane login failure as a rejected password', async () => {
    vi.spyOn(api, 'session').mockResolvedValue({ enabled: true, authenticated: false });
    vi.spyOn(api, 'login').mockRejectedValue(
      new APIError('request failed', 503, 'internal_error', 'login-request-id'),
    );
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <AuthGate>
          <AuthenticatedFixture />
        </AuthGate>
      </QueryClientProvider>,
    );

    fireEvent.change(await screen.findByLabelText('Operator password'), {
      target: { value: 'local-fixture' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Open console' }));

    expect(
      await screen.findByText(/local control plane is unavailable.*login-request-id/i),
    ).toBeInTheDocument();
    expect(screen.queryByText(/password was not accepted/i)).not.toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByLabelText('Operator password')).toHaveValue('local-fixture'),
    );
  });

  it.each([
    [401, 'The password was not accepted. Try again.'],
    [429, 'Too many attempts. Wait a moment, then try again.'],
  ])('keeps login status %s distinct', async (status, expected) => {
    vi.spyOn(api, 'session').mockResolvedValue({ enabled: true, authenticated: false });
    vi.spyOn(api, 'login').mockRejectedValue(new APIError('login failed', status));
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <AuthGate>
          <AuthenticatedFixture />
        </AuthGate>
      </QueryClientProvider>,
    );

    fireEvent.change(await screen.findByLabelText('Operator password'), {
      target: { value: 'local-fixture' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Open console' }));

    expect(await screen.findByText(expected)).toBeInTheDocument();
    expect(screen.getByLabelText('Operator password')).toHaveValue('');
  });
});
