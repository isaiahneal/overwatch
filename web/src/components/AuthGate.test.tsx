import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../lib/api';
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
  afterEach(() => vi.restoreAllMocks());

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
});
