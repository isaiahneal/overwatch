import {
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CloudFog, KeyRound, LoaderCircle, LockKeyhole, ShieldCheck } from 'lucide-react';
import { api, APIError, setCSRFToken, type AuthSession } from '../lib/api';
import { queryKeys } from '../lib/queries';

interface AuthContextValue {
  session: AuthSession;
  logout: () => Promise<void>;
  loggingOut: boolean;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error('useAuth must be used inside AuthGate');
  return value;
}

export function AuthGate({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const sessionQuery = useQuery({
    queryKey: queryKeys.session,
    queryFn: ({ signal }) => api.session(signal),
    retry: false,
    staleTime: 30_000,
  });
  const [sessionOverride, setSessionOverride] = useState<AuthSession>();
  const [loggingOut, setLoggingOut] = useState(false);
  const session = sessionOverride ?? sessionQuery.data;

  useEffect(() => {
    setCSRFToken(session?.csrf_token);
  }, [session?.csrf_token]);

  useEffect(() => {
    const unauthorized = () => {
      setCSRFToken(undefined);
      setSessionOverride({ enabled: true, authenticated: false });
      queryClient.clear();
    };
    window.addEventListener('overwatch:unauthorized', unauthorized);
    return () => window.removeEventListener('overwatch:unauthorized', unauthorized);
  }, [queryClient]);

  const login = async (password: string) => {
    const next = await api.login(password);
    setCSRFToken(next.csrf_token);
    queryClient.clear();
    setSessionOverride(next);
  };

  const logout = async () => {
    setLoggingOut(true);
    try {
      await api.logout();
      setCSRFToken(undefined);
      queryClient.clear();
      setSessionOverride({ enabled: true, authenticated: false });
    } finally {
      setLoggingOut(false);
    }
  };

  const context: AuthContextValue | undefined = session
    ? { session, logout, loggingOut }
    : undefined;

  if (sessionQuery.isLoading && !session) return <AuthLoading />;
  if (sessionQuery.isError && !session) {
    return (
      <main className="auth-screen">
        <section className="auth-card auth-error" role="alert">
          <CloudFog aria-hidden="true" />
          <p className="eyebrow">Control plane unavailable</p>
          <h1>Operator session could not be checked.</h1>
          <p>{sessionQuery.error.message}</p>
          <button
            type="button"
            className="primary-button"
            onClick={() => void sessionQuery.refetch()}
          >
            Try again
          </button>
        </section>
      </main>
    );
  }
  if (!session) return <AuthLoading />;
  if (session.enabled && !session.authenticated) return <LoginPage onLogin={login} />;

  return <AuthContext.Provider value={context}>{children}</AuthContext.Provider>;
}

function AuthLoading() {
  return (
    <main className="auth-screen" aria-label="Checking operator session">
      <section className="auth-card auth-loading">
        <span className="auth-mark">
          <CloudFog aria-hidden="true" />
        </span>
        <LoaderCircle className="spin" aria-hidden="true" />
        <h1>Opening Overwatch</h1>
        <p>Checking the local operator session…</p>
      </section>
    </main>
  );
}

function LoginPage({ onLogin }: { onLogin: (password: string) => Promise<void> }) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);

  useEffect(() => passwordRef.current?.focus(), []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!password || pending) return;
    setPending(true);
    setError('');
    try {
      await onLogin(password);
    } catch (caught) {
      const rateLimited = caught instanceof APIError && caught.status === 429;
      setError(
        rateLimited
          ? 'Too many attempts. Wait a moment, then try again.'
          : 'The password was not accepted. Try again.',
      );
      setPassword('');
      requestAnimationFrame(() => passwordRef.current?.focus());
    } finally {
      setPending(false);
    }
  };

  return (
    <main className="auth-screen">
      <div className="auth-ambient auth-ambient-one" />
      <div className="auth-ambient auth-ambient-two" />
      <section className="auth-card login-card" aria-labelledby="login-title">
        <div className="auth-brand">
          <span className="auth-mark">
            <CloudFog aria-hidden="true" />
            <i />
          </span>
          <span>
            <strong>Overwatch</strong>
            <small>Private network intelligence</small>
          </span>
        </div>
        <div className="login-lock">
          <LockKeyhole aria-hidden="true" />
        </div>
        <p className="eyebrow">Single-operator access</p>
        <h1 id="login-title">Unlock your console.</h1>
        <p className="login-intro">
          This console contains retained network metadata. Authenticate to continue on this trusted
          device.
        </p>
        <form onSubmit={(event) => void submit(event)}>
          <label>
            Operator password
            <span className="login-password-field">
              <KeyRound aria-hidden="true" />
              <input
                ref={passwordRef}
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                disabled={pending}
                aria-describedby={error ? 'login-error' : undefined}
              />
            </span>
          </label>
          {error && (
            <div id="login-error" className="login-error" role="alert">
              {error}
            </div>
          )}
          <button type="submit" className="primary-button" disabled={!password || pending}>
            {pending ? (
              <LoaderCircle className="spin" aria-hidden="true" />
            ) : (
              <ShieldCheck aria-hidden="true" />
            )}
            {pending ? 'Authenticating…' : 'Open console'}
          </button>
        </form>
        <footer>
          Passwords remain local. Sessions use a secure, HTTP-only cookie and can be revoked from
          the host.
        </footer>
      </section>
    </main>
  );
}
