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

const sessionRetryDelay = (attempt: number) => Math.min(1_500, 250 * 2 ** attempt);

function shouldRetrySession(failureCount: number, error: Error): boolean {
  if (failureCount >= 2) return false;
  return !(error instanceof APIError) || error.status >= 500;
}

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
    retry: shouldRetrySession,
    retryDelay: sessionRetryDelay,
    staleTime: 30_000,
  });
  const [sessionOverride, setSessionOverride] = useState<AuthSession>();
  const [manualRetryError, setManualRetryError] = useState<Error>();
  const [loggingOut, setLoggingOut] = useState(false);
  const session = sessionOverride ?? sessionQuery.data;
  const visibleSessionError = sessionQuery.error ?? manualRetryError;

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

  if (visibleSessionError && !session) {
    const requestID =
      visibleSessionError instanceof APIError ? visibleSessionError.requestID : undefined;
    return (
      <main className="auth-screen">
        <section className="auth-card auth-error">
          <div className="auth-error-diagnostic" role="alert">
            <CloudFog aria-hidden="true" />
            <p className="eyebrow">Control plane unavailable</p>
            <h1>The local data service is not ready.</h1>
            <p>
              Overwatch could not check this operator session. Captured evidence remains protected
              while the service recovers.
            </p>
            {requestID && (
              <p className="auth-request-id">
                Request ID <code>{requestID}</code>
              </p>
            )}
          </div>
          <button
            type="button"
            className="primary-button"
            disabled={sessionQuery.isFetching}
            onClick={() => {
              setManualRetryError(visibleSessionError);
              void sessionQuery.refetch().then((result) => {
                if (result.data) setManualRetryError(undefined);
              });
            }}
          >
            {sessionQuery.isFetching && <LoaderCircle className="spin" aria-hidden="true" />}
            {sessionQuery.isFetching ? 'Reconnecting…' : 'Try again'}
          </button>
        </section>
      </main>
    );
  }
  if (sessionQuery.isLoading && !session) return <AuthLoading />;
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
      const apiError = caught instanceof APIError ? caught : undefined;
      const rejected = apiError?.status === 401;
      const rateLimited = apiError?.status === 429;
      if (rejected) {
        setError('The password was not accepted. Try again.');
      } else if (rateLimited) {
        setError('Too many attempts. Wait a moment, then try again.');
      } else {
        const requestSuffix = apiError?.requestID ? ` Request ID ${apiError.requestID}.` : '';
        setError(`The local control plane is unavailable. Try again shortly.${requestSuffix}`);
      }
      if (rejected || rateLimited) setPassword('');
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
