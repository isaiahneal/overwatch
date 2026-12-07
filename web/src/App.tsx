import { useCallback, useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Bell,
  Box,
  CloudFog,
  Command,
  Database,
  EyeOff,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Radio,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Waypoints,
  X,
} from 'lucide-react';
import { api, type Investigation } from './lib/api';
import { queryKeys, useLiveUpdates } from './lib/queries';
import { useAuth } from './components/AuthGate';
import { AssetDrawer } from './components/AssetDrawer';
import { GlobalSearchDialog } from './components/GlobalSearchDialog';
import { SuppressionDialog } from './components/SuppressionDialog';
import { Overview } from './pages/Overview';
import { AssetsPage } from './pages/AssetsPage';
import { FlowsPage } from './pages/FlowsPage';
import { AlertsPage } from './pages/AlertsPage';
import { InvestigationsPage } from './pages/InvestigationsPage';
import { PrivacyPage } from './pages/PrivacyPage';
import { ScansPage } from './pages/ScansPage';
import { SensorsPage, SettingsPage } from './pages/SystemPages';

export type Page =
  | 'overview'
  | 'investigations'
  | 'assets'
  | 'flows'
  | 'alerts'
  | 'scans'
  | 'sensors'
  | 'privacy'
  | 'settings';

interface RouteState {
  page: Page;
  params: URLSearchParams;
}

const navigation = [
  { id: 'overview' as const, label: 'Overview', icon: LayoutDashboard },
  { id: 'investigations' as const, label: 'Investigations', icon: ShieldAlert },
  { id: 'assets' as const, label: 'Assets', icon: Box },
  { id: 'flows' as const, label: 'Network Field', icon: Waypoints },
  { id: 'alerts' as const, label: 'Signals', icon: Bell },
  { id: 'scans' as const, label: 'Discovery', icon: Network },
  { id: 'sensors' as const, label: 'Sensors', icon: Radio },
  { id: 'privacy' as const, label: 'Privacy', icon: EyeOff },
];

export function App() {
  const { session, logout, loggingOut } = useAuth();
  const [route, setRoute] = useState<RouteState>(() => routeFromHash());
  const page = route.page;
  const selectedAsset = page === 'assets' ? (route.params.get('id') ?? undefined) : undefined;
  const [mobileNav, setMobileNav] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [suppressionInvestigation, setSuppressionInvestigation] = useState<Investigation>();
  const [genericSuppressionOpen, setGenericSuppressionOpen] = useState(false);
  const sidebarRef = useRef<HTMLElement>(null);
  const mobileMenuRef = useRef<HTMLButtonElement>(null);
  const firstRouteRender = useRef(true);
  const liveStatus = useLiveUpdates(true);
  const summary = useQuery({ queryKey: queryKeys.summary, queryFn: api.summary });
  const assets = useQuery({
    queryKey: queryKeys.assets(),
    queryFn: () => api.assets(),
    enabled: page === 'overview',
  });
  const flows = useQuery({
    queryKey: queryKeys.flows,
    queryFn: api.flows,
    enabled: page === 'overview',
  });
  const investigations = useQuery({
    queryKey: queryKeys.investigations('open'),
    queryFn: () => api.investigations('open'),
    enabled: page === 'overview' || page === 'investigations',
  });
  const scans = useQuery({
    queryKey: queryKeys.scans,
    queryFn: api.scans,
    enabled: page === 'overview',
  });
  const sensors = useQuery({ queryKey: queryKeys.sensors, queryFn: api.sensors });

  useEffect(() => {
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    const onShortcut = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target?.matches('input, textarea, select, [contenteditable="true"]')) return;
      if (
        event.key === '/' ||
        ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k')
      ) {
        event.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onShortcut);
    return () => window.removeEventListener('keydown', onShortcut);
  }, []);

  useEffect(() => {
    if (!mobileNav) return;
    const mobileMenu = mobileMenuRef.current;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileNav(false);
      if (event.key !== 'Tab' || !sidebarRef.current) return;
      const items = [
        ...sidebarRef.current.querySelectorAll<HTMLElement>('button:not(:disabled), [href]'),
      ];
      const first = items[0];
      const last = items.at(-1);
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last?.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first?.focus();
      }
    };
    document.body.classList.add('mobile-nav-open');
    requestAnimationFrame(() =>
      sidebarRef.current?.querySelector<HTMLElement>('.mobile-close')?.focus(),
    );
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.classList.remove('mobile-nav-open');
      window.removeEventListener('keydown', onKeyDown);
      mobileMenu?.focus();
    };
  }, [mobileNav]);

  useEffect(() => {
    if (firstRouteRender.current) {
      firstRouteRender.current = false;
      return;
    }
    requestAnimationFrame(() => {
      const heading = document.querySelector<HTMLElement>('.page-container h1');
      if (!heading) return;
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    });
  }, [page]);

  const navigate = (next: Page, params?: Record<string, string>) => {
    const nextRoute = { page: next, params: new URLSearchParams(params) };
    setRouteHash(nextRoute);
    setRoute(nextRoute);
    setMobileNav(false);
  };

  const updateRouteParams = useCallback((update: (params: URLSearchParams) => void) => {
    setRoute((current) => {
      const next = { page: current.page, params: new URLSearchParams(current.params) };
      update(next.params);
      setRouteHash(next);
      return next;
    });
  }, []);

  const openAsset = (id: string) => navigate('assets', { id });
  const closeAsset = useCallback(
    () => updateRouteParams((params) => params.delete('id')),
    [updateRouteParams],
  );
  const openAssetInNetwork = (id: string) => navigate('flows', { asset: id });
  const openInternalRoute = useCallback((value: string) => {
    const normalized = value.startsWith('/#')
      ? value.slice(2)
      : value.startsWith('#')
        ? value.slice(1)
        : value;
    const next = routeFromValue(normalized);
    setRouteHash(next);
    setRoute(next);
    setMobileNav(false);
  }, []);

  const overviewQueries = [summary, assets, flows, investigations, scans, sensors];
  const failedQueries = overviewQueries.filter((query) => query.isError);
  const retryFailed = () => {
    for (const query of failedQueries) void query.refetch();
  };
  const initialLoading = overviewQueries.some((query) => query.isLoading);
  const initialError = failedQueries.find((query) => !query.data)?.error;

  return (
    <div className="app-shell">
      <div className="ambient ambient-one" />
      <div className="ambient ambient-two" />
      <aside
        ref={sidebarRef}
        id="primary-navigation"
        className={`sidebar ${mobileNav ? 'open' : ''}`}
      >
        <div className="brand">
          <span className="brand-mark">
            <CloudFog aria-hidden="true" />
            <i />
          </span>
          <span>
            <strong>Overwatch</strong>
            <small>Overwatch · v1.3.1</small>
          </span>
          <button
            type="button"
            className="mobile-close"
            onClick={() => setMobileNav(false)}
            aria-label="Close navigation"
          >
            <X />
          </button>
        </div>
        <nav aria-label="Primary navigation">
          <span className="nav-section">Network intelligence</span>
          {navigation.map(({ id, label, icon: Icon }) => (
            <button
              type="button"
              className={page === id ? 'active' : ''}
              aria-current={page === id ? 'page' : undefined}
              key={id}
              onClick={() => navigate(id)}
            >
              <Icon aria-hidden="true" />
              <span>{label}</span>
              {id === 'investigations' && (investigations.data?.items.length ?? 0) > 0 && (
                <em>{investigations.data?.items.length}</em>
              )}
            </button>
          ))}
          <span className="nav-section secondary">System</span>
          <button
            type="button"
            className={page === 'settings' ? 'active' : ''}
            aria-current={page === 'settings' ? 'page' : undefined}
            onClick={() => navigate('settings')}
          >
            <Settings aria-hidden="true" />
            <span>Settings</span>
          </button>
        </nav>
        <div className="sidebar-health">
          <div>
            <span className={`live-pulse ${liveStatus}`} />
            <strong>Control plane</strong>
            <small>{liveStatus}</small>
          </div>
          <ShieldCheck aria-hidden="true" />
        </div>
        <footer>
          <span className="operator-avatar">
            {(session.actor || 'Operator').slice(0, 2).toUpperCase()}
          </span>
          <span>
            <strong>{session.actor || 'Network operator'}</strong>
            <small>
              {session.expires_at
                ? `session expires ${new Date(session.expires_at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`
                : 'private network'}
            </small>
          </span>
          {session.enabled ? (
            <button
              type="button"
              className="sidebar-logout"
              onClick={() => void logout()}
              disabled={loggingOut}
              aria-label="Log out"
            >
              <LogOut aria-hidden="true" />
            </button>
          ) : (
            <Command aria-hidden="true" />
          )}
        </footer>
      </aside>
      {mobileNav && (
        <button
          type="button"
          className="nav-scrim"
          onClick={() => setMobileNav(false)}
          aria-label="Close navigation"
        />
      )}
      <main className="main-area">
        <header className="topbar">
          <button
            ref={mobileMenuRef}
            type="button"
            className="mobile-menu"
            onClick={() => setMobileNav(true)}
            aria-label="Open navigation"
            aria-controls="primary-navigation"
            aria-expanded={mobileNav}
          >
            <Menu />
          </button>
          <button
            type="button"
            className="global-search"
            onClick={() => setSearchOpen(true)}
            aria-keyshortcuts="Control+K Meta+K /"
          >
            <Search aria-hidden="true" />
            <span>Search assets, domains, ASN, JA4, evidence…</span>
            <kbd>⌘K</kbd>
          </button>
          <div className="topbar-state">
            {sensors.data?.items[0] && (
              <span className="capture-state">
                <Radio aria-hidden="true" /> {sensors.data.items[0].name} ·{' '}
                {sensors.data.items[0].capture_state}
              </span>
            )}
            <span className={`connection-warning ${liveStatus}`}>
              <i /> {liveStatus}
            </span>
            {summary.data && (
              <span className="time-window">
                Updated{' '}
                {new Date(summary.data.generated_at).toLocaleTimeString([], {
                  hour: 'numeric',
                  minute: '2-digit',
                })}
              </span>
            )}
          </div>
        </header>
        <div className="page-container">
          {initialLoading && page === 'overview' && <AppSkeleton />}
          {initialError && page === 'overview' && (
            <div className="fatal-state embedded">
              <Database aria-hidden="true" />
              <p className="eyebrow">Control plane unavailable</p>
              <h1>Evidence could not be loaded.</h1>
              <p>{initialError.message}</p>
              <button type="button" className="secondary-button" onClick={retryFailed}>
                Retry failed requests
              </button>
            </div>
          )}
          {page === 'overview' && !initialError && failedQueries.length > 0 && (
            <div className="overview-refresh-notice" role="status">
              <span>Some evidence could not refresh. Showing the last available data.</span>
              <button type="button" className="secondary-button" onClick={retryFailed}>
                Retry
              </button>
            </div>
          )}
          {!initialLoading && !initialError && page === 'overview' && summary.data && (
            <Overview
              summary={summary.data}
              moreInvestigations={Boolean(investigations.data?.next_cursor)}
              moreFlows={Boolean(flows.data?.next_cursor)}
              assets={assets.data?.items ?? []}
              flows={flows.data?.items ?? []}
              investigations={investigations.data?.items ?? []}
              scans={scans.data?.items ?? []}
              sensors={sensors.data?.items ?? []}
              navigate={navigate}
              onSelectAsset={openAsset}
            />
          )}
          {page === 'assets' && (
            <AssetsPage onSelectAsset={openAsset} selectedAssetID={selectedAsset} />
          )}
          {page === 'flows' && (
            <FlowsPage
              key={`${route.params.get('asset') ?? ''}:${route.params.get('query') ?? ''}`}
              assetID={route.params.get('asset') ?? undefined}
              initialQuery={route.params.get('query') ?? undefined}
              selectedID={route.params.get('id') ?? undefined}
              onClearAssetFilter={() => updateRouteParams((params) => params.delete('asset'))}
              onSelect={(id) =>
                updateRouteParams((params) => (id ? params.set('id', id) : params.delete('id')))
              }
              onSelectAsset={openAsset}
            />
          )}
          {page === 'investigations' && (
            <InvestigationsPage
              selectedID={route.params.get('id') ?? undefined}
              onSelect={(id) =>
                updateRouteParams((params) => (id ? params.set('id', id) : params.delete('id')))
              }
              onPivot={openInternalRoute}
              onCreateSuppression={setSuppressionInvestigation}
            />
          )}
          {page === 'alerts' && (
            <AlertsPage
              selectedID={route.params.get('id') ?? undefined}
              onSelect={(id) =>
                updateRouteParams((params) => (id ? params.set('id', id) : params.delete('id')))
              }
            />
          )}
          {page === 'scans' && (
            <ScansPage
              selectedID={route.params.get('id') ?? undefined}
              onSelect={(id) =>
                updateRouteParams((params) => (id ? params.set('id', id) : params.delete('id')))
              }
            />
          )}
          {page === 'sensors' && <SensorsPage />}
          {page === 'privacy' && <PrivacyPage />}
          {page === 'settings' && (
            <SettingsPage onCreateSuppression={() => setGenericSuppressionOpen(true)} />
          )}
        </div>
      </main>
      <AssetDrawer
        assetID={selectedAsset}
        onClose={closeAsset}
        onOpenNetwork={openAssetInNetwork}
      />
      <GlobalSearchDialog
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        onNavigate={openInternalRoute}
      />
      <SuppressionDialog
        key={suppressionInvestigation?.id ?? 'closed-investigation-suppression'}
        open={Boolean(suppressionInvestigation)}
        investigation={suppressionInvestigation}
        onClose={() => setSuppressionInvestigation(undefined)}
      />
      <SuppressionDialog
        key={genericSuppressionOpen ? 'generic-suppression-open' : 'generic-suppression-closed'}
        open={genericSuppressionOpen}
        onClose={() => setGenericSuppressionOpen(false)}
      />
    </div>
  );
}

function routeFromHash(): RouteState {
  return routeFromValue(window.location.hash.slice(1));
}

function routeFromValue(value: string): RouteState {
  const [pageValue = '', query = ''] = value.split('?');
  const page = [
    'overview',
    'investigations',
    'assets',
    'flows',
    'alerts',
    'scans',
    'sensors',
    'privacy',
    'settings',
  ].includes(pageValue)
    ? (pageValue as Page)
    : 'overview';
  return { page, params: new URLSearchParams(query) };
}

function setRouteHash(route: RouteState): void {
  const query = route.params.toString();
  window.location.hash = `${route.page}${query ? `?${query}` : ''}`;
}

function AppSkeleton() {
  return (
    <div className="app-skeleton">
      <span className="wide" />
      <span />
      <span />
      <span />
      <span />
      <span className="panel-placeholder" />
      <span className="panel-placeholder small" />
    </div>
  );
}
