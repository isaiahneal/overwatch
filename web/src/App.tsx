import { useCallback, useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Bell,
  Box,
  CloudFog,
  Command,
  Database,
  LayoutDashboard,
  Menu,
  Network,
  Radio,
  Search,
  Settings,
  ShieldCheck,
  Waypoints,
  X,
} from 'lucide-react';
import { api } from './lib/api';
import { queryKeys, useLiveUpdates } from './lib/queries';
import { AssetDrawer } from './components/AssetDrawer';
import { Overview } from './pages/Overview';
import { AssetsPage } from './pages/AssetsPage';
import { FlowsPage } from './pages/FlowsPage';
import { AlertsPage } from './pages/AlertsPage';
import { ScansPage } from './pages/ScansPage';
import { SensorsPage, SettingsPage } from './pages/SystemPages';

export type Page = 'overview' | 'assets' | 'flows' | 'alerts' | 'scans' | 'sensors' | 'settings';

interface RouteState {
  page: Page;
  params: URLSearchParams;
}

const navigation = [
  { id: 'overview' as const, label: 'Overview', icon: LayoutDashboard },
  { id: 'assets' as const, label: 'Assets', icon: Box },
  { id: 'flows' as const, label: 'Network Field', icon: Waypoints },
  { id: 'alerts' as const, label: 'Signals', icon: Bell },
  { id: 'scans' as const, label: 'Discovery', icon: Network },
  { id: 'sensors' as const, label: 'Sensors', icon: Radio },
];

export function App() {
  const [route, setRoute] = useState<RouteState>(() => routeFromHash());
  const page = route.page;
  const selectedAsset = route.params.get('inspect') ?? undefined;
  const [mobileNav, setMobileNav] = useState(false);
  const liveStatus = useLiveUpdates();
  const summary = useQuery({ queryKey: queryKeys.summary, queryFn: api.summary });
  const assets = useQuery({ queryKey: queryKeys.assets(), queryFn: () => api.assets() });
  const flows = useQuery({ queryKey: queryKeys.flows, queryFn: api.flows });
  const alerts = useQuery({ queryKey: queryKeys.alerts, queryFn: api.alerts });
  const scans = useQuery({ queryKey: queryKeys.scans, queryFn: api.scans });
  const sensors = useQuery({ queryKey: queryKeys.sensors, queryFn: api.sensors });

  useEffect(() => {
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    if (!mobileNav) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileNav(false);
    };
    document.body.classList.add('mobile-nav-open');
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.classList.remove('mobile-nav-open');
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [mobileNav]);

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

  const openAsset = (id: string) => updateRouteParams((params) => params.set('inspect', id));
  const closeAsset = useCallback(
    () => updateRouteParams((params) => params.delete('inspect')),
    [updateRouteParams],
  );
  const openAssetInNetwork = (id: string) => navigate('flows', { asset: id });

  const initialLoading = [summary, assets, flows, alerts, scans, sensors].some(
    (query) => query.isLoading,
  );
  const initialError = [summary, assets, flows, alerts, scans, sensors].find(
    (query) => query.isError,
  )?.error;

  return (
    <div className="app-shell">
      <div className="ambient ambient-one" />
      <div className="ambient ambient-two" />
      <aside id="primary-navigation" className={`sidebar ${mobileNav ? 'open' : ''}`}>
        <div className="brand">
          <span className="brand-mark">
            <CloudFog aria-hidden="true" />
            <i />
          </span>
          <span>
            <strong>Overwatch</strong>
            <small>Overwatch · v1.1.0</small>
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
              key={id}
              onClick={() => navigate(id)}
            >
              <Icon aria-hidden="true" />
              <span>{label}</span>
              {id === 'alerts' && (summary.data?.open_alerts ?? 0) > 0 && (
                <em>{summary.data?.open_alerts}</em>
              )}
            </button>
          ))}
          <span className="nav-section secondary">System</span>
          <button
            type="button"
            className={page === 'settings' ? 'active' : ''}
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
          <span className="operator-avatar">IN</span>
          <span>
            <strong>Network operator</strong>
            <small>private network</small>
          </span>
          <Command aria-hidden="true" />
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
            type="button"
            className="mobile-menu"
            onClick={() => setMobileNav(true)}
            aria-label="Open navigation"
            aria-controls="primary-navigation"
            aria-expanded={mobileNav}
          >
            <Menu />
          </button>
          <button type="button" className="global-search" onClick={() => navigate('assets')}>
            <Search aria-hidden="true" />
            <span>Search assets, addresses, services…</span>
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
            </div>
          )}
          {!initialLoading && !initialError && page === 'overview' && summary.data && (
            <Overview
              summary={summary.data}
              assets={assets.data?.items ?? []}
              flows={flows.data?.items ?? []}
              alerts={alerts.data?.items ?? []}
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
              assetID={route.params.get('asset') ?? undefined}
              onClearAssetFilter={() => updateRouteParams((params) => params.delete('asset'))}
              onSelectAsset={openAsset}
            />
          )}
          {page === 'alerts' && <AlertsPage />}
          {page === 'scans' && <ScansPage />}
          {page === 'sensors' && <SensorsPage />}
          {page === 'settings' && <SettingsPage />}
        </div>
      </main>
      <AssetDrawer
        assetID={selectedAsset}
        onClose={closeAsset}
        onOpenNetwork={openAssetInNetwork}
      />
    </div>
  );
}

function routeFromHash(): RouteState {
  const [pageValue = '', query = ''] = window.location.hash.slice(1).split('?');
  const page = ['overview', 'assets', 'flows', 'alerts', 'scans', 'sensors', 'settings'].includes(
    pageValue,
  )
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
