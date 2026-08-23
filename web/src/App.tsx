import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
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

type Page = 'overview' | 'assets' | 'flows' | 'alerts' | 'scans' | 'sensors' | 'settings';

const navigation = [
  { id: 'overview' as const, label: 'Overview', icon: LayoutDashboard },
  { id: 'assets' as const, label: 'Assets', icon: Box },
  { id: 'flows' as const, label: 'Flows', icon: Activity },
  { id: 'alerts' as const, label: 'Signals', icon: Bell },
  { id: 'scans' as const, label: 'Discovery', icon: Network },
  { id: 'sensors' as const, label: 'Sensors', icon: Radio },
];

export function App() {
  const [page, setPage] = useState<Page>(() => pageFromHash());
  const [selectedAsset, setSelectedAsset] = useState<string>();
  const [mobileNav, setMobileNav] = useState(false);
  const liveStatus = useLiveUpdates();
  const summary = useQuery({ queryKey: queryKeys.summary, queryFn: api.summary });
  const assets = useQuery({ queryKey: queryKeys.assets(), queryFn: () => api.assets() });
  const flows = useQuery({ queryKey: queryKeys.flows, queryFn: api.flows });
  const alerts = useQuery({ queryKey: queryKeys.alerts, queryFn: api.alerts });
  const scans = useQuery({ queryKey: queryKeys.scans, queryFn: api.scans });
  const sensors = useQuery({ queryKey: queryKeys.sensors, queryFn: api.sensors });

  useEffect(() => {
    const onHash = () => setPage(pageFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const navigate = (next: Page) => {
    setPageHash(next);
    setPage(next);
    setMobileNav(false);
  };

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
      <aside className={`sidebar ${mobileNav ? 'open' : ''}`}>
        <div className="brand">
          <span className="brand-mark">
            <CloudFog aria-hidden="true" />
            <i />
          </span>
          <span>
            <strong>Overcast</strong>
            <small>Phoenix · alpha.1</small>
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
            <strong>Local operator</strong>
            <small>localhost only</small>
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
          >
            <Menu />
          </button>
          <label className="global-search">
            <Search aria-hidden="true" />
            <span className="sr-only">Search Overcast</span>
            <input
              placeholder="Search assets, addresses, services…"
              onFocus={() => navigate('assets')}
            />
          </label>
          <div className="topbar-state">
            <span className={`connection-pill ${liveStatus}`}>
              <i />
              {liveStatus === 'connected' ? 'Live telemetry' : liveStatus}
            </span>
            <span className="divider" />
            <span className="time-window">Last 24 hours</span>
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
              onSelectAsset={setSelectedAsset}
            />
          )}
          {page === 'assets' && <AssetsPage onSelectAsset={setSelectedAsset} />}
          {page === 'flows' && <FlowsPage />}
          {page === 'alerts' && <AlertsPage />}
          {page === 'scans' && <ScansPage />}
          {page === 'sensors' && <SensorsPage />}
          {page === 'settings' && <SettingsPage />}
        </div>
      </main>
      <AssetDrawer assetID={selectedAsset} onClose={() => setSelectedAsset(undefined)} />
    </div>
  );
}

function pageFromHash(): Page {
  const value = window.location.hash.slice(1);
  return ['overview', 'assets', 'flows', 'alerts', 'scans', 'sensors', 'settings'].includes(value)
    ? (value as Page)
    : 'overview';
}

function setPageHash(page: Page): void {
  window.location.hash = page;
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
