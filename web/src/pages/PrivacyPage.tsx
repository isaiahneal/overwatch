import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { BarChart3, EyeOff, MessageCircle, RadioTower, ShieldCheck, Sparkles } from 'lucide-react';
import { api, formatBytes, relativeTime, type PrivacyProvider } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

export function PrivacyPage() {
  const privacy = useQuery({ queryKey: queryKeys.privacy, queryFn: api.privacy });
  const providers = useMemo(() => privacy.data?.providers ?? [], [privacy.data?.providers]);
  const assets = privacy.data?.by_asset ?? [];
  const trends = useMemo(() => privacy.data?.trends ?? [], [privacy.data?.trends]);
  const generatedAt = new Date(privacy.data?.generated_at ?? 0).getTime();
  const maxProviderVolume = useMemo(
    () =>
      Math.max(
        1,
        ...providers.map(
          (provider) =>
            provider.bytes ?? provider.flows ?? provider.flow_count ?? provider.count ?? 0,
        ),
      ),
    [providers],
  );
  const maxTrend = useMemo(
    () =>
      Math.max(
        1,
        ...trends.map(
          (trend) => trend.bytes ?? trend.flows ?? trend.flow_count ?? trend.count ?? 0,
        ),
      ),
    [trends],
  );

  return (
    <div className="page-stack privacy-page">
      <PageIntro
        eyebrow="Metadata-only attribution"
        title="Privacy intelligence"
        detail="Understand advertising, analytics, attribution, and messaging-support infrastructure without treating ordinary service traffic as a security incident."
      />
      <section className="privacy-boundary" role="note">
        <EyeOff aria-hidden="true" />
        <div>
          <strong>Infrastructure attribution does not reveal contents.</strong>
          <span>
            Overwatch can classify observed endpoints and domains. It cannot see message text,
            analytics payloads, ad identifiers, or application content.
          </span>
        </div>
      </section>
      {privacy.isError && <InlineError message={privacy.error.message} />}
      {privacy.isLoading && <PrivacySkeleton />}
      {!privacy.isLoading && !privacy.isError && (
        <>
          <section className="privacy-metrics" aria-label="Privacy intelligence summary">
            <PrivacyMetric
              icon={<RadioTower aria-hidden="true" />}
              label="Observed providers"
              value={providers.length}
            />
            <PrivacyMetric
              icon={<ShieldCheck aria-hidden="true" />}
              label="Assets with classified traffic"
              value={new Set(assets.map((asset) => asset.asset_id ?? asset.asset_name)).size}
            />
            <PrivacyMetric
              icon={<MessageCircle aria-hidden="true" />}
              label="Messaging-support observations"
              value={providers
                .filter((provider) => provider.category === 'messaging')
                .reduce((total, provider) => total + providerCount(provider), 0)}
            />
            <PrivacyMetric
              icon={<Sparkles aria-hidden="true" />}
              label="New provider evidence"
              value={
                providers.filter(
                  (provider) =>
                    provider.first_seen &&
                    generatedAt > 0 &&
                    generatedAt - new Date(provider.first_seen).getTime() <= 24 * 60 * 60_000,
                ).length
              }
            />
          </section>
          <section className="privacy-grid">
            <article className="panel provider-panel">
              <header>
                <div>
                  <span className="eyebrow">Top observed infrastructure</span>
                  <h2>Providers</h2>
                </div>
                <span>{relativeTime(privacy.data?.generated_at ?? new Date().toISOString())}</span>
              </header>
              {providers.length ? (
                <div className="provider-list">
                  {providers.map((provider, index) => {
                    const volume =
                      provider.bytes ??
                      provider.flows ??
                      provider.flow_count ??
                      provider.count ??
                      0;
                    return (
                      <article key={`${providerName(provider)}-${String(index)}`}>
                        <span
                          className={`provider-rank category-${provider.category ?? 'unknown'}`}
                        >
                          {index + 1}
                        </span>
                        <div>
                          <span>
                            <strong>{providerName(provider)}</strong>
                            <em>{humanize(provider.category || 'unclassified')}</em>
                          </span>
                          <small>{provider.basis || 'Matched local classification evidence'}</small>
                          <i>
                            <b
                              style={{ width: `${String((volume / maxProviderVolume) * 100)}%` }}
                            />
                          </i>
                        </div>
                        <span className="provider-volume">
                          <strong>
                            {provider.bytes !== undefined
                              ? formatBytes(provider.bytes)
                              : providerCount(provider).toLocaleString()}
                          </strong>
                          <small>
                            {provider.bytes !== undefined
                              ? `${providerCount(provider).toLocaleString()} flows`
                              : 'observations'}
                          </small>
                        </span>
                        {provider.confidence !== undefined && (
                          <em className="confidence-chip">
                            {Math.round(provider.confidence * 100)}%
                          </em>
                        )}
                      </article>
                    );
                  })}
                </div>
              ) : (
                <PrivacyEmpty text="No provider classifications are present in the selected retention window." />
              )}
            </article>
            <article className="panel privacy-trend-panel">
              <header>
                <div>
                  <span className="eyebrow">Observed over time</span>
                  <h2>Infrastructure volume</h2>
                </div>
                <BarChart3 aria-hidden="true" />
              </header>
              {trends.length ? (
                <div
                  className="privacy-trend"
                  role="img"
                  aria-label="Privacy infrastructure volume over time"
                >
                  {trends.slice(-24).map((trend, index) => {
                    const value =
                      trend.bytes ?? trend.flows ?? trend.flow_count ?? trend.count ?? 0;
                    return (
                      <span
                        key={`${trend.timestamp ?? trend.period ?? 'trend'}-${String(index)}`}
                        title={`${trend.category ?? trend.provider ?? 'Observed'}: ${trend.bytes !== undefined ? formatBytes(trend.bytes) : String(value)}`}
                      >
                        <i
                          style={{ height: `${String(Math.max(5, (value / maxTrend) * 100))}%` }}
                        />
                        <small>{shortPeriod(trend.timestamp ?? trend.period)}</small>
                      </span>
                    );
                  })}
                </div>
              ) : (
                <PrivacyEmpty text="No bounded trend series is available yet." />
              )}
              <footer>
                Classification uses local datasets and retained metadata; it is context, not a
                verdict.
              </footer>
            </article>
          </section>
          <section className="panel privacy-assets-panel">
            <header>
              <div>
                <span className="eyebrow">Asset context</span>
                <h2>Tracker and service traffic by asset</h2>
              </div>
              <span>{assets.length} grouped observations</span>
            </header>
            {assets.length ? (
              <div
                className="privacy-asset-table"
                role="table"
                aria-label="Privacy infrastructure by asset"
              >
                <div role="row" className="privacy-asset-head">
                  <span role="columnheader">Asset</span>
                  <span role="columnheader">Provider</span>
                  <span role="columnheader">Classification</span>
                  <span role="columnheader">Volume</span>
                </div>
                {assets.map((asset, index) => (
                  <div
                    role="row"
                    key={`${asset.asset_id ?? asset.asset_name ?? 'asset'}-${asset.provider ?? ''}-${String(index)}`}
                  >
                    <strong role="cell">
                      {asset.asset_name || asset.asset_id || 'Unresolved asset'}
                    </strong>
                    <span role="cell">{asset.provider || 'Unknown provider'}</span>
                    <em role="cell">{humanize(asset.category || 'unclassified')}</em>
                    <span role="cell">
                      {asset.bytes !== undefined
                        ? formatBytes(asset.bytes)
                        : `${String(asset.flows ?? asset.flow_count ?? asset.count ?? 0)} flows`}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <PrivacyEmpty text="No per-asset privacy classifications are available." />
            )}
          </section>
        </>
      )}
    </div>
  );
}

function PrivacyMetric({
  icon,
  label,
  value,
}: {
  icon: React.ReactNode;
  label: string;
  value: number;
}) {
  return (
    <div>
      <span>{icon}</span>
      <strong>{value.toLocaleString()}</strong>
      <small>{label}</small>
    </div>
  );
}

function PrivacyEmpty({ text }: { text: string }) {
  return (
    <div className="privacy-empty">
      <EyeOff aria-hidden="true" />
      <span>{text}</span>
    </div>
  );
}

function PrivacySkeleton() {
  return (
    <div className="privacy-skeleton" aria-label="Loading privacy intelligence">
      <span />
      <span />
      <span />
      <span />
    </div>
  );
}

function providerName(provider: PrivacyProvider): string {
  return provider.provider || provider.name || 'Unresolved provider';
}

function providerCount(provider: PrivacyProvider): number {
  return provider.flows ?? provider.flow_count ?? provider.count ?? 0;
}

function humanize(value: string): string {
  return value.replaceAll(/[-_]/g, ' ');
}

function shortPeriod(value?: string): string {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value.slice(0, 5);
  return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' }).format(date);
}
