import { useQuery } from '@tanstack/react-query';
import { ArrowDownToLine, ArrowRight, Network } from 'lucide-react';
import { api, formatBytes, relativeTime } from '../lib/api';
import { queryKeys } from '../lib/queries';
import { InlineError, PageIntro } from './AssetsPage';

export function FlowsPage() {
  const flows = useQuery({ queryKey: queryKeys.flows, queryFn: api.flows });
  const items = flows.data?.items ?? [];
  return (
    <div className="page-stack">
      <PageIntro
        eyebrow="Communication evidence"
        title="Flows"
        detail="Bidirectional metadata only. Payloads are neither collected nor retained by default."
        action={
          <button
            type="button"
            className="secondary-button"
            onClick={() => window.location.assign('/api/v1/flows?limit=200')}
          >
            <ArrowDownToLine aria-hidden="true" /> Export JSON
          </button>
        }
      />
      <section className="panel flows-panel">
        <div className="filter-rail">
          <span className="active">All traffic</span>
          <span>Local only</span>
          <span>External</span>
          <span>TCP</span>
          <span>UDP</span>
        </div>
        {flows.isError && <InlineError message={flows.error.message} />}
        {flows.isLoading && (
          <div className="table-skeleton">
            <span />
            <span />
            <span />
            <span />
          </div>
        )}
        <div className="flow-list">
          {items.map((flow) => (
            <article className="flow-row" key={flow.id}>
              <span className={`protocol-badge ${flow.protocol}`}>
                {flow.protocol.toUpperCase()}
              </span>
              <div className="endpoint">
                <strong>
                  {flow.source_ip}
                  <small>:{flow.source_port}</small>
                </strong>
                <span>{flow.direction}</span>
              </div>
              <div className="flow-path">
                <i />
                <ArrowRight aria-hidden="true" />
                <i />
              </div>
              <div className="endpoint destination">
                <strong>
                  {flow.destination_ip}
                  <small>:{flow.destination_port}</small>
                </strong>
                <span>{relativeTime(flow.last_seen)}</span>
              </div>
              <div className="flow-volume">
                <strong>{formatBytes(flow.bytes_forward + flow.bytes_reverse)}</strong>
                <span>
                  {(flow.packets_forward + flow.packets_reverse).toLocaleString()} packets
                </span>
              </div>
            </article>
          ))}
          {!flows.isLoading && items.length === 0 && (
            <div className="empty-visual">
              <Network aria-hidden="true" />
              <strong>No flows in this window</strong>
              <span>Packet metadata will aggregate here after ingestion.</span>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
