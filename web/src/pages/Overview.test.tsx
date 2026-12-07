import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { api, type Investigation } from '../lib/api';
import { Overview } from './Overview';

it('ranks actionable cases and opens the selected investigation', () => {
  const navigate = vi.fn();
  const client = new QueryClient();
  const suggestions = vi.spyOn(api, 'discoverySuggestions').mockResolvedValue({ items: [] });
  const observed = '2026-08-23T00:00:00Z';
  const base: Investigation = {
    id: 'lower',
    title: 'Lower priority',
    status: 'open',
    risk_score: 42,
    confidence: 0.7,
    first_seen: observed,
    last_seen: observed,
    occurrence_count: 1,
    correlation_key: 'test',
    summary: 'Observed activity',
    score_breakdown: [],
    evidence_count: 1,
    suppressed: false,
    supporting_evidence: [],
    recommended_actions: [],
  };
  const view = render(
    <QueryClientProvider client={client}>
      <Overview
        summary={{
          active_assets: 0,
          new_assets: 0,
          open_alerts: 0,
          critical_alerts: 0,
          recent_scans: 0,
          sensor_packet_drops: 0,
          generated_at: observed,
        }}
        assets={[]}
        flows={[]}
        scans={[]}
        sensors={[]}
        moreInvestigations
        moreFlows={false}
        investigations={[
          base,
          { ...base, id: 'hidden', title: 'Muted finding', risk_score: 99, suppressed: true },
          { ...base, id: 'higher', title: 'Higher priority', risk_score: 81 },
        ]}
        navigate={navigate}
        onSelectAsset={vi.fn()}
      />
    </QueryClientProvider>,
  );
  try {
    const rows = screen.getAllByRole('button', { name: /Observed activity/ });
    expect(rows.map((row) => row.querySelector('strong')?.textContent)).toEqual([
      'Higher priority',
      'Lower priority',
    ]);
    expect(screen.queryByText('Muted finding')).toBeNull();
    expect(screen.getByRole('button', { name: /Open investigations/ })).toHaveTextContent('3+');
    fireEvent.click(rows[1]!);
    expect(navigate).toHaveBeenCalledWith('investigations', { id: 'lower' });
  } finally {
    view.unmount();
    client.clear();
    suggestions.mockRestore();
  }
});
