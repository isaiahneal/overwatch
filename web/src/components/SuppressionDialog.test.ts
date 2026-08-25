import { describe, expect, it } from 'vitest';
import type { Investigation } from '../lib/api';
import { suggestedMatch } from '../lib/suppression';

describe('suggestedMatch', () => {
  it('keeps the observed IP as the asset-destination suggestion when domain evidence is also present', () => {
    const investigation = {
      id: 'investigation-suppression-suggestion',
      title: 'Suppression suggestion fixture',
      status: 'open',
      risk_score: 10,
      confidence: 0.8,
      primary_asset_id: 'asset-suppression-suggestion',
      primary_destination: 'api.example.com',
      first_seen: '2026-08-25T00:00:00Z',
      last_seen: '2026-08-25T00:00:00Z',
      occurrence_count: 1,
      correlation_key: 'suppression-suggestion-fixture',
      summary: 'Suppression suggestion fixture',
      score_breakdown: [],
      evidence_count: 1,
      suppressed: false,
      supporting_evidence: [
        {
          id: 'evidence-suppression-suggestion',
          type: 'detection',
          summary: 'Domain and IP evidence',
          confidence: 0.8,
          source: 'integration',
          metadata: {
            destination_ip: '203.0.113.91',
            destination_domain: 'api.example.com',
            registrable_domain: 'example.com',
          },
          observed_at: '2026-08-25T00:00:00Z',
        },
      ],
      recommended_actions: [],
    } satisfies Investigation;

    expect(suggestedMatch('asset-destination', investigation)).toBe(
      'asset-suppression-suggestion|203.0.113.91',
    );
  });
});
