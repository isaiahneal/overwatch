import { describe, expect, it } from 'vitest';
import { flowAttributionCopy } from '../lib/flowAttribution';

describe('flow attribution copy', () => {
  it('uses the factual at-least-eight API reason instead of presenting a capped exact count', () => {
    const copy = flowAttributionCopy({
      initiator: { domains: [] },
      responder: { domains: [] },
      domain_attribution_reason:
        'At least eight same-client names were valid for this shared address; none was chosen as fact.',
    });

    expect(copy).toEqual({
      primary:
        'At least eight same-client names were valid for this shared address; none was chosen as fact.',
    });
    expect(copy.primary).not.toContain('8 possible names');
  });

  it('keeps the attribution basis beside an observed domain', () => {
    const copy = flowAttributionCopy({
      initiator: { domains: [] },
      responder: { domains: ['service.example'] },
      domain_attribution_reason: 'The hostname was observed directly on this flow.',
    });

    expect(copy).toEqual({
      primary: 'service.example',
      detail: 'The hostname was observed directly on this flow.',
    });
  });
});
