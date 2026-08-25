import { describe, expect, it } from 'vitest';
import type { Flow, FlowEndpoint } from '../lib/api';
import {
  busiestUniqueLinks,
  flowMatches,
  isMulticastAddress,
  middleEllipsis,
} from '../lib/topology';

function endpoint(ip: string, thisDevice = false): FlowEndpoint {
  return {
    ip,
    port: 443,
    name: ip,
    device_type: thisDevice ? 'computer' : 'external',
    domains: [],
    local: thisDevice,
    this_device: thisDevice,
    geo: {
      scope: thisDevice ? 'local' : 'external',
      approximate: true,
      database_available: true,
      country_watched: false,
    },
  };
}

function flow(
  id: string,
  initiatorIP: string,
  responderIP: string,
  bytes: number,
  thisDevice = false,
): Flow {
  return {
    id,
    last_seen: '2026-08-23T20:00:00Z',
    initiator: endpoint(initiatorIP, thisDevice),
    responder: endpoint(responderIP),
    initiator_bytes: bytes,
    responder_bytes: 0,
  } as Flow;
}

describe('busiestUniqueLinks', () => {
  it('keeps one highest-volume flow per endpoint pair', () => {
    const selected = busiestUniqueLinks([
      flow('small', '10.0.0.1', '8.8.8.8', 10),
      flow('reverse-large', '8.8.8.8', '10.0.0.1', 50),
      flow('other', '10.0.0.1', '1.1.1.1', 30),
    ]);
    expect(selected.map(({ id }) => id)).toEqual(['reverse-large', 'other']);
  });

  it('reserves a visible link for this device when the field is capped', () => {
    const selected = busiestUniqueLinks(
      [
        flow('largest', '10.0.0.2', '8.8.8.8', 100),
        flow('second', '10.0.0.3', '1.1.1.1', 90),
        flow('this-device', '192.168.1.152', '9.9.9.9', 10, true),
      ],
      2,
    );
    expect(selected.map(({ id }) => id)).toEqual(['largest', 'this-device']);
  });

  it('keeps scope and protocol as independent filter dimensions', () => {
    const external = flow('external', '192.168.1.10', '8.8.8.8', 100, true);
    external.protocol = 'tcp';
    external.direction = 'outbound';
    expect(
      flowMatches(external, {
        scope: 'external',
        protocols: new Set(['tcp']),
        direction: 'outbound',
        timeWindow: 'all',
        query: '',
      }),
    ).toBe(true);
    expect(
      flowMatches(external, {
        scope: 'local',
        protocols: new Set(['tcp']),
        direction: 'all',
        timeWindow: 'all',
        query: '',
      }),
    ).toBe(false);
  });

  it('classifies multicast and preserves distinguishing IPv6 suffixes', () => {
    expect(isMulticastAddress('239.255.255.250')).toBe(true);
    expect(isMulticastAddress('ff02::fb')).toBe(true);
    expect(isMulticastAddress('1.1.1.1')).toBe(false);
    expect(middleEllipsis('2606:4700:4700:0000:0000:0000:0000:1111', 24)).toMatch(
      /^2606:4700.*1111$/,
    );
  });

  it('includes traffic-intelligence evidence in deterministic search', () => {
    const classified = flow('imessage', '192.168.1.10', '17.188.20.15', 100, true);
    classified.intelligence = [
      {
        category: 'messaging',
        service: 'iMessage',
        provider: 'Apple',
        domain: 'identity.ess.apple.com',
        confidence: 0.94,
        basis: 'Observed Apple ESS service domain',
      },
    ];
    expect(
      flowMatches(classified, {
        scope: 'all',
        protocols: new Set(),
        direction: 'all',
        timeWindow: 'all',
        query: 'imessage',
      }),
    ).toBe(true);
  });
});
