import { describe, expect, it } from 'vitest';
import type { Flow, FlowEndpoint } from '../lib/api';
import { busiestUniqueLinks } from '../lib/topology';

function endpoint(ip: string, thisDevice = false): FlowEndpoint {
  return {
    ip,
    port: 443,
    name: ip,
    device_type: thisDevice ? 'computer' : 'external',
    local: thisDevice,
    this_device: thisDevice,
    geo: { scope: thisDevice ? 'local' : 'external', approximate: true, database_available: true },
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
});
