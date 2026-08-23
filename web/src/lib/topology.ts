import type { Flow } from './api';

export function busiestUniqueLinks(flows: Flow[], limit = 6): Flow[] {
  const ranked = [...flows].sort((left, right) => {
    const volumeDifference = flowVolume(right) - flowVolume(left);
    if (volumeDifference !== 0) return volumeDifference;
    const recencyDifference =
      new Date(right.last_seen).getTime() - new Date(left.last_seen).getTime();
    return recencyDifference || left.id.localeCompare(right.id);
  });
  const selected: Flow[] = [];
  const pairs = new Set<string>();
  for (const flow of ranked) {
    const pair = endpointPair(flow);
    if (pairs.has(pair)) continue;
    pairs.add(pair);
    selected.push(flow);
    if (selected.length === limit) break;
  }
  if (selected.some(involvesThisDevice) || !ranked.some(involvesThisDevice)) return selected;

  const localHostFlow = ranked.find(
    (flow) => involvesThisDevice(flow) && !pairs.has(endpointPair(flow)),
  );
  if (!localHostFlow) return selected;
  if (selected.length >= limit) selected.pop();
  selected.push(localHostFlow);
  return selected.sort((left, right) => flowVolume(right) - flowVolume(left));
}

function flowVolume(flow: Flow): number {
  return flow.initiator_bytes + flow.responder_bytes;
}

function endpointPair(flow: Flow): string {
  return [flow.initiator.ip, flow.responder.ip].sort().join('\u0000');
}

function involvesThisDevice(flow: Flow): boolean {
  return flow.initiator.this_device || flow.responder.this_device;
}
