export function flowAttributionCopy(flow: {
  initiator: { domains?: string[] | undefined };
  responder: { domains?: string[] | undefined };
  domain_attribution_reason?: string | undefined;
}): { primary: string; detail?: string } {
  const observedDomains = [
    ...new Set([...(flow.initiator.domains ?? []), ...(flow.responder.domains ?? [])]),
  ].join(', ');
  if (observedDomains) {
    return {
      primary: observedDomains,
      ...(flow.domain_attribution_reason ? { detail: flow.domain_attribution_reason } : {}),
    };
  }
  return {
    primary: flow.domain_attribution_reason || 'Domain attribution unavailable',
  };
}
