import type { CreateSuppressionInput, Investigation } from './api';

export type SuppressionScope = CreateSuppressionInput['scope'];

export function suggestedMatch(
  scope: SuppressionScope,
  investigation?: Investigation,
): string | undefined {
  if (!investigation) return undefined;
  const evidenceValue = (key: string): string | undefined => {
    for (const evidence of investigation.supporting_evidence ?? []) {
      const value = evidence.metadata?.[key];
      if (typeof value === 'string' && value.trim()) return value.trim();
      if (typeof value === 'number' && Number.isFinite(value)) return String(value);
    }
    return undefined;
  };
  const asset = investigation.primary_asset_id;
  const destination =
    evidenceValue('destination_ip') ??
    evidenceValue('registrable_domain') ??
    evidenceValue('destination_domain') ??
    investigation.primary_destination;
  const rule = evidenceValue('rule_id');
  if (scope === 'investigation') return investigation.id;
  if (scope === 'asset') return asset;
  if (scope === 'rule') return rule;
  if (scope === 'destination-ip') return evidenceValue('destination_ip');
  if (scope === 'registrable-domain') {
    return evidenceValue('registrable_domain') ?? evidenceValue('destination_domain');
  }
  if (scope === 'asn') return evidenceValue('destination_asn') ?? evidenceValue('asn');
  if (scope === 'ja4') return evidenceValue('ja4');
  if (scope === 'asset-rule' && asset && rule) return `${asset}|${rule}`;
  if (scope === 'asset-destination' && asset && destination) return `${asset}|${destination}`;
  return undefined;
}
