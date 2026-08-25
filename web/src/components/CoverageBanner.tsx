import { Eye, EyeOff, Radio, ShieldAlert } from 'lucide-react';
import type { Sensor } from '../lib/api';

export function CoverageBanner({
  sensors,
  compact = false,
}: {
  sensors: Sensor[];
  compact?: boolean;
}) {
  const sensor = sensors[0];
  const mode = sensor?.coverage_mode || 'unknown';
  const expected = sensor?.expected_visibility ?? [];
  const blindSpots = sensor?.blind_spots ?? [];
  const capabilities = sensor?.capabilities ?? [];
  const limited = mode === 'host-local' || mode === 'unknown' || blindSpots.length > 0;

  return (
    <section
      className={`coverage-banner${compact ? ' compact' : ''}${limited ? ' limited' : ''}`}
      aria-label="Sensor coverage and visibility"
    >
      <div className="coverage-heading">
        <span className="coverage-icon">
          {limited ? <ShieldAlert aria-hidden="true" /> : <Radio aria-hidden="true" />}
        </span>
        <div>
          <span className="eyebrow">Observed coverage</span>
          <h2>Coverage: {coverageLabel(mode)}</h2>
          <p>{coverageSummary(mode, sensor?.name)}</p>
        </div>
        <span className={`coverage-state ${limited ? 'limited' : 'broad'}`}>
          {limited ? 'Known blind spots' : 'Placement reported'}
        </span>
      </div>
      {!compact && (
        <div className="coverage-detail-grid">
          <div>
            <strong>
              <Eye aria-hidden="true" /> Expected visibility
            </strong>
            <ul>
              {(expected.length ? expected : fallbackExpected(mode)).map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </div>
          <div>
            <strong>
              <EyeOff aria-hidden="true" /> Not reliably visible
            </strong>
            <ul>
              {(blindSpots.length ? blindSpots : fallbackBlindSpots(mode)).map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </div>
          <div>
            <strong>
              <Radio aria-hidden="true" /> Active capabilities
            </strong>
            <div className="coverage-capabilities">
              {capabilities.length ? (
                capabilities.map((capability) => (
                  <span key={capability}>{humanize(capability)}</span>
                ))
              ) : (
                <span className="unknown">Not reported</span>
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

function coverageLabel(mode: string): string {
  if (!mode || mode === 'unknown') return 'Unknown';
  return humanize(mode);
}

function coverageSummary(mode: string, sensorName?: string): string {
  const subject = sensorName || 'The active sensor';
  if (mode === 'host-local') {
    return `${subject} observes this host and relevant broadcast traffic—not every conversation on the LAN.`;
  }
  if (mode === 'gateway' || mode === 'bridge' || mode === 'mirror-port') {
    return `${subject} reports ${humanize(mode).toLowerCase()} placement. Visibility still depends on interfaces, routing, and capture health.`;
  }
  if (mode === 'pcap-replay' || mode === 'adapter-import') {
    return `${subject} is processing bounded imported evidence rather than claiming live network visibility.`;
  }
  return 'Placement has not been reported. Overwatch will not infer whole-network visibility from sensor health alone.';
}

function fallbackExpected(mode: string): string[] {
  if (mode === 'host-local') {
    return [
      'Traffic to and from this host',
      'Relevant broadcast traffic',
      'Relevant multicast traffic',
    ];
  }
  if (mode === 'pcap-replay' || mode === 'adapter-import')
    return ['Evidence present in the imported source'];
  return ['Only traffic explicitly reported by this sensor'];
}

function fallbackBlindSpots(mode: string): string[] {
  if (mode === 'host-local') {
    return ['Unicast traffic between other LAN devices', 'Other devices’ internet traffic'];
  }
  if (mode === 'unknown') return ['Coverage boundaries have not been declared'];
  return ['Traffic outside the configured capture path'];
}

function humanize(value: string): string {
  return value
    .split('-')
    .filter(Boolean)
    .map((part) => `${part.charAt(0).toUpperCase()}${part.slice(1)}`)
    .join(' ');
}
