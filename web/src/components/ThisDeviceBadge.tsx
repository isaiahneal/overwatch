import { Monitor } from 'lucide-react';

export function ThisDeviceBadge({ compact = false }: { compact?: boolean }) {
  return (
    <span
      className={`this-device-badge${compact ? ' compact' : ''}`}
      title="The machine running your local Overcast sensor"
    >
      <Monitor aria-hidden="true" />
      This device
    </span>
  );
}
