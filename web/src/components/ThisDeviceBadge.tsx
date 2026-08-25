import { Monitor } from 'lucide-react';

export function ThisDeviceBadge({ compact = false }: { compact?: boolean }) {
  return (
    <span
      className={`this-device-badge${compact ? ' compact' : ''}`}
      title="The machine running your local Overwatch sensor"
    >
      <Monitor aria-hidden="true" />
      This device
    </span>
  );
}
