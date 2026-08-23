import {
  Box,
  Cpu,
  Globe2,
  Laptop,
  Lightbulb,
  Monitor,
  Router,
  Server,
  Smartphone,
  type LucideProps,
} from 'lucide-react';

export function DeviceIcon({ type, ...props }: LucideProps & { type?: string }) {
  switch (type?.toLowerCase()) {
    case 'phone':
      return <Smartphone {...props} />;
    case 'light':
      return <Lightbulb {...props} />;
    case 'gateway':
      return <Router {...props} />;
    case 'laptop':
      return <Laptop {...props} />;
    case 'computer':
      return <Monitor {...props} />;
    case 'server':
      return <Server {...props} />;
    case 'iot':
      return <Cpu {...props} />;
    case 'external':
      return <Globe2 {...props} />;
    default:
      return <Box {...props} />;
  }
}
