import { describe, expect, it } from 'vitest';
import { formatBytes, relativeTime } from './api';

describe('operator formatting', () => {
  it('formats bounded byte values', () => {
    expect(formatBytes(999)).toBe('999 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB');
  });

  it('never reports a future event as negative time', () => {
    expect(relativeTime(new Date(Date.now() + 60_000).toISOString())).toBe('just now');
  });
});
