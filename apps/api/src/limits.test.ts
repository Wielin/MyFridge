import { describe, expect, it } from 'vitest';
import { addressKey, countAttempt, type Failures } from './limits.js';

const START = Date.UTC(2027, 0, 1);
const at = (seconds: number): Date => new Date(START + seconds * 1000);

describe('[F2.1][A-2] counting attempts', () => {
  /** Lengths of the blocks after each attempt made as soon as it is allowed. */
  const blocks = (attempts: number): number[] => {
    let state: Failures | undefined;
    let now = 0;
    const seconds: number[] = [];
    for (let i = 0; i < attempts; i += 1) {
      const attempt = countAttempt(state, at(now));
      if (!attempt.allowed) throw new Error('blocked although the block is over');
      state = attempt.counted;
      const end = state.blockedUntil === null ? now : (state.blockedUntil.getTime() - START) / 1000;
      seconds.push(end - now);
      now = end;
    }
    return seconds;
  };

  it('[F2.1][A-2] blocks from the 5th failure, twice as long each time, at most 15 minutes', () => {
    expect(blocks(11)).toEqual([0, 0, 0, 0, 60, 120, 240, 480, 900, 900, 900]);
  });

  it('[F2.1][A-2] tells the seconds left, rounded up, and does not count a blocked attempt', () => {
    const state = { failures: 5, lastFailureAt: at(0), blockedUntil: at(60) };
    expect(countAttempt(state, at(0.5))).toEqual({ allowed: false, retryAfterSeconds: 60 });
    expect(countAttempt(state, at(59.999))).toEqual({ allowed: false, retryAfterSeconds: 1 });
    expect(countAttempt(state, at(60))).toMatchObject({ allowed: true, counted: { failures: 6 } });
  });

  it('[F2.1][A-2] 15 quiet minutes clear the counter, counted from the end of a block', () => {
    const failures = (state: Failures, seconds: number): number => {
      const attempt = countAttempt(state, at(seconds));
      return attempt.allowed ? attempt.counted.failures : -1;
    };
    const free = { failures: 4, lastFailureAt: at(0), blockedUntil: null };
    expect([failures(free, 899), failures(free, 900)]).toEqual([5, 1]);
    const blocked = { failures: 9, lastFailureAt: at(0), blockedUntil: at(900) };
    expect([failures(blocked, 1799), failures(blocked, 1800)]).toEqual([10, 1]);
  });
});

describe('[F2.1][A-2] one client by address', () => {
  it('[F2.1][A-2] an IPv4 address is one client, also written as IPv6', () => {
    expect(addressKey('192.0.2.1')).toBe('192.0.2.1');
    expect(addressKey('::ffff:192.0.2.1')).toBe('192.0.2.1');
    expect(addressKey('192.0.2.2')).not.toBe(addressKey('192.0.2.1'));
  });

  it('[F2.1][A-2] an IPv6 /64 is one client, so new addresses in it give no new attempts', () => {
    const same = [
      '2001:db8:1:2::1',
      '2001:db8:1:2:aaaa:bbbb:cccc:dddd',
      '2001:0DB8:0001:0002::ffff',
      '2001:db8:1:2:0:0:0:1%eth0',
    ];
    expect(new Set(same.map(addressKey)).size).toBe(1);
    for (const other of ['2001:db8:1:3::1', '2001:db8::1', '::1', 'fe80::1']) {
      expect(addressKey(other), other).not.toBe(addressKey('2001:db8:1:2::1'));
    }
  });

  it('[F2.1][A-2] in a private network every IPv6 address is a client: its devices share one /64', () => {
    // Tailscale gives fd7a:115c:a1e0::/48, a home network one /64 for everybody in it.
    for (const [one, other] of [
      ['fd7a:115c:a1e0::1', 'fd7a:115c:a1e0::2'],
      ['fc00::1:1', 'fc00::1:2'],
      ['fe80::1', 'fe80::2'],
    ] as const) {
      expect(addressKey(one)).not.toBe(addressKey(other));
    }
    expect(addressKey('fd7a:115c:a1e0::1')).toBe(addressKey('FD7A:115C:A1E0:0:0:0:0:0001'));
  });

  it('[F2.1][A-2] zeros left out in the middle are the same address', () => {
    expect(addressKey('2001:db8::1')).toBe(addressKey('2001:db8:0:0:0:0:0:1'));
    expect(addressKey('2001::5:0:0:0:1')).toBe(addressKey('2001:0:0:5:0:0:0:1'));
  });
});
