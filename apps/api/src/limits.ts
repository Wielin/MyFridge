// Limits against guessing and flooding (SPEC A-2, B-10; PLAN F2.1).
//
// An attempt is counted as a failure before the password is checked and taken back if it turns
// out right. Attempts that run in parallel therefore cannot all pass the check of the counter
// before the first one of them fails.
import { isIPv6 } from 'node:net';

const SECOND = 1000;
const MINUTE = 60 * SECOND;

export const FREE_FAILURES = 5;
const WINDOW = 15 * MINUTE;
const FIRST_BLOCK = MINUTE;
/** Also bounds how long somebody else can keep an account locked. */
const LONGEST_BLOCK = 15 * MINUTE;

export interface Failures {
  failures: number;
  lastFailureAt: Date;
  blockedUntil: Date | null;
}

export type Attempt =
  { allowed: true; counted: Failures } | { allowed: false; retryAfterSeconds: number };

/**
 * Counts one more attempt as a failure. The 5th failure within 15 minutes of the previous one
 * blocks for a minute; after a block one attempt is allowed, and each further failure doubles the
 * block. 15 quiet minutes after the last failure or block clear the counter.
 */
export function countAttempt(before: Failures | undefined, now: Date): Attempt {
  const at = now.getTime();
  const blockedUntil = before?.blockedUntil?.getTime() ?? 0;
  if (blockedUntil > at) {
    return { allowed: false, retryAfterSeconds: Math.ceil((blockedUntil - at) / SECOND) };
  }
  const quietSince = Math.max(before?.lastFailureAt.getTime() ?? 0, blockedUntil);
  const failures = (before === undefined || at - quietSince >= WINDOW ? 0 : before.failures) + 1;
  const block =
    failures < FREE_FAILURES
      ? null
      : new Date(at + Math.min(FIRST_BLOCK * 2 ** (failures - FREE_FAILURES), LONGEST_BLOCK));
  return { allowed: true, counted: { failures, lastFailureAt: now, blockedUntil: block } };
}

/** Unique local (fc00::/7, also Tailscale) and link-local (fe80::/10) addresses. */
const PRIVATE_IPV6 = /^(f[cd]..|fe[89ab].):/;

/**
 * One client: an IPv4 address, or an IPv6 /64, which is what a single customer usually gets. In a
 * private network all devices share a /64 and cannot pick addresses freely, so there it is the
 * whole address.
 */
export function addressKey(ip: string): string {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)?.[1];
  if (mapped !== undefined) return mapped;
  if (!isIPv6(ip)) return ip;
  // The part after `::` ends at the 8th group; what is missing in between are zeros.
  const [head = '', tail = ''] = ip.toLowerCase().split('%')[0]?.split('::') ?? [];
  const split = (part: string): string[] => (part === '' ? [] : part.split(':'));
  const [start, end] = [split(head), split(tail)];
  // An IPv4 address at the end stands for two groups.
  const written = start.length + end.length + (ip.includes('.') ? 1 : 0);
  const zeros = Array.from({ length: Math.max(0, 8 - written) }, () => '0');
  const groups = [...start, ...zeros, ...end];
  const short = groups.map((group) => group.replace(/^0+(?=.)/, ''));
  if (PRIVATE_IPV6.test(`${groups[0] ?? ''}:`)) return short.join(':');
  return `${short.slice(0, 4).join(':')}::/64`;
}

/** Entries kept per map; far above two households, low enough for the container's memory. */
const MAX_ENTRIES = 10_000;

/** Makes room in insertion order: first what is over, then the oldest entries. */
function makeRoom<T>(entries: Map<string, T>, isOver: (entry: T) => boolean): void {
  if (entries.size < MAX_ENTRIES) return;
  for (const [key, entry] of entries) if (isOver(entry)) entries.delete(key);
  for (const key of entries.keys()) {
    if (entries.size < MAX_ENTRIES) break;
    entries.delete(key);
  }
}

/** Failed logins per address. In memory: the counter that survives a restart is per account. */
export class AddressAttempts {
  readonly #failures = new Map<string, Failures>();

  count(ip: string, now: Date): Attempt {
    const key = addressKey(ip);
    const attempt = countAttempt(this.#failures.get(key), now);
    if (attempt.allowed) {
      makeRoom(this.#failures, (entry) => {
        const end = Math.max(entry.lastFailureAt.getTime(), entry.blockedUntil?.getTime() ?? 0);
        return now.getTime() - end >= WINDOW;
      });
      this.#failures.set(key, attempt.counted);
    }
    return attempt;
  }

  /** Takes back one counted attempt that was not a failure; earlier failures stay. */
  takeBack(ip: string): void {
    const key = addressKey(ip);
    const entry = this.#failures.get(key);
    if (entry === undefined) return;
    if (entry.failures <= 1) this.#failures.delete(key);
    else this.#failures.set(key, { ...entry, failures: entry.failures - 1, blockedUntil: null });
  }
}

const REQUESTS_PER_MINUTE = 300;

/** Requests per address in fixed one-minute windows. */
export class RequestLimit {
  readonly #windows = new Map<string, { startedAt: number; requests: number }>();

  /** Seconds to wait, or undefined when the request may go on. */
  count(ip: string, now: Date): number | undefined {
    const key = addressKey(ip);
    const at = now.getTime();
    const isOver = (window: { startedAt: number }): boolean => at - window.startedAt >= MINUTE;
    let window = this.#windows.get(key);
    if (window === undefined || isOver(window)) {
      this.#windows.delete(key);
      makeRoom(this.#windows, isOver);
      window = { startedAt: at, requests: 0 };
      this.#windows.set(key, window);
    }
    window.requests += 1;
    if (window.requests <= REQUESTS_PER_MINUTE) return undefined;
    return Math.ceil((window.startedAt + MINUTE - at) / SECOND);
  }
}
