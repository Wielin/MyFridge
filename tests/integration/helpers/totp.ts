// An authenticator app for the tests (PLAN F2.3): RFC 6238 with SHA-1, 6 digits and 30 seconds,
// what every such app supports. Written here from the RFC on purpose: it must not share code with
// the library the API uses. Checked against the vectors of the RFC in tests/security/api/totp.test.ts.
import { createHmac } from 'node:crypto';

export const STEP_MS = 30_000;

interface Clock {
  now: () => Date;
  advance: (ms: number) => void;
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function fromBase32(text: string): Buffer {
  let bits = '';
  for (const char of text) {
    const value = BASE32.indexOf(char);
    if (value < 0) throw new Error(`not base32: ${JSON.stringify(char)}`);
    bits += value.toString(2).padStart(5, '0');
  }
  const bytes = bits.match(/.{8}/g) ?? [];
  return Buffer.from(bytes.map((byte) => Number.parseInt(byte, 2)));
}

export const stepOf = (at: Date): number => Math.floor(at.getTime() / STEP_MS);

export function totpCode(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac('sha1', secret).update(counter).digest();
  const offset = mac.readUInt8(mac.length - 1) & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

/** A phone that holds one secret and runs on the clock of the tests. */
export class Authenticator {
  readonly key: Buffer;
  #last = Number.NEGATIVE_INFINITY;

  constructor(
    /** Base32, as the API gave it. */
    readonly secret: string,
    readonly clock: Clock,
  ) {
    this.key = fromBase32(secret);
  }

  /** The code shown now, or `offset` steps from now. */
  code(offset = 0): string {
    const step = stepOf(this.clock.now()) + offset;
    this.#last = Math.max(this.#last, step);
    return totpCode(this.key, step);
  }

  /** The first code later than every code shown so far; moves the clock when it has to wait. */
  fresh(): string {
    const now = this.clock.now().getTime();
    this.clock.advance(Math.max(0, (this.#last + 1) * STEP_MS - now));
    return this.code();
  }

  /** Six digits that are no code of this phone anywhere near the present moment. */
  wrong(): string {
    const now = stepOf(this.clock.now());
    const near = Array.from({ length: 21 }, (_, i) => totpCode(this.key, now - 10 + i));
    for (let guess = 0; ; guess += 1) {
      const code = String(guess).padStart(6, '0');
      if (!near.includes(code)) return code;
    }
  }
}
