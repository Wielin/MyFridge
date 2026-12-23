// PLAN F2.1 (j): the list of popular passwords kept in the repository (SPEC A-1, D23, B-7).
// How the API uses it is checked in tests/integration/api/registration.test.ts.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const file = (name: string): string =>
  fileURLToPath(new URL(`../../apps/api/data/${name}`, import.meta.url));
const LIST = file('common-passwords.txt');
/** In the format of `sha256sum`. */
const CHECKSUM = file('common-passwords.txt.sha256');

const entries = (): string[] => {
  expect(existsSync(LIST), 'apps/api/data/common-passwords.txt exists').toBe(true);
  return readFileSync(LIST, 'utf8').replace(/\n$/, '').split('\n');
};

describe('[F2.1][A-1] list of popular passwords', () => {
  it('[F2.1][A-1] has at least 3000 different entries, all of them long enough to matter', () => {
    const list = entries();
    expect(new Set(list).size).toBe(list.length);
    // ASVS 6.2.4. Shorter passwords are refused anyway, so they do not count.
    expect(list.length).toBeGreaterThanOrEqual(3000);
    expect(list.filter((entry) => Array.from(entry).length < 14)).toEqual([]);
    expect(list.filter((entry) => entry !== entry.trim() || entry.includes('\r'))).toEqual([]);
  });

  it('[F2.1][B-7] matches its SHA-256', () => {
    entries();
    expect(existsSync(CHECKSUM), 'checksum file exists').toBe(true);
    const expected = readFileSync(CHECKSUM, 'utf8').trim().split(/\s+/)[0];
    expect(createHash('sha256').update(readFileSync(LIST)).digest('hex')).toBe(expected);
  });
});
