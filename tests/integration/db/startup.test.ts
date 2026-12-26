// PLAN F2.1 block A1: the processes that connect to the database stop on a wrong configuration
// (SPEC B-2, B-9). The successful paths run on the real stack in tests/infra.
import { randomBytes } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { migrate } from '../../../apps/api/src/db/migrate.ts';
import { useTestDatabase, type TestDatabase } from '../helpers/db.ts';
import { pgEnv, runEntryPoint } from '../helpers/process.ts';

/** Settings of the API that have nothing to do with the database. */
const API_ENV = {
  PORT: '0',
  APP_ORIGIN: 'https://fridge.example',
  TRUSTED_PROXY: '192.0.2.10',
  TOTP_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
};

const password = (): string => randomBytes(18).toString('base64url');

describe('[F2.1] one-off database setup fails closed (B-2, B-9)', () => {
  const getDb = useTestDatabase();
  let db: TestDatabase;
  beforeAll(() => {
    db = getDb();
  });

  /** A complete, valid environment of the migrate service for this empty database. */
  const validEnv = (): Record<string, string> => {
    const { PGHOST = '', PGPORT = '', PGDATABASE = '', PGPASSWORD = '' } = pgEnv(db.urls.admin);
    return {
      PGHOST,
      PGPORT,
      PGDATABASE,
      POSTGRES_PASSWORD: PGPASSWORD,
      MYFRIDGE_OWNER_PASSWORD: password(),
      MYFRIDGE_APP_PASSWORD: password(),
    };
  };
  const tables = async (): Promise<number> => {
    const [row] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from pg_tables where schemaname = 'public'`;
    return row?.n ?? -1;
  };

  /** Stored password hashes: bootstrapRoles writes new ones, so any run of it shows here. */
  const roleHashes = (): Promise<{ rolname: string; rolpassword: string }[]> =>
    db.admin<{ rolname: string; rolpassword: string }[]>`
      select rolname, rolpassword from pg_authid where rolname like 'myfridge%' order by rolname`;

  it('[F2.1][B-9] refuses two roles with the same password, before touching the database', async () => {
    // With the superuser's password the API could step past every policy.
    const before = await roleHashes();
    expect(before).toHaveLength(2);
    const names = ['POSTGRES_PASSWORD', 'MYFRIDGE_OWNER_PASSWORD', 'MYFRIDGE_APP_PASSWORD'];
    for (const [one = '', other = ''] of [
      [names[0], names[1]],
      [names[0], names[2]],
      [names[1], names[2]],
    ]) {
      const env = validEnv();
      env[other] = env[one] ?? '';
      const result = await runEntryPoint('db/setup.ts', env);
      const label = `${one} = ${other}`;
      expect(result.status, label).toBeGreaterThan(0);
      expect(result.stderr, label).toMatch(/must be different/);
      expect(`${result.stdout}${result.stderr}`, label).not.toContain(env[one]);
      expect(await tables(), label).toBe(0);
      expect(await roleHashes(), label).toEqual(before);
    }
  });

  it('[F2.1][B-2] a failure ends with an error status, so the API does not start, and no password in the log', async () => {
    const wrongPassword = { ...validEnv(), POSTGRES_PASSWORD: password() };
    const without = (name: string): [Record<string, string>, RegExp] => [
      { ...validEnv(), [name]: '' },
      new RegExp(`${name} is not set`),
    ];
    const cases: [Record<string, string>, RegExp][] = [
      [wrongPassword, /password authentication failed/],
      without('PGDATABASE'),
      without('POSTGRES_PASSWORD'),
      without('MYFRIDGE_OWNER_PASSWORD'),
      without('MYFRIDGE_APP_PASSWORD'),
    ];
    for (const [env, reason] of cases) {
      const result = await runEntryPoint('db/setup.ts', env);
      expect(result.status, String(reason)).toBeGreaterThan(0);
      expect(result.stderr).toMatch(reason);
      for (const [name, value] of Object.entries(env)) {
        if (!name.endsWith('PASSWORD') || value === '') continue;
        expect(`${result.stdout}${result.stderr}`.includes(value), name).toBe(false);
      }
    }
    expect(await tables()).toBe(0);
  });
});

describe('[F2.1] the application connects only as myfridge_app (B-2, B-9)', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  beforeAll(() => {
    db = getDb();
  });

  it('[F2.1][B-2] the API and the CLI refuse to run as the superuser or the table owner', async () => {
    for (const [role, url] of [
      ['superuser', db.urls.admin],
      ['owner', db.urls.owner],
    ] as const) {
      for (const [script, args] of [
        ['index.ts', []],
        ['cli.ts', ['founder-code']],
      ] as const) {
        const result = await runEntryPoint(script, { ...pgEnv(url), ...API_ENV }, [...args]);
        const label = `${script} as ${role}`;
        expect(result.status, label).toBeGreaterThan(0);
        expect(`${result.stdout}${result.stderr}`, label).toMatch(/must connect as myfridge_app/);
      }
    }
    const [row] = await db.admin<{ n: number }[]>`select count(*)::int as n from founder_codes`;
    expect(row?.n).toBe(0);
  });

  it('[F2.1][B-2] they refuse myfridge_app too when it can bypass Row-Level Security', async () => {
    for (const attribute of ['bypassrls', 'superuser']) {
      await db.admin.unsafe(`alter role myfridge_app ${attribute}`);
      try {
        const result = await runEntryPoint('cli.ts', pgEnv(db.urls.app), ['founder-code']);
        expect(result.status, attribute).toBeGreaterThan(0);
        expect(result.stderr, attribute).toMatch(/BYPASSRLS/);
        expect(result.stdout, attribute).toBe('');
      } finally {
        await db.admin.unsafe(`alter role myfridge_app no${attribute}`);
      }
    }
  });

  it('[F2.1][B-9] the API stops on a wrong database password and does not log it', async () => {
    const env = { ...pgEnv(db.urls.app), ...API_ENV, PGPASSWORD: password() };
    const result = await runEntryPoint('index.ts', env);
    const output = `${result.stdout}${result.stderr}`;
    expect(result.status).toBeGreaterThan(0);
    expect(output).toMatch(/password authentication failed/);
    expect(output).not.toContain(env.PGPASSWORD);
  });

  it('[F2.1][B-5] the API does not start without its origin or the address of the reverse proxy', async () => {
    // Guessing either one would switch off the Origin check or the limit per IP (ZN2).
    for (const name of ['APP_ORIGIN', 'TRUSTED_PROXY']) {
      const env = { ...pgEnv(db.urls.app), ...API_ENV, [name]: '' };
      const result = await runEntryPoint('index.ts', env);
      expect(result.status, name).toBeGreaterThan(0);
      expect(`${result.stdout}${result.stderr}`, name).toContain(`${name} is not set`);
    }
  });

  it('[F2.3][B-9] nor without the key that encrypts TOTP secrets', async () => {
    // Starting anyway would mean secrets in the clear or a key nobody can restore.
    const env = { ...pgEnv(db.urls.app), ...API_ENV, TOTP_ENCRYPTION_KEY: '' };
    const result = await runEntryPoint('index.ts', env);
    // Exit code, not -1: that would be an API that started and was killed by the timeout.
    expect(result.status).toBeGreaterThan(0);
    expect(`${result.stdout}${result.stderr}`).toContain('TOTP_ENCRYPTION_KEY is not set');
  });
});
