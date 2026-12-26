// PLAN F2.1 block A1: founder codes (SPEC A-1, A-5, D20). Registration is closed: the server owner
// creates a one-time code with the CLI, connected as myfridge_app, never as a superuser. These
// tests run the real CLI process against a real PostgreSQL; using a code comes with registration
// (block A2).
//
// Contract of the CLI: `cli founder-code` prints the code, and only the code, to stdout;
// everything else goes to stderr. The connection comes from the standard PG* variables.
import { createHash, randomBytes } from 'node:crypto';
import { sql, type SQL } from 'drizzle-orm';
import postgres from 'postgres';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createDatabase, type Database, type Tx } from '../../../apps/api/src/db/context.ts';
import { migrate } from '../../../apps/api/src/db/migrate.ts';
import { founderCodes } from '../../../apps/api/src/db/schema.ts';
import { errorOf, useTestDatabase, type TestDatabase } from '../helpers/db.ts';
import {
  createFounderCode,
  createInvitation,
  createResetCode,
  twoHouseholds,
  type HouseholdFixture,
} from '../helpers/fixtures.ts';
import { pgEnv, runEntryPoint, type ProcessResult } from '../helpers/process.ts';

const runCli = (connection: string, args: string[]): Promise<ProcessResult> =>
  runEntryPoint('cli.ts', pgEnv(connection), args);

const sha256 = (value: string): Buffer => createHash('sha256').update(value).digest();

describe('[F2.1][A-1] CLI: founder code', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  beforeAll(() => {
    db = getDb();
  });

  /** Creates a code as myfridge_app and returns it; fails with the CLI's own message. */
  const newCode = async (): Promise<string> => {
    const result = await runCli(db.urls.app, ['founder-code']);
    expect(result.status, result.stderr).toBe(0);
    return result.stdout.trim();
  };

  const countCodes = async (): Promise<number> => {
    const [row] = await db.admin<{ n: number }[]>`select count(*)::int as n from founder_codes`;
    return row?.n ?? -1;
  };

  it('[F2.1][A-1] prints one random code and nothing else on stdout', async () => {
    const result = await runCli(db.urls.app, ['founder-code']);
    expect(result.status, result.stderr).toBe(0);
    // base64url of 32 bytes: the 256 bits ZN10 promises.
    expect(result.stdout).toMatch(/^[A-Za-z0-9_-]{43}\n$/);
    // stderr may end up in a log, the code must not.
    expect(result.stderr).not.toContain(result.stdout.trim());
  });

  it('[F2.1][A-1] the database holds only the SHA-256 of the code, never the code', async () => {
    const code = await newCode();
    const rows = await db.admin<{ code_hash: Buffer; row: string }[]>`
      select code_hash, to_jsonb(founder_codes)::text as row from founder_codes`;
    expect(rows.filter((row) => sha256(code).equals(row.code_hash))).toHaveLength(1);
    // The code in no form a reader of the table could turn back into it.
    const forms = [
      code,
      Buffer.from(code, 'utf8').toString('hex'),
      Buffer.from(code, 'base64url').toString('hex'),
    ];
    for (const { row } of rows) {
      for (const form of forms) expect(row.includes(form), 'code readable in the row').toBe(false);
    }
  });

  it('[F2.1][A-1] a code is valid for exactly 24 hours from its creation', async () => {
    const code = await newCode();
    const [row] = await db.admin<{ seconds: number; age: number }[]>`
      select extract(epoch from expires_at - created_at)::float8 as seconds,
             extract(epoch from now() - created_at)::float8 as age
      from founder_codes where code_hash = ${sha256(code)}`;
    // One second of tolerance: the two timestamps may come from different clocks.
    expect(Math.abs((row?.seconds ?? 0) - 24 * 3600)).toBeLessThanOrEqual(1);
    // Created now, not back- or post-dated.
    expect(Math.abs(row?.age ?? Infinity)).toBeLessThan(60);
  });

  it('[F2.1][A-5] every run gives a separate code and keeps the earlier ones valid', async () => {
    const before = await countCodes();
    const codes = [await newCode(), await newCode(), await newCode()];
    expect(new Set(codes).size).toBe(3);
    expect(await countCodes()).toBe(before + 3);
    for (const code of codes) {
      const [row] = await db.admin<{ valid: boolean }[]>`
        select expires_at > now() as valid from founder_codes where code_hash = ${sha256(code)}`;
      expect(row).toEqual({ valid: true });
    }
  });

  it('[F2.1][A-1] an unknown or missing command fails with usage and creates nothing', async () => {
    const before = await countCodes();
    for (const args of [[], ['founder'], ['FOUNDER-CODE'], ['founder-code', 'extra']]) {
      const result = await runCli(db.urls.app, args);
      const label = `cli ${args.join(' ')}`;
      expect(result.status, label).toBeGreaterThan(0);
      expect(result.stdout, label).toBe('');
      // Names the command that exists, so the owner knows what to type.
      expect(result.stderr, label).toMatch(/founder-code\b/);
      expect(result.stderr, label).not.toMatch(/ERR_MODULE_NOT_FOUND|MODULE_NOT_FOUND/);
    }
    expect(await countCodes()).toBe(before);
  });

  it('[F2.1][B-9] a failed connection prints neither a code nor the password', async () => {
    const wrong = new URL(db.urls.app);
    wrong.password = randomBytes(18).toString('base64url');
    const result = await runCli(wrong.href, ['founder-code']);
    expect(result.status).toBeGreaterThan(0);
    // A code that was not saved must never look like a working one.
    expect(result.stdout).toBe('');
    expect(result.stderr).toMatch(/password authentication failed|connect|database/i);
    expect(result.stderr).not.toContain(wrong.password);
  });

  it('[F2.1][A-1] a code that could not be saved is not printed', async () => {
    const before = await countCodes();
    await db.owner`revoke insert on founder_codes from myfridge_app`;
    try {
      const result = await runCli(db.urls.app, ['founder-code']);
      expect(result.status).toBeGreaterThan(0);
      expect(result.stdout).toBe('');
      expect(result.stderr).toMatch(/permission denied/);
    } finally {
      await db.owner`grant insert on founder_codes to myfridge_app`;
    }
    expect(await countCodes()).toBe(before);
  });
});

describe('[F2.1][B-2] founder codes under RLS', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let app: Database;
  let a: HouseholdFixture;
  beforeAll(async () => {
    db = getDb();
    app = createDatabase(db.app);
    ({ a } = await twoHouseholds(db.admin));
  });
  beforeEach(async () => {
    await createFounderCode(db.admin);
  });

  /** Every context a request can reach today, the household admin included (D20). */
  const contexts = (): Record<string, <T>(fn: (tx: Tx) => Promise<T>) => Promise<T>> => ({
    'household admin': (fn) => app.withHousehold(a.household.id, a.admin.id, fn),
    'household member': (fn) => app.withHousehold(a.household.id, a.member.id, fn),
    'new household': (fn) => app.withNewHousehold(a.admin.id, fn),
    user: (fn) => app.withUser(a.admin.id, fn),
    login: (fn) => app.withLogin(a.admin.username, fn),
    session: (fn) => app.withSession(a.sessions.admin.tokenHash, fn),
  });

  const allCodes = (): Promise<{ row: string }[]> =>
    db.admin<{ row: string }[]>`
      select to_jsonb(founder_codes)::text as row from founder_codes order by code_hash`;

  it('[F2.1][D20] no request context, not even a household admin, can create a founder code', async () => {
    const before = await allCodes();
    for (const [name, run] of Object.entries(contexts())) {
      const error = await errorOf(
        run((tx) =>
          tx.execute(sql`
            insert into founder_codes (code_hash, expires_at)
            values (${randomBytes(32)}, now() + interval '1 hour')`),
        ),
      );
      expect(error, name).toMatch(/row-level security/);
    }
    const bare = await errorOf(db.app`
      insert into founder_codes (code_hash, expires_at)
      values (${randomBytes(32)}, now() + interval '1 hour')`);
    expect(bare, 'no context').toMatch(/row-level security/);
    expect(await allCodes()).toEqual(before);
  });

  it('[F2.1][B-2] no request context can read, change or delete founder codes, also without WHERE', async () => {
    const before = await allCodes();
    expect(before.length).toBeGreaterThan(0);
    const statements = {
      select: sql`select * from founder_codes`,
      update: sql`update founder_codes set expires_at = now() + interval '10 years'`,
      delete: sql`delete from founder_codes`,
    };
    for (const [name, run] of Object.entries(contexts())) {
      for (const [kind, statement] of Object.entries(statements)) {
        let touched = 0;
        const error = await errorOf(
          run(async (tx) => {
            touched = (await tx.execute(statement)).count;
          }),
        );
        // Either no grant at all, or the policies hide every row; no other error counts.
        expect(error, `${name}: ${kind}`).toMatch(/^$|permission denied/);
        expect(touched, `${name}: ${kind}`).toBe(0);
      }
    }
    expect(await allCodes()).toEqual(before);
  });

  it('[F2.1][B-2] the founder code context sees exactly the code with that hash', async () => {
    const own = await createFounderCode(db.admin);
    await createFounderCode(db.admin);
    const hashes = (hash: Buffer): Promise<string[]> =>
      app.withFounderCode(hash, async (tx) =>
        (await tx.select({ codeHash: founderCodes.codeHash }).from(founderCodes)).map((row) =>
          row.codeHash.toString('hex'),
        ),
      );
    expect(await hashes(own)).toEqual([own.toString('hex')]);
    expect(await hashes(randomBytes(32))).toEqual([]);
  });

  it('[F2.1][B-2] the founder code context sees no row of any other table', async () => {
    const tables = await db.admin<{ name: string }[]>`
      select tablename as name from pg_tables
      where schemaname = 'public' and tablename not in ('founder_codes', 'schema_migrations')`;
    expect(tables.length).toBeGreaterThanOrEqual(6);
    const own = await createFounderCode(db.admin);
    await createInvitation(db.admin, a.household.id);
    await createResetCode(db.admin, a.household.id, a.member.id);
    for (const { name } of tables) {
      const count = sql`select count(*)::int as n from ${sql.identifier(name)}`;
      const [seeded] = await db.admin<{ n: number }[]>`
        select count(*)::int as n from ${db.admin(name)}`;
      expect(seeded?.n, `${name} seeded`).toBeGreaterThan(0);
      const [seen] = await app.withFounderCode(own, (tx) => tx.execute(count));
      expect(seen, name).toEqual({ n: 0 });
    }
  });

  it('[F2.1][B-2] the founder code context creates and uses up only its own code and changes none', async () => {
    const hash = await createFounderCode(db.admin);
    const before = await allCodes();
    const other = await errorOf(
      app.withFounderCode(hash, (tx) =>
        tx.insert(founderCodes).values({ codeHash: randomBytes(32), expiresAt: sql`now()` }),
      ),
    );
    expect(other).toMatch(/row-level security/);
    const extend = sql`update founder_codes set expires_at = now() + interval '10 years'`;
    expect(await errorOf(app.withFounderCode(hash, (tx) => tx.execute(extend)))).toMatch(
      /permission denied/,
    );
    expect(await allCodes()).toEqual(before);

    // Using a code deletes it; without WHERE only the DELETE policy protects the other codes.
    expect(before.length).toBeGreaterThan(1);
    const deleted = await app.withFounderCode(hash, (tx) => tx.delete(founderCodes));
    expect(deleted.count).toBe(1);
    const left = (await allCodes()).map(({ row }) => row);
    expect(left).toEqual(
      before.map(({ row }) => row).filter((row) => !row.includes(hash.toString('hex'))),
    );
    expect(left).toHaveLength(before.length - 1);
  });

  it('[F2.1][A-1] the database itself refuses a code valid for more than 24 hours or post-dated', async () => {
    const insert = (createdAt: SQL | undefined, expiresAt: SQL): Promise<string> => {
      const codeHash = randomBytes(32);
      return errorOf(
        app.withFounderCode(codeHash, (tx) =>
          tx
            .insert(founderCodes)
            .values({ codeHash, expiresAt, ...(createdAt === undefined ? {} : { createdAt }) }),
        ),
      );
    };
    expect(await insert(undefined, sql`now() + interval '24 hours'`)).toBe('');
    for (const expiresAt of [
      sql`now() + interval '24 hours 1 second'`,
      sql`'infinity'::timestamptz`,
      // Already expired when created.
      sql`now()`,
    ]) {
      expect(await insert(undefined, expiresAt)).toMatch(/check constraint/);
    }
    // A later creation time would move the 24 hours with it.
    expect(
      await insert(sql`now() + interval '1 year'`, sql`now() + interval '1 year 1 hour'`),
    ).toMatch(/row-level security/);
  });

  it('[F2.1][B-2] the founder code context rejects a hash that is not 32 bytes before any query', async () => {
    const closed = postgres(db.urls.app, { max: 1, onnotice: () => undefined });
    await closed.end();
    const offline = createDatabase(closed);
    const noop = (): Promise<null> => Promise.resolve(null);
    // Control: a valid hash does reach the (closed) pool.
    expect(await errorOf(offline.withFounderCode(randomBytes(32), noop))).toMatch(
      /CONNECTION_ENDED/,
    );
    for (const size of [0, 31, 33]) {
      expect(await errorOf(offline.withFounderCode(randomBytes(size), noop))).toBe(
        'founder code hash must be 32 bytes',
      );
    }
  });

  it('[F2.1][A-1] only a 32-byte hash fits in the table, not a readable code', async () => {
    for (const size of [0, 16, 31, 33, 64]) {
      expect(
        await errorOf(db.admin`
          insert into founder_codes (code_hash, expires_at)
          values (${randomBytes(size)}, now() + interval '1 hour')`),
        `${String(size)} bytes`,
      ).toMatch(/check constraint/);
    }
  });
});
