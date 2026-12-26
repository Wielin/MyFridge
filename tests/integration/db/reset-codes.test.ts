// PLAN F2.5: reset codes under Row-Level Security (SPEC A-9, B-2, D21; ADR 0006). Everything here
// runs as myfridge_app, past the API: a mistake there must not open what the policies close.
import { randomBytes } from 'node:crypto';
import { sql } from 'drizzle-orm';
import type { TransactionSql } from 'postgres';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createDatabase, type Database, type Tx } from '../../../apps/api/src/db/context.ts';
import { migrate } from '../../../apps/api/src/db/migrate.ts';
import { errorOf, holdingLocks, useTestDatabase, type TestDatabase } from '../helpers/db.ts';
import {
  createResetCode,
  createUser,
  twoHouseholds,
  type HouseholdFixture,
  type UserRow,
} from '../helpers/fixtures.ts';

describe('[F2.5][A-9] reset codes in the database', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let app: Database;
  let a: HouseholdFixture;
  let b: HouseholdFixture;
  beforeAll(() => {
    db = getDb();
    app = createDatabase(db.app);
  });
  beforeEach(async () => {
    ({ a, b } = await twoHouseholds(db.admin));
  });

  const codesOf = async (...people: UserRow[]): Promise<string[]> =>
    (
      await db.admin<{ id: string }[]>`
        select user_id as id from password_reset_codes
        where user_id in ${db.admin(people.map(({ id }) => id))}`
    )
      .map(({ id }) => id)
      .sort();
  const create = (by: UserRow, householdId: string, userId: string): Promise<string> =>
    errorOf(
      app.withHousehold(a.household.id, by.id, (tx) =>
        tx.execute(sql`
          insert into password_reset_codes (user_id, household_id, code_hash, created_at, expires_at)
          values (${userId}, ${householdId}, sha256(gen_random_uuid()::text::bytea), now(),
                  now() + interval '15 minutes')`),
      ),
    );

  it('[F2.5][B-2] only an admin makes a code, and only for somebody in the own household', async () => {
    const outsider = await createUser(db.admin);
    const refused = /row-level security|foreign key/;
    expect(await create(a.member, a.household.id, a.member.id), 'a member').toMatch(refused);
    expect(await create(a.member, a.household.id, a.admin.id), 'for the admin').toMatch(refused);
    expect(await create(a.admin, a.household.id, b.member.id), 'somebody in B').toMatch(refused);
    expect(await create(a.admin, b.household.id, b.member.id), 'in B itself').toMatch(refused);
    expect(await create(a.admin, a.household.id, outsider.id), 'no household').toMatch(refused);
    expect(await codesOf(a.admin, a.member, b.admin, b.member, outsider)).toEqual([]);
    expect(await create(a.admin, a.household.id, a.member.id), 'the admin').toBe('');
    expect(await codesOf(a.member)).toEqual([a.member.id]);
  });

  it('[F2.5][D21] an admin cannot make a code that turns TOTP off; only the CLI can (A-10)', async () => {
    for (const target of [a.member, a.admin]) {
      const error = await errorOf(
        app.withHousehold(a.household.id, a.admin.id, (tx) =>
          tx.execute(sql`
            insert into password_reset_codes
              (user_id, household_id, code_hash, created_at, expires_at, clears_totp)
            values (${target.id}, ${a.household.id}, sha256(gen_random_uuid()::text::bytea), now(),
                    now() + interval '15 minutes', true)`),
        ),
      );
      expect(error, target.username).toMatch(/row-level security/);
    }
    expect(await codesOf(a.admin, a.member)).toEqual([]);
  });

  it('[F2.5][A-10] the context of the CLI makes a code only for that admin, and only from now on', async () => {
    const make = (userId: string, delay: string): Promise<string> =>
      errorOf(
        app.withAdminReset(a.admin.username, (tx, { householdId }) =>
          tx.execute(sql`
            insert into password_reset_codes
              (user_id, household_id, code_hash, created_at, expires_at, clears_totp)
            values (${userId}, ${householdId}, sha256(gen_random_uuid()::text::bytea),
                    now() + ${delay}::interval, now() + ${delay}::interval + interval '15 minutes',
                    true)`),
        ),
      );
    expect(await make(a.member.id, '0'), 'somebody else').toMatch(/row-level security/);
    // A post-dated code would live longer than 15 minutes.
    expect(await make(a.admin.id, '1 hour'), 'post-dated').toMatch(/row-level security/);
    expect(await make(a.admin.id, '0'), 'the admin').toBe('');
    expect(await codesOf(a.admin, a.member)).toEqual([a.admin.id]);
  });

  it('[F2.5][B-2] the context of the CLI reaches neither the password nor the sessions of the admin', async () => {
    const seen = await app.withAdminReset(a.admin.username, async (tx) => {
      const count = async (table: string): Promise<number> =>
        [...(await tx.execute(sql`select 1 from ${sql.identifier(table)}`))].length;
      return {
        passwords: await count('user_credentials'),
        counters: await count('login_attempts'),
        sessions: await count('sessions'),
        totp: await count('totp_credentials'),
        backupCodes: await count('backup_codes'),
      };
    });
    expect(seen).toEqual({ passwords: 0, counters: 0, sessions: 0, totp: 0, backupCodes: 0 });
  });

  /** Runs `change` in A while `acting`, started before it, waits for the household. */
  const during = async (
    acting: () => Promise<unknown>,
    change: (tx: Tx) => Promise<unknown>,
  ): Promise<string> => {
    let pending: Promise<string> | undefined;
    await holdingLocks(db.admin, async (_, waiting) => {
      await app.withHousehold(
        a.household.id,
        a.admin.id,
        async (tx) => {
          pending = acting().then(
            () => 'done',
            (error: unknown) => (error instanceof Error ? error.name : 'unknown'),
          );
          await waiting(1);
          await change(tx);
        },
        { exclusive: true },
      );
    });
    return (await pending) ?? 'not started';
  };

  it('[F2.5][A-10] the CLI does not help an admin who loses the role at that moment', async () => {
    const second = await createUser(db.admin);
    await db.admin`
      insert into memberships (household_id, user_id, role)
      values (${a.household.id}, ${second.id}, 'admin')`;
    const result = await during(
      () => app.withAdminReset(second.username, () => Promise.resolve()),
      (tx) => tx.execute(sql`update memberships set role = 'member' where user_id = ${second.id}`),
    );
    expect(result).toBe('NotAnAdminError');
  });

  it('[F2.5][A-9] a code revoked at the moment of being used does not work', async () => {
    const codeHash = await createResetCode(db.admin, a.household.id, a.member.id);
    const result = await during(
      () => app.withPasswordReset(a.member.username, codeHash, () => Promise.resolve()),
      (tx) => tx.execute(sql`delete from password_reset_codes`),
    );
    expect(result).toBe('ResetCodeNotFoundError');
  });

  it('[F2.5][B-2] neither another household, nor a member, nor a login or session sees a code', async () => {
    await createResetCode(db.admin, a.household.id, a.member.id);
    await createResetCode(db.admin, a.household.id, a.admin.id);
    const seen = async (tx: Tx): Promise<number> =>
      [...(await tx.execute(sql`select 1 from password_reset_codes`))].length;
    expect({
      'admin of B': await app.withHousehold(b.household.id, b.admin.id, seen),
      'member of A': await app.withHousehold(a.household.id, a.member.id, seen),
      'member of A before choosing a household': await app.withUser(a.member.id, seen),
      login: await app.withLogin(a.member.username, seen),
      session: await app.withSession(a.sessions.member.tokenHash, seen),
    }).toEqual({
      'admin of B': 0,
      'member of A': 0,
      'member of A before choosing a household': 0,
      login: 0,
      session: 0,
    });
    expect(await codesOf(a.admin, a.member)).toHaveLength(2);
  });

  it('[F2.5][B-2] deleting without WHERE never reaches a code of another household', async () => {
    await createResetCode(db.admin, a.household.id, a.member.id);
    await createResetCode(db.admin, b.household.id, b.member.id);
    await app.withHousehold(a.household.id, a.admin.id, (tx) =>
      tx.execute(sql`delete from password_reset_codes`),
    );
    expect(await codesOf(b.member)).toEqual([b.member.id]);
  });

  it('[F2.5][B-2] deleting without WHERE: who is not an admin deletes no code, a holder only the own one', async () => {
    const ofMember = await createResetCode(db.admin, a.household.id, a.member.id);
    await createResetCode(db.admin, a.household.id, a.admin.id);
    const deleteAll = (tx: Tx): Promise<unknown> =>
      tx.execute(sql`delete from password_reset_codes`);
    await app.withHousehold(a.household.id, a.member.id, deleteAll);
    await app.withUser(a.member.id, deleteAll);
    await app.withLogin(a.member.username, deleteAll);
    await app.withSession(a.sessions.member.tokenHash, deleteAll);
    // The right code with the login of somebody else, written straight as settings.
    const holding = (username: string): Promise<unknown> =>
      db.app.begin(async (tx: TransactionSql) => {
        await tx`select set_config('app.reset_code_hash', ${ofMember.toString('hex')}, true),
                        set_config('app.login_username', ${username}, true)`;
        await tx`delete from password_reset_codes`;
      });
    await holding(a.admin.username);
    expect(await codesOf(a.admin, a.member)).toEqual([a.admin.id, a.member.id].sort());
    await holding(a.member.username);
    expect(await codesOf(a.admin, a.member)).toEqual([a.admin.id]);
  });

  it('[F2.5][A-9] a code lives at most 15 minutes, never ends before it starts, and is a 32-byte hash', async () => {
    const insert = async (seconds: number, hash: Buffer = randomBytes(32)): Promise<string> => {
      const { id } = await createUser(db.admin);
      await db.admin`
        insert into memberships (household_id, user_id, role)
        values (${a.household.id}, ${id}, 'member')`;
      return errorOf(db.admin`
        insert into password_reset_codes (user_id, household_id, code_hash, created_at, expires_at)
        values (${id}, ${a.household.id}, ${hash}, now(),
                now() + ${seconds} * interval '1 second')`);
    };
    expect(await insert(15 * 60 + 1), '15 min and 1 s').toMatch(/check constraint/);
    expect(await insert(0), 'no time at all').toMatch(/check constraint/);
    expect(await insert(-1), 'ends before it starts').toMatch(/check constraint/);
    expect(await insert(60, Buffer.from('czytelny kod')), 'not a hash').toMatch(/check constraint/);
    expect(await insert(15 * 60), '15 min').toBe('');
  });
});
