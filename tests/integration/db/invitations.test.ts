// PLAN F2.4: invitations under Row-Level Security, and the rule that a membership comes only from
// a valid invitation (SPEC A-6, B-2, D21, D22; PLAN D-F2-2; ADR 0006). Everything here runs as
// myfridge_app, past the API: a mistake there must not open what the policies close.
//
// The context of an invitation (PLAN: "a narrow context of its own") is written straight as
// settings, so the policy is tested and not the helper: app.invitation_token_hash (hex, SHA-256 of
// the token), app.user_id and app.household_id.
import { randomBytes } from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import type { TransactionSql } from 'postgres';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createDatabase, type Database, type Tx } from '../../../apps/api/src/db/context.ts';
import { migrate } from '../../../apps/api/src/db/migrate.ts';
import { memberships } from '../../../apps/api/src/db/schema.ts';
import { errorOf, holdingLocks, useTestDatabase, type TestDatabase } from '../helpers/db.ts';
import {
  createInvitation,
  createUser,
  twoHouseholds,
  type HouseholdFixture,
  type UserRow,
} from '../helpers/fixtures.ts';

const REFUSED = /row-level security/;

describe('[F2.4][A-6] invitations in the database', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let app: Database;
  let a: HouseholdFixture;
  let b: HouseholdFixture;
  let outsider: UserRow;
  let ofA: { id: string; tokenHash: Buffer };
  let ofB: { id: string; tokenHash: Buffer };
  beforeAll(() => {
    db = getDb();
    app = createDatabase(db.app);
  });
  beforeEach(async () => {
    await db.admin`delete from invitations`;
    ({ a, b } = await twoHouseholds(db.admin));
    outsider = await createUser(db.admin);
    ofA = await createInvitation(db.admin, a.household.id);
    ofB = await createInvitation(db.admin, b.household.id);
  });

  const stored = async (): Promise<string[]> =>
    (await db.admin<{ id: string }[]>`select id from invitations`).map((row) => row.id).sort();
  const membersOf = async (userId: string): Promise<string[]> =>
    (
      await db.admin<{ line: string }[]>`
        select household_id || '=' || role as line from memberships where user_id = ${userId}`
    ).map((row) => row.line);

  /** The context of somebody who holds the token with this hash. */
  const holding = <T>(
    { tokenHash, userId, householdId }: { tokenHash: Buffer; userId: string; householdId: string },
    fn: (tx: TransactionSql) => Promise<T>,
  ): Promise<unknown> =>
    db.app.begin(async (tx) => {
      await tx`select set_config('app.invitation_token_hash', ${tokenHash.toString('hex')}, true),
                      set_config('app.user_id', ${userId}, true),
                      set_config('app.household_id', ${householdId}, true)`;
      return fn(tx);
    });
  const join = (
    overrides: Partial<{
      tokenHash: Buffer;
      userId: string;
      householdId: string;
      role: string;
      member: string;
    }> = {},
  ): Promise<string> => {
    const { tokenHash, userId, householdId, role, member } = {
      tokenHash: ofA.tokenHash,
      userId: outsider.id,
      householdId: a.household.id,
      role: 'member',
      member: overrides.userId ?? outsider.id,
      ...overrides,
    };
    return errorOf(
      holding(
        { tokenHash, userId, householdId },
        (tx) => tx`insert into memberships (household_id, user_id, role)
                   values (${householdId}, ${member}, ${role})`,
      ),
    );
  };

  it('[F2.4][A-6] an admin cannot add an existing account without its invitation (D21)', async () => {
    // A valid invitation of the household exists all the time, but nobody has accepted it.
    for (const role of ['member', 'admin'] as const) {
      const added = app.withHousehold(a.household.id, a.admin.id, (tx) =>
        tx.insert(memberships).values({ householdId: a.household.id, userId: outsider.id, role }),
      );
      expect(await errorOf(added), role).toMatch(REFUSED);
    }
    expect(await membersOf(outsider.id)).toEqual([]);
  });

  it('[F2.4][A-7] nobody makes themselves the admin of a household that already exists', async () => {
    // The settings a mistake in the API could leave: the role of admin without a membership.
    const added = db.app.begin(async (tx) => {
      await tx`select set_config('app.household_role', 'admin', true),
                      set_config('app.user_id', ${outsider.id}, true),
                      set_config('app.household_id', ${a.household.id}, true)`;
      await tx`insert into memberships (household_id, user_id, role)
               values (${a.household.id}, ${outsider.id}, 'admin')`;
    });
    expect(await errorOf(added)).toMatch(REFUSED);
    expect(await membersOf(outsider.id)).toEqual([]);
  });

  it('[F2.4][A-6] a valid invitation lets its holder in, once per account (D22)', async () => {
    expect(await join()).toBe('');
    expect(await membersOf(outsider.id)).toEqual([`${a.household.id}=member`]);
    const second = await join({ tokenHash: ofB.tokenHash, householdId: b.household.id });
    expect(second).toMatch(/duplicate key|unique constraint/);
    expect(await membersOf(outsider.id)).toEqual([`${a.household.id}=member`]);
  });

  it('[F2.4][A-7] an invitation gives neither the role of admin, nor another household, nor a place for somebody else', async () => {
    expect(await join({ role: 'admin' }), 'as an admin').toMatch(REFUSED);
    expect(await join({ householdId: b.household.id }), 'another household').toMatch(REFUSED);
    const victim = await createUser(db.admin);
    expect(await join({ member: victim.id }), 'somebody else').toMatch(REFUSED);
    for (const { id } of [outsider, victim]) expect(await membersOf(id)).toEqual([]);
    // Control: the refusals above come from the changed part alone.
    expect(await join()).toBe('');
  });

  it('[F2.4][A-6] an unknown, used up or expired invitation lets nobody in', async () => {
    expect(await join({ tokenHash: randomBytes(32) }), 'unknown').toMatch(REFUSED);
    const expired = await createInvitation(
      db.admin,
      a.household.id,
      new Date(Date.now() - 60 * 1000),
    );
    expect(await join({ tokenHash: expired.tokenHash }), 'expired').toMatch(REFUSED);
    await db.admin`delete from invitations where id = ${ofA.id}`;
    expect(await join(), 'used up').toMatch(REFUSED);
    expect(await membersOf(outsider.id)).toEqual([]);
  });

  it('[F2.4][A-7] whoever waits for a change of members acts with the role after that change', async () => {
    const exclusive = { exclusive: true };
    const own = (id: string) =>
      and(eq(memberships.householdId, a.household.id), eq(memberships.userId, id));
    const changes = {
      member: (tx: Tx, id: string) => tx.update(memberships).set({ role: 'member' }).where(own(id)),
      NotAMemberError: (tx: Tx, id: string) => tx.delete(memberships).where(own(id)),
    };
    for (const [expected, change] of Object.entries(changes)) {
      const { id } = await createUser(db.admin);
      await db.admin`
        insert into memberships (household_id, user_id, role)
        values (${a.household.id}, ${id}, 'admin')`;
      let acting: Promise<string> | undefined;
      await holdingLocks(db.admin, async (_, waiting) => {
        await app.withHousehold(
          a.household.id,
          a.admin.id,
          async (tx) => {
            acting = app
              .withHousehold(
                a.household.id,
                id,
                (_tx, { role }) => Promise.resolve(role),
                exclusive,
              )
              .catch((error: unknown) => (error instanceof Error ? error.name : 'unknown'));
            await waiting(1);
            await change(tx, id);
          },
          exclusive,
        );
      });
      expect(await acting).toBe(expected);
    }
  });

  const idsSeen = async (tx: Tx): Promise<string[]> =>
    [...(await tx.execute<{ id: string }>(sql`select id from invitations`))]
      .map((row) => row.id)
      .sort();

  it('[F2.4][B-2] an admin sees the invitations of the own household, other contexts none', async () => {
    const seen = {
      'admin of A': await app.withHousehold(a.household.id, a.admin.id, idsSeen),
      'admin of B': await app.withHousehold(b.household.id, b.admin.id, idsSeen),
      'member of A': await app.withHousehold(a.household.id, a.member.id, idsSeen),
      'admin of A before choosing a household': await app.withUser(a.admin.id, idsSeen),
      login: await app.withLogin(a.admin.username, idsSeen),
      session: await app.withSession(a.sessions.admin.tokenHash, idsSeen),
      'new household': await app.withNewHousehold(outsider.id, idsSeen),
    };
    expect(seen).toEqual({
      'admin of A': [ofA.id],
      'admin of B': [ofB.id],
      'member of A': [],
      'admin of A before choosing a household': [],
      login: [],
      session: [],
      'new household': [],
    });
  });

  it('[F2.4][B-2] the holder of a token sees and uses up exactly that invitation, also without WHERE', async () => {
    const context = { userId: outsider.id, householdId: a.household.id };
    const seen = await holding(
      { ...context, tokenHash: ofA.tokenHash },
      (tx) => tx`select id from invitations`,
    );
    expect(seen).toEqual([{ id: ofA.id }]);
    await holding({ ...context, tokenHash: randomBytes(32) }, (tx) => tx`delete from invitations`);
    expect(await stored()).toEqual([ofA.id, ofB.id].sort());
    await holding({ ...context, tokenHash: ofA.tokenHash }, (tx) => tx`delete from invitations`);
    expect(await stored()).toEqual([ofB.id]);
  });

  it('[F2.4][B-2] deleting without WHERE: a member revokes nothing, an admin only in the own household', async () => {
    const deleteAll = (tx: Tx): Promise<unknown> => tx.execute(sql`delete from invitations`);
    await app.withHousehold(a.household.id, a.member.id, deleteAll);
    await app.withUser(a.admin.id, deleteAll);
    expect(await stored()).toEqual([ofA.id, ofB.id].sort());
    await app.withHousehold(a.household.id, a.admin.id, deleteAll);
    expect(await stored()).toEqual([ofB.id]);
  });

  it('[F2.4][B-2] only an admin creates an invitation, only to the own household, and nobody changes one', async () => {
    const create = (who: UserRow, householdId: string): Promise<string> =>
      errorOf(
        app.withHousehold(a.household.id, who.id, (tx) =>
          tx.execute(sql`
            insert into invitations (household_id, token_hash, created_at, expires_at)
            values (${householdId}, sha256(gen_random_uuid()::text::bytea), now(),
                    now() + interval '24 hours')`),
        ),
      );
    expect(await create(a.member, a.household.id), 'a member').toMatch(REFUSED);
    expect(await create(a.admin, b.household.id), 'to another household').toMatch(REFUSED);
    expect(await create(a.admin, a.household.id), 'the admin').toBe('');

    // Nobody extends an invitation or moves it to another household.
    for (const change of [
      sql`update invitations set expires_at = now() + interval '1 year'`,
      sql`update invitations set household_id = ${a.household.id}`,
    ]) {
      const error = await errorOf(
        app.withHousehold(a.household.id, a.admin.id, (tx) => tx.execute(change)),
      );
      expect(error).toMatch(/permission denied/);
    }
  });

  it('[F2.4][A-6] an invitation lives at most 24 hours, and never ends before it starts', async () => {
    const lasting = (seconds: number): Promise<string> =>
      errorOf(db.admin`
        insert into invitations (household_id, token_hash, created_at, expires_at)
        values (${a.household.id}, ${randomBytes(32)}, now(),
                now() + ${seconds} * interval '1 second')`);
    const day = 24 * 60 * 60;
    expect(await lasting(day + 1), '24 h and 1 s').toMatch(/check constraint/);
    expect(await lasting(0), 'no time at all').toMatch(/check constraint/);
    expect(await lasting(-1), 'ends before it starts').toMatch(/check constraint/);
    expect(await lasting(day), '24 h').toBe('');
  });

  it('[F2.4][A-6] only a 32-byte hash fits in the table, and one token opens one household', async () => {
    const insert = (tokenHash: Buffer): Promise<string> =>
      errorOf(db.admin`
        insert into invitations (household_id, token_hash, created_at, expires_at)
        values (${a.household.id}, ${tokenHash}, now(), now() + interval '1 hour')`);
    expect(await insert(Buffer.from('czytelny token'))).toMatch(/check constraint/);
    expect(await insert(ofB.tokenHash)).toMatch(/duplicate key/);
    expect(await insert(randomBytes(32))).toBe('');
  });
});
