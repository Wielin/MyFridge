// PLAN F1.2: Row-Level Security and the single access point (SPEC B-2, K2, SPEC §6.1 database
// part). Every query here runs as myfridge_app (or myfridge_owner where stated), through the same
// context helpers the API uses; the superuser only seeds data and reads catalogs.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import postgres from 'postgres';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createDatabase, type Database, type Tx } from '../../../apps/api/src/db/context.ts';
import { migrate } from '../../../apps/api/src/db/migrate.ts';
import {
  auditEvents,
  backupCodes,
  founderCodes,
  householdGrants,
  households,
  loginAttempts,
  memberships,
  sessions,
  totpCredentials,
  userCredentials,
  users,
} from '../../../apps/api/src/db/schema.ts';
import { errorOf, useTestDatabase, type TestDatabase } from '../helpers/db.ts';
import {
  createAuditEvent,
  createFounderCode,
  createInvitation,
  createLoginAttempts,
  createResetCode,
  createSession,
  createUser,
  twoHouseholds,
  type HouseholdFixture,
} from '../helpers/fixtures.ts';

/** Application tables, i.e. every table in public except the migration journal. */
const appTables = async (db: TestDatabase): Promise<string[]> =>
  (
    await db.admin<{ relname: string }[]>`
      select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
      where n.nspname = 'public' and c.relkind in ('r', 'p') and c.relname <> 'schema_migrations'
      order by c.relname`
  ).map((row) => row.relname);

/** Tables without RLS that is both enabled and forced (independent catalog check). */
async function rlsProblems(db: TestDatabase): Promise<string[]> {
  const rows = await db.admin<{ relname: string; enabled: boolean; forced: boolean }[]>`
    select c.relname, c.relrowsecurity as enabled, c.relforcerowsecurity as forced
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind in ('r', 'p') and c.relname <> 'schema_migrations'`;
  return rows
    .filter((row) => !row.enabled || !row.forced)
    .map((row) => `${row.relname}: RLS ${row.enabled ? 'not forced' : 'disabled'}`);
}

const countAs = async (sql: postgres.Sql, table: string): Promise<number> => {
  const [row] = await sql<{ n: number }[]>`select count(*)::int as n from ${sql(table)}`;
  return row?.n ?? -1;
};

const ids = (rows: { id: string }[]): string[] => rows.map((row) => row.id).sort();

describe('[F1.2][B-2] row-level security on every table', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let app: Database;
  let a: HouseholdFixture;
  let b: HouseholdFixture;
  beforeAll(async () => {
    db = getDb();
    app = createDatabase(db.app);
    ({ a, b } = await twoHouseholds(db.admin));
  });

  it('[F1.2][B-2] every application table has RLS enabled and forced', async () => {
    const tables = await appTables(db);
    expect(tables).toEqual([
      'audit_events',
      'backup_codes',
      'founder_codes',
      'household_grants',
      'households',
      'invitations',
      'login_attempts',
      'memberships',
      'password_reset_codes',
      'sessions',
      'totp_credentials',
      'user_credentials',
      'users',
    ]);
    expect(await rlsProblems(db)).toEqual([]);
  });

  it('[F1.2][B-2] the RLS check fails for a table without RLS or without FORCE (negative)', async () => {
    const suffix = randomBytes(4).toString('hex');
    const plain = `f12_plain_${suffix}`;
    const unforced = `f12_unforced_${suffix}`;
    try {
      // Created by the owner, as a careless migration would.
      await db.owner.unsafe(`create table ${plain} (household_id uuid)`);
      await db.owner.unsafe(`create table ${unforced} (household_id uuid)`);
      await db.owner.unsafe(`alter table ${unforced} enable row level security`);
      const problems = await rlsProblems(db);
      expect(problems).toContain(`${plain}: RLS disabled`);
      expect(problems).toContain(`${unforced}: RLS not forced`);
    } finally {
      await db.owner.unsafe(`drop table if exists ${plain}, ${unforced}`);
    }
  });

  it('[F1.2][B-2] without context myfridge_app sees 0 rows in every table', async () => {
    await createFounderCode(db.admin);
    await createInvitation(db.admin, a.household.id);
    await createResetCode(db.admin, a.household.id, a.member.id);
    for (const table of await appTables(db)) {
      expect(await countAs(db.admin, table), `${table} seeded`).toBeGreaterThan(0);
      expect(await countAs(db.app, table), table).toBe(0);
    }
  });

  it('[F1.2][B-2] RLS is forced: the owner role sees 0 rows without context too', async () => {
    await createFounderCode(db.admin);
    await createInvitation(db.admin, a.household.id);
    await createResetCode(db.admin, a.household.id, a.admin.id);
    for (const table of await appTables(db)) {
      expect(await countAs(db.owner, table), table).toBe(0);
    }
  });

  it('[F1.2][B-2] in the context of household A only A is visible, and the same for B', async () => {
    for (const [own, other] of [
      [a, b],
      [b, a],
    ] as const) {
      const seen = await app.withHousehold(own.household.id, own.member.id, async (tx) => ({
        households: ids(await tx.select({ id: households.id }).from(households)),
        members: (
          await tx
            .select({ userId: memberships.userId, householdId: memberships.householdId })
            .from(memberships)
        )
          .map((row) => `${row.householdId}/${row.userId}`)
          .sort(),
        users: ids(await tx.select({ id: users.id }).from(users)),
        sessions: (await tx.select({ userId: sessions.userId }).from(sessions)).map(
          (s) => s.userId,
        ),
        audit: ids(await tx.select({ id: auditEvents.id }).from(auditEvents)),
      }));
      expect(seen.households).toEqual([own.household.id]);
      expect(seen.members).toEqual(
        [`${own.household.id}/${own.admin.id}`, `${own.household.id}/${own.member.id}`].sort(),
      );
      expect(seen.users).toEqual([own.admin.id, own.member.id].sort());
      // A member sees only own sessions, not even those of the household's admin.
      expect(seen.sessions).toEqual([own.member.id]);
      // The admin sees the members' sessions (to sign them out, A-8), never another household's.
      const adminSees = await app.withHousehold(own.household.id, own.admin.id, (tx) =>
        tx.select({ userId: sessions.userId }).from(sessions),
      );
      expect(adminSees.map((row) => row.userId).sort()).toEqual(
        [own.admin.id, own.member.id].sort(),
      );
      expect(seen.audit).toEqual([own.auditEventId]);
      expect(seen.users).not.toContain(other.admin.id);
    }
  });

  it('[F1.2][B-2] rows of another household cannot be inserted, changed or deleted', async () => {
    const outsider = await createUser(db.admin);
    // Each attempt in its own unit of work: a rejected statement aborts its transaction.
    const asAdminOfA = <T>(fn: (tx: Tx) => Promise<T>): Promise<T> =>
      app.withHousehold(a.household.id, a.admin.id, fn);
    const result = {
      membership: await errorOf(
        asAdminOfA((tx) =>
          tx
            .insert(memberships)
            .values({ householdId: b.household.id, userId: outsider.id, role: 'admin' }),
        ),
      ),
      audit: await errorOf(
        asAdminOfA((tx) =>
          tx.insert(auditEvents).values({ householdId: b.household.id, eventType: 'forged.event' }),
        ),
      ),
      renamed: await asAdminOfA((tx) =>
        tx
          .update(households)
          .set({ name: 'Przejęty' })
          .where(eq(households.id, b.household.id))
          .returning({ id: households.id }),
      ),
      promoted: await asAdminOfA((tx) =>
        tx
          .update(memberships)
          .set({ role: 'admin' })
          .where(eq(memberships.userId, b.member.id))
          .returning({ id: memberships.userId }),
      ),
      removed: await asAdminOfA((tx) =>
        tx
          .delete(memberships)
          .where(eq(memberships.householdId, b.household.id))
          .returning({ id: memberships.userId }),
      ),
    };
    expect(result.membership).toMatch(/row-level security/);
    expect(result.audit).toMatch(/row-level security/);
    expect(result.renamed).toEqual([]);
    expect(result.promoted).toEqual([]);
    expect(result.removed).toEqual([]);

    const [bState] = await db.admin<{ name: string; members: number; role: string }[]>`
      select h.name,
        (select count(*)::int from memberships m where m.household_id = h.id) as members,
        (select role from memberships m where m.user_id = ${b.member.id}) as role
      from households h where h.id = ${b.household.id}`;
    expect(bState).toEqual({ name: b.household.name, members: 2, role: 'member' });
  });

  it('[F1.2][A-1] a user cannot read or change another account or its password hash, even in the same household', async () => {
    const asMember = <T>(fn: (tx: Tx) => Promise<T>): Promise<T> =>
      app.withHousehold(a.household.id, a.member.id, fn);
    const result = {
      hashes: await asMember((tx) =>
        tx.select({ userId: userCredentials.userId }).from(userCredentials),
      ),
      changedHash: await asMember((tx) =>
        tx
          .update(userCredentials)
          .set({ passwordHash: 'attacker-hash' })
          .where(eq(userCredentials.userId, a.admin.id))
          .returning({ id: userCredentials.userId }),
      ),
      renamed: await asMember((tx) =>
        tx
          .update(users)
          .set({ displayName: 'Przejęty' })
          .where(eq(users.id, a.admin.id))
          .returning({ id: users.id }),
      ),
      deleted: await asMember((tx) =>
        tx.delete(users).where(eq(users.id, a.admin.id)).returning({ id: users.id }),
      ),
      ownChange: await asMember((tx) =>
        tx
          .update(users)
          .set({ displayName: 'Nowa nazwa' })
          .where(eq(users.id, a.member.id))
          .returning({ id: users.id }),
      ),
    };
    // Household members see each other's accounts, but never each other's password hashes.
    expect(result.hashes).toEqual([{ userId: a.member.id }]);
    expect(result.changedHash).toEqual([]);
    expect(result.renamed).toEqual([]);
    expect(result.deleted).toEqual([]);
    expect(result.ownChange).toEqual([{ id: a.member.id }]);
    const [hash] = await db.admin<{ password_hash: string }[]>`
      select password_hash from user_credentials where user_id = ${a.admin.id}`;
    expect(hash?.password_hash).toBe('argon2id-test-hash');
  });
});

describe('[F1.2][K2] context lives only inside one transaction', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let a: HouseholdFixture;
  beforeAll(async () => {
    db = getDb();
    ({ a } = await twoHouseholds(db.admin));
  });

  it('[F1.2][K2] a pooled connection reused after the transaction has no context', async () => {
    // One connection: the follow-up queries run on exactly the connection that had the context.
    const pool = postgres(db.urls.app, { max: 1, onnotice: () => undefined });
    try {
      const app = createDatabase(pool);
      const inside = await app.withHousehold(a.household.id, a.admin.id, (tx) =>
        tx.select({ id: households.id }).from(households),
      );
      expect(ids(inside)).toEqual([a.household.id]);

      const [after] = await pool<{ household: string | null; user: string | null }[]>`
        select current_setting('app.household_id', true) as household,
               current_setting('app.user_id', true) as user`;
      expect([after?.household ?? '', after?.user ?? '']).toEqual(['', '']);
      expect(await countAs(pool, 'households')).toBe(0);

      // The next unit of work on the same connection, for household B, sees only B.
      const { b } = await twoHouseholds(db.admin);
      const nextUnit = await app.withHousehold(b.household.id, b.admin.id, (tx) =>
        tx.select({ id: households.id }).from(households),
      );
      expect(ids(nextUnit)).toEqual([b.household.id]);

      // A failing unit of work rolls back its changes and leaves no context either.
      const failure = await errorOf(
        app.withHousehold(a.household.id, a.admin.id, async (tx) => {
          await tx
            .update(households)
            .set({ name: 'Zmiana przed błędem' })
            .where(eq(households.id, a.household.id));
          throw new Error('boom');
        }),
      );
      expect(failure).toBe('boom');
      const [name] = await db.admin<{ name: string }[]>`
        select name from households where id = ${a.household.id}`;
      expect(name?.name).toBe(a.household.name);
      expect(await countAs(pool, 'households')).toBe(0);
      expect(await countAs(pool, 'users')).toBe(0);
    } finally {
      await pool.end();
    }
  });

  it('[F1.2][K2] two concurrent contexts on one pool do not see each other', async () => {
    const pool = postgres(db.urls.app, { max: 2, onnotice: () => undefined });
    try {
      const app = createDatabase(pool);
      const { b } = await twoHouseholds(db.admin);
      const look = (fixture: HouseholdFixture): Promise<string[]> =>
        app.withHousehold(fixture.household.id, fixture.admin.id, async (tx) => {
          await tx.execute('select pg_sleep(0.05)');
          return ids(await tx.select({ id: households.id }).from(households));
        });
      const [seenA, seenB] = await Promise.all([look(a), look(b)]);
      expect(seenA).toEqual([a.household.id]);
      expect(seenB).toEqual([b.household.id]);
    } finally {
      await pool.end();
    }
  });

  it('[F1.2][B-2] context helpers reject malformed identifiers before any query', async () => {
    // A closed pool: whatever reaches the database fails with CONNECTION_ENDED, so the helper's
    // own message proves that no query was attempted.
    const closed = postgres(db.urls.app, { max: 1, onnotice: () => undefined });
    await closed.end();
    const app = createDatabase(closed);
    const noop = (): Promise<null> => Promise.resolve(null);
    expect(await errorOf(app.withUser(a.admin.id, noop))).toMatch(/CONNECTION_ENDED/);

    for (const bad of ['not-a-uuid', '', "'; drop table users; --", `${a.household.id}0`]) {
      expect(await errorOf(app.withHousehold(bad, a.admin.id, noop)), bad).toBe(
        'householdId must be a UUID',
      );
      expect(await errorOf(app.withHousehold(a.household.id, bad, noop)), bad).toBe(
        'userId must be a UUID',
      );
      expect(await errorOf(app.withNewHousehold(bad, noop)), bad).toBe('userId must be a UUID');
      expect(await errorOf(app.withUser(bad, noop)), bad).toBe('userId must be a UUID');
    }
    for (const bad of ['Ala Kot', 'Ala', 'ab', 'a'.repeat(33), '.ala', "ala'--"]) {
      expect(await errorOf(app.withLogin(bad, noop)), bad).toBe('invalid username');
    }
    expect(await errorOf(app.withSession(randomBytes(16), noop))).toMatch(/must be 32 bytes/);
  });
});

describe('[F1.2][B-2] narrow contexts: login, session, user', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let app: Database;
  let a: HouseholdFixture;
  let b: HouseholdFixture;
  beforeAll(async () => {
    db = getDb();
    app = createDatabase(db.app);
    ({ a, b } = await twoHouseholds(db.admin));
  });

  it('[F1.2][A-1] the login context sees exactly the user with that login and nothing else', async () => {
    const seen = await app.withLogin(a.admin.username, async (tx) => ({
      users: await tx.select({ id: users.id }).from(users),
      credentials: await tx
        .select({ id: userCredentials.userId, hash: userCredentials.passwordHash })
        .from(userCredentials),
      households: await tx.select({ id: households.id }).from(households),
      memberships: await tx.select({ id: memberships.userId }).from(memberships),
      sessions: await tx.select({ id: sessions.userId }).from(sessions),
    }));
    expect(seen.users).toEqual([{ id: a.admin.id }]);
    expect(seen.credentials).toEqual([{ id: a.admin.id, hash: 'argon2id-test-hash' }]);
    expect(seen).toMatchObject({ households: [], memberships: [], sessions: [] });
    expect(await app.withLogin('nobody', (tx) => tx.select().from(users))).toEqual([]);
  });

  it('[F1.2][A-1] registration inserts only the account named in the login context', async () => {
    const username = `nowy${randomBytes(3).toString('hex')}`;
    const created = await app.withLogin(username, (tx) =>
      tx
        .insert(users)
        .values({ username, displayName: 'Nowy' })
        .returning({ id: users.id, username: users.username }),
    );
    expect(created).toEqual([{ id: expect.any(String) as string, username }]);
    const newId = created[0]?.id ?? '';
    // The new account's credentials are written in the same login context.
    await app.withLogin(username, (tx) =>
      tx.insert(userCredentials).values({ userId: newId, passwordHash: 'nowy-hash' }),
    );
    expect(
      await errorOf(
        app.withLogin(username, (tx) =>
          tx.insert(userCredentials).values({ userId: a.admin.id, passwordHash: 'obcy-hash' }),
        ),
      ),
    ).toMatch(/row-level security/);
    const other = await errorOf(
      app.withLogin(username, (tx) =>
        tx.insert(users).values({ username: `${username}x`, displayName: 'Obcy' }),
      ),
    );
    expect(other).toMatch(/row-level security/);
  });

  it('[F1.2][A-1] the session context sees only the session with that hash', async () => {
    const seen = await app.withSession(a.sessions.member.tokenHash, async (tx) => ({
      sessions: await tx.select({ userId: sessions.userId }).from(sessions),
      users: await tx.select({ id: users.id }).from(users),
    }));
    expect(seen).toEqual({ sessions: [{ userId: a.member.id }], users: [] });
    expect(await app.withSession(randomBytes(32), (tx) => tx.select().from(sessions))).toEqual([]);
  });

  it('[F1.2][B-2] the user context sees own memberships and their households only', async () => {
    // One account, at most one household (D22): separate people in A and in B.
    for (const own of [a, b]) {
      const seen = await app.withUser(own.member.id, async (tx) => ({
        households: ids(await tx.select({ id: households.id }).from(households)),
        memberships: await tx
          .select({ householdId: memberships.householdId, userId: memberships.userId })
          .from(memberships),
        users: ids(await tx.select({ id: users.id }).from(users)),
      }));
      expect(seen.households).toEqual([own.household.id]);
      expect(seen.memberships).toEqual([{ householdId: own.household.id, userId: own.member.id }]);
      expect(seen.users).toEqual([own.member.id]);
    }

    const alone = await createUser(db.admin);
    const nothing = await app.withUser(alone.id, async (tx) => ({
      households: ids(await tx.select({ id: households.id }).from(households)),
      memberships: await tx.select({ userId: memberships.userId }).from(memberships),
    }));
    expect(nothing).toEqual({ households: [], memberships: [] });
  });

  it('[F1.2][A-7] a user cannot promote their own membership outside a household context', async () => {
    // withUser shows the user's own memberships (to choose a household), but never allows
    // changing them: role changes happen only in the household's context, behind the admin check.
    const promoted = await app.withUser(a.member.id, (tx) =>
      tx
        .update(memberships)
        .set({ role: 'admin' })
        .where(eq(memberships.userId, a.member.id))
        .returning({ id: memberships.userId }),
    );
    expect(promoted).toEqual([]);
    const [row] = await db.admin<{ role: string }[]>`
      select role from memberships where user_id = ${a.member.id}`;
    expect(row?.role).toBe('member');
  });

  it('[F1.2][A-5] a household is created only under its own new id and by a signed-in user', async () => {
    const creator = await createUser(db.admin);
    const otherId = randomUUID();
    expect(
      await errorOf(
        app.withNewHousehold(creator.id, (tx) =>
          tx.insert(households).values({ id: otherId, name: 'Obcy dom' }),
        ),
      ),
    ).toMatch(/row-level security/);
    expect(
      await errorOf(
        app.withLogin(creator.username, (tx) =>
          tx.insert(households).values({ id: otherId, name: 'Bez sesji' }),
        ),
      ),
    ).toMatch(/row-level security/);
    const [count] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from households where id = ${otherId}`;
    expect(count?.n).toBe(0);
  });

  it('[F1.2][A-5] creating a household needs its id, the admin role and a user in the context', async () => {
    // Straight against the policy: the helpers never produce these incomplete contexts.
    const creator = await createUser(db.admin);
    const createWith = (role: string, userId: string): Promise<string> => {
      const id = randomUUID();
      return errorOf(
        db.app.begin(async (tx) => {
          await tx`select set_config('app.household_id', ${id}, true),
                          set_config('app.household_role', ${role}, true),
                          set_config('app.user_id', ${userId}, true)`;
          await tx`insert into households (id, name) values (${id}, 'Dom')`;
        }),
      );
    };
    expect(await createWith('admin', '')).toMatch(/row-level security/);
    expect(await createWith('member', creator.id)).toMatch(/row-level security/);
    expect(await createWith('', creator.id)).toMatch(/row-level security/);
    // Control: the complete context works, so the refusals above come from the missing part.
    expect(await createWith('admin', creator.id)).toBe('');
  });

  it('[F1.2][A-5] a new household and its first admin are created together', async () => {
    const creator = await createUser(db.admin);
    const householdId = await app.withNewHousehold(creator.id, async (tx, id) => {
      await tx.insert(households).values({ id, name: 'Nowy dom' });
      await tx.insert(memberships).values({ householdId: id, userId: creator.id, role: 'admin' });
      return id;
    });
    const [row] = await db.admin<{ role: string }[]>`
      select role from memberships where household_id = ${householdId} and user_id = ${creator.id}`;
    expect(row?.role).toBe('admin');
    // From now on the creator works in it through the normal, verified context.
    const role = await app.withHousehold(householdId, creator.id, (_tx, member) =>
      Promise.resolve(member.role),
    );
    expect(role).toBe('admin');
  });
});

describe('[F1.2][D-4] audit log under RLS', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let app: Database;
  let a: HouseholdFixture;
  beforeAll(async () => {
    db = getDb();
    app = createDatabase(db.app);
    ({ a } = await twoHouseholds(db.admin));
  });

  it('[F1.2][D-4] events without a household can be written but not read back by the app', async () => {
    const id = randomUUID();
    await app.withHousehold(a.household.id, a.admin.id, (tx) =>
      tx.insert(auditEvents).values({ id, householdId: null, eventType: 'auth.login_failed' }),
    );
    const [stored] = await db.admin<{ household_id: string | null }[]>`
      select household_id from audit_events where id = ${id}`;
    expect(stored).toEqual({ household_id: null });

    const visible = await app.withHousehold(a.household.id, a.admin.id, (tx) =>
      tx.select({ id: auditEvents.id }).from(auditEvents),
    );
    expect(ids(visible)).toEqual([a.auditEventId]);
  });

  it('[F1.2][D-4] the owner deletes only events older than the 90-day retention', async () => {
    const daysAgo = (days: number): Date => new Date(Date.now() - days * 24 * 60 * 60 * 1000);
    const fresh = await createAuditEvent(db.admin, a.household.id);
    const day89 = await createAuditEvent(db.admin, a.household.id, { occurredAt: daysAgo(89) });
    const day91 = await createAuditEvent(db.admin, a.household.id, { occurredAt: daysAgo(91) });
    const visible = await db.owner<{ id: string }[]>`
      select id from audit_events where id in (${fresh}, ${day89}, ${day91})`;
    expect(ids(visible)).toEqual([day91]);
    const deleted = await db.owner<{ id: string }[]>`
      delete from audit_events where id in (${fresh}, ${day89}, ${day91}) returning id`;
    expect(ids(deleted)).toEqual([day91]);
    const [kept] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from audit_events where id in (${fresh}, ${day89})`;
    expect(kept?.n).toBe(2);
  });
});

describe('[F1.2][A-7] membership is verified and roles are enforced in the database', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let app: Database;
  let a: HouseholdFixture;
  let b: HouseholdFixture;
  beforeAll(async () => {
    db = getDb();
    app = createDatabase(db.app);
    ({ a, b } = await twoHouseholds(db.admin));
  });

  const as =
    (fixture: HouseholdFixture, who: 'admin' | 'member') =>
    <T>(fn: (tx: Tx) => Promise<T>): Promise<T> =>
      app.withHousehold(fixture.household.id, fixture[who].id, fn);

  it('[F1.2][B-2] withHousehold refuses a user who is not a member of that household', async () => {
    // Defence against an API bug that takes the household id from the request (B-1).
    expect(
      await errorOf(
        app.withHousehold(b.household.id, a.admin.id, (tx) => tx.select().from(households)),
      ),
    ).toMatch(/not a member/);
    expect(
      await errorOf(
        app.withHousehold(b.household.id, a.admin.id, (tx) =>
          tx.insert(memberships).values({
            householdId: b.household.id,
            userId: a.admin.id,
            role: 'admin',
          }),
        ),
      ),
    ).toMatch(/not a member/);
    const [count] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from memberships where household_id = ${b.household.id}`;
    expect(count?.n).toBe(2);
  });

  it('[F1.2][B-2] in the context of one household nothing of the other one is visible', async () => {
    // One account, at most one household (D22): separate people in A and in B.
    for (const own of [a, b]) {
      const newcomer = await createUser(db.admin);
      await db.admin`insert into memberships (household_id, user_id, role)
                     values (${own.household.id}, ${newcomer.id}, 'member')`;
      const seen = await app.withHousehold(own.household.id, newcomer.id, async (tx) => ({
        memberships: (
          await tx
            .select({ householdId: memberships.householdId, userId: memberships.userId })
            .from(memberships)
        )
          .map((m) => `${m.householdId}/${m.userId}`)
          .sort(),
        users: ids(await tx.select({ id: users.id }).from(users)),
        audit: ids(await tx.select({ id: auditEvents.id }).from(auditEvents)),
      }));
      const people = [own.admin.id, own.member.id, newcomer.id];
      expect(seen.memberships).toEqual(people.map((id) => `${own.household.id}/${id}`).sort());
      expect(seen.users).toEqual([...people].sort());
      expect(seen.audit).toEqual([own.auditEventId]);
      await db.admin`delete from memberships where user_id = ${newcomer.id}`;
    }
  });

  /** Creates a household the way the API does (A-5). */
  const newHousehold = (userId: string, name: string): Promise<string> =>
    app.withNewHousehold(userId, async (tx, id) => {
      await tx.insert(households).values({ id, name });
      await tx.insert(memberships).values({ householdId: id, userId, role: 'admin' });
      return id;
    });
  const membershipsOf = async (userId: string): Promise<number> => {
    const [row] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from memberships where user_id = ${userId}`;
    return row?.n ?? -1;
  };

  it('[F2.2][A-5] the database refuses a second household for the same account (D22)', async () => {
    const taken = /duplicate key|unique constraint/;
    for (const { id } of [a.admin, a.member]) {
      expect(await errorOf(newHousehold(id, 'Drugi dom'))).toMatch(taken);
      // Nor does the admin of another household pull the account in: an admin adds nobody
      // directly (D21, PLAN D-F2-2). The unique key on the way in by invitation is tested in
      // invitations.test.ts.
      const pulled = as(
        b,
        'admin',
      )((tx) =>
        tx.insert(memberships).values({ householdId: b.household.id, userId: id, role: 'member' }),
      );
      expect(await errorOf(pulled)).toMatch(/row-level security/);
      expect(await membershipsOf(id)).toBe(1);
    }
    const [left] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from households where name = 'Drugi dom'`;
    expect(left?.n, 'half a household').toBe(0);
  });

  it('[F2.2][A-5] of two simultaneous households for one account the database keeps one (D22)', async () => {
    const creator = await createUser(db.admin);
    const results = await Promise.all(
      ['Równoległy 1', 'Równoległy 2'].map((name) => errorOf(newHousehold(creator.id, name))),
    );
    expect(results.filter((error) => error === '')).toHaveLength(1);
    expect(results.filter((error) => /duplicate key|unique constraint/.test(error))).toHaveLength(
      1,
    );
    expect(await membershipsOf(creator.id)).toBe(1);
  });

  it('[F1.2][A-7] a member cannot manage members, rename or delete the household', async () => {
    const outsider = await createUser(db.admin);
    const asMember = as(a, 'member');
    const result = {
      add: await errorOf(
        asMember((tx) =>
          tx
            .insert(memberships)
            .values({ householdId: a.household.id, userId: outsider.id, role: 'member' }),
        ),
      ),
      promoteSelf: await asMember((tx) =>
        tx
          .update(memberships)
          .set({ role: 'admin' })
          .where(eq(memberships.userId, a.member.id))
          .returning({ id: memberships.userId }),
      ),
      removeAdmin: await asMember((tx) =>
        tx
          .delete(memberships)
          .where(eq(memberships.userId, a.admin.id))
          .returning({ id: memberships.userId }),
      ),
      rename: await asMember((tx) =>
        tx
          .update(households)
          .set({ name: 'Zmiana domownika' })
          .where(eq(households.id, a.household.id))
          .returning({ id: households.id }),
      ),
      deleteHousehold: await asMember((tx) =>
        tx
          .delete(households)
          .where(eq(households.id, a.household.id))
          .returning({ id: households.id }),
      ),
      signOutAdmin: await asMember((tx) =>
        tx
          .delete(sessions)
          .where(eq(sessions.userId, a.admin.id))
          .returning({ id: sessions.userId }),
      ),
    };
    expect(result.add).toMatch(/row-level security/);
    expect(result).toMatchObject({
      promoteSelf: [],
      removeAdmin: [],
      rename: [],
      deleteHousehold: [],
      signOutAdmin: [],
    });
    const [state] = await db.admin<{ name: string; roles: string; sessions: number }[]>`
      select h.name,
        (select string_agg(m.role, ',' order by m.role) from memberships m
          where m.household_id = h.id and m.user_id in (${a.admin.id}, ${a.member.id})) as roles,
        (select count(*)::int from sessions s where s.user_id = ${a.admin.id}) as sessions
      from households h where h.id = ${a.household.id}`;
    expect(state).toEqual({ name: a.household.name, roles: 'admin,member', sessions: 1 });
  });

  it('[F1.2][A-8] an admin manages members and signs out a member; a member can leave', async () => {
    const newcomer = await createUser(db.admin);
    const leaver = await createUser(db.admin);
    const asAdmin = as(b, 'admin');
    // D21, PLAN D-F2-2: members come only by invitation, never added by the admin.
    const added = asAdmin((tx) =>
      tx
        .insert(memberships)
        .values({ householdId: b.household.id, userId: newcomer.id, role: 'member' }),
    );
    expect(await errorOf(added)).toMatch(/row-level security/);
    for (const { id } of [newcomer, leaver]) {
      await db.admin`insert into memberships (household_id, user_id, role)
                     values (${b.household.id}, ${id}, 'member')`;
    }
    const promoted = await asAdmin((tx) =>
      tx
        .update(memberships)
        .set({ role: 'admin' })
        .where(eq(memberships.userId, newcomer.id))
        .returning({ role: memberships.role }),
    );
    expect(promoted).toEqual([{ role: 'admin' }]);
    // A-8: the admin ends the member's sessions (before removing the membership).
    const signedOut = await asAdmin((tx) =>
      tx
        .delete(sessions)
        .where(eq(sessions.userId, b.member.id))
        .returning({ id: sessions.userId }),
    );
    expect(signedOut).toEqual([{ id: b.member.id }]);

    const left = await app.withHousehold(b.household.id, leaver.id, (tx) =>
      tx
        .delete(memberships)
        .where(eq(memberships.userId, leaver.id))
        .returning({ id: memberships.userId }),
    );
    expect(left).toEqual([{ id: leaver.id }]);
  });

  it('[F1.2][A-5] creating a household cannot pull in another user', async () => {
    const creator = await createUser(db.admin);
    const victim = await createUser(db.admin);
    // Security review F1.2: the admin role of withNewHousehold covers only the creator.
    expect(
      await errorOf(
        app.withNewHousehold(creator.id, async (tx, id) => {
          await tx.insert(households).values({ id, name: 'Pułapka' });
          await tx
            .insert(memberships)
            .values({ householdId: id, userId: creator.id, role: 'admin' });
          await tx
            .insert(memberships)
            .values({ householdId: id, userId: victim.id, role: 'member' });
        }),
      ),
    ).toMatch(/row-level security/);
    const [count] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from memberships where user_id = ${victim.id}`;
    expect(count?.n).toBe(0);
  });

  it('[F1.2][A-7] only an admin deletes a household, and only their own', async () => {
    const creator = await createUser(db.admin);
    const ownId = await app.withNewHousehold(creator.id, async (tx, id) => {
      await tx.insert(households).values({ id, name: 'Do usunięcia' });
      await tx.insert(memberships).values({ householdId: id, userId: creator.id, role: 'admin' });
      return id;
    });
    const foreign = await as(
      a,
      'admin',
    )((tx) =>
      tx
        .delete(households)
        .where(eq(households.id, b.household.id))
        .returning({ id: households.id }),
    );
    expect(foreign).toEqual([]);
    const own = await app.withHousehold(ownId, creator.id, (tx) =>
      tx.delete(households).where(eq(households.id, ownId)).returning({ id: households.id }),
    );
    expect(own).toEqual([{ id: ownId }]);
    const [left] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from households where id in (${ownId}, ${b.household.id})`;
    expect(left?.n).toBe(1);
  });

  it('[F1.2][A-1] sessions: no session for someone else, no touching sessions of another household', async () => {
    const asAdminOfA = as(a, 'admin');
    const result = {
      forge: await errorOf(
        asAdminOfA((tx) =>
          tx.insert(sessions).values({
            tokenHash: randomBytes(32),
            userId: b.admin.id,
            expiresAt: new Date(Date.now() + 86_400_000),
          }),
        ),
      ),
      deleteForeign: await asAdminOfA((tx) =>
        tx
          .delete(sessions)
          .where(eq(sessions.userId, b.member.id))
          .returning({ id: sessions.userId }),
      ),
      extendForeign: await asAdminOfA((tx) =>
        tx
          .update(sessions)
          .set({ expiresAt: new Date(Date.now() + 365 * 86_400_000) })
          .where(eq(sessions.userId, b.admin.id))
          .returning({ id: sessions.userId }),
      ),
      own: await asAdminOfA((tx) =>
        tx
          .insert(sessions)
          .values({
            tokenHash: randomBytes(32),
            userId: a.admin.id,
            expiresAt: new Date(Date.now() + 86_400_000),
          })
          .returning({ id: sessions.userId }),
      ),
    };
    expect(result.forge).toMatch(/row-level security/);
    expect(result.deleteForeign).toEqual([]);
    expect(result.extendForeign).toEqual([]);
    expect(result.own).toEqual([{ id: a.admin.id }]);
  });

  it('[F1.2][A-1] a statement without WHERE touches only the sessions the context may see', async () => {
    // Without WHERE only the UPDATE/DELETE policy applies (no SELECT policy), so these
    // policies must be tight on their own.
    const lone = await createUser(db.admin);
    await db.admin`insert into memberships (household_id, user_id, role)
                   values (${a.household.id}, ${lone.id}, 'member')`;
    await createSession(db.admin, lone.id);
    await createSession(db.admin, lone.id);
    const asLone = <T>(fn: (tx: Tx) => Promise<T>): Promise<T> =>
      app.withHousehold(a.household.id, lone.id, fn);
    const [before] = await db.admin<{ n: number }[]>`select count(*)::int as n from sessions`;

    const far = new Date(Date.now() + 365 * 86_400_000);
    await asLone((tx) => tx.update(sessions).set({ expiresAt: far }));
    const extended = await db.admin<{ user_id: string }[]>`
      select user_id from sessions where expires_at > now() + interval '300 days'`;
    expect(extended.map((row) => row.user_id)).toEqual([lone.id, lone.id]);

    await asLone((tx) => tx.delete(sessions));
    const [after] = await db.admin<{ n: number; mine: number }[]>`
      select count(*)::int as n,
             count(*) filter (where user_id = ${lone.id})::int as mine
      from sessions`;
    expect(after).toEqual({ n: (before?.n ?? 0) - 2, mine: 0 });
  });

  it('[F1.2][A-1] signing out deletes exactly the session of the token', async () => {
    const loggedOut = await app.withSession(a.sessions.member.tokenHash, (tx) =>
      tx
        .delete(sessions)
        .where(eq(sessions.tokenHash, a.sessions.member.tokenHash))
        .returning({ id: sessions.userId }),
    );
    expect(loggedOut).toEqual([{ id: a.member.id }]);
    const tryOthers = await app.withSession(a.sessions.admin.tokenHash, (tx) =>
      tx.delete(sessions).where(eq(sessions.userId, b.admin.id)).returning({ id: sessions.userId }),
    );
    expect(tryOthers).toEqual([]);
  });

  it('[F1.2][D-4] an audit event cannot name someone else as its author', async () => {
    expect(
      await errorOf(
        as(
          a,
          'member',
        )((tx) =>
          tx.insert(auditEvents).values({
            householdId: a.household.id,
            actorUserId: a.admin.id,
            eventType: 'member.removed',
          }),
        ),
      ),
    ).toMatch(/row-level security/);
    await as(
      a,
      'member',
    )((tx) =>
      tx.insert(auditEvents).values({
        householdId: a.household.id,
        actorUserId: a.member.id,
        eventType: 'stock.consumed',
      }),
    );
  });
});

describe('[F1.2][B-2] UPDATE and DELETE policies hold on their own', () => {
  // A statement without WHERE is not covered by the SELECT policy (ADR 0006), so a loose UPDATE
  // or DELETE policy shows only here: a WHERE on foreign rows would hide the mistake. Results are
  // read back as the superuser. Every test seeds its own households.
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

  const inA = <T>(who: 'admin' | 'member', fn: (tx: Tx) => Promise<T>): Promise<T> =>
    app.withHousehold(a.household.id, a[who].id, fn);

  /** Everything the statements below could damage, as sorted "key=value" lines. */
  const snapshot = async (): Promise<Record<string, string[]>> => {
    const lines = async (query: Promise<{ line: string }[]>): Promise<string[]> =>
      (await query).map((row) => row.line).sort();
    return {
      households: await lines(
        db.admin<{ line: string }[]>`select id || '=' || name as line from households`,
      ),
      memberships: await lines(
        db.admin<{ line: string }[]>`
          select household_id || '/' || user_id || '=' || role as line from memberships`,
      ),
      users: await lines(
        db.admin<{ line: string }[]>`select id || '=' || display_name as line from users`,
      ),
      credentials: await lines(
        db.admin<{ line: string }[]>`
          select user_id || '=' || password_hash as line from user_credentials`,
      ),
      sessions: await lines(
        db.admin<{ line: string }[]>`
          select encode(token_hash, 'hex') || '/' || user_id || '=' || expires_at as line
          from sessions`,
      ),
    };
  };
  const without = (lines: string[] | undefined, part: string): string[] =>
    (lines ?? []).filter((line) => !line.includes(part));

  it('[F1.2][A-7] changing roles without WHERE changes only the current household, and only for an admin', async () => {
    const before = await snapshot();
    await inA('member', (tx) => tx.update(memberships).set({ role: 'admin' }));
    expect(await snapshot()).toEqual(before);

    await inA('admin', (tx) => tx.update(memberships).set({ role: 'admin' }));
    const after = await snapshot();
    expect(after.memberships).toContain(`${a.household.id}/${a.member.id}=admin`);
    expect(without(after.memberships, a.household.id)).toEqual(
      without(before.memberships, a.household.id),
    );
  });

  it('[F1.2][A-8] removing members without WHERE: a member removes only themselves, an admin only the current household', async () => {
    const before = await snapshot();
    await inA('member', (tx) => tx.delete(memberships));
    expect((await snapshot()).memberships).toEqual(
      without(before.memberships, `${a.household.id}/${a.member.id}`),
    );

    await inA('admin', (tx) => tx.delete(memberships));
    expect((await snapshot()).memberships).toEqual(without(before.memberships, a.household.id));
  });

  it('[F1.2][A-7] renaming or deleting households without WHERE touches only the current one, and only for an admin', async () => {
    const before = await snapshot();
    await inA('member', (tx) => tx.update(households).set({ name: 'Przejęty' }));
    await inA('member', (tx) => tx.delete(households));
    expect(await snapshot()).toEqual(before);

    await inA('admin', (tx) => tx.update(households).set({ name: 'Nowa nazwa' }));
    const renamed = await snapshot();
    expect(renamed.households).toContain(`${a.household.id}=Nowa nazwa`);
    expect(without(renamed.households, a.household.id)).toEqual(
      without(before.households, a.household.id),
    );

    await inA('admin', (tx) => tx.delete(households));
    const deleted = await snapshot();
    expect(deleted.households).toEqual(without(before.households, a.household.id));
    expect(deleted.memberships).toEqual(without(before.memberships, a.household.id));
  });

  it('[F1.2][A-1] changing or deleting password hashes without WHERE touches only the own one, also for an admin', async () => {
    const before = await snapshot();
    await inA('admin', (tx) => tx.update(userCredentials).set({ passwordHash: 'new-hash' }));
    const changed = await snapshot();
    expect(changed.credentials).toContain(`${a.admin.id}=new-hash`);
    expect(without(changed.credentials, a.admin.id)).toEqual(
      without(before.credentials, a.admin.id),
    );

    await inA('admin', (tx) => tx.delete(userCredentials));
    expect((await snapshot()).credentials).toEqual(without(before.credentials, a.admin.id));
  });

  it('[F1.2][A-11] changing or deleting accounts without WHERE touches only the own one, also for an admin', async () => {
    const before = await snapshot();
    await inA('admin', (tx) => tx.update(users).set({ displayName: 'Nowa nazwa' }));
    const changed = await snapshot();
    expect(changed.users).toContain(`${a.admin.id}=Nowa nazwa`);
    expect(without(changed.users, a.admin.id)).toEqual(without(before.users, a.admin.id));

    await inA('admin', (tx) => tx.delete(users));
    expect((await snapshot()).users).toEqual(without(before.users, a.admin.id));
  });

  it('[F1.2][A-8] an admin without WHERE extends only own sessions and signs out only members of the current household', async () => {
    const before = await snapshot();
    await inA('admin', (tx) =>
      tx.update(sessions).set({ expiresAt: new Date('2099-01-01T00:00:00Z') }),
    );
    const extended = await snapshot();
    expect(extended.sessions).not.toEqual(before.sessions);
    expect(without(extended.sessions, a.admin.id)).toEqual(without(before.sessions, a.admin.id));

    await inA('admin', (tx) => tx.delete(sessions));
    expect((await snapshot()).sessions).toEqual(
      without(without(before.sessions, a.admin.id), a.member.id),
    );
  });

  it('[F1.2][A-7] an admin of A has no rights in B, even when naming it in WHERE', async () => {
    // One account, at most one household (D22), so B is not even visible from the context of A.
    const before = await snapshot();
    const visible = await inA('admin', (tx) =>
      tx.select({ id: households.id }).from(households).where(eq(households.id, b.household.id)),
    );
    expect(visible).toEqual([]);

    const inB = and(
      eq(memberships.householdId, b.household.id),
      eq(memberships.userId, b.member.id),
    );
    await inA('admin', (tx) => tx.update(memberships).set({ role: 'admin' }).where(inB));
    await inA('admin', (tx) => tx.delete(memberships).where(inB));
    await inA('admin', (tx) =>
      tx.update(households).set({ name: 'Przejęty' }).where(eq(households.id, b.household.id)),
    );
    await inA('admin', (tx) => tx.delete(households).where(eq(households.id, b.household.id)));
    expect(await snapshot()).toEqual(before);
  });

  it('[F1.2][A-1] nobody creates a session for another member of the same household', async () => {
    const before = await snapshot();
    const forge = (who: 'admin' | 'member', victim: string): Promise<string> =>
      errorOf(
        inA(who, (tx) =>
          tx.insert(sessions).values({
            tokenHash: randomBytes(32),
            userId: victim,
            expiresAt: new Date(Date.now() + 86_400_000),
          }),
        ),
      );
    expect(await forge('member', a.admin.id)).toMatch(/row-level security/);
    expect(await forge('admin', a.member.id)).toMatch(/row-level security/);
    expect(await snapshot()).toEqual(before);
  });
});

describe('[F2.1][B-2] registration, the right to create a household and login counters', () => {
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

  const grants = async (): Promise<string[]> =>
    (await db.admin<{ user_id: string }[]>`select user_id from household_grants`)
      .map((row) => row.user_id)
      .sort();
  const counters = async (): Promise<string[]> =>
    (
      await db.admin<{ line: string }[]>`
        select encode(key_hash, 'hex') || '=' || failures as line from login_attempts`
    )
      .map((row) => row.line)
      .sort();
  const codes = async (): Promise<string[]> =>
    (
      await db.admin<{ hash: string }[]>`
        select encode(code_hash, 'hex') as hash from founder_codes`
    )
      .map((row) => row.hash)
      .sort();

  /** Contexts of somebody signed in; the admin of a household is the strongest. */
  const signedIn = (): Record<string, <T>(fn: (tx: Tx) => Promise<T>) => Promise<T>> => ({
    'household admin': (fn) => app.withHousehold(a.household.id, a.admin.id, fn),
    'new household': (fn) => app.withNewHousehold(a.admin.id, fn),
    user: (fn) => app.withUser(a.admin.id, fn),
  });

  it('[F2.2][A-5] only a registration gives the right to create a household', async () => {
    await db.admin`delete from household_grants where user_id = ${a.admin.id}`;
    const before = await grants();
    const contexts = {
      ...signedIn(),
      // The account exists already, so its login context must not give the right again.
      login: <T>(fn: (tx: Tx) => Promise<T>) => app.withLogin(a.admin.username, fn),
      session: <T>(fn: (tx: Tx) => Promise<T>) => app.withSession(a.sessions.admin.tokenHash, fn),
    };
    for (const [name, run] of Object.entries(contexts)) {
      const error = await errorOf(
        run((tx) => tx.insert(householdGrants).values({ userId: a.admin.id })),
      );
      expect(error, name).toMatch(/row-level security/);
    }
    expect(await grants()).toEqual(before);
  });

  it('[F2.2][A-5] a user sees and uses up only their own right, also without WHERE', async () => {
    for (const [name, run] of Object.entries(signedIn())) {
      const seen = await run((tx) =>
        tx.select({ id: householdGrants.userId }).from(householdGrants),
      );
      expect(seen, name).toEqual([{ id: a.admin.id }]);
    }
    const before = await grants();
    await app.withHousehold(a.household.id, a.admin.id, (tx) => tx.delete(householdGrants));
    expect(await grants()).toEqual(before.filter((id) => id !== a.admin.id));
  });

  it('[F2.1][A-1] a registration sees its own code and account, and uses up only that code', async () => {
    const [own, other] = [await createFounderCode(db.admin), await createFounderCode(db.admin)];
    const username = `nowy${randomBytes(4).toString('hex')}`;
    const before = await codes();
    const created = await app.withRegistration(username, own, async (tx, id) => {
      const seen = {
        codes: (await tx.select().from(founderCodes)).map((row) => row.codeHash.toString('hex')),
        users: await tx.select().from(users),
        households: await tx.select().from(households),
        sessions: await tx.select().from(sessions),
      };
      await tx.delete(founderCodes);
      await tx.insert(users).values({ id, username, displayName: 'Nowy' });
      await tx.insert(householdGrants).values({ userId: id });
      return { id, seen };
    });
    expect(created.seen).toEqual({
      codes: [own.toString('hex')],
      users: [],
      households: [],
      sessions: [],
    });
    expect(await codes()).toEqual(before.filter((hash) => hash !== own.toString('hex')));
    expect(await codes()).toContain(other.toString('hex'));
    expect(await grants()).toContain(created.id);

    // Naming an existing account does not make it possible to change it.
    const again = await errorOf(
      app.withRegistration(a.admin.username, other, (tx) =>
        tx.insert(householdGrants).values({ userId: a.admin.id }),
      ),
    );
    expect(again).toMatch(/row-level security/);
    const hash = randomBytes(8).toString('hex');
    await app.withRegistration(a.admin.username, other, (tx) =>
      tx.update(userCredentials).set({ passwordHash: hash }),
    );
    const [changed] = await db.admin<{ n: number }[]>`
      select count(*)::int as n from user_credentials where password_hash = ${hash}`;
    expect(changed?.n).toBe(0);
  });

  it('[F2.1][A-1] a registration that fails gives the code back', async () => {
    const code = await createFounderCode(db.admin);
    const error = await errorOf(
      app.withRegistration(a.admin.username, code, async (tx, id) => {
        await tx.delete(founderCodes);
        await tx.insert(users).values({ id, username: a.admin.username, displayName: 'Drugi' });
      }),
    );
    expect(error).toMatch(/duplicate key/);
    expect(await codes()).toContain(code.toString('hex'));
  });

  it('[F2.1][A-2] the login context sees, changes and deletes only the counter of that login', async () => {
    const key = (fixture: HouseholdFixture): string =>
      createHash('sha256').update(fixture.member.username).digest('hex');
    const seen = await app.withLogin(a.member.username, (tx) => tx.select().from(loginAttempts));
    expect(seen.map((row) => row.keyHash.toString('hex'))).toEqual([key(a)]);

    // Without WHERE only the UPDATE and DELETE policies apply.
    const before = await counters();
    expect(before).toContain(`${key(b)}=3`);
    await app.withLogin(a.member.username, (tx) => tx.update(loginAttempts).set({ failures: 0 }));
    expect(await counters()).toEqual(
      before.map((line) => line.replace(`${key(a)}=3`, `${key(a)}=0`)).sort(),
    );
    await app.withLogin(a.member.username, (tx) => tx.delete(loginAttempts));
    expect(await counters()).toEqual(before.filter((line) => !line.startsWith(key(a))));

    const foreign = await errorOf(
      app.withLogin(a.member.username, (tx) =>
        tx
          .insert(loginAttempts)
          .values({ keyHash: randomBytes(32), failures: 5, lastFailureAt: new Date() }),
      ),
    );
    expect(foreign).toMatch(/row-level security/);
  });

  it('[F2.1][A-2] nobody signed in can clear a counter, except one that is over a day old', async () => {
    const old = await createLoginAttempts(
      db.admin,
      `dawny${randomBytes(4).toString('hex')}`,
      new Date(Date.now() - 25 * 60 * 60 * 1000),
    );
    const fresh = (await counters()).filter((line) => !line.startsWith(old.toString('hex')));
    for (const [name, run] of Object.entries(signedIn())) {
      expect(await run((tx) => tx.select().from(loginAttempts)), name).toEqual([]);
      await run((tx) => tx.update(loginAttempts).set({ failures: 0 }));
      await run((tx) => tx.delete(loginAttempts));
      expect(await counters(), name).toEqual(fresh);
    }
  });
});

describe('[F10.1][B-2] counters of signed-in people', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));

  it('[F10.1][B-2] each belongs to one account: no other user, login or session reaches it', async () => {
    const db = getDb();
    const app = createDatabase(db.app);
    const { a, b } = await twoHouseholds(db.admin);
    const keyOf = (userId: string): Buffer =>
      createHash('sha256').update(`session:${userId}`).digest();
    const counter = (userId: string) => ({
      keyHash: keyOf(userId),
      failures: 4,
      lastFailureAt: new Date(),
    });
    const stored = async (): Promise<string[]> =>
      (
        await db.admin<{ line: string }[]>`
          select encode(key_hash, 'hex') || '=' || failures as line from login_attempts`
      )
        .map(({ line }) => line)
        .sort();
    const own = keyOf(a.member.id).toString('hex');
    await app.withUser(a.member.id, (tx) => tx.insert(loginAttempts).values(counter(a.member.id)));
    const before = await stored();
    expect(before).toContain(`${own}=4`);

    const others: Record<string, <T>(fn: (tx: Tx) => Promise<T>) => Promise<T>> = {
      'the admin of the household': (fn) => app.withHousehold(a.household.id, a.admin.id, fn),
      'somebody else': (fn) => app.withUser(b.member.id, fn),
      'the session': (fn) => app.withSession(a.sessions.member.tokenHash, fn),
      // Or anybody who knows the login could fill or clear it.
      'the login': (fn) => app.withLogin(a.member.username, fn),
    };
    for (const [who, run] of Object.entries(others)) {
      const seen = await run((tx) => tx.select().from(loginAttempts));
      expect(
        seen.map(({ keyHash }) => keyHash.toString('hex')),
        who,
      ).not.toContain(own);
      const forged = await errorOf(
        run((tx) => tx.insert(loginAttempts).values(counter(b.admin.id))),
      );
      expect(forged, who).toMatch(/row-level security/);
      // Without WHERE only the UPDATE and DELETE policies apply.
      await run((tx) => tx.update(loginAttempts).set({ failures: 0 }));
      await run((tx) => tx.delete(loginAttempts));
      expect(await stored(), who).toContain(`${own}=4`);
    }
    await app.withUser(a.member.id, (tx) => tx.delete(loginAttempts));
    expect((await stored()).filter((line) => line.startsWith(own))).toEqual([]);
  });
});

describe('[F2.3][D21] TOTP and backup codes belong to the account holder alone', () => {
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

  const state = async (): Promise<{ totp: string[]; codes: string[] }> => ({
    totp: (
      await db.admin<{ line: string }[]>`
        select user_id || '=' || failures as line from totp_credentials`
    )
      .map((row) => row.line)
      .sort(),
    codes: (
      await db.admin<{ line: string }[]>`
        select user_id || '=' || encode(code_hash, 'hex') as line from backup_codes`
    )
      .map((row) => row.line)
      .sort(),
  });

  /** Contexts in which an account acts; the admin of a household is the strongest. */
  const contexts = (): Record<string, <T>(fn: (tx: Tx) => Promise<T>) => Promise<T>> => ({
    'household admin': (fn) => app.withHousehold(a.household.id, a.admin.id, fn),
    user: (fn) => app.withUser(a.admin.id, fn),
  });

  it('[F2.3][D21] an account sees only its own rows, also as the admin of the household', async () => {
    for (const [name, run] of Object.entries(contexts())) {
      const seen = await run(async (tx) => ({
        totp: (await tx.select().from(totpCredentials)).map((row) => row.userId),
        codes: (await tx.select().from(backupCodes)).map((row) => row.userId),
      }));
      expect(seen, name).toEqual({ totp: [a.admin.id], codes: [a.admin.id] });
    }
    // Before the account is known to be signed in there is nothing to see at all.
    for (const run of [
      <T>(fn: (tx: Tx) => Promise<T>) => app.withLogin(a.admin.username, fn),
      <T>(fn: (tx: Tx) => Promise<T>) => app.withSession(a.sessions.admin.tokenHash, fn),
    ]) {
      expect(await run((tx) => tx.select().from(totpCredentials))).toEqual([]);
      expect(await run((tx) => tx.select().from(backupCodes))).toEqual([]);
    }
  });

  it('[F2.3][D21] changing and deleting without WHERE touches only the own rows', async () => {
    const before = await state();
    expect(before.totp).toContain(`${a.member.id}=0`);
    await app.withHousehold(a.household.id, a.admin.id, async (tx) => {
      await tx.update(totpCredentials).set({ failures: 7 });
      await tx.delete(backupCodes);
    });
    expect(await state()).toEqual({
      totp: before.totp.map((line) => line.replace(`${a.admin.id}=0`, `${a.admin.id}=7`)).sort(),
      codes: before.codes.filter((line) => !line.startsWith(a.admin.id)),
    });
  });

  it('[F2.3][D21] nobody gives TOTP or a backup code to another account', async () => {
    const newcomer = await createUser(db.admin);
    await db.admin`insert into memberships (household_id, user_id, role)
                   values (${a.household.id}, ${newcomer.id}, 'member')`;
    const before = await state();
    for (const [name, run] of Object.entries(contexts())) {
      // Otherwise an admin could open the account of a member with a code of their own.
      for (const userId of [newcomer.id, a.member.id, b.admin.id]) {
        const code = await errorOf(
          run((tx) => tx.insert(backupCodes).values({ userId, codeHash: randomBytes(32) })),
        );
        expect(code, name).toMatch(/row-level security/);
      }
      const totp = await errorOf(
        run((tx) =>
          tx.insert(totpCredentials).values({ userId: newcomer.id, secret: randomBytes(48) }),
        ),
      );
      expect(totp, name).toMatch(/row-level security/);
    }
    expect(await state()).toEqual(before);
  });

  it('[F2.3][A-3] a session that waits for a code cannot be stepped up', async () => {
    const error = await errorOf(
      app.withUser(a.admin.id, (tx) =>
        tx.insert(sessions).values({
          tokenHash: randomBytes(32),
          userId: a.admin.id,
          expiresAt: new Date(Date.now() + 60_000),
          totpPending: true,
          steppedUpAt: new Date(),
        }),
      ),
    );
    expect(error).toMatch(/check constraint/);
  });
});
