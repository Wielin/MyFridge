// PLAN F1.3: the shared test fixtures do what later phases rely on.
import { beforeAll, describe, expect, it } from 'vitest';
import { createDatabase } from '../../../apps/api/src/db/context.ts';
import { migrate } from '../../../apps/api/src/db/migrate.ts';
import { households, memberships } from '../../../apps/api/src/db/schema.ts';
import { useTestDatabase, type TestDatabase } from '../helpers/db.ts';
import {
  createHousehold,
  createUser,
  twoHouseholds,
  type HouseholdFixture,
} from '../helpers/fixtures.ts';

describe('[F1.3] fixtures and factories', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let a: HouseholdFixture;
  let b: HouseholdFixture;
  beforeAll(async () => {
    db = getDb();
    ({ a, b } = await twoHouseholds(db.admin));
  });

  it('[F1.3][B-2] twoHouseholds gives exactly 2 households and 4 users, an admin and a member in each', async () => {
    const rows = await db.admin<{ household_id: string; user_id: string; role: string }[]>`
      select household_id, user_id, role from memberships order by household_id, role`;
    const expected = [a, b]
      .flatMap((f) => [
        { household_id: f.household.id, user_id: f.admin.id, role: 'admin' },
        { household_id: f.household.id, user_id: f.member.id, role: 'member' },
      ])
      .sort((x, y) => (x.household_id + x.role).localeCompare(y.household_id + y.role));
    expect(rows).toEqual(expected);
    // Counted by the fixture's own ids, so other tests in this file cannot change the result.
    const householdIds = [a.household.id, b.household.id];
    const userIds = [a.admin.id, a.member.id, b.admin.id, b.member.id];
    expect(new Set(userIds).size).toBe(4);
    const [counts] = await db.admin<{ households: number; users: number }[]>`
      select (select count(*)::int from households where id in ${db.admin(householdIds)}) as households,
             (select count(*)::int from users where id in ${db.admin(userIds)}) as users`;
    expect(counts).toEqual({ households: 2, users: 4 });
  });

  it('[F1.3][B-2] in its own context each household sees only itself and its two members', async () => {
    const app = createDatabase(db.app);
    for (const fixture of [a, b]) {
      const seen = await app.withHousehold(fixture.household.id, fixture.member.id, async (tx) => ({
        households: (await tx.select({ id: households.id }).from(households)).map((h) => h.id),
        members: (await tx.select({ userId: memberships.userId }).from(memberships))
          .map((m) => m.userId)
          .sort(),
      }));
      expect(seen.households).toEqual([fixture.household.id]);
      expect(seen.members).toEqual([fixture.admin.id, fixture.member.id].sort());
    }
  });

  it('[F1.3] factories give unique defaults and keep overrides', async () => {
    const generated = await Promise.all([
      createUser(db.admin),
      createUser(db.admin),
      createUser(db.admin),
    ]);
    expect(new Set(generated.map((u) => u.username)).size).toBe(3);
    expect(new Set(generated.map((u) => u.id)).size).toBe(3);
    const homes = await Promise.all([
      createHousehold(db.admin),
      createHousehold(db.admin),
      createHousehold(db.admin),
    ]);
    expect(new Set(homes.map((h) => h.name)).size).toBe(3);

    const custom = await createUser(db.admin, {
      username: 'ala.kot',
      displayName: 'Ala',
      passwordHash: 'wlasny-hash',
    });
    const home = await createHousehold(db.admin, { name: 'Dom testowy' });
    const [stored] = await db.admin<{ username: string; display_name: string; name: string }[]>`
      select u.username, u.display_name, h.name from users u, households h
      where u.id = ${custom.id} and h.id = ${home.id}`;
    expect(stored).toEqual({ username: 'ala.kot', display_name: 'Ala', name: 'Dom testowy' });
    const [credentials] = await db.admin<{ password_hash: string }[]>`
      select password_hash from user_credentials where user_id = ${custom.id}`;
    expect(credentials?.password_hash).toBe('wlasny-hash');
  });
});
