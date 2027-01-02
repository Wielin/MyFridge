// PLAN F2.2: creating a household and working in it (SPEC A-5, A-1, B-1, D20, D22).
// The right to create one comes from registering with a founder code; an account without that
// right gives a new code (D-F2-3).
import { randomBytes, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { founderCodeHash } from '../../../apps/api/src/founder-code.ts';
import {
  Client,
  DAY,
  expectStatus,
  MINUTE,
  useApi,
  type Account,
  type Reply,
  type SessionInfo,
} from '../helpers/api.ts';

const uniqueName = (): string => `Dom ${randomBytes(4).toString('hex')}`;

describe('[F2.2][A-5] creating a household', () => {
  const getApi = useApi();

  const create = (client: Client, name: string, founderCode?: string): Promise<Reply> =>
    client.send('POST', '/households', {
      body: { name, ...(founderCode === undefined ? {} : { founderCode }) },
    });
  const countHouseholds = async (name: string): Promise<number> => {
    const [row] = await getApi().admin<{ n: number }[]>`
      select count(*)::int as n from households where name = ${name}`;
    return row?.n ?? -1;
  };
  const households = async (userId: string): Promise<{ id: string; role: string }[]> =>
    getApi().admin<{ id: string; role: string }[]>`
      select household_id as id, role from memberships where user_id = ${userId}`;
  /** An account that has left its household, so its right from registration is gone. */
  const leaver = async (): Promise<Account> => {
    const account = await getApi().founder();
    await getApi().admin`delete from memberships where user_id = ${account.id}`;
    return account;
  };

  it('[F2.2][A-5] after registration the founder creates it without a second code and becomes its admin', async () => {
    const api = getApi();
    const { id, client } = await api.account();
    const name = uniqueName();
    const reply = await create(client, name);
    expectStatus(reply, 201, 'create');
    const [membership] = await households(id);
    expect(membership).toMatchObject({ role: 'admin' });
    const household = { id: membership?.id, name, role: 'admin' };
    expect(reply.body).toEqual(household);
    expect((await client.send('GET', '/session')).body).toMatchObject({ household });
  });

  it('[F2.2][A-1] creating a household changes the session identifier', async () => {
    const api = getApi();
    const { client } = await api.account();
    const before = client.copy();
    expectStatus(await create(client, uniqueName()), 201, 'create');
    expect(client.cookie).toBeDefined();
    expect(client.cookie).not.toBe(before.cookie);
    expectStatus(await before.send('GET', '/session'), 401, 'the old identifier');
    expectStatus(await client.send('GET', '/session'), 200, 'the new identifier');
  });

  it('[F2.2][A-1] the new identifier does not restart the 30 days of the session', async () => {
    const api = getApi();
    const { client } = await api.account();
    const signedInAt = api.clock.now().getTime();
    for (let step = 0; step < 5; step += 1) {
      api.clock.advance(5 * DAY);
      expectStatus(await client.send('GET', '/session'), 200, 'in use');
    }
    expectStatus(await create(client, uniqueName()), 201, 'create on day 25');
    const { expiresAt } = (await client.send('GET', '/session')).body as SessionInfo;
    expect(Date.parse(expiresAt)).toBe(signedInAt + 30 * DAY);
  });

  it('[F2.2][A-5] an account without the right and without a code gets 403', async () => {
    const { id, client } = await leaver();
    const name = uniqueName();
    const reply = await create(client, name);
    expectStatus(reply, 403, 'create');
    expect(reply.body).toMatchObject({ error: 'founder_code_required' });
    expect(await countHouseholds(name)).toBe(0);
    expect(await households(id)).toEqual([]);
  });

  it('[F2.2][A-5] such an account creates one with a new code, which is then used up', async () => {
    const api = getApi();
    const { id, client } = await leaver();
    const founderCode = await api.founderCode();
    expectStatus(await create(client, uniqueName(), founderCode), 201, 'create');
    expect(await households(id)).toMatchObject([{ role: 'admin' }]);

    const second = await leaver();
    const again = await create(second.client, uniqueName(), founderCode);
    expectStatus(again, 403, 'the same code for another household');
    const { username, body } = await api.registration({ founderCode });
    expectStatus(await api.client().send('POST', '/register', { body }), 403, 'and for an account');
    expect(await api.countUsers(username)).toBe(0);
  });

  it('[F2.2][A-5] an unknown, a used and an expired code are refused with the same answer', async () => {
    const api = getApi();
    const { id, client } = await leaver();
    const used = await api.founderCode();
    const { body } = await api.registration({ founderCode: used });
    expectStatus(await api.client().send('POST', '/register', { body }), 201, 'registration');
    const expired = await api.founderCode();
    api.clock.advance(DAY + MINUTE);
    const answers = new Set<string>();
    for (const code of ['A'.repeat(43), used, expired]) {
      const reply = await create(client, uniqueName(), code);
      answers.add(`${String(reply.status)} ${reply.text}`);
    }
    expect(answers.size).toBe(1);
    expect([...answers][0]).toMatch(/^403 .*invalid_founder_code/);
    expect(await households(id)).toEqual([]);
  });

  it('[F2.2][A-5] a member of a household cannot create another one, and keeps the code', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const founderCode = await api.founderCode();
    for (const { id, client } of [founder, member]) {
      const name = uniqueName();
      const reply = await create(client, name, founderCode);
      expectStatus(reply, 409, 'second household');
      expect(reply.body).toMatchObject({ error: 'already_in_household' });
      expect(await countHouseholds(name)).toBe(0);
      expect(await households(id)).toHaveLength(1);
    }
    const { client } = await leaver();
    expectStatus(await create(client, uniqueName(), founderCode), 201, 'the code still works');
  });

  it('[F2.2][A-5] two simultaneous requests give one household', async () => {
    const api = getApi();
    for (let round = 0; round < 5; round += 1) {
      const { id, client } = await api.account();
      const name = uniqueName();
      const replies = await Promise.all([create(client.copy(), name), create(client.copy(), name)]);
      const [first, second] = replies.map((reply) => reply.status).sort();
      expect(first).toBe(201);
      // The loser finds a membership, a used right or a session that has just been replaced.
      expect([401, 403, 409]).toContain(second);
      expect(await countHouseholds(name), 'households, also without members').toBe(1);
      expect(await households(id)).toHaveLength(1);
    }
  });

  /** How many of these codes can still be used. */
  const usable = async (codes: string[]): Promise<number> => {
    const hashes = codes.map(founderCodeHash);
    const rows = await getApi().admin`
      select 1 from founder_codes where code_hash = any(${hashes}::bytea[])`;
    return rows.length;
  };

  it('[F2.2][A-5] the right from registration goes first: a code given with it stays', async () => {
    const api = getApi();
    const { client } = await api.account();
    const founderCode = await api.founderCode();
    expectStatus(await create(client, uniqueName(), founderCode), 201, 'create');
    expect(await usable([founderCode])).toBe(1);
  });

  it('[F2.2][D20] two accounts using one code at the same time give one household', async () => {
    const api = getApi();
    for (let round = 0; round < 5; round += 1) {
      const accounts = [await leaver(), await leaver()];
      const founderCode = await api.founderCode();
      const replies = await Promise.all(
        accounts.map(({ client }) => create(client, uniqueName(), founderCode)),
      );
      expect(replies.map((reply) => reply.status).sort()).toEqual([201, 403]);
      const owned = await Promise.all(accounts.map(({ id }) => households(id)));
      expect(owned.flat()).toHaveLength(1);
    }
  });

  it('[F2.2][D22] a membership that appears during the request gives 409, and the code stays', async () => {
    const api = getApi();
    const other = await api.founder();
    const { id, client } = await leaver();
    const founderCode = await api.founderCode();
    const name = uniqueName();
    let pending: Promise<Reply> | undefined;
    await api.admin.begin(async (tx) => {
      // Not committed, so the request sees no membership and goes on until the database stops it.
      await tx`insert into memberships (household_id, user_id, role)
               values (${other.householdId}, ${id}, 'member')`;
      pending = create(client, name, founderCode);
      await expect
        .poll(
          async () => {
            const [row] = await api.admin<{ n: number }[]>`
              select count(*)::int as n from pg_stat_activity
              where datname = current_database() and wait_event_type = 'Lock'`;
            return row?.n;
          },
          { timeout: 10_000 },
        )
        .toBe(1);
    });
    const reply = await pending;
    if (reply === undefined) throw new Error('the request was not sent');
    expectStatus(reply, 409, 'create');
    expect(reply.body).toMatchObject({ error: 'already_in_household' });
    expect(await countHouseholds(name)).toBe(0);
    expect(await usable([founderCode])).toBe(1);
  });

  it('[F2.2][A-5] the name has 1 to 100 characters and is not only spaces', async () => {
    const api = getApi();
    const { id, client } = await api.account();
    for (const name of ['', '   ', 'x'.repeat(101), 'Dom\u0000', 'Dom\nA', 7, null]) {
      const reply = await client.send('POST', '/households', { body: { name } });
      expectStatus(reply, 400, JSON.stringify(name));
    }
    expect(await households(id)).toEqual([]);
    expectStatus(await create(client, 'ż'.repeat(100)), 201, '100 characters');
  });

  it('[F10.1][A-5] a name that nobody can see is refused, also when renaming', async () => {
    const api = getApi();
    const { client, householdId } = await api.founder('Dom');
    const newcomer = await api.account();
    for (const name of ['\u200b', '\u3164', '\u2800', '\u{1d159}']) {
      const what = JSON.stringify(name);
      expectStatus(await create(newcomer.client, name), 400, `create ${what}`);
      const renamed = await client.send('PATCH', `/households/${householdId}`, { body: { name } });
      expectStatus(renamed, 400, `rename ${what}`);
    }
    expect(await households(newcomer.id)).toEqual([]);
    const url = `/households/${householdId}`;
    expect((await client.send('GET', url)).body).toMatchObject({ name: 'Dom' });
    expectStatus(await client.send('PATCH', url, { body: { name: '🏡' } }), 200, 'an emoji');
  });

  it('[F2.2][D-4] creating and renaming are recorded in the audit log of the household', async () => {
    const api = getApi();
    const { id, client, householdId } = await api.founder('Tajna nazwa');
    const renamed = await client.send('PATCH', `/households/${householdId}`, {
      body: { name: 'Druga tajna' },
    });
    expectStatus(renamed, 200, 'rename');
    const events = await api.admin<{ event_type: string; actor: string; row: string }[]>`
      select event_type, actor_user_id as actor, to_jsonb(audit_events)::text as row
      from audit_events where household_id = ${householdId} order by occurred_at, event_type`;
    expect(events.map((event) => event.event_type).sort()).toEqual([
      'household.created',
      'household.renamed',
    ]);
    for (const { actor, row } of events) {
      expect(actor).toBe(id);
      expect(row).not.toMatch(/tajna/i);
    }
  });
});

describe('[F2.2][B-1] working in a household', () => {
  const getApi = useApi();

  it('[F2.2][B-1] its members read it, each with their own role', async () => {
    const api = getApi();
    const founder = await api.founder('Nasz dom');
    const member = await api.member(founder.householdId);
    for (const [client, role] of [
      [founder.client, 'admin'],
      [member.client, 'member'],
    ] as const) {
      const reply = await client.send('GET', `/households/${founder.householdId}`);
      expectStatus(reply, 200, role);
      expect(reply.body).toEqual({ id: founder.householdId, name: 'Nasz dom', role });
    }
  });

  it('[F2.2][B-1] somebody else’s household and one that does not exist give the same 404', async () => {
    const api = getApi();
    const a = await api.founder();
    const b = await api.founder();
    const none = await api.account();
    for (const [who, client] of [
      ['admin of B', b.client],
      ['account without a household', none.client],
    ] as const) {
      for (const [method, body] of [
        ['GET', undefined],
        ['PATCH', { name: 'Przejęty' }],
      ] as const) {
        const call = body === undefined ? {} : { body };
        const foreign = await client.send(method, `/households/${a.householdId}`, call);
        const missing = await client.send(method, `/households/${randomUUID()}`, call);
        expectStatus(foreign, 404, `${who}: ${method}`);
        expect(foreign.text, `${who}: ${method}`).toBe(missing.text);
        expect(missing.status).toBe(404);
        // The route exists: an unknown route answers differently, which proves nothing here.
        expect(foreign.body).toMatchObject({ error: 'not_found' });
      }
    }
  });

  it('[F2.2][B-1] an identifier that is no UUID gives the same 404', async () => {
    const { client } = await getApi().founder();
    const missing = await client.send('GET', `/households/${randomUUID()}`);
    for (const id of ['abc', '1', `${randomUUID()}x`, '%00', "'%20or%201=1"]) {
      const reply = await client.send('GET', `/households/${id}`);
      expectStatus(reply, 404, id);
      expect(reply.text, id).toBe(missing.text);
    }
  });

  it('[F2.2][A-5] a new name follows the same rules as the first one', async () => {
    const { client, householdId } = await getApi().founder('Nasz dom');
    const url = `/households/${householdId}`;
    for (const name of ['', '   ', 'x'.repeat(101), 'Dom\u0000', 7, null]) {
      const reply = await client.send('PATCH', url, { body: { name } });
      expectStatus(reply, 400, JSON.stringify(name));
    }
    expect((await client.send('GET', url)).body).toMatchObject({ name: 'Nasz dom' });
  });

  it('[F2.2][B-1] the role is read from the database at every request, not from the session', async () => {
    const api = getApi();
    const { id, client, householdId } = await api.founder();
    const rename = (): Promise<Reply> =>
      client.send('PATCH', `/households/${householdId}`, { body: { name: uniqueName() } });
    expectStatus(await rename(), 200, 'as admin');
    await api.admin`update memberships set role = 'member' where user_id = ${id}`;
    expectStatus(await rename(), 403, 'after losing the role');
    await api.admin`delete from memberships where user_id = ${id}`;
    expectStatus(await rename(), 404, 'after losing the membership');
  });
});
