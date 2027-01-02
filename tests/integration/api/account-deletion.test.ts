// PLAN F2.5: deleting the own account (SPEC A-11, A-7, A-6, A-2, D-4). The data of the household
// stays. The author of its items, "usunięty użytkownik", is tested with the items in F3.2.
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  expectStatus,
  MINUTE,
  PASSWORD,
  SECOND,
  secondsToWait,
  useApi,
  type ApiHarness,
  type Client,
  type HouseholdAccount,
  type Reply,
  type SessionInfo,
  type Totp,
} from '../helpers/api.ts';
import { holdingLocks } from '../helpers/db.ts';

const WRONG = 'to nie jest to haslo';
const deleteAccount = (client: Client, password: string = PASSWORD): Promise<Reply> =>
  client.send('DELETE', '/account', { body: { password } });
const session = (client: Client): Promise<Reply> => client.send('GET', '/session');

const secondAdmin = async (
  api: ApiHarness,
  householdId: string,
): Promise<HouseholdAccount & Totp> => {
  const member = await api.member(householdId);
  await api.admin`update memberships set role = 'admin' where user_id = ${member.id}`;
  return { ...member, ...(await api.enableTotp(member.client)) };
};
const rolesIn = async (api: ApiHarness, householdId: string): Promise<Record<string, string>> => {
  const rows = await api.admin<{ id: string; role: string }[]>`
    select user_id as id, role from memberships where household_id = ${householdId}`;
  return Object.fromEntries(rows.map(({ id, role }) => [id, role]));
};

/** The tables with a row that contains one of the texts, as the superuser sees them. */
const tablesWith = async (api: ApiHarness, texts: string[]): Promise<string[]> => {
  const tables = await api.admin<{ name: string }[]>`
    select tablename as name from pg_tables where schemaname = 'public' order by tablename`;
  const found: string[] = [];
  for (const { name } of tables) {
    const rows = await api.admin<{ row: string }[]>`
      select to_jsonb(t)::text as row from ${api.admin(name)} t`;
    if (rows.some(({ row }) => texts.some((text) => row.includes(text)))) found.push(name);
  }
  return found;
};

describe('[F2.5][A-11] deleting the own account', () => {
  const getApi = useApi();

  it('[F2.5][A-11] the account is gone: every session ends and the login is unknown', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const before = member.client.copy();
    const otherBrowser = api.client();
    expectStatus(await otherBrowser.login(member.username), 200, 'second browser');

    expectStatus(await deleteAccount(member.client), 204, 'delete');
    expect(member.client.cookie, 'the cookie is cleared').toBeUndefined();
    expectStatus(await session(before), 401, 'the old identifier');
    expectStatus(await session(otherBrowser), 401, 'the second browser');
    expect(await api.countUsers(member.username)).toBe(0);
    const login = await api.client().login(member.username);
    expectStatus(login, 401, 'login');
    expect(login.body).toEqual({ error: 'invalid_credentials' });
  });

  it('[F2.5][A-11] the household and everybody else in it stay', async () => {
    const api = getApi();
    const founder = await api.founder('Dom z ogrodem');
    const bystander = await api.member(founder.householdId);
    const member = await api.member(founder.householdId);
    const { token } = await api.invite(founder);
    expectStatus(await deleteAccount(member.client), 204, 'delete');
    expect(await rolesIn(api, founder.householdId)).toEqual({
      [founder.id]: 'admin',
      [bystander.id]: 'member',
    });
    for (const { client, username } of [founder, bystander]) {
      const info = (await session(client)).body as SessionInfo;
      expect(info.household, username).toMatchObject({ name: 'Dom z ogrodem' });
    }
    // Only an admin who goes takes the open invitations along (A-6).
    expectStatus((await api.registerInvited(token)).reply, 201, 'the invitation');
  });

  it('[F2.5][A-11] no personal data of the account is left in any table', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const displayName = `Zenobia ${member.username.slice(-8)}`;
    await api.admin`update users set display_name = ${displayName} where id = ${member.id}`;
    // Something in every table that can hold a row about an account.
    await api.stepUp({ ...member, ...(await api.enableTotp(member.client)) });
    await api.resetCode(founder, member.id);
    expectStatus(await api.client().login(member.username, WRONG), 401, 'a failed login');

    // The counter of failed logins is kept under the hash of the login, which can be guessed.
    const loginHash = createHash('sha256').update(member.username).digest('hex');
    const personal = [member.id, member.username, displayName, loginHash];
    // Guard: the search finds what is there.
    expect(await tablesWith(api, personal)).toEqual(
      expect.arrayContaining([
        'audit_events',
        'backup_codes',
        'household_grants',
        'login_attempts',
        'memberships',
        'password_reset_codes',
        'sessions',
        'totp_credentials',
        'user_credentials',
        'users',
      ]),
    );
    expectStatus(await deleteAccount(member.client), 204, 'delete');
    // The audit log keeps the bare identifier, which leads to nobody any more (D-4).
    expect(await tablesWith(api, personal)).toEqual(['audit_events']);
    expect(await tablesWith(api, personal.slice(1))).toEqual([]);
  });

  it('[F2.5][A-11] the audit log stays, but its author is no longer an existing account', async () => {
    const api = getApi();
    const founder = await api.founder();
    const second = await secondAdmin(api, founder.householdId);
    const { householdId } = founder;
    const renamed = await second.client.send('PATCH', `/households/${householdId}`, {
      body: { name: 'Po remoncie' },
    });
    expectStatus(renamed, 200, 'something to write down');
    const eventIds = async (): Promise<string[]> =>
      (
        await api.admin<{ id: string }[]>`
          select id from audit_events where ${second.id} in (actor_user_id, subject_id)
            or (household_id = ${householdId} and event_type = 'household.renamed')`
      ).map(({ id }) => id);
    const before = await eventIds();
    expect(before.length).toBeGreaterThan(1);

    await api.stepUp(second);
    expectStatus(await deleteAccount(second.client), 204, 'delete');
    const kept = await api.admin`select 1 from audit_events where id in ${api.admin(before)}`;
    expect(kept, 'the events are still there').toHaveLength(before.length);
    const existing = await api.admin`
      select 1 from audit_events e join users u on u.id in (e.actor_user_id, e.subject_id)
      where e.id in ${api.admin(before)} and u.id <> ${founder.id}`;
    expect(existing).toHaveLength(0);
    const deleted = await api.admin<{ row: string }[]>`
      select to_jsonb(audit_events)::text as row from audit_events
      where household_id = ${householdId} and event_type = 'account.deleted'`;
    expect(deleted).toHaveLength(1);
    for (const name of [second.username, 'Ala']) expect(deleted[0]?.row).not.toContain(name);
  });

  it('[F2.5][A-11] whoever takes the free login later is a new person without any rights', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    expectStatus(await deleteAccount(member.client), 204, 'delete');
    const { body } = await api.registration({ username: member.username });
    const client = api.client();
    expectStatus(await client.send('POST', '/register', { body }), 201, 'register');
    expectStatus(await client.login(member.username), 200, 'login');
    const info = (await session(client)).body as SessionInfo;
    expect(info.household).toBeNull();
    expect(info.user.id).not.toBe(member.id);
    const read = await client.send('GET', `/households/${founder.householdId}`);
    expectStatus(read, 404, 'the household');
  });

  it('[F2.5][A-11] an account without a household can be deleted too', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    expectStatus(await deleteAccount(client), 204, 'delete');
    expect(await api.countUsers(username)).toBe(0);
  });

  it('[F2.5][A-7] the last admin gets 409, alone and with a plain member, and nothing changes', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { token } = await api.invite(founder);
    const refused = async (when: string): Promise<void> => {
      const before = await rolesIn(api, founder.householdId);
      await api.stepUp(founder);
      const reply = await deleteAccount(founder.client);
      expectStatus(reply, 409, when);
      expect(reply.body, when).toEqual({ error: 'last_admin' });
      expect(await rolesIn(api, founder.householdId), when).toEqual(before);
      expect(await api.countUsers(founder.username), when).toBe(1);
      expectStatus(await session(founder.client), 200, `${when}: still signed in`);
    };
    await refused('alone');
    await api.member(founder.householdId);
    await refused('with a plain member');
    expectStatus((await api.registerInvited(token)).reply, 201, 'the invitation');
  });

  it('[F2.5][A-7] with a second admin the first one can go, and the open invitations go too', async () => {
    const api = getApi();
    const founder = await api.founder();
    const second = await secondAdmin(api, founder.householdId);
    const invitations = [await api.invite(founder), await api.invite(second)];
    await api.stepUp(founder);
    await api.stepUp(second);
    expectStatus(await deleteAccount(founder.client), 204, 'delete');
    expect(await rolesIn(api, founder.householdId)).toEqual({ [second.id]: 'admin' });
    // The same rule as for an admin who leaves (A-6, ADR 0009).
    for (const { token } of invitations) {
      expectStatus((await api.registerInvited(token)).reply, 403, 'an invitation from before');
    }
    const reply = await deleteAccount(second.client);
    expectStatus(reply, 409, 'now the last one');
  });

  it('[F2.5][A-7] two admins deleting their accounts at once: exactly one stays', async () => {
    const api = getApi();
    const first = await api.founder();
    const second = await secondAdmin(api, first.householdId);
    await api.stepUp(first);
    await api.stepUp(second);
    let pending: Promise<Reply[]> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      // Both have then made the checks they make before waiting: without one lock per household
      // each would find the other admin.
      await tx`select 1 from households where id = ${first.householdId} for update`;
      await tx`select 1 from memberships where household_id = ${first.householdId} for update`;
      pending = Promise.all([deleteAccount(first.client), deleteAccount(second.client)]);
      await waiting(2);
    });
    const replies = (await pending) ?? [];
    expect(replies.map(({ status }) => status).sort()).toEqual([204, 409]);
    expect(Object.values(await rolesIn(api, first.householdId))).toEqual(['admin']);
  });

  it('[F2.5][A-7] deleting an account that is just creating a household leaves no household without an admin', async () => {
    const api = getApi();
    // Creating replaces only the session it came from; another browser stays signed in.
    for (const [from, refusal] of [
      ['the same session', 401],
      ['another browser', 409],
    ] as const) {
      const { id, username, client } = await api.account();
      const deleter = from === 'another browser' ? api.client() : client.copy();
      if (from === 'another browser') expectStatus(await deleter.login(username), 200, from);
      let creating: Promise<Reply> | undefined;
      let deleting: Promise<Reply> | undefined;
      await holdingLocks(api.admin, async (tx, waiting) => {
        await tx`select 1 from household_grants where user_id = ${id} for update`;
        creating = client.send('POST', '/households', { body: { name: 'Pusty dom' } });
        await waiting(1);
        // Sees an account without a household.
        deleting = deleteAccount(deleter);
        await waiting(2);
      });
      const [created, deleted] = [await creating, await deleting];
      expect(created?.status, `${from}: create`).toBe(201);
      const abandoned = await api.admin`
        select 1 from households h where not exists (
          select 1 from memberships m where m.household_id = h.id and m.role = 'admin')`;
      expect(abandoned, from).toHaveLength(0);
      expect(deleted?.status, `${from}: delete`).toBe(refusal);
      expect(await api.membershipsOf(id), from).toMatchObject([{ role: 'admin' }]);
    }
  });

  it('[F2.5][A-4] an account with TOTP is deleted only shortly after a step-up; the password is still needed', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const admin = await secondAdmin(api, founder.householdId);
    const plain = { ...member, ...(await api.enableTotp(member.client)) };
    for (const [who, account] of [
      ['a member', plain],
      ['an admin', admin],
    ] as const) {
      const refused = async (when: string): Promise<void> => {
        const reply = await deleteAccount(account.client);
        expectStatus(reply, 403, `${who}, ${when}`);
        expect(reply.body, `${who}, ${when}`).toEqual({ error: 'step_up_required' });
        expect(await api.countUsers(account.username), `${who}, ${when}`).toBe(1);
        expectStatus(await session(account.client), 200, `${who}, ${when}: still signed in`);
      };
      await refused('the right password alone');
      await api.stepUp(account);
      api.clock.advance(5 * MINUTE + SECOND);
      await refused('an old step-up');

      await api.stepUp(account);
      const wrong = await deleteAccount(account.client, WRONG);
      expectStatus(wrong, 403, `${who}, a wrong password`);
      expect(wrong.body, who).toEqual({ error: 'wrong_password' });
      expectStatus(await deleteAccount(account.client), 204, `${who}, both`);
      expect(await api.countUsers(account.username), who).toBe(0);
    }
  });

  it('[F2.5][A-2] a stolen session is not enough: the password is needed, with the limit of the login', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const replies: Reply[] = [];
    // Every time from another address, so only the account counts.
    for (let i = 0; i < 6; i += 1) replies.push(await deleteAccount(client.copy(), WRONG));
    expect(replies.map(({ status }) => status)).toEqual([403, 403, 403, 403, 403, 429]);
    expect(replies[0]?.body).toEqual({ error: 'wrong_password' });
    const correct = await deleteAccount(client.copy());
    expectStatus(correct, 429, 'the right password during the block');
    expectStatus(await api.client().login(username), 200, 'the login has a counter of its own');
    expect(await api.countUsers(username)).toBe(1);
    api.clock.advance(secondsToWait(correct) * SECOND + SECOND);
    expectStatus(await deleteAccount(client), 204, 'after the block');
  });
});
