// PLAN F2.4: roles, removing members and leaving (SPEC A-7, A-8, A-1, A-4, B-1, D-4, D15).
import { randomUUID } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  expectStatus,
  PASSWORD,
  useApi,
  type ApiHarness,
  type Client,
  type HouseholdAccount,
  type Reply,
  type SessionInfo,
  type Totp,
} from '../helpers/api.ts';
import { holdingLocks } from '../helpers/db.ts';

type Admin = HouseholdAccount & Totp;
type Action = 'promote' | 'demote' | 'remove';

const act = (
  { client, householdId }: HouseholdAccount,
  action: Action,
  userId: string,
): Promise<Reply> => {
  const url = `/households/${householdId}/members/${userId}`;
  return action === 'remove'
    ? client.send('DELETE', url, { body: {} })
    : client.send('POST', `${url}/${action}`, { body: {} });
};
const leave = ({ client, householdId }: HouseholdAccount): Promise<Reply> =>
  client.send('POST', `/households/${householdId}/leave`, { body: {} });
const session = (client: Client): Promise<Reply> => client.send('GET', '/session');

/** The members of a household with their roles, as the superuser sees them. */
const rolesIn = async (api: ApiHarness, householdId: string): Promise<Record<string, string>> => {
  const rows = await api.admin<{ id: string; role: string }[]>`
    select user_id as id, role from memberships where household_id = ${householdId}`;
  return Object.fromEntries(rows.map(({ id, role }) => [id, role]));
};

/** Makes a member an admin through the API; that person then signs in again and sets TOTP up. */
async function promoted(api: ApiHarness, admin: Admin): Promise<Admin> {
  const member = await api.member(admin.householdId);
  await api.stepUp(admin);
  expectStatus(await act(admin, 'promote', member.id), 204, 'promote');
  expectStatus(await member.client.login(member.username), 200, 'login after the promotion');
  return { ...member, ...(await api.enableTotp(member.client)) };
}

describe('[F2.4][A-7] roles', () => {
  const getApi = useApi();

  it('[F2.4][A-7] an admin promotes a member after a step-up; there may be many admins', async () => {
    const api = getApi();
    const founder = await api.founder();
    const second = await promoted(api, founder);
    const third = await promoted(api, second);
    expect(await rolesIn(api, founder.householdId)).toEqual({
      [founder.id]: 'admin',
      [second.id]: 'admin',
      [third.id]: 'admin',
    });
    // The new role works: only an admin renames the household.
    const url = `/households/${founder.householdId}`;
    const renamed = await third.client.send('PATCH', url, { body: { name: 'Nowa nazwa' } });
    expectStatus(renamed, 200, 'rename as the new admin');
  });

  it('[F2.4][A-4] promoting, taking the role away and removing need a step-up: 403, and nothing changes', async () => {
    const api = getApi();
    const founder = await api.founder();
    const second = await promoted(api, founder);
    const member = await api.member(founder.householdId);
    const before = await rolesIn(api, founder.householdId);
    // A complete new login: the step-up made above belongs to another session.
    const fresh = { ...founder, client: await api.signIn(founder) };
    for (const [action, target] of [
      ['promote', member],
      ['demote', second],
      ['remove', member],
    ] as const) {
      const reply = await act(fresh, action, target.id);
      expectStatus(reply, 403, action);
      expect(reply.body, action).toMatchObject({ error: 'step_up_required' });
      expect(await rolesIn(api, founder.householdId), action).toEqual(before);
      expectStatus(await session(target.client), 200, `${action}: session of the target`);
    }
  });

  it('[F2.4][A-1] after a promotion and after losing the role every old session of that person ends', async () => {
    const api = getApi();
    const founder = await api.founder();
    const bystander = await api.member(founder.householdId);
    const member = await api.member(founder.householdId);
    const otherBrowser = api.client();
    expectStatus(await otherBrowser.login(member.username), 200, 'second browser');

    await api.stepUp(founder);
    expectStatus(await act(founder, 'promote', member.id), 204, 'promote');
    expectStatus(await session(member.client), 401, 'promoted, first browser');
    expectStatus(await session(otherBrowser), 401, 'promoted, second browser');

    expectStatus(await member.client.login(member.username), 200, 'login as an admin');
    const asAdmin = (await session(member.client)).body as SessionInfo;
    expect(asAdmin.household).toMatchObject({ role: 'admin' });
    const phone = await api.enableTotp(member.client);

    await api.stepUp(founder);
    expectStatus(await act(founder, 'demote', member.id), 204, 'demote');
    expectStatus(await session(member.client), 401, 'demoted');
    const client = await api.signIn({ ...member, ...phone });
    const asMember = (await session(client)).body as SessionInfo;
    expect(asMember.household).toMatchObject({ id: founder.householdId, role: 'member' });

    // Nobody else is signed out.
    expectStatus(await session(bystander.client), 200, 'another member');
    expectStatus(await session(founder.client), 200, 'the admin');
  });

  it('[F2.4][A-7] the last admin gets 409 for leaving, removing themselves and giving up the role', async () => {
    const api = getApi();
    const founder = await api.founder();
    const attempts = async (when: string): Promise<void> => {
      const before = await rolesIn(api, founder.householdId);
      await api.stepUp(founder);
      for (const [name, attempt] of [
        ['leave', () => leave(founder)],
        ['remove', () => act(founder, 'remove', founder.id)],
        ['demote', () => act(founder, 'demote', founder.id)],
      ] as const) {
        const reply = await attempt();
        expectStatus(reply, 409, `${name}, ${when}`);
        expect(reply.body, `${name}, ${when}`).toMatchObject({ error: 'last_admin' });
        expect(await rolesIn(api, founder.householdId), `${name}, ${when}`).toEqual(before);
        expectStatus(await session(founder.client), 200, `${name}, ${when}: still signed in`);
      }
    };
    await attempts('alone');
    await api.member(founder.householdId);
    await attempts('with a plain member');
  });

  it('[F2.4][A-7] after handing the role over the first admin can leave', async () => {
    const api = getApi();
    const founder = await api.founder();
    const second = await promoted(api, founder);
    expectStatus(await leave(founder), 204, 'the first admin');
    expect(await rolesIn(api, founder.householdId)).toEqual({ [second.id]: 'admin' });
    const reply = await leave(second);
    expectStatus(reply, 409, 'now the last one');
    expect(reply.body).toMatchObject({ error: 'last_admin' });
  });

  it('[F2.4][A-7] with a second admin somebody can give up the role or remove themselves', async () => {
    const api = getApi();
    for (const way of ['demote', 'remove'] as const) {
      const founder = await api.founder();
      const second = await promoted(api, founder);
      const { token } = await api.invite(founder);
      await api.stepUp(founder);
      expectStatus(await act(founder, way, founder.id), 204, way);
      expect(await rolesIn(api, founder.householdId), way).toEqual({
        [second.id]: 'admin',
        ...(way === 'demote' ? { [founder.id]: 'member' } : {}),
      });
      expectStatus(await session(founder.client), 401, `${way}: the own session`);
      expectStatus(await session(second.client), 200, `${way}: the other admin`);
      expectStatus((await api.registerInvited(token)).reply, 403, `${way}: open invitation`);
    }
  });

  it('[F2.4][A-7] giving a role somebody already has changes nothing and signs nobody out', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const { token } = await api.invite(founder);
    await api.stepUp(founder);
    // With a single admin: taking the role from a plain member is not taking the last one away.
    expectStatus(await act(founder, 'demote', member.id), 204, 'demote a member');
    expectStatus(await session(member.client), 200, 'the member');
    const second = await promoted(api, founder);
    expectStatus(await act(founder, 'promote', second.id), 204, 'promote an admin');
    expectStatus(await session(second.client), 200, 'the admin');
    expectStatus(await act(founder, 'demote', member.id), 204, 'demote a member again');
    const events = await api.admin<{ type: string }[]>`
      select event_type as type from audit_events
      where household_id = ${founder.householdId} and event_type like 'member.%'`;
    expect(events.map(({ type }) => type)).toEqual(['member.promoted']);
    expectStatus((await api.registerInvited(token)).reply, 201, 'the invitation');
  });

  /**
   * Two admins act at the same moment. The rows of the household are locked until both requests
   * wait for a lock, so each has made the checks it makes before waiting. Without one lock per
   * household both would find another admin and both would go ahead.
   */
  const together = async (
    api: ApiHarness,
    { householdId }: HouseholdAccount,
    requests: [() => Promise<Reply>, () => Promise<Reply>],
  ): Promise<Reply[]> => {
    let pending: Promise<Reply[]> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      await tx`select 1 from households where id = ${householdId} for update`;
      await tx`select 1 from memberships where household_id = ${householdId} for update`;
      pending = Promise.all(requests.map((send) => send()));
      await waiting(2);
    });
    if (pending === undefined) throw new Error('the requests were not sent');
    return pending;
  };
  const adminsIn = async (api: ApiHarness, householdId: string): Promise<number> =>
    Object.values(await rolesIn(api, householdId)).filter((role) => role === 'admin').length;
  const twoAdmins = async (api: ApiHarness): Promise<[Admin, Admin]> => {
    const first = await api.founder();
    const second = await promoted(api, first);
    await api.stepUp(first);
    await api.stepUp(second);
    return [first, second];
  };

  it('[F2.4][A-7] two admins taking the role from each other at once: exactly one stays admin', async () => {
    const api = getApi();
    const [first, second] = await twoAdmins(api);
    const replies = await together(api, first, [
      () => act(first, 'demote', second.id),
      () => act(second, 'demote', first.id),
    ]);
    expect(await adminsIn(api, first.householdId)).toBe(1);
    const statuses = replies.map((reply) => reply.status);
    expect(statuses.filter((status) => status === 204)).toHaveLength(1);
    // The loser is no longer an admin, or no longer signed in; never an internal error.
    const loser = statuses.find((status) => status !== 204);
    expect([401, 403, 409]).toContain(loser);
  });

  it('[F2.4][A-7] two admins leaving at once: one stays', async () => {
    const api = getApi();
    const [first, second] = await twoAdmins(api);
    const replies = await together(api, first, [() => leave(first), () => leave(second)]);
    expect(await adminsIn(api, first.householdId)).toBe(1);
    expect(replies.map((reply) => reply.status).sort()).toEqual([204, 409]);
  });

  it('[F2.4][A-7] two admins removing each other at once: an admin stays', async () => {
    const api = getApi();
    const [first, second] = await twoAdmins(api);
    const replies = await together(api, first, [
      () => act(first, 'remove', second.id),
      () => act(second, 'remove', first.id),
    ]);
    expect(await adminsIn(api, first.householdId)).toBeGreaterThan(0);
    for (const reply of replies) expect(reply.status, reply.text).toBeLessThan(500);
  });

  const invitationsOf = async (api: ApiHarness, householdId: string): Promise<number> => {
    const rows = await api.admin`select 1 from invitations where household_id = ${householdId}`;
    return rows.length;
  };

  it('[F2.4][A-6] an admin who is removed, demoted or leaves takes every open invitation along', async () => {
    // Otherwise a former admin returns with a link made beforehand (owner's decision, F2.4).
    const api = getApi();
    for (const way of ['remove', 'demote', 'leave'] as const) {
      const founder = await api.founder();
      const second = await promoted(api, founder);
      const elsewhere = await api.founder();
      const others = await api.invite(elsewhere);
      const open = [await api.invite(second), await api.invite(founder)];
      if (way === 'leave') {
        expectStatus(await leave(second), 204, way);
      } else {
        await api.stepUp(founder);
        expectStatus(await act(founder, way, second.id), 204, way);
      }
      for (const { token } of open) {
        const { username, reply } = await api.registerInvited(token);
        expectStatus(reply, 403, `${way}: an invitation from before`);
        expect(await api.countUsers(username), way).toBe(0);
      }
      const events = await api.admin<{ subject: string }[]>`
        select subject_id as subject from audit_events
        where household_id = ${founder.householdId} and event_type = 'invitation.revoked'`;
      expect(events.map(({ subject }) => subject).sort(), way).toEqual(
        open.map(({ id }) => id).sort(),
      );
      // A new one works, and so does the one of another household.
      const fresh = await api.registerInvited((await api.invite(founder)).token);
      expectStatus(fresh.reply, 201, `${way}: a new invitation`);
      expectStatus((await api.registerInvited(others.token)).reply, 201, `${way}: elsewhere`);
    }
  });

  it('[F2.4][A-6] a member who is promoted, removed or leaves changes no invitation', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { token } = await api.invite(founder);
    const [one, two, three] = [
      await api.member(founder.householdId),
      await api.member(founder.householdId),
      await api.member(founder.householdId),
    ];
    await api.stepUp(founder);
    expectStatus(await act(founder, 'promote', one.id), 204, 'promote');
    expectStatus(await act(founder, 'remove', two.id), 204, 'remove');
    expectStatus(await leave(three), 204, 'leave');
    expectStatus((await api.registerInvited(token)).reply, 201, 'the invitation');
  });

  it('[F2.4][A-6] an admin inviting at the moment of being removed leaves no invitation behind', async () => {
    const api = getApi();
    for (const order of ['remove first', 'invite first'] as const) {
      const [first, second] = await twoAdmins(api);
      const remove = (): Promise<Reply> => act(first, 'remove', second.id);
      const invite = (): Promise<Reply> =>
        second.client.send('POST', `/households/${second.householdId}/invitations`, { body: {} });
      const replies = await together(
        api,
        first,
        order === 'remove first' ? [remove, invite] : [invite, remove],
      );
      expect(await rolesIn(api, first.householdId), order).toEqual({ [first.id]: 'admin' });
      expect(await invitationsOf(api, first.householdId), order).toBe(0);
      for (const reply of replies)
        expect(reply.status, `${order}: ${reply.text}`).toBeLessThan(500);
    }
  });
});

describe('[F2.4][A-1] a session replaced at the same moment', () => {
  const getApi = useApi();

  beforeAll(async () => {
    // Lets a test stop a request right after it stored a session, before the commit.
    await getApi().admin.unsafe(`
      create function wait_for_test() returns trigger language plpgsql as $$
        begin perform pg_advisory_xact_lock_shared(1); return null; end $$;
      create trigger wait_for_test after insert on sessions
        for each row execute function wait_for_test();`);
  });

  it.each(['promote', 'remove'] as const)(
    '[F2.4][A-1] %s also ends a session that is just being stored',
    async (action) => {
      const api = getApi();
      const founder = await api.founder();
      for (const way of ['password change', 'login'] as const) {
        const member = await api.member(founder.householdId);
        await api.stepUp(founder);
        const browser = way === 'login' ? api.client() : member.client;
        let storing: Promise<Reply> | undefined;
        let acting: Promise<Reply> | undefined;
        await holdingLocks(api.admin, async (tx, waiting) => {
          await tx`select pg_advisory_xact_lock(1)`;
          storing =
            way === 'login'
              ? browser.login(member.username)
              : browser.send('POST', '/password', {
                  body: {
                    currentPassword: PASSWORD,
                    newPassword: 'niebieski czajnik gwizdze cicho',
                  },
                });
          await waiting(1);
          acting = act(founder, action, member.id);
          await waiting(2);
        });
        expect((await storing)?.status, way).toBeLessThan(300);
        expect((await acting)?.status, `${action} during a ${way}`).toBe(204);
        expectStatus(await session(browser), 401, `${action} during a ${way}: that session`);
        const left = await api.admin`select 1 from sessions where user_id = ${member.id}`;
        expect(left, `${action} during a ${way}`).toHaveLength(0);
      }
    },
  );
});

describe('[F2.4][A-8] members', () => {
  const getApi = useApi();

  it('[F2.4][B-1] a stranger does not wait for changes in a household, nor hold them up', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const stranger = await api.account();
    await api.stepUp(founder);
    let removing: Promise<Reply> | undefined;
    let answer: Reply | undefined;
    let late: Promise<Reply> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      await tx`select 1 from memberships where user_id = ${member.id} for update`;
      removing = act(founder, 'remove', member.id);
      await waiting(1);
      late = leave({ ...stranger, householdId: founder.householdId });
      const patience = new Promise<undefined>((resolve) => {
        setTimeout(() => {
          resolve(undefined);
        }, 3000);
      });
      answer = await Promise.race([late, patience]);
    });
    await late;
    expect(answer?.status, 'answered while the change was going on').toBe(404);
    expect((await removing)?.status).toBe(204);
  });

  it('[F2.4][A-8] a removed member is signed out everywhere at once and loses the household', async () => {
    const api = getApi();
    const founder = await api.founder();
    const bystander = await api.member(founder.householdId);
    const member = await api.member(founder.householdId);
    const otherBrowser = api.client();
    expectStatus(await otherBrowser.login(member.username), 200, 'second browser');

    await api.stepUp(founder);
    expectStatus(await act(founder, 'remove', member.id), 204, 'remove');
    expectStatus(await session(member.client), 401, 'first browser');
    expectStatus(await session(otherBrowser), 401, 'second browser');
    expect(await rolesIn(api, founder.householdId)).toEqual({
      [founder.id]: 'admin',
      [bystander.id]: 'member',
    });

    // The account itself stays (deleting it is A-11), without access to the household.
    expectStatus(await member.client.login(member.username, PASSWORD), 200, 'login');
    expect((await session(member.client)).body).toMatchObject({ household: null });
    const read = await member.client.send('GET', `/households/${founder.householdId}`);
    expectStatus(read, 404, 'the household');
    expectStatus(await session(bystander.client), 200, 'another member');
    expectStatus(await session(founder.client), 200, 'the admin');
  });

  it('[F2.4][A-8] a removed member comes back only with a new invitation', async () => {
    const api = getApi();
    const founder = await api.founder();
    const first = await api.invite(founder);
    const { username, client, reply } = await api.registerInvited(first.token);
    expectStatus(reply, 201, 'join');
    const [row] = await api.admin<{ id: string }[]>`
      select id from users where username = ${username}`;
    await api.stepUp(founder);
    expectStatus(await act(founder, 'remove', row?.id ?? ''), 204, 'remove');
    expectStatus(await client.login(username), 200, 'login');
    const join = (token: string): Promise<Reply> =>
      client.send('POST', '/invitations/accept', { body: { token } });
    expectStatus(await join(first.token), 403, 'the old invitation');
    expectStatus(await join((await api.invite(founder)).token), 200, 'a new one');
  });

  it('[F2.4][B-1] a person from another household, an unknown one and no UUID give the same 404', async () => {
    const api = getApi();
    const founder = await api.founder();
    const other = await api.founder();
    const stranger = await api.member(other.householdId);
    const alone = await api.account();
    const before = await rolesIn(api, other.householdId);
    await api.stepUp(founder);
    for (const action of ['promote', 'demote', 'remove'] as const) {
      const missing = await act(founder, action, randomUUID());
      expectStatus(missing, 404, `${action}: unknown`);
      // The route exists: an unknown route answers differently, which proves nothing here.
      expect(missing.body).toMatchObject({ error: 'not_found' });
      for (const id of [stranger.id, other.id, alone.id, 'abc']) {
        const reply = await act(founder, action, id);
        expectStatus(reply, 404, `${action}: ${id}`);
        expect(reply.text, action).toBe(missing.text);
      }
    }
    expect(await rolesIn(api, other.householdId)).toEqual(before);
    for (const { client } of [stranger, other, alone]) {
      expectStatus(await session(client), 200, 'their sessions');
    }
  });

  it('[F2.4][A-7] a member leaves alone, keeps the account and gets a new session identifier', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const before = member.client.copy();
    const otherBrowser = api.client();
    expectStatus(await otherBrowser.login(member.username), 200, 'second browser');
    expectStatus(await leave(member), 204, 'leave');
    expect(await rolesIn(api, founder.householdId)).toEqual({ [founder.id]: 'admin' });
    expectStatus(await session(before), 401, 'the old identifier');
    expectStatus(await session(otherBrowser), 401, 'the second browser');
    const after = await session(member.client);
    expectStatus(after, 200, 'the new identifier');
    expect(after.body).toMatchObject({ household: null });
    expectStatus(await session(founder.client), 200, 'the admin');
  });

  it('[F2.4][A-8] every member sees who belongs to the household, also somebody who has just joined', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    // K4: whoever got hold of the link shows up here.
    const { token } = await api.invite(founder);
    const guest = await api.registerInvited(token, { displayName: 'Ola' });
    expectStatus(guest.reply, 201, 'join');
    await api.founder('Inny dom');
    const [row] = await api.admin<{ id: string }[]>`
      select id from users where username = ${guest.username}`;
    const expected = [
      { id: founder.id, username: founder.username, displayName: 'Ala', role: 'admin' },
      { id: member.id, username: member.username, displayName: 'Ala', role: 'member' },
      { id: row?.id, username: guest.username, displayName: 'Ola', role: 'member' },
    ];
    for (const { client } of [founder, member]) {
      const reply = await client.send('GET', `/households/${founder.householdId}/members`);
      expectStatus(reply, 200, 'members');
      const { members } = reply.body as { members: { id: string }[] };
      // Exactly these fields: no hash, no state of TOTP.
      expect(new Set(members)).toEqual(new Set(expected));
      expect(members).toHaveLength(3);
    }
  });

  it('[F2.4][D-4] changes of roles and members are in the audit log: who, whom, no names', async () => {
    const api = getApi();
    const founder = await api.founder();
    const [member, leaver] = [
      await api.member(founder.householdId),
      await api.member(founder.householdId),
    ];
    await api.stepUp(founder);
    for (const action of ['promote', 'demote', 'remove'] as const) {
      expectStatus(await act(founder, action, member.id), 204, action);
    }
    expectStatus(await leave(leaver), 204, 'leave');
    const events = await api.admin<
      { type: string; actor: string; subject: string | null; row: string }[]
    >`
      select event_type as type, actor_user_id as actor, subject_id as subject,
        to_jsonb(audit_events)::text as row
      from audit_events where household_id = ${founder.householdId}
        and event_type like 'member.%'`;
    const lines = events.map(({ type, actor, subject }) =>
      type === 'member.left' ? `${type} by ${actor}` : `${type} by ${actor}: ${String(subject)}`,
    );
    expect(lines.sort()).toEqual(
      [
        `member.promoted by ${founder.id}: ${member.id}`,
        `member.demoted by ${founder.id}: ${member.id}`,
        `member.removed by ${founder.id}: ${member.id}`,
        `member.left by ${leaver.id}`,
      ].sort(),
    );
    for (const { row } of events) {
      for (const name of [founder.username, member.username, leaver.username, 'Ala']) {
        expect(row).not.toContain(name);
      }
    }
  });
});
