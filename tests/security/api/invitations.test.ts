// PLAN F2.4: attacks on invitations (SPEC A-6, D22, K4; threat model ZM2, ZN3, ZN6): guessing and
// reusing tokens, forged Host headers, simultaneous uses, tokens in the database and in the log.
import { createHash, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  APP_ORIGIN,
  Client,
  DAY,
  expectStatus,
  MINUTE,
  PASSWORD,
  SECOND,
  uniqueUsername,
  useApi,
  type ApiHarness,
  type HouseholdAccount,
  type Reply,
} from '../../integration/helpers/api.ts';
import { argon2Passwords } from '../../../apps/api/src/password.ts';
import { holdingLocks } from '../../integration/helpers/db.ts';

const accept = (client: Client, token: string): Promise<Reply> =>
  client.send('POST', '/invitations/accept', { body: { token } });

describe('[F2.4][A-6] tokens of invitations', () => {
  const getApi = useApi();

  /** One token of every kind that must not work. */
  const badTokens = async (api: ApiHarness): Promise<Record<string, string>> => {
    const founder = await api.founder();
    const [used, revoked] = [await api.invite(founder), await api.invite(founder)];
    expectStatus((await api.registerInvited(used.token)).reply, 201, 'use');
    const url = `/households/${founder.householdId}/invitations/${revoked.id}`;
    expectStatus(await founder.client.send('DELETE', url, { body: {} }), 204, 'revoke');
    // Last, because creating an invitation deletes the expired ones: this one is refused for its
    // age and not because it is missing, like an unknown one.
    const expired = await api.invite(founder);
    api.clock.advance(DAY + SECOND);
    expect(await api.admin`select 1 from invitations where id = ${expired.id}`).toHaveLength(1);
    return {
      unknown: randomBytes(32).toString('base64url'),
      used: used.token,
      revoked: revoked.token,
      expired: expired.token,
    };
  };
  /** Everything a client could tell two answers apart by. */
  const visible = ({ status, text, headers, setCookie }: Reply): unknown => ({
    status,
    text,
    headers: Object.keys(headers).sort(),
    setCookie,
  });

  it('[F2.4][A-6] an unknown, used, revoked and expired token give identical answers (ZN6)', async () => {
    const api = getApi();
    const tokens = Object.entries(await badTokens(api));
    expect(tokens).toHaveLength(4);
    const { client } = await api.account();
    const { username: taken } = await api.account();
    const answers = {
      'new account': await Promise.all(
        tokens.map(async ([, token]) => (await api.registerInvited(token)).reply),
      ),
      // Without a valid token nobody learns which logins exist.
      'taken login': await Promise.all(
        tokens.map(
          async ([, token]) => (await api.registerInvited(token, { username: taken })).reply,
        ),
      ),
    };
    const [first] = answers['new account'];
    if (first === undefined) throw new Error('no answer');
    expectStatus(first, 403, 'new account');
    expect(first.body).toEqual({ error: 'invalid_invitation' });
    for (const [who, replies] of Object.entries(answers)) {
      expect(replies, who).toHaveLength(4);
      for (const reply of replies) expect(visible(reply), who).toEqual(visible(first));
    }

    const accepted: unknown[] = [];
    for (const [kind, token] of tokens) {
      const reply = await accept(client, token);
      expectStatus(reply, 403, `existing account, ${kind}`);
      expect(reply.body, kind).toEqual({ error: 'invalid_invitation' });
      accepted.push(visible(reply));
    }
    for (const answer of accepted) expect(answer).toEqual(accepted[0]);
  });

  it('[F2.4][B-10] a bad token does not make the server hash a password', async () => {
    const api = getApi();
    let hashed = 0;
    const app = api.newApp({
      passwords: {
        ...argon2Passwords,
        hash: (password) => {
          // Not the hash of a random password that an application makes for itself.
          if (password === PASSWORD) hashed += 1;
          return argon2Passwords.hash(password);
        },
      },
    });
    const register = (token: string): Promise<Reply> =>
      new Client(app).send('POST', '/register/invitation', {
        body: { token, username: uniqueUsername('gosc'), displayName: 'Ola', password: PASSWORD },
      });
    for (const [kind, token] of Object.entries(await badTokens(api))) {
      expectStatus(await register(token), 403, kind);
      expect(hashed, kind).toBe(0);
    }
    // Control: the counter works.
    expectStatus(await register((await api.invite(await api.founder())).token), 201, 'valid');
    expect(hashed).toBe(1);
  });

  it('[F2.4][A-6] the database holds only the SHA-256 of the token', async () => {
    const api = getApi();
    const { id, token } = await api.invite(await api.founder());
    const [row] = await api.admin<{ hash: string; row: string }[]>`
      select encode(token_hash, 'hex') as hash, to_jsonb(invitations)::text as row
      from invitations where id = ${id}`;
    expect(row?.hash).toBe(createHash('sha256').update(token).digest('hex'));
    expect(row?.row).not.toContain(token);
    expect(row?.row).not.toContain(Buffer.from(token, 'base64url').toString('hex'));
    // The hash from a stolen database opens nothing.
    const { reply } = await api.registerInvited(row?.hash ?? '');
    expectStatus(reply, 403, 'the hash as a token');
  });

  it('[F10.1][A-6] a stolen session of an admin invites nobody, but can withdraw', async () => {
    const api = getApi();
    const founder = await api.founder();
    const url = `/households/${founder.householdId}/invitations`;
    const create = (): Promise<Reply> => founder.client.send('POST', url, { body: {} });
    const open = async (): Promise<number> =>
      (await api.admin`select from invitations where household_id = ${founder.householdId}`).length;
    const refused = await create();
    expectStatus(refused, 403, 'without a step-up');
    expect(refused.body).toEqual({ error: 'step_up_required' });
    expect(await open()).toBe(0);

    const { id } = await api.invite(founder);
    api.clock.advance(5 * MINUTE + SECOND);
    expectStatus(await create(), 403, 'an old step-up');
    expect(await open()).toBe(1);
    // Taking access away needs no more than before.
    const revoked = await founder.client.send('DELETE', `${url}/${id}`, { body: {} });
    expectStatus(revoked, 204, 'withdraw');
  });

  it('[F2.4][A-6] the link never takes the address from the request (ZN3)', async () => {
    const api = getApi();
    const founder = await api.founder();
    await api.stepUp(founder);
    const { client, householdId } = founder;
    for (const headers of [
      { host: 'evil.example' },
      { 'x-forwarded-host': 'evil.example' },
      { forwarded: 'host=evil.example' },
    ] as Record<string, string>[]) {
      const reply = await client.send('POST', `/households/${householdId}/invitations`, {
        body: {},
        headers,
      });
      expectStatus(reply, 201, JSON.stringify(headers));
      expect(new URL((reply.body as { url: string }).url).origin).toBe(APP_ORIGIN);
      expect(reply.text).not.toContain('evil.example');
    }
  });

  it('[F2.4][B-9] the log holds no token, neither from creating nor from using or refusing one', async () => {
    const api = getApi();
    const lines: string[] = [];
    const app = api.newApp({ logger: { stream: { write: (line) => void lines.push(line) } } });
    const founder = await api.founder();
    const browser = new Client(app);
    browser.cookie = founder.client.cookie;
    const logged = { ...founder, client: browser };
    const { token } = await api.invite(logged);
    const body = { token, username: `gosc${randomBytes(4).toString('hex')}`, displayName: 'Ola' };
    const register = (password: string): Promise<Reply> =>
      new Client(app).send('POST', '/register/invitation', { body: { ...body, password } });
    expectStatus(await register('kot pije mleko rano'), 201, 'use');
    expectStatus(await register('kot pije mleko rano'), 403, 'use again');
    const log = lines.join('');
    // Guard against an empty log.
    expect(log).toContain('/register/invitation');
    expect(log).not.toContain(token);
    expect(log).not.toContain(createHash('sha256').update(token).digest('hex'));
  });
});

describe('[F2.4][A-6] simultaneous uses', () => {
  const getApi = useApi();

  /**
   * Sends the requests while the invitations of the households are locked, until all of them wait:
   * each has then already seen the invitation as valid, if it looks before using it up.
   */
  const together = async (
    api: ApiHarness,
    founders: HouseholdAccount[],
    requests: (() => Promise<Reply>)[],
  ): Promise<Reply[]> => {
    let pending: Promise<Reply[]> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      const ids = founders.map(({ householdId }) => householdId);
      await tx`select 1 from invitations where household_id in ${tx(ids)} for update`;
      pending = Promise.all(requests.map((send) => send()));
      await waiting(requests.length);
    });
    if (pending === undefined) throw new Error('the requests were not sent');
    return pending;
  };
  const membersOf = async (api: ApiHarness, householdId: string): Promise<number> => {
    const rows = await api.admin`select 1 from memberships where household_id = ${householdId}`;
    return rows.length;
  };

  it('[F2.4][A-6] two registrations with one invitation give exactly one account', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { token } = await api.invite(founder);
    const usernames: string[] = [];
    const register = async (): Promise<Reply> => {
      const { username, reply } = await api.registerInvited(token);
      usernames.push(username);
      return reply;
    };
    const replies = await together(api, [founder], [register, register]);
    expect(replies.map((reply) => reply.status).sort()).toEqual([201, 403]);
    const created = await Promise.all(usernames.map((username) => api.countUsers(username)));
    expect(created.sort()).toEqual([0, 1]);
    expect(await membersOf(api, founder.householdId)).toBe(2);
  });

  it('[F2.4][A-6] a registration and an existing account with one invitation: one of them gets in', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { client } = await api.account();
    const { token } = await api.invite(founder);
    const replies = await together(
      api,
      [founder],
      [async () => (await api.registerInvited(token)).reply, () => accept(client, token)],
    );
    const statuses = replies.map((reply) => reply.status);
    expect(statuses.filter((status) => status < 300)).toHaveLength(1);
    expect(statuses.filter((status) => status === 403)).toHaveLength(1);
    expect(await membersOf(api, founder.householdId)).toBe(2);
  });

  it('[F2.4][A-6] one account accepting two invitations at once joins one household (D22)', async () => {
    const api = getApi();
    const founders = [await api.founder(), await api.founder()];
    const invitations = await Promise.all(founders.map((founder) => api.invite(founder)));
    const { id, client } = await api.account();
    const replies = await together(
      api,
      founders,
      invitations.map(
        ({ token }) =>
          () =>
            accept(client.copy(), token),
      ),
    );
    const [first, second] = replies.map((reply) => reply.status).sort();
    expect(first).toBe(200);
    // The loser finds a membership or a session that has just been replaced.
    expect([401, 409]).toContain(second);
    expect(await api.membershipsOf(id)).toHaveLength(1);
    // The invitation that was not used can still be.
    const left = invitations[replies.findIndex((reply) => reply.status !== 200)];
    const { reply } = await api.registerInvited(left?.token ?? '');
    expectStatus(reply, 201, 'the other invitation');
  });

  it('[F2.4][A-6] revoking and accepting the same invitation at once: only one of them works', async () => {
    const api = getApi();
    for (const order of ['revoke first', 'accept first'] as const) {
      const founder = await api.founder();
      const { id, client } = await api.account();
      const invitation = await api.invite(founder);
      const url = `/households/${founder.householdId}/invitations/${invitation.id}`;
      const revoke = (): Promise<Reply> => founder.client.send('DELETE', url, { body: {} });
      const join = (): Promise<Reply> => accept(client, invitation.token);
      const replies = await together(
        api,
        [founder],
        order === 'revoke first' ? [revoke, join] : [join, revoke],
      );
      const [revoked, joined] = order === 'revoke first' ? replies : replies.toReversed();
      const memberships = await api.membershipsOf(id);
      if (joined?.status === 200) {
        expect(revoked?.status, order).toBe(404);
        expect(memberships, order).toHaveLength(1);
      } else {
        expect([joined?.status, revoked?.status], order).toEqual([403, 204]);
        expect(memberships, order).toEqual([]);
      }
    }
  });

  it('[F2.4][A-6] an invitation that expires while the request waits is refused', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { id, client } = await api.account();
    const { token } = await api.invite(founder);
    let joining: Promise<Reply> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      await tx`select 1 from user_credentials where user_id = ${id} for update`;
      joining = accept(client, token);
      await waiting(1);
      api.clock.advance(DAY + SECOND);
    });
    const reply = await joining;
    expect(reply?.status, reply?.text).toBe(403);
    expect(reply?.body).toEqual({ error: 'invalid_invitation' });
    expect(await api.membershipsOf(id)).toEqual([]);
  });

  it('[F2.4][A-1] a session that ends while the request waits creates and revokes no invitation', async () => {
    const api = getApi();
    const founder = await api.founder();
    const kept = await api.invite(founder);
    const url = `/households/${founder.householdId}/invitations`;
    const stored = async (): Promise<string[]> =>
      (
        await api.admin<{ id: string }[]>`
          select id from invitations where household_id = ${founder.householdId}`
      ).map(({ id }) => id);
    for (const [what, method, path] of [
      ['create', 'POST', url],
      ['revoke', 'DELETE', `${url}/${kept.id}`],
    ] as const) {
      const client = await api.signIn(founder);
      await api.stepUp({ ...founder, client });
      let pending: Promise<Reply> | undefined;
      await holdingLocks(api.admin, async (tx, waiting) => {
        // The rows both requests need, whether or not they look at the session again.
        await tx`select 1 from households where id = ${founder.householdId} for update`;
        await tx`select 1 from invitations where id = ${kept.id} for update`;
        await tx`select 1 from user_credentials where user_id = ${founder.id} for update`;
        pending = client.send(method, path, { body: {} });
        await waiting(1);
        await tx`delete from sessions where user_id = ${founder.id}`;
      });
      expect((await pending)?.status, what).toBe(401);
      expect(await stored(), what).toEqual([kept.id]);
    }
  });
});
