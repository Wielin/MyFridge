// PLAN F2.2-F2.5: authorization of every route of the API (SPEC A-3, A-4, B-1, B-3, SPEC §6.1):
// IDOR between households, roles, sessions, TOTP, step-up and mass assignment. The routes come from the router, the cases
// from the table below; a route without a case fails the first test.
//
// A new route needs an entry in CASES. For a household route it says how to call it on a resource
// of household A; the tests then call it as A, as the admin of household B and as a plain member.
// A route that uses its resource up (e.g. removes a member) says in `prepare` how to make a new one.
import { randomUUID } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { listRoutes, type RouteInfo } from '../../../apps/api/src/route-registry.ts';
import {
  expectStatus,
  HOUR,
  NEW_PASSWORD,
  PASSWORD,
  type Client,
  uniqueUsername,
  useApi,
  type HouseholdAccount,
  type Method,
  type Reply,
  type Totp,
} from '../../integration/helpers/api.ts';
import { createInvitation } from '../../integration/helpers/fixtures.ts';
import { Authenticator } from '../../integration/helpers/totp.ts';
import {
  coverageProblems,
  hasFlag,
  routeKey,
  type RouteCaseShape,
} from '../helpers/route-coverage.ts';

/** Household A, whose resources everybody tries to reach. */
interface Target {
  admin: HouseholdAccount;
  member: HouseholdAccount;
  /** Somebody else in A, for the routes that act on a member. */
  otherId: string;
  invitationId: string;
}
type AdminAccount = HouseholdAccount & Totp;

interface RouteCase extends RouteCaseShape {
  /** A body the route accepts; only for routes that change state. */
  body?: () => Promise<Record<string, unknown>> | Record<string, unknown>;
  /** Somebody the route serves and what they send, when a plain account would be refused. */
  caller?: () => Promise<{ client: Client; body: Record<string, unknown> }>;
  /** Household routes: where the resources of A are, by the names of `ids`. */
  ids?: Record<string, (a: Target) => string>;
  /** Makes the resource of A that the next call acts on. */
  prepare?: () => Promise<void>;
  /** Who in A the route serves; default: the admin. */
  by?: 'member';
}

describe('[F2.2][B-1] authorization of every route', () => {
  const getApi = useApi();
  let routes: RouteInfo[];
  let a: Target;
  let b: HouseholdAccount;
  /** The admins of A and B with their phones. */
  let admins: AdminAccount[];

  const householdId = (target: Target): string => target.admin.householdId;
  const otherId = (target: Target): string => target.otherId;
  const memberIds = { 'params.householdId': householdId, 'params.userId': otherId };
  const newMember = async (role: 'admin' | 'member'): Promise<void> => {
    const { id } = await getApi().member(a.admin.householdId);
    await getApi().admin`update memberships set role = ${role} where user_id = ${id}`;
    a.otherId = id;
  };
  const invitationToA = async (): Promise<string> => {
    const [admin] = admins;
    if (admin === undefined) throw new Error('no admin of A');
    return (await getApi().invite(admin)).token;
  };
  /** An account that has just confirmed its identity again. */
  const steppedUp = async (): Promise<{ client: Client; body: Record<string, unknown> }> => {
    const account = await getApi().totpAccount();
    await getApi().stepUp(account);
    return { client: account.client, body: {} };
  };
  const CASES: Record<string, RouteCase> = {
    'GET /health': { kind: 'public' },
    'POST /register': {
      kind: 'public',
      body: async () => (await getApi().registration()).body,
    },
    'POST /login': {
      kind: 'public',
      body: async () => ({ username: (await getApi().account()).username, password: PASSWORD }),
    },
    'POST /login/totp': {
      kind: 'account',
      pendingTotp: true,
      body: () => ({ code: '123456' }),
      caller: async () => {
        const { username, phone } = await getApi().totpAccount();
        const client = await getApi().passwordOnly(username);
        return { client, body: { code: phone.fresh() } };
      },
    },
    'POST /logout': { kind: 'account', pendingTotp: true, body: () => ({}) },
    'GET /session': { kind: 'account' },
    'POST /password': {
      kind: 'account',
      body: () => ({ currentPassword: PASSWORD, newPassword: 'niebieski czajnik gwizdze cicho' }),
    },
    'POST /password/reset': {
      kind: 'public',
      body: () => ({ username: 'nikt', code: 'A'.repeat(43), newPassword: NEW_PASSWORD }),
      caller: async () => {
        const founder = await getApi().founder();
        const { id, username } = await getApi().member(founder.householdId);
        const { code } = await getApi().resetCode(founder, id);
        return { client: getApi().client(), body: { username, code, newPassword: NEW_PASSWORD } };
      },
    },
    'DELETE /account': { kind: 'account', body: () => ({ password: PASSWORD }) },
    'POST /totp/setup': { kind: 'account', body: () => ({ password: PASSWORD }) },
    'POST /totp/confirm': {
      kind: 'account',
      body: () => ({ code: '123456' }),
      caller: async () => {
        const { client } = await getApi().account();
        const reply = await client.send('POST', '/totp/setup', { body: { password: PASSWORD } });
        expectStatus(reply, 200, 'TOTP setup');
        const { secret } = reply.body as { secret: string };
        return { client, body: { code: new Authenticator(secret, getApi().clock).code() } };
      },
    },
    'POST /step-up': {
      kind: 'account',
      body: () => ({ password: PASSWORD, code: '123456' }),
      caller: async () => {
        const { client, phone } = await getApi().totpAccount();
        return { client, body: { password: PASSWORD, code: phone.fresh() } };
      },
    },
    'POST /totp/replace': {
      kind: 'account',
      stepUp: true,
      body: () => ({}),
      caller: steppedUp,
    },
    'POST /totp/backup-codes': {
      kind: 'account',
      stepUp: true,
      body: () => ({}),
      caller: steppedUp,
    },
    'POST /households': { kind: 'account', body: () => ({ name: 'Nowy dom' }) },
    'GET /households/:householdId': {
      kind: 'household',
      role: 'member',
      ids: { 'params.householdId': householdId },
    },
    'PATCH /households/:householdId': {
      kind: 'household',
      role: 'admin',
      ids: { 'params.householdId': householdId },
      body: () => ({ name: 'Nowa nazwa' }),
    },
    'POST /register/invitation': {
      kind: 'public',
      body: async () => ({
        token: await invitationToA(),
        username: uniqueUsername('gosc'),
        displayName: 'Ola',
        password: PASSWORD,
      }),
    },
    'POST /invitations/accept': {
      kind: 'account',
      body: () => ({ token: 'A'.repeat(43) }),
      caller: async () => ({
        client: (await getApi().account()).client,
        body: { token: await invitationToA() },
      }),
    },
    'GET /households/:householdId/invitations': {
      kind: 'household',
      role: 'admin',
      ids: { 'params.householdId': householdId },
    },
    'POST /households/:householdId/invitations': {
      kind: 'household',
      role: 'admin',
      stepUp: true,
      ids: { 'params.householdId': householdId },
      body: () => ({}),
    },
    'DELETE /households/:householdId/invitations/:invitationId': {
      kind: 'household',
      role: 'admin',
      ids: {
        'params.householdId': householdId,
        'params.invitationId': (target) => target.invitationId,
      },
      body: () => ({}),
      prepare: async () => {
        // Seeded: an admin without TOTP has no way to create one.
        const { id } = await createInvitation(getApi().admin, a.admin.householdId);
        // Valid on the clock of the tests, which runs ahead of the real one.
        await getApi().admin`
          update invitations set created_at = ${getApi().clock.now()},
            expires_at = ${new Date(getApi().clock.now().getTime() + HOUR)} where id = ${id}`;
        a.invitationId = id;
      },
    },
    'GET /households/:householdId/members': {
      kind: 'household',
      role: 'member',
      ids: { 'params.householdId': householdId },
    },
    'POST /households/:householdId/members/:userId/promote': {
      kind: 'household',
      role: 'admin',
      stepUp: true,
      ids: memberIds,
      body: () => ({}),
      prepare: () => newMember('member'),
    },
    'POST /households/:householdId/members/:userId/demote': {
      kind: 'household',
      role: 'admin',
      stepUp: true,
      ids: memberIds,
      body: () => ({}),
      prepare: () => newMember('admin'),
    },
    'DELETE /households/:householdId/members/:userId': {
      kind: 'household',
      role: 'admin',
      stepUp: true,
      ids: memberIds,
      body: () => ({}),
      prepare: () => newMember('member'),
    },
    'POST /households/:householdId/members/:userId/reset-code': {
      kind: 'household',
      role: 'admin',
      stepUp: true,
      ids: memberIds,
      body: () => ({}),
      prepare: () => newMember('member'),
    },
    'POST /households/:householdId/leave': {
      kind: 'household',
      role: 'member',
      ids: { 'params.householdId': householdId },
      body: () => ({}),
      prepare: async () => {
        a.member = await getApi().member(a.admin.householdId);
      },
      // The admin of A is the last one, so leaving is refused (A-7).
      by: 'member',
    },
  };

  beforeAll(async () => {
    const api = getApi();
    await api.app.ready();
    routes = listRoutes(api.app);
  });

  const targetOf = (admin: HouseholdAccount, member: HouseholdAccount): Target => ({
    admin,
    member,
    // Until a case prepares its own.
    otherId: member.id,
    invitationId: randomUUID(),
  });
  /** Returns the admin of A with the phone. */
  const setUp = async (): Promise<AdminAccount> => {
    const api = getApi();
    const admin = await api.founder('Dom A');
    a = targetOf(admin, await api.member(admin.householdId));
    const adminOfB = await api.founder('Dom B');
    b = adminOfB;
    admins = [admin, adminOfB];
    return admin;
  };
  /** The resource of the case and, for a sensitive route, a step-up of both admins. */
  const makeReady = async (key: string): Promise<void> => {
    await CASES[key]?.prepare?.();
    if (CASES[key]?.stepUp !== true) return;
    for (const admin of admins) await getApi().stepUp(admin);
  };
  /** Somebody in A whom the route serves. */
  const servedInA = (testCase: RouteCase): Client =>
    (testCase.by === 'member' ? a.member : a.admin).client;

  const casesOf = (kind: RouteCase['kind']): [string, RouteCase][] => {
    const found = Object.entries(CASES).filter(([, testCase]) => testCase.kind === kind);
    expect(found.length, `${kind} cases`).toBeGreaterThan(0);
    return found;
  };
  const isWrite = (key: string): boolean => !key.startsWith('GET ');

  /** Calls the route on the resources of A, or with `ids` replaced. */
  const call = async (
    key: string,
    client: Client,
    options: { extra?: Record<string, unknown>; ids?: Record<string, string> } = {},
  ): Promise<Reply> => {
    const testCase = CASES[key];
    if (testCase === undefined) throw new Error(`no case for ${key}`);
    const [method = '', pattern = ''] = key.split(' ');
    const body = { ...(await testCase.body?.()), ...options.extra };
    let url = pattern;
    for (const [name, resource] of Object.entries(testCase.ids ?? {})) {
      const value = options.ids?.[name] ?? resource(a);
      const [place = '', field = ''] = name.split('.');
      if (place === 'params') url = url.replace(`:${field}`, value);
      else body[field] = value;
    }
    return client.send(method as Method, url, isWrite(key) ? { body } : {});
  };

  /** The address of the route on the resources of A. */
  const urlOf = (key: string): string => {
    let [, url = ''] = key.split(' ');
    for (const [name, resource] of Object.entries(CASES[key]?.ids ?? {})) {
      url = url.replace(`:${name.replace('params.', '')}`, resource(a));
    }
    return url;
  };

  /** Everything household A owns, as the superuser sees it. */
  const stateOfA = async (): Promise<unknown[]> => [
    ...(await getApi().admin`
    select h.name, h.created_at,
      (select jsonb_agg(to_jsonb(m) order by m.user_id) from memberships m
        where m.household_id = h.id) as members,
      (select jsonb_agg(to_jsonb(i) order by i.id) from invitations i
        where i.household_id = h.id) as invitations,
      (select jsonb_agg(to_jsonb(r) order by r.user_id) from password_reset_codes r
        where r.household_id = h.id) as reset_codes,
      (select jsonb_agg(c.password_hash order by c.user_id)
        from user_credentials c join memberships m using (user_id)
        where m.household_id = h.id) as password_hashes,
      (select jsonb_agg(encode(s.token_hash, 'hex') order by s.token_hash)
        from sessions s join memberships m using (user_id)
        where m.household_id = h.id) as sessions,
      (select jsonb_agg(jsonb_build_array(t.user_id, t.secret, t.pending_secret) order by t.user_id)
        from totp_credentials t join memberships m using (user_id)
        where m.household_id = h.id) as totp,
      (select jsonb_agg(c.code_hash order by c.code_hash)
        from backup_codes c join memberships m using (user_id)
        where m.household_id = h.id) as backup_codes
    from households h where h.id = ${a.admin.householdId}`),
  ];

  it('[F2.2][B-1] every route of the router has exactly one case, and every case a route', () => {
    expect(coverageProblems(routes, CASES)).toEqual([]);
    expect(routes.map(routeKey).sort()).toEqual(Object.keys(CASES).sort());
  });

  it('[F2.2][B-1] a route added without saying who may call it is noticed (negative)', async () => {
    const app = getApi().newApp();
    app.get('/forgotten', () => ({ ok: true }));
    await app.ready();
    const forgotten = listRoutes(app).filter((route) => route.url === '/forgotten');
    expect(forgotten).toEqual([{ method: 'GET', url: '/forgotten', access: undefined }]);
    expect(coverageProblems(listRoutes(app), CASES)).toEqual([
      'GET /forgotten: does not say who may call it',
    ]);
  });

  it('[F2.2][B-1] IDOR: the admin of household B gets 404 for every resource of A, and nothing changes', async () => {
    await setUp();
    for (const [key, testCase] of casesOf('household')) {
      await makeReady(key);
      const before = await stateOfA();
      const foreign = await call(key, b.client);
      expectStatus(foreign, 404, key);
      // Nothing that tells a foreign resource from one that does not exist.
      const unknown = Object.fromEntries(
        Object.keys(testCase.ids ?? {}).map((name) => [name, randomUUID()]),
      );
      const missing = await call(key, b.client, { ids: unknown });
      expect({ status: foreign.status, text: foreign.text }, key).toEqual({
        status: missing.status,
        text: missing.text,
      });
      expect(await stateOfA(), key).toEqual(before);
      // Control: the same request works in A, so 404 came from the authorization.
      const own = await call(key, servedInA(testCase));
      expect(own.status, `${key} in A: ${own.text}`).toBeLessThan(300);
    }
  });

  it('[F2.2][A-5] a plain member gets 403 on every admin route, and nothing changes', async () => {
    await setUp();
    const adminRoutes = casesOf('household').filter(([, testCase]) => testCase.role === 'admin');
    expect(adminRoutes.length).toBeGreaterThan(0);
    // With a step-up of their own, so that only the role is missing.
    const member = { ...a.member, ...(await getApi().enableTotp(a.member.client)) };
    for (const [key, testCase] of adminRoutes) {
      await testCase.prepare?.();
      if (testCase.stepUp === true) await getApi().stepUp(member);
      const before = await stateOfA();
      const refused = await call(key, member.client);
      expectStatus(refused, 403, key);
      expect(refused.body, key).toMatchObject({ error: 'forbidden' });
      expect(await stateOfA(), key).toEqual(before);
    }
    for (const [key, testCase] of casesOf('household')) {
      if (testCase.role !== 'member') continue;
      await testCase.prepare?.();
      const reply = await call(key, a.member.client);
      expect(reply.status, `${key}: ${reply.text}`).toBeLessThan(300);
    }
  });

  it('[F2.2][B-1] without a session every route except the public ones gives 401', async () => {
    await setUp();
    for (const [key, testCase] of [...casesOf('account'), ...casesOf('household')]) {
      await testCase.prepare?.();
      const before = await stateOfA();
      expectStatus(await call(key, getApi().client()), 401, key);
      expect(await stateOfA(), key).toEqual(before);
    }
  });

  it('[F2.2][B-3] mass assignment: role, householdId, createdBy or any unknown field gives 400 on every write', async () => {
    await setUp();
    const writes = Object.entries(CASES).filter(([key]) => isWrite(key));
    expect(writes.length).toBeGreaterThan(0);
    const smuggled: Record<string, unknown> = {
      role: 'admin',
      householdId: b.householdId,
      createdBy: b.id,
      // Strict means every unknown field, not a list of forbidden ones.
      surprise: true,
    };
    // Everything a request could create, and the secrets it could change.
    const totals = async (): Promise<unknown[]> => [
      ...(await getApi().admin`
      select (select count(*)::int from households) as households,
             (select count(*)::int from memberships) as memberships,
             (select count(*)::int from users) as users,
             (select count(*)::int from sessions) as sessions,
             (select count(*)::int from invitations) as invitations,
             (select jsonb_agg(code_hash order by code_hash) from password_reset_codes)
               as reset_codes,
             (select jsonb_agg(password_hash order by user_id) from user_credentials)
               as password_hashes,
             (select jsonb_agg(jsonb_build_array(user_id, secret, pending_secret) order by user_id)
               from totp_credentials) as totp,
             (select jsonb_agg(code_hash order by code_hash) from backup_codes) as backup_codes`),
    ];
    for (const [key, testCase] of writes) {
      await makeReady(key);
      // Somebody the route would serve: in A, or a founder before creating a household.
      const caller = await testCase.caller?.();
      const client =
        caller?.client ??
        (testCase.kind === 'household' ? servedInA(testCase) : (await getApi().account()).client);
      for (const [field, value] of Object.entries(smuggled)) {
        const body = { ...(caller?.body ?? (await testCase.body?.())), [field]: value };
        const [method = ''] = key.split(' ');
        const url = urlOf(key);
        const before = [await stateOfA(), await totals()];
        const reply = await client.send(method as Method, url, { body });
        expectStatus(reply, 400, `${key} with ${field}`);
        expect([await stateOfA(), await totals()], `${key} with ${field}`).toEqual(before);
      }
      // Control: without the extra field the same request is accepted.
      const accepted = await call(key, client, { extra: caller?.body ?? {} });
      expect(accepted.status, `${key}: ${accepted.text}`).toBeLessThan(300);
    }
  });

  /** Every route that needs a session, as the router has it: a new one is covered by itself. */
  const sessionRoutes = (): string[] => {
    const keys = routes.filter((route) => route.access?.kind !== 'public').map(routeKey);
    expect(keys).toEqual(
      expect.arrayContaining(['GET /session', 'PATCH /households/:householdId']),
    );
    return keys;
  };
  /** One session tries many routes: each from another address, or the request limit answers. */
  const callAs = (key: string, client: Client): Promise<Reply> => call(key, client.copy());

  it('[F2.3][A-3] with TOTP on, the password alone opens no route except giving the code and signing out', async () => {
    const admin = await setUp();
    const pending = await getApi().passwordOnly(admin.username);
    const open = ['POST /login/totp', 'POST /logout'];
    expect(
      routes
        .filter((route) => hasFlag(route, 'pendingTotp'))
        .map(routeKey)
        .sort(),
    ).toEqual(open);
    for (const key of sessionRoutes().filter((route) => !open.includes(route))) {
      await CASES[key]?.prepare?.();
      const before = await stateOfA();
      const reply = await callAs(key, pending);
      expectStatus(reply, 401, key);
      expect(reply.text, key).not.toMatch(/Dom A|Ala/);
      expect(await stateOfA(), key).toEqual(before);
    }
    // Control: the session was a real one all along, only the code was missing.
    const code = admin.phone.fresh();
    expectStatus(
      await pending.send('POST', '/login/totp', { body: { code } }),
      200,
      'giving the code',
    );
    expectStatus(await call('GET /households/:householdId', pending), 200, 'after the code');
  });

  it('[F2.3][A-3] an admin without TOTP can only finish setting it up', async () => {
    const api = getApi();
    const founder = await api.founderWithoutTotp('Dom A');
    const promoted = await api.member(founder.householdId);
    a = targetOf(founder, promoted);
    expectStatus(await callAs('GET /households/:householdId', promoted.client), 200, 'as a member');
    // Whoever becomes an admin later is held back too, in the session they already have.
    await api.admin`update memberships set role = 'admin' where user_id = ${promoted.id}`;

    const open = ['GET /session', 'POST /logout', 'POST /totp/setup', 'POST /totp/confirm'];
    // Needs a session that waits for a code, which an account without TOTP never has.
    const closed = sessionRoutes().filter((key) => ![...open, 'POST /login/totp'].includes(key));
    for (const { client, username } of [founder, promoted]) {
      for (const key of closed) {
        await CASES[key]?.prepare?.();
        const before = await stateOfA();
        const reply = await callAs(key, client);
        expectStatus(reply, 403, `${key} as ${username}`);
        expect(reply.body, key).toMatchObject({ error: 'totp_setup_required' });
        expect(await stateOfA(), key).toEqual(before);
      }
      const session = await client.send('GET', '/session');
      expectStatus(session, 200, 'GET /session');
      expect(session.body).toMatchObject({ household: { role: 'admin' }, totpEnabled: false });
      await api.enableTotp(client);
      expectStatus(await call('PATCH /households/:householdId', client), 200, 'after the setup');
    }
  });

  it('[F2.3][A-4] every sensitive route gives 403 without a step-up and works after it', async () => {
    const sensitive = Object.entries(CASES).filter(([, testCase]) => testCase.stepUp === true);
    expect(sensitive.map(([key]) => key)).toEqual(
      expect.arrayContaining([
        'POST /totp/replace',
        'POST /totp/backup-codes',
        // SPEC A-4: giving the role of admin, removing a member.
        'POST /households/:householdId/members/:userId/promote',
        'DELETE /households/:householdId/members/:userId',
        // SPEC A-4: inviting somebody, generating a reset code.
        'POST /households/:householdId/invitations',
        'POST /households/:householdId/members/:userId/reset-code',
      ]),
    );
    expect(
      routes
        .filter((route) => hasFlag(route, 'stepUp'))
        .map(routeKey)
        .sort(),
    ).toEqual(sensitive.map(([key]) => key).sort());
    const admin = await setUp();
    for (const [key, testCase] of sensitive) {
      await testCase.prepare?.();
      // Fresh from a complete login: that alone is not a step-up.
      const client = await getApi().signIn(admin);
      const before = await stateOfA();
      const refused = await call(key, client);
      expectStatus(refused, 403, key);
      expect(refused.body, key).toMatchObject({ error: 'step_up_required' });
      expect(await stateOfA(), key).toEqual(before);
      await getApi().stepUp({ ...admin, client });
      const reply = await call(key, client);
      expect(reply.status, `${key}: ${reply.text}`).toBeLessThan(300);
    }
  });
});
