// PLAN F2.3: the second step of the login, guessing codes and the step-up before sensitive
// actions (SPEC A-3, A-4; ZN5, ZM3). Which routes need what is in routes.test.ts; setting TOTP up
// and backup codes are in tests/integration/api/totp.test.ts. Time comes from the test clock.
import { beforeAll, describe, expect, it } from 'vitest';
import {
  Client,
  COOKIE,
  expectStatus,
  MINUTE,
  PASSWORD,
  SECOND,
  secondsToWait,
  useApi,
  type Reply,
  type TotpAccount,
} from '../../integration/helpers/api.ts';
import { holdingLocks } from '../../integration/helpers/db.ts';
import { Authenticator, STEP_MS, stepOf, totpCode } from '../../integration/helpers/totp.ts';

const WRONG_PASSWORD = 'to nie jest to haslo';
const BLOCKED_AFTER_5 = [401, 401, 401, 401, 401, 429];
const statuses = (replies: Reply[]): number[] => replies.map((reply) => reply.status);

const giveCode = (client: Client, code: unknown): Promise<Reply> =>
  client.send('POST', '/login/totp', { body: { code } });
const stepUp = (client: Client, password: string, code: string): Promise<Reply> =>
  client.send('POST', '/step-up', { body: { password, code } });
/** A sensitive action that can be repeated. */
const sensitive = (client: Client): Promise<Reply> =>
  client.send('POST', '/totp/backup-codes', { body: {} });

describe('[F2.3][A-3] the code at the login', () => {
  const getApi = useApi();

  it('[F2.3][A-3] the password gives a waiting session, the code a full one with a new identifier', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const client = api.client();
    const first = await client.login(account.username);
    expectStatus(first, 200, 'the password');
    // Nothing about the account yet: whoever has the password is not known to be its owner.
    expect(first.body).toEqual({ totpRequired: true });
    const waiting = client.copy();
    expect(waiting.cookie).toBeDefined();

    const second = await giveCode(client, account.phone.fresh());
    expectStatus(second, 200, 'the code');
    expect(client.cookie).toBeDefined();
    expect(client.cookie).not.toBe(waiting.cookie);
    for (const reply of [first, second]) {
      const [line = ''] = reply.setCookie.filter((cookie) => cookie.startsWith(`${COOKIE}=`));
      for (const attribute of [
        /; *httponly/i,
        /; *secure/i,
        /; *samesite=strict/i,
        /; *path=\/(;|$)/i,
      ]) {
        expect(line).toMatch(attribute);
      }
    }
    const session = await client.send('GET', '/session');
    expectStatus(session, 200, 'the new identifier');
    expect(session.body).toMatchObject({ user: { id: account.id }, totpEnabled: true });
    // The identifier from before the code neither became a session nor takes another code.
    expectStatus(await waiting.send('GET', '/session'), 401, 'the old identifier');
    expectStatus(await giveCode(waiting, account.phone.fresh()), 401, 'a code for the old one');
  });

  it('[F2.3][A-1] a session that waits for no code takes none', async () => {
    const api = getApi();
    const { username, client, phone } = await api.totpAccount();
    const code = phone.fresh();
    expectStatus(await giveCode(client, code), 401, 'a full session');
    expectStatus(await giveCode(await api.passwordOnly(username), code), 200, 'the code is unused');
  });

  it('[F2.3][A-3] a wrong code, or one from another phone, leaves the session waiting', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const stranger = await api.totpAccount();
    const client = await api.passwordOnly(account.username);
    for (const [what, code] of [
      ['wrong', account.phone.wrong()],
      ['another phone', stranger.phone.fresh()],
      ['another account’s backup code', stranger.backupCodes[0]],
    ] as const) {
      const reply = await giveCode(client, code);
      expectStatus(reply, 401, what);
      expect(reply.body, what).toMatchObject({ error: 'invalid_code' });
      expectStatus(await client.copy().send('GET', '/session'), 401, `after ${what}`);
    }
    expectStatus(await giveCode(client, account.phone.fresh()), 200, 'the right code');
  });

  it('[F2.3][A-3] a malformed code is refused without an internal error', async () => {
    const api = getApi();
    const malformed: ((right: string) => unknown)[] = [
      () => undefined,
      () => null,
      () => '',
      (right) => Number(right),
      (right) => [right],
      () => ({ $ne: '' }),
      (right) => right.slice(0, 5),
      (right) => `${right}0`,
      (right) => `-${right}`,
      (right) => `${right}\u0000`,
      () => 'x'.repeat(5000),
    ];
    for (const made of malformed) {
      // A new account every time, so that the limit of attempts stays out of it.
      const { username, phone } = await api.totpAccount();
      const client = await api.passwordOnly(username);
      const code = made(phone.fresh());
      const reply = await giveCode(client, code);
      const label = code === undefined ? 'no code' : JSON.stringify(code).slice(0, 40);
      expect([400, 401], label).toContain(reply.status);
      expectStatus(await client.send('GET', '/session'), 401, 'still waiting');
    }
  });

  it('[F2.3][A-3] signing out ends a session that waits for a code', async () => {
    const api = getApi();
    const { username, phone } = await api.totpAccount();
    const client = await api.passwordOnly(username);
    const copy = client.copy();
    expectStatus(await client.send('POST', '/logout'), 204, 'logout');
    expectStatus(await giveCode(copy, phone.fresh()), 401, 'a code after signing out');
  });
});

describe('[F2.3][A-3] a login left halfway', () => {
  const getApi = useApi();

  it('[F2.3][A-3] the time to give the code ends 10 minutes after the password, also when tried in between', async () => {
    const api = getApi();
    const { username, phone } = await api.totpAccount();
    const inTime = await api.passwordOnly(username);
    const late = await api.passwordOnly(username);
    const start = api.clock.now().getTime();
    api.clock.advance(5 * MINUTE);
    expectStatus(await giveCode(late, phone.wrong()), 401, 'a try in between');
    api.clock.advance(5 * MINUTE - SECOND);
    expectStatus(await giveCode(inTime, phone.code()), 200, 'after 9:59');
    expect(api.clock.now().getTime() - start).toBe(10 * MINUTE - SECOND);
    api.clock.advance(2 * SECOND);
    const reply = await giveCode(late, phone.fresh());
    expectStatus(reply, 401, 'after 10:01');
    expect(reply.body, 'no code was checked').toMatchObject({ error: 'unauthorized' });
    // Control: the session with the code given in time is an ordinary one.
    api.clock.advance(60 * MINUTE);
    expectStatus(await inTime.send('GET', '/session'), 200, 'an hour later');
  });
});

describe('[F2.3][A-3] which codes are right', () => {
  const getApi = useApi();

  beforeAll(() => {
    // RFC 6238, appendix B (SHA-1), the last 6 of its 8 digits: the tests' own phone is right.
    const secret = Buffer.from('12345678901234567890');
    for (const [seconds, code] of [
      [59, '287082'],
      [1111111109, '081804'],
      [1111111111, '050471'],
      [1234567890, '005924'],
      [2000000000, '279037'],
    ] as const) {
      expect(totpCode(secret, stepOf(new Date(seconds * SECOND)))).toBe(code);
    }
  });

  it('[F2.3][A-3] time window: codes one step early or late are accepted, two steps are not', async () => {
    const api = getApi();
    // At the beginning, in the middle and at the very end of a step.
    for (const position of [0, STEP_MS / 2, STEP_MS - 1]) {
      const { username, phone } = await api.totpAccount();
      // Well past the step used during the setup, then to the wanted place in a step.
      api.clock.advance(5 * STEP_MS);
      const inStep = api.clock.now().getTime() % STEP_MS;
      api.clock.advance((position - inStep + STEP_MS) % STEP_MS);
      const answers: Record<string, number> = {};
      for (const offset of [-2, 2, -1, 0, 1]) {
        const client = await api.passwordOnly(username);
        answers[String(offset)] = (await giveCode(client, phone.code(offset))).status;
      }
      expect(answers, `${String(position)} ms into the step`).toEqual({
        '-2': 401,
        '-1': 200,
        '0': 200,
        '1': 200,
        '2': 401,
      });
    }
  });

  it('[F2.3][A-3] a code works once: not for another login, a step-up or later in its window', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const used = account.phone.fresh();
    const client = await api.passwordOnly(account.username);
    expectStatus(await giveCode(client, used), 200, 'first use');

    const again = await giveCode(await api.passwordOnly(account.username), used);
    expectStatus(again, 401, 'another login');
    expect(again.body).toMatchObject({ error: 'invalid_code' });
    expectStatus(await stepUp(client, PASSWORD, used), 403, 'a step-up');
    api.clock.advance(STEP_MS);
    // Still inside the window of ±1 step, so only having been used refuses it.
    const later = await giveCode(await api.passwordOnly(account.username), used);
    expectStatus(later, 401, 'a step later');
    // Control: the next code is fine.
    const next = await giveCode(await api.passwordOnly(account.username), account.phone.fresh());
    expectStatus(next, 200, 'the next code');
  });

  it('[F2.3][A-3] after a newer code an older one does not work, although nobody used it', async () => {
    const api = getApi();
    const { username, phone } = await api.totpAccount();
    api.clock.advance(5 * STEP_MS);
    const login = async (code: string): Promise<number> =>
      (await giveCode(await api.passwordOnly(username), code)).status;
    expect(await login(phone.code(1)), 'the newest in the window').toBe(200);
    expect(await login(phone.code(0)), 'the one before').toBe(401);
    expect(await login(phone.code(-1)), 'the oldest in the window').toBe(401);
  });

  it('[F2.3][A-3] the code that confirmed the setup or a step-up is used up too', async () => {
    const api = getApi();
    const { username, client, phone } = await api.totpAccount();
    const login = async (code: string): Promise<number> =>
      (await giveCode(await api.passwordOnly(username), code)).status;
    // The clock has not moved since the setup.
    expect(await login(phone.code()), 'the code of the setup').toBe(401);
    const code = phone.fresh();
    expectStatus(await stepUp(client, PASSWORD, code), 204, 'step-up');
    expect(await login(code), 'the code of the step-up').toBe(401);
    expect(await login(phone.fresh()), 'the next code').toBe(200);
  });

  it('[F2.3][A-3] of simultaneous logins with one code exactly one succeeds', async () => {
    const api = getApi();
    const { username, phone } = await api.totpAccount();
    for (let round = 0; round < 5; round += 1) {
      const clients = await Promise.all(
        Array.from({ length: 4 }, () => api.passwordOnly(username)),
      );
      const code = phone.fresh();
      const replies = await Promise.all(clients.map((client) => giveCode(client, code)));
      expect(statuses(replies).filter((status) => status === 200)).toHaveLength(1);
      // The losers count as failures; start the next round without them.
      api.clock.advance(31 * MINUTE);
    }
  });
});

describe('[F2.3][A-3] guessing codes', () => {
  const getApi = useApi();

  /** Tries codes one after another, each from a new address, so only the account counts. */
  const guess = async (client: Client, codes: string[]): Promise<number[]> => {
    const replies: Reply[] = [];
    for (const code of codes) replies.push(await giveCode(client.copy(), code));
    return statuses(replies);
  };
  const wrong = ({ phone }: TotpAccount, times: number): string[] =>
    Array.from({ length: times }, () => phone.wrong());

  it('[F2.3][A-3] the 6th wrong code is blocked, and so is the right one until the block ends', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const client = await api.passwordOnly(account.username);
    expect(await guess(client, wrong(account, 6))).toEqual(BLOCKED_AFTER_5);
    const right = await giveCode(client.copy(), account.phone.fresh());
    expectStatus(right, 429, 'the right code during the block');
    expect(right.setCookie).toEqual([]);

    api.clock.advance(secondsToWait(right) * SECOND + SECOND);
    const after = await giveCode(await api.passwordOnly(account.username), account.phone.fresh());
    expectStatus(after, 200, 'the right code after the block');
  });

  it('[F2.3][A-3] a right code of either kind clears the counter', async () => {
    const api = getApi();
    for (const kind of ['TOTP code', 'backup code']) {
      const account = await api.totpAccount();
      const right = kind === 'TOTP code' ? account.phone.fresh() : (account.backupCodes[0] ?? '');
      const answers: number[] = [];
      for (const code of [...wrong(account, 4), right, ...wrong(account, 4)]) {
        answers.push(...(await guess(await api.passwordOnly(account.username), [code])));
      }
      expect(answers, kind).toEqual([401, 401, 401, 401, 200, 401, 401, 401, 401]);
    }
  });

  it('[F2.3][A-3] confirming a phone is limited too, together with the login', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    await api.stepUp(account);
    const { client } = account;
    const replace = await client.send('POST', '/totp/replace', { body: {} });
    expectStatus(replace, 200, 'replace');
    const phone = new Authenticator((replace.body as { secret: string }).secret, api.clock);
    const confirm = (code: string): Promise<Reply> =>
      client.copy().send('POST', '/totp/confirm', { body: { code } });
    const replies: Reply[] = [];
    for (let i = 0; i < 6; i += 1) replies.push(await confirm(phone.wrong()));
    expect(statuses(replies)).toEqual([403, 403, 403, 403, 403, 429]);
    expectStatus(await confirm(phone.code()), 429, 'the right code during the block');
    const login = await giveCode(await api.passwordOnly(account.username), account.phone.fresh());
    expectStatus(login, 429, 'the right code at the login');
    const [failed] = await api.admin<{ n: number }[]>`
      select count(*)::int as n from audit_events
      where actor_user_id = ${account.id} and event_type = 'auth.totp_failed'`;
    expect(failed?.n, 'recorded (D-4)').toBe(5);

    api.clock.advance(secondsToWait(login) * SECOND + SECOND);
    const reply = await client.send('POST', '/totp/confirm', { body: { code: phone.fresh() } });
    expectStatus(reply, 200, 'the right code after the block');
  });

  it('[F2.3][A-3] the first setup has the same limit', async () => {
    const api = getApi();
    const { client } = await api.account();
    const setup = await client.send('POST', '/totp/setup', { body: { password: PASSWORD } });
    const phone = new Authenticator((setup.body as { secret: string }).secret, api.clock);
    const answers: number[] = [];
    for (let i = 0; i < 6; i += 1) {
      const body = { code: phone.wrong() };
      answers.push((await client.copy().send('POST', '/totp/confirm', { body })).status);
    }
    expect(answers).toEqual([403, 403, 403, 403, 403, 429]);
  });

  it('[F2.3][A-3] giving the password again does not give new attempts', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const answers: number[] = [];
    for (const code of wrong(account, 6)) {
      // Whoever guesses codes already has the password.
      answers.push(...(await guess(await api.passwordOnly(account.username), [code])));
    }
    expect(answers).toEqual(BLOCKED_AFTER_5);
  });

  it('[F2.3][A-3] backup codes and TOTP codes have one counter', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const client = await api.passwordOnly(account.username);
    // Well-formed backup codes, only not of this account.
    const foreign = (await api.totpAccount()).backupCodes.slice(0, 2);
    const codes = [...wrong(account, 3), ...foreign, account.backupCodes[0] ?? ''];
    expect(codes).toHaveLength(6);
    expect(await guess(client, codes)).toEqual(BLOCKED_AFTER_5);
  });

  it('[F2.3][A-3] the counter survives a restart of the application', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const client = await api.passwordOnly(account.username);
    expect(await guess(client, wrong(account, 5))).toEqual(BLOCKED_AFTER_5.slice(0, 5));
    const restarted = new Client(api.newApp());
    restarted.cookie = client.cookie;
    expectStatus(await giveCode(restarted, account.phone.fresh()), 429, 'after a restart');
  });

  it('[F2.3][A-3] parallel guesses do not get past the limit', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const client = await api.passwordOnly(account.username);
    const replies = await Promise.all(
      wrong(account, 20).map((code) => giveCode(client.copy(), code)),
    );
    const count = (status: number): number =>
      statuses(replies).filter((one) => one === status).length;
    expect({ checked: count(401), blocked: count(429) }).toEqual({ checked: 5, blocked: 15 });
  });

  it('[F2.3][A-4] a step-up with a stolen session is limited too, for codes together with the login', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const answers: number[] = [];
    for (const code of wrong(account, 6)) {
      answers.push((await stepUp(account.client.copy(), PASSWORD, code)).status);
    }
    expect(answers).toEqual([403, 403, 403, 403, 403, 429]);
    const login = await giveCode(await api.passwordOnly(account.username), account.phone.fresh());
    expectStatus(login, 429, 'the right code at the login');
  });

  it('[F2.3][A-4] nor does a step-up give unlimited guesses of the password', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const code = account.phone.fresh();
    const answers: number[] = [];
    for (let i = 0; i < 6; i += 1) {
      const reply = await stepUp(account.client.copy(), WRONG_PASSWORD, code);
      answers.push(reply.status);
    }
    expect(answers).toEqual([403, 403, 403, 403, 403, 429]);
  });

  it('[F2.3][A-2] nor does the first setup, and it counts together with the login', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const setup = async (password: string): Promise<number> =>
      (await client.copy().send('POST', '/totp/setup', { body: { password } })).status;
    const answers: number[] = [];
    for (let i = 0; i < 6; i += 1) answers.push(await setup(WRONG_PASSWORD));
    expect(answers).toEqual([403, 403, 403, 403, 403, 429]);
    expect(await setup(PASSWORD), 'the right password during the block').toBe(429);
    expectStatus(await api.client().login(username), 429, 'the login');
  });

  it('[F2.3][A-3] another account is not affected', async () => {
    const api = getApi();
    const [blocked, other] = [await api.totpAccount(), await api.totpAccount()];
    const client = await api.passwordOnly(blocked.username);
    expect(await guess(client, wrong(blocked, 6))).toEqual(BLOCKED_AFTER_5);
    const login = await giveCode(await api.passwordOnly(other.username), other.phone.fresh());
    expectStatus(login, 200, 'another account');
  });
});

describe('[F2.3][A-4] step-up before a sensitive action', () => {
  const getApi = useApi();

  it('[F2.3][A-4] needs both the password and the code, and does not say which one was wrong', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const { client, phone } = account;
    const replies = [
      await stepUp(client, WRONG_PASSWORD, phone.fresh()),
      await stepUp(client, PASSWORD, phone.wrong()),
      await stepUp(client, WRONG_PASSWORD, phone.wrong()),
    ];
    for (const reply of replies) {
      expectStatus(reply, 403, 'step-up');
      expect(reply.body).toMatchObject({ error: 'step_up_failed' });
      expect(reply.text).toBe(replies[0]?.text);
    }
    for (const body of [{ password: PASSWORD }, { code: phone.fresh() }, {}]) {
      const reply = await client.send('POST', '/step-up', { body });
      expectStatus(reply, 400, `only ${Object.keys(body).join()}`);
    }
    expectStatus(await sensitive(client), 403, 'after the failed attempts');
    await api.stepUp(account);
    expectStatus(await sensitive(client), 200, 'after a real one');
  });

  it('[F2.3][A-4] an account without TOTP cannot step up with the password alone', async () => {
    const { client } = await getApi().account();
    expectStatus(await stepUp(client, PASSWORD, '123456'), 403, 'step-up');
    expectStatus(await sensitive(client), 403, 'the action');
  });

  it('[F2.3][A-4] lasts 5 minutes from the step-up, also when it is used in between', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    await api.stepUp(account);
    expectStatus(await sensitive(account.client), 200, 'at once');
    api.clock.advance(5 * MINUTE - SECOND);
    expectStatus(await sensitive(account.client), 200, 'after 4:59');
    api.clock.advance(2 * SECOND);
    const late = await sensitive(account.client);
    expectStatus(late, 403, 'after 5:01');
    expect(late.body).toMatchObject({ error: 'step_up_required' });
    expectStatus(await account.client.send('GET', '/session'), 200, 'the session goes on');
  });

  it('[F2.3][A-4] works only in the session that did it', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const earlier = await api.signIn(account);
    await api.stepUp(account);
    const later = await api.signIn(account);
    for (const [when, client] of [
      ['signed in before the step-up', earlier],
      ['signed in after it', later],
    ] as const) {
      const reply = await sensitive(client);
      expectStatus(reply, 403, when);
      expect(reply.body, when).toMatchObject({ error: 'step_up_required' });
    }
    expectStatus(await sensitive(account.client), 200, 'the session that did it');
  });

  it('[F2.3][A-1] changes the identifier, so a copied cookie does not get the new rights', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const stolen = account.client.copy();
    await api.stepUp(account);
    expect(account.client.cookie).not.toBe(stolen.cookie);
    expectStatus(await sensitive(stolen), 401, 'the copy');
    expectStatus(await sensitive(account.client), 200, 'the browser that did it');
  });
});

describe('[F2.3][A-1] a password change at the same moment', () => {
  const getApi = useApi();
  const NEW_PASSWORD = 'niebieski czajnik gwizdze cicho';

  beforeAll(async () => {
    // Lets a test stop a request right after it stored a session, before the commit.
    await getApi().admin.unsafe(`
      create function wait_for_test() returns trigger language plpgsql as $$
        begin perform pg_advisory_xact_lock_shared(1); return null; end $$;
      create trigger wait_for_test after insert on sessions
        for each row execute function wait_for_test();`);
  });

  /** Requests that give the session a new identifier, each with the session of a thief. */
  const ROTATING: Record<string, () => Promise<{ owner: Client; send: () => Promise<Reply> }>> = {
    'POST /login/totp': async () => {
      const account = await getApi().totpAccount();
      const client = await getApi().passwordOnly(account.username);
      return { owner: account.client, send: () => giveCode(client, account.phone.fresh()) };
    },
    'POST /step-up': async () => {
      const account = await getApi().totpAccount();
      const client = await getApi().signIn(account);
      return { owner: account.client, send: () => stepUp(client, PASSWORD, account.phone.fresh()) };
    },
    'POST /households': async () => {
      const account = await getApi().account();
      const client = getApi().client();
      expectStatus(await client.login(account.username), 200, 'login');
      const body = { name: 'Dom' };
      return { owner: account.client, send: () => client.send('POST', '/households', { body }) };
    },
  };

  it.each(Object.keys(ROTATING))(
    '[F2.3][A-1] ends the session that %s is just storing',
    async (route) => {
      const api = getApi();
      const prepared = await ROTATING[route]?.();
      if (prepared === undefined) throw new Error(`no case for ${route}`);
      const { owner, send } = prepared;
      let rotating: Promise<Reply> | undefined;
      let changing: Promise<Reply> | undefined;
      await holdingLocks(api.admin, async (tx, waiting) => {
        await tx`select pg_advisory_xact_lock(1)`;
        rotating = send();
        await waiting(1);
        const body = { currentPassword: PASSWORD, newPassword: NEW_PASSWORD };
        changing = owner.send('POST', '/password', { body });
        await waiting(2);
      });
      const [rotated, changed] = [await rotating, await changing];
      expect(changed?.status, 'the password change').toBe(204);
      expect(rotated?.status, route).toBeLessThan(300);
      const left = await api.admin`
        select from sessions s join users u on u.id = s.user_id
        where u.id = (select user_id from sessions where token_hash = sha256(${owner.cookie ?? ''}))`;
      expect(left, 'only the session that changed the password').toHaveLength(1);
      expectStatus(await owner.send('GET', '/session'), 200, 'that session');
    },
  );

  it('[F2.3][A-3] the first setup does not start when its session has just ended', async () => {
    const api = getApi();
    const { id, client } = await api.account();
    let request: Promise<Reply> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      await tx`select from user_credentials where user_id = ${id} for update`;
      request = client.send('POST', '/totp/setup', { body: { password: PASSWORD } });
      await waiting(1);
      await tx`delete from sessions where user_id = ${id}`;
    });
    expect((await request)?.status).toBe(401);
    expect(await api.admin`select from totp_credentials where user_id = ${id}`).toHaveLength(0);
  });

  it.each(['/totp/replace', '/totp/backup-codes'])(
    '[F2.3][A-4] %s does nothing when its session has just ended',
    async (url) => {
      const api = getApi();
      const account = await api.totpAccount();
      await api.stepUp(account);
      const state = (): Promise<unknown[]> =>
        api.admin`
          select t.secret, t.pending_secret,
            (select array_agg(code_hash order by code_hash) from backup_codes b
              where b.user_id = t.user_id) as codes
          from totp_credentials t where t.user_id = ${account.id}`.then((rows) => [...rows]);
      const before = await state();
      let request: Promise<Reply> | undefined;
      await holdingLocks(api.admin, async (tx, waiting) => {
        // What a password change does: it holds the credentials and ends the other sessions.
        await tx`select from user_credentials where user_id = ${account.id} for update`;
        request = account.client.send('POST', url, { body: {} });
        await waiting(1);
        await tx`delete from sessions where user_id = ${account.id}`;
      });
      expect((await request)?.status).toBe(401);
      expect(await state()).toEqual(before);
    },
  );
});
