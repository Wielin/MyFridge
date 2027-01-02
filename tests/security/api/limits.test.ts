// PLAN F2.1 block A2: login limits per account and per IP (SPEC A-2, ZN2, ZN5, ZN6), the limit of
// API requests and of parallel password hashing (B-10). Time comes from the test clock.
import { describe, expect, it } from 'vitest';
import { argon2Passwords, type PasswordHasher } from '../../../apps/api/src/password.ts';
import {
  Client,
  expectStatus,
  MINUTE,
  NEW_PASSWORD,
  PASSWORD,
  PROXY,
  SECOND,
  secondsToWait,
  uniqueIp,
  uniqueUsername,
  useApi,
  type Reply,
} from '../../integration/helpers/api.ts';

const WRONG = 'to nie jest to haslo';
const statuses = (replies: Reply[]): number[] => replies.map((reply) => reply.status);

describe('[F2.1][A-2] login attempts per account', () => {
  const getApi = useApi();

  /** Failed logins one after another, each from a new address, so only the account counts. */
  const fail = async (username: string, times: number): Promise<Reply[]> => {
    const replies: Reply[] = [];
    for (let i = 0; i < times; i += 1) replies.push(await getApi().client().login(username, WRONG));
    return replies;
  };

  it('[F2.1][A-2] the 6th failed attempt is blocked, and so is the right password', async () => {
    const api = getApi();
    const { username } = await api.account();
    const replies = await fail(username, 6);
    expect(statuses(replies)).toEqual([401, 401, 401, 401, 401, 429]);
    const correct = await api.client().login(username);
    expectStatus(correct, 429, 'the right password during the block');
    expect(correct.setCookie).toEqual([]);

    api.clock.advance(secondsToWait(correct) * SECOND + SECOND);
    expectStatus(await api.client().login(username), 200, 'the right password after the block');
  });

  it('[F2.1][A-2] an account that does not exist answers and is blocked exactly like a real one', async () => {
    const api = getApi();
    const { username } = await api.account();
    const answers = (replies: Reply[]): unknown[] =>
      replies.map((reply) => ({
        status: reply.status,
        text: reply.text,
        retryAfter: reply.headers['retry-after'],
        headers: Object.keys(reply.headers).sort(),
      }));
    const real = answers(await fail(username, 7));
    const unknown = answers(await fail(uniqueUsername('nikt'), 7));
    expect(unknown).toEqual(real);
    expect(real[0]).toMatchObject({ status: 401 });
    expect(real[6]).toMatchObject({ status: 429 });
  });

  it('[F2.1][A-2] only failures from the last 15 minutes count', async () => {
    const api = getApi();
    const { username } = await api.account();
    expect(statuses(await fail(username, 4))).toEqual([401, 401, 401, 401]);
    api.clock.advance(15 * MINUTE + SECOND);
    expect(statuses(await fail(username, 5))).toEqual([401, 401, 401, 401, 401]);
    // Control: within the window the next one is blocked.
    expect(statuses(await fail(username, 1))).toEqual([429]);
  });

  it('[F2.1][A-2] every further failure makes the block longer', async () => {
    const api = getApi();
    const { username } = await api.account();
    await fail(username, 5);
    const waits: number[] = [];
    for (let round = 0; round < 4; round += 1) {
      const [blocked] = await fail(username, 1);
      if (blocked === undefined) throw new Error('no reply');
      expectStatus(blocked, 429, `round ${String(round)}`);
      const wait = secondsToWait(blocked);
      waits.push(wait);
      // Just before the end still blocked, after it one attempt is allowed.
      api.clock.advance((wait - 1) * SECOND);
      expect(statuses(await fail(username, 1)), 'a second too early').toEqual([429]);
      api.clock.advance(2 * SECOND);
      expect(statuses(await fail(username, 1)), 'after the block').toEqual([401]);
    }
    for (const [i, wait] of waits.entries()) {
      if (i > 0) expect(wait, `waits: ${waits.join(', ')}`).toBeGreaterThan(waits[i - 1] ?? 0);
    }
  });

  it('[F2.1][A-2] a successful login clears the failures of the account', async () => {
    const api = getApi();
    const { username } = await api.account();
    await fail(username, 4);
    expectStatus(await api.client().login(username), 200, 'login');
    expect(statuses(await fail(username, 4))).toEqual([401, 401, 401, 401]);
  });

  it('[F2.1][A-2] another account is not affected', async () => {
    const api = getApi();
    const blocked = await api.account();
    const other = await api.account();
    expect(statuses(await fail(blocked.username, 6)).at(-1)).toBe(429);
    expectStatus(await api.client().login(other.username), 200, 'another account');
  });

  it('[F2.1][A-2] writing the login in another case does not give new attempts', async () => {
    const api = getApi();
    const { username } = await api.account();
    await fail(username, 3);
    await fail(username.toUpperCase(), 2);
    expect(statuses(await fail(username, 1))).toEqual([429]);
  });

  it('[F2.1][A-2] the counter survives a restart of the application', async () => {
    const api = getApi();
    const { username } = await api.account();
    expect(statuses(await fail(username, 5))).toEqual([401, 401, 401, 401, 401]);
    const restarted = api.newApp();
    expectStatus(await new Client(restarted).login(username, WRONG), 429, 'after a restart');
  });

  it('[F2.1][A-2] parallel attempts do not get past the limit', async () => {
    const api = getApi();
    const { username } = await api.account();
    const replies = await Promise.all(
      Array.from({ length: 20 }, () => api.client().login(username, WRONG)),
    );
    const count = (status: number): number =>
      replies.filter((reply) => reply.status === status).length;
    // Every 401 is a password that was checked.
    expect({ checked: count(401), blocked: count(429) }).toEqual({ checked: 5, blocked: 15 });
  });

  it('[F2.1][A-2] guessing the password with a stolen session is limited the same way', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const change = (currentPassword: string): Promise<Reply> => {
      // Every time from another address, so only the account counts.
      const thief = client.copy();
      const body = { currentPassword, newPassword: 'niebieski czajnik gwizdze cicho' };
      return thief.send('POST', '/password', { body });
    };
    const replies: Reply[] = [];
    for (let i = 0; i < 6; i += 1) replies.push(await change(WRONG));
    expect(statuses(replies)).toEqual([403, 403, 403, 403, 403, 429]);
    const correct = await change(PASSWORD);
    expectStatus(correct, 429, 'the right password during the block');
    expectStatus(await api.client().login(username), 200, 'the login has a counter of its own');
    api.clock.advance(secondsToWait(correct) * SECOND + SECOND);
    expectStatus(await api.client().login(username), 200, 'the password has not changed');
  });

  it('[F2.1][A-2] the stored counters name neither the login nor the address', async () => {
    const api = getApi();
    const username = uniqueUsername('nikt');
    const client = api.client();
    expectStatus(await client.login(username, WRONG), 401, 'login');
    const tables = await api.admin<{ name: string }[]>`
      select tablename as name from pg_tables where schemaname = 'public'`;
    for (const { name } of tables) {
      const rows = await api.admin<{ row: string }[]>`
        select to_jsonb(t)::text as row from ${api.admin(name)} t`;
      for (const { row } of rows) {
        expect(row.includes(username) || row.includes(client.ip), name).toBe(false);
      }
    }
  });
});

describe('[F10.1][A-2] failures without a session do not hold up somebody signed in', () => {
  const getApi = useApi();
  const reset = (username: string, client?: Client): Promise<Reply> =>
    getApi().resetPassword(username, 'A'.repeat(43), NEW_PASSWORD, client);

  /** What anybody can do who knows the login, also from the same home as its owner. */
  const attack = async (username: string, home: string): Promise<void> => {
    const api = getApi();
    for (let i = 0; i < 3; i += 1) {
      await api.client().login(username, WRONG);
      await reset(username);
    }
    for (let i = 0; i < 6; i += 1) await api.client(home).login(uniqueUsername('nikt'), WRONG);
    // Guard: both blocks are on.
    expectStatus(await api.client().login(username), 429, 'the login');
    expectStatus(await api.client(home).login(uniqueUsername('nikt')), 429, 'the address');
  };

  it('[F10.1][A-2] an admin under attack can still step up and remove the attacker', async () => {
    const api = getApi();
    const founder = await api.founder();
    const hostile = await api.member(founder.householdId);
    await attack(founder.username, founder.client.ip);
    await api.stepUp(founder);
    const url = `/households/${founder.householdId}/members/${hostile.id}`;
    expectStatus(await founder.client.send('DELETE', url, { body: {} }), 204, 'remove');
    expect(await api.membershipsOf(hostile.id)).toEqual([]);
  });

  /** Every check of the password in a session, besides the step-up. */
  const CHECKS: Record<string, (client: Client, password: string) => Promise<Reply>> = {
    'POST /password': (client, currentPassword) =>
      client.send('POST', '/password', { body: { currentPassword, newPassword: NEW_PASSWORD } }),
    'POST /totp/setup': (client, password) =>
      client.send('POST', '/totp/setup', { body: { password } }),
    'DELETE /account': (client, password) =>
      client.send('DELETE', '/account', { body: { password } }),
  };

  it.each(Object.entries(CHECKS))('[F10.1][A-2] nor is %s blocked', async (route, send) => {
    const api = getApi();
    const { username, client } = await api.account();
    await attack(username, client.ip);
    const reply = await send(client, PASSWORD);
    expect(reply.status, `${route}: ${reply.text}`).toBeLessThan(300);
  });

  it('[F10.1][A-2] all checks in a session have one counter, which a right password clears', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const second = api.client();
    expectStatus(await second.login(username), 200, 'another session of the account');
    const other = await api.account();
    const sends = Object.entries(CHECKS);
    const wrongStepUp = (): Promise<Reply> =>
      client.copy().send('POST', '/step-up', { body: { password: WRONG, code: '123456' } });
    for (const [route, send] of sends) {
      expectStatus(await send(client.copy(), WRONG), 403, `1st round, ${route}`);
    }
    expectStatus(await wrongStepUp(), 403, 'step-up');
    expectStatus(await wrongStepUp(), 403, 'step-up again');
    let wait = 0;
    for (const [route, send] of sends) {
      const blocked = await send(client.copy(), PASSWORD);
      expectStatus(blocked, 429, `the right password, ${route}`);
      wait = secondsToWait(blocked);
    }
    expectStatus(await wrongStepUp(), 429, 'step-up during the block');
    const setup = { body: { password: PASSWORD } };
    expectStatus(await second.send('POST', '/totp/setup', setup), 429, 'another session');
    const again = api.client();
    expectStatus(await again.login(username), 200, 'a new login');
    expectStatus(await again.send('POST', '/totp/setup', setup), 429, 'gives no new attempts');
    expectStatus(await other.client.send('POST', '/totp/setup', setup), 200, 'another account');

    api.clock.advance(wait * SECOND + SECOND);
    expectStatus(await client.send('POST', '/totp/setup', setup), 200, 'after the block');
    for (let i = 0; i < 4; i += 1) expectStatus(await wrongStepUp(), 403, 'counted from zero');
    expectStatus(await client.send('POST', '/totp/setup', setup), 200, 'not blocked yet');
  });

  it('[F10.1][A-2] parallel guesses in a session do not get past the limit, nor does a restart', async () => {
    const api = getApi();
    const { client } = await api.account();
    const guess = (from: Client): Promise<Reply> =>
      from.send('POST', '/totp/setup', { body: { password: WRONG } });
    const replies = await Promise.all(Array.from({ length: 20 }, () => guess(client.copy())));
    const count = (status: number): number =>
      replies.filter((reply) => reply.status === status).length;
    expect({ checked: count(403), blocked: count(429) }).toEqual({ checked: 5, blocked: 15 });
    const restarted = new Client(api.newApp());
    restarted.cookie = client.cookie;
    expectStatus(await guess(restarted), 429, 'after a restart');
  });

  it('[F10.1][A-11] the counter of a session goes with the account', async () => {
    const api = getApi();
    const counters = async (): Promise<unknown[]> => [
      ...(await api.admin`select key_hash from login_attempts order by key_hash`),
    ];
    const before = await counters();
    const { client } = await api.account();
    const remove = (password: string): Promise<Reply> =>
      client.send('DELETE', '/account', { body: { password } });
    expectStatus(await remove(WRONG), 403, 'a wrong password');
    expect(await counters()).toHaveLength(before.length + 1);
    expectStatus(await remove(PASSWORD), 204, 'delete');
    expect(await counters()).toEqual(before);
  });
});

describe('[F2.1][A-2] login attempts per IP address', () => {
  const getApi = useApi();

  /** Failed logins to accounts that differ every time, so only the address counts. */
  const spray = async (
    times: number,
    forwardedFor: (attempt: number) => string,
  ): Promise<number[]> => {
    const replies: Reply[] = [];
    for (let i = 0; i < times; i += 1) {
      const body = { username: uniqueUsername('nikt'), password: WRONG };
      replies.push(
        await getApi()
          .client()
          .send('POST', '/login', { body, forwardedFor: forwardedFor(i) }),
      );
    }
    return statuses(replies);
  };
  const BLOCKED_AFTER_5 = [401, 401, 401, 401, 401, 429];

  it('[F2.1][A-2] the 6th failure from one address is blocked, whatever the account', async () => {
    const ip = uniqueIp();
    expect(await spray(6, () => `${ip}, ${PROXY}`)).toEqual(BLOCKED_AFTER_5);
  });

  it('[F2.1][A-2] parallel attempts from one address do not get past the limit', async () => {
    const api = getApi();
    const ip = uniqueIp();
    const replies = await Promise.all(
      Array.from({ length: 20 }, () => api.client(ip).login(uniqueUsername('nikt'), WRONG)),
    );
    expect(statuses(replies).sort()).toEqual([
      ...Array.from({ length: 5 }, () => 401),
      ...Array.from({ length: 15 }, () => 429),
    ]);
  });

  it('[F2.1][A-2] trying a blocked account does not block the address for others', async () => {
    const api = getApi();
    const [blocked, other] = [await api.account(), await api.account()];
    for (let i = 0; i < 5; i += 1) await api.client().login(blocked.username, WRONG);
    const home = uniqueIp();
    for (let i = 0; i < 8; i += 1) {
      expectStatus(await api.client(home).login(blocked.username), 429, 'the blocked account');
    }
    expectStatus(await api.client(home).login(other.username), 200, 'somebody else at home');
  });

  it('[F2.1][A-2] two clients behind the same reverse proxy have separate limits', async () => {
    const api = getApi();
    const { username } = await api.account();
    const [attacker, neighbour] = [uniqueIp(), uniqueIp()];
    expect(await spray(6, () => `${attacker}, ${PROXY}`)).toEqual(BLOCKED_AFTER_5);
    expectStatus(await api.client(neighbour).login(username), 200, 'the neighbour');
    expectStatus(await api.client(attacker).login(username), 429, 'the attacker');
  });

  it('[F2.1][A-2] a forged left entry of X-Forwarded-For does not avoid the limit', async () => {
    const ip = uniqueIp();
    expect(await spray(6, () => `${uniqueIp()}, ${ip}, ${PROXY}`)).toEqual(BLOCKED_AFTER_5);
  });

  it('[F2.1][A-2] nor does sending the requests from the machine of the reverse proxy', async () => {
    // Then the proxy is the client too. It is trusted once, as the peer of web, not wherever its
    // address appears, or everything to the left of it could be made up.
    expect(await spray(6, () => `${uniqueIp()}, ${PROXY}, ${PROXY}`)).toEqual(BLOCKED_AFTER_5);
  });

  it('[F2.1][A-2] nor does pretending to be the reverse proxy', async () => {
    const ip = uniqueIp();
    // The address of the proxy counts only as the last entry, the one web adds itself.
    expect(await spray(6, () => `${uniqueIp()}, ${PROXY}, ${ip}, ${PROXY}`)).toEqual(
      BLOCKED_AFTER_5,
    );
  });

  it('[F2.1][A-2] a client that goes around the reverse proxy is counted by its own address', async () => {
    // web appends the attacker's address, which is not the proxy: the entries before it are lies.
    const ip = uniqueIp();
    expect(await spray(6, () => `${uniqueIp()}, ${ip}`)).toEqual(BLOCKED_AFTER_5);
  });

  it('[F2.1][A-2] a forged entry cannot block somebody else', async () => {
    const api = getApi();
    const { username } = await api.account();
    const [attacker, victim] = [uniqueIp(), uniqueIp()];
    await spray(6, () => `${victim}, ${attacker}, ${PROXY}`);
    expectStatus(await api.client(victim).login(username), 200, 'the victim');
  });

  it('[F2.1][A-2] signing in to an own account does not clear the failures of the address', async () => {
    const api = getApi();
    const { username } = await api.account();
    const ip = uniqueIp();
    expect(await spray(4, () => `${ip}, ${PROXY}`)).toEqual([401, 401, 401, 401]);
    expectStatus(await api.client(ip).login(username), 200, 'own account');
    expect(await spray(2, () => `${ip}, ${PROXY}`)).toEqual([401, 429]);
  });

  it('[F2.1][A-2] the block of an address ends', async () => {
    const api = getApi();
    const { username } = await api.account();
    const ip = uniqueIp();
    await spray(5, () => `${ip}, ${PROXY}`);
    const blocked = await api.client(ip).login(username);
    expectStatus(blocked, 429, 'blocked');
    api.clock.advance(secondsToWait(blocked) * SECOND + SECOND);
    expectStatus(await api.client(ip).login(username), 200, 'after the block');
  });
});

describe('[F2.1][A-2] the work behind a login', () => {
  const getApi = useApi();

  /** The real hasher, watched. */
  const watched = (): {
    passwords: PasswordHasher;
    verified: { hash: string; password: string }[];
    running: { most: number };
  } => {
    const verified: { hash: string; password: string }[] = [];
    const running = { now: 0, most: 0 };
    const watch = async <T>(work: Promise<T>): Promise<T> => {
      running.now += 1;
      running.most = Math.max(running.most, running.now);
      try {
        return await work;
      } finally {
        running.now -= 1;
      }
    };
    return {
      verified,
      running,
      passwords: {
        hash: (password) => watch(argon2Passwords.hash(password)),
        verify: (hash, password) => {
          verified.push({ hash, password });
          return watch(argon2Passwords.verify(hash, password));
        },
      },
    };
  };

  it('[F2.1][A-2] an account that does not exist costs the same hash verification', async () => {
    const api = getApi();
    const { username } = await api.account();
    const { passwords, verified } = watched();
    const app = api.newApp({ passwords });
    expectStatus(await new Client(app).login(username, WRONG), 401, 'existing');
    expectStatus(await new Client(app).login(uniqueUsername('nikt'), WRONG), 401, 'unknown');
    expect(verified.map((call) => call.password)).toEqual([WRONG, WRONG]);
    const parameters = verified.map(
      (call) => /^\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$/.exec(call.hash)?.[0],
    );
    expect(parameters[0]).toBeDefined();
    // The same cost, or the time of the answer would tell the accounts apart (ZN6).
    expect(parameters[1]).toBe(parameters[0]);
  });

  it('[F2.1][A-2] a blocked attempt costs no hashing', async () => {
    const api = getApi();
    const { username } = await api.account();
    const { passwords, verified } = watched();
    const app = api.newApp({ passwords });
    for (let i = 0; i < 8; i += 1) await new Client(app).login(username, WRONG);
    expect(verified).toHaveLength(5);
  });

  it('[F2.1][B-10] at most 4 passwords are hashed at once, and nobody is turned away for it', async () => {
    const api = getApi();
    const { passwords, verified, running } = watched();
    const app = api.newApp({ passwords });
    const registrations = await Promise.all(Array.from({ length: 6 }, () => api.registration()));
    const [logins, registered] = await Promise.all([
      Promise.all(
        Array.from({ length: 12 }, () => new Client(app).login(uniqueUsername('nikt'), WRONG)),
      ),
      Promise.all(
        registrations.map(({ body }) => new Client(app).send('POST', '/register', { body })),
      ),
    ]);
    expect(new Set(statuses(logins))).toEqual(new Set([401]));
    expect(new Set(statuses(registered))).toEqual(new Set([201]));
    expect(verified).toHaveLength(12);
    // 256 MB for the container, at least 19 MiB for every hash.
    expect(running.most).toBeGreaterThanOrEqual(1);
    expect(running.most).toBeLessThanOrEqual(4);
  });
});

describe('[F2.1][B-10] API request limit', () => {
  const getApi = useApi();

  it('[F2.1][B-10] too many requests give 429, after the window 200 again; other addresses are not affected', async () => {
    const api = getApi();
    const { username, client } = await api.account(PASSWORD);
    const neighbour = api.client();
    expectStatus(await neighbour.login(username), 200, 'neighbour');

    let limited: Reply | undefined;
    let served = 0;
    while (limited === undefined && served < 1000) {
      const reply = await client.send('GET', '/session');
      if (reply.status === 429) limited = reply;
      else {
        expectStatus(reply, 200, `request ${String(served)}`);
        served += 1;
      }
    }
    if (limited === undefined) throw new Error('1000 requests at one moment, no limit');
    // Enough for a screen that loads several lists.
    expect(served).toBeGreaterThanOrEqual(60);
    expectStatus(await neighbour.send('GET', '/session'), 200, 'another address');

    const wait = secondsToWait(limited);
    expect(wait).toBeLessThanOrEqual(15 * 60);
    api.clock.advance(wait * SECOND + SECOND);
    expectStatus(await client.send('GET', '/session'), 200, 'after the window');
  });

  it('[F2.1][B-10] requests without a session, with a foreign origin or to no route count too', async () => {
    const api = getApi();
    for (const [what, call] of [
      ['login', (client) => client.send('POST', '/login', { body: {} })],
      ['no session', (client) => client.send('GET', '/session')],
      ['unknown route', (client) => client.send('GET', '/nope')],
      ['foreign origin', (client) => client.send('POST', '/login', { origin: null })],
    ] as [string, (client: Client) => Promise<Reply>][]) {
      const client = api.client();
      let served = 0;
      while (served < 1000 && (await call(client)).status !== 429) served += 1;
      expect(served, what).toBeGreaterThanOrEqual(60);
      expect(served, what).toBeLessThan(1000);
    }
  });
});
