// PLAN F2.1 block A2: the life of a session (SPEC A-1, ZN5): a new identifier at every login, no
// fixation, 7 days of inactivity and 30 days in total. Time comes from the test clock.
import { describe, expect, it } from 'vitest';
import {
  Client,
  COOKIE,
  DAY,
  expectStatus,
  MINUTE,
  SECOND,
  useApi,
  type SessionInfo,
} from '../../integration/helpers/api.ts';

describe('[F2.1][A-1] session life cycle', () => {
  const getApi = useApi();

  it('[F2.1][A-1] signing in changes the session identifier and ends the previous session', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const before = client.copy();
    expectStatus(await client.login(username), 200, 'second login in the same browser');
    expect(client.cookie).toBeDefined();
    expect(client.cookie).not.toBe(before.cookie);
    expectStatus(await before.send('GET', '/session'), 401, 'the previous identifier');
    expectStatus(await client.send('GET', '/session'), 200, 'the new identifier');
  });

  it('[F2.1][A-1] an identifier planted before the login never becomes a session (fixation)', async () => {
    const api = getApi();
    const { username } = await api.account();
    const planted = 'P'.repeat(43);
    const victim = api.client();
    victim.cookie = planted;
    expectStatus(await victim.login(username), 200, 'login');
    expect(victim.cookie).not.toBe(planted);
    const attacker = api.client();
    attacker.cookie = planted;
    expectStatus(await attacker.send('GET', '/session'), 401, 'the planted identifier');
  });

  it('[F2.1][A-1] a missing, malformed or unknown cookie gives 401', async () => {
    const api = getApi();
    for (const cookie of [
      undefined,
      '',
      'x',
      'A'.repeat(43),
      'A'.repeat(4000),
      '%00%ff',
      '../..',
    ]) {
      const client = api.client();
      client.cookie = cookie;
      expectStatus(
        await client.send('GET', '/session'),
        401,
        `cookie ${String(cookie).slice(0, 20)}`,
      );
    }
  });

  it('[F2.1][A-1] a session unused for 7 days ends', async () => {
    const api = getApi();
    const { username, client: inTime } = await api.account();
    const late = api.client();
    expectStatus(await late.login(username), 200, 'login');
    api.clock.advance(7 * DAY - MINUTE);
    expectStatus(await inTime.send('GET', '/session'), 200, 'just before 7 days');
    api.clock.advance(MINUTE + SECOND);
    expectStatus(await late.send('GET', '/session'), 401, 'after 7 days without use');
    // Being used moved the limit of the other session.
    expectStatus(await inTime.send('GET', '/session'), 200, 'used a minute ago');
  });

  it('[F2.1][A-1] a session in constant use ends 30 days after the login', async () => {
    const api = getApi();
    const { client } = await api.account();
    for (let day = 5; day <= 25; day += 5) {
      api.clock.advance(5 * DAY);
      expectStatus(await client.send('GET', '/session'), 200, `day ${String(day)}`);
    }
    api.clock.advance(5 * DAY - MINUTE);
    expectStatus(await client.send('GET', '/session'), 200, 'just before 30 days');
    api.clock.advance(MINUTE + SECOND);
    expectStatus(await client.send('GET', '/session'), 401, 'after 30 days');
  });

  it('[F2.1][A-1] an ended session stays ended, also for changes', async () => {
    const api = getApi();
    const { client } = await api.account();
    const { cookie } = client;
    api.clock.advance(7 * DAY + SECOND);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      client.cookie = cookie;
      expectStatus(await client.send('GET', '/session'), 401, 'expired');
    }
    client.cookie = cookie;
    const reply = await client.send('POST', '/households', { body: { name: 'Za późno' } });
    expectStatus(reply, 401, 'a change with an expired session');
  });

  it('[F2.2][A-1] the API tells when the session ends: after inactivity or in total, whichever is first', async () => {
    const api = getApi();
    const { client } = await api.account();
    const signedInAt = api.clock.now().getTime();
    const expiresAt = async (): Promise<number> => {
      const reply = await client.send('GET', '/session');
      expectStatus(reply, 200, 'session');
      return Date.parse((reply.body as SessionInfo).expiresAt);
    };
    expect(await expiresAt()).toBe(signedInAt + 7 * DAY);
    for (let step = 0; step < 5; step += 1) {
      api.clock.advance(5 * DAY);
      await expiresAt();
    }
    // Day 25: seven more days of inactivity would go past the total.
    expect(await expiresAt()).toBe(signedInAt + 30 * DAY);
  });

  it('[F2.1][A-1] the session works only in the cookie named __Host-session', async () => {
    const api = getApi();
    const { client } = await api.account();
    const token = client.cookie ?? '';
    expect(token).not.toBe('');
    const bare = new Client(api.app);
    const inQuery = await bare.send('GET', `/session?${COOKIE}=${token}&session=${token}`);
    expectStatus(inQuery, 401, 'token in the address');
    const response = await api.app.inject({
      method: 'GET',
      url: '/session',
      headers: { cookie: `session=${token}`, authorization: `Bearer ${token}` },
    });
    expect(response.statusCode, 'token under another name').toBe(401);
  });
});
