// PLAN F2.1 block A2: CSRF (SPEC B-5) and the size limit (B-10) on the real routes.
import { describe, expect, it } from 'vitest';
import { listRoutes } from '../../../apps/api/src/route-registry.ts';
import {
  APP_ORIGIN,
  expectStatus,
  PASSWORD,
  uniqueUsername,
  useApi,
  type Method,
} from '../../integration/helpers/api.ts';

const FOREIGN: Record<string, string | null> = {
  foreign: 'https://evil.example',
  'our name as a prefix': `${APP_ORIGIN}.evil.example`,
  'our name as a suffix': 'https://evil-fridge.example',
  'a subdomain': APP_ORIGIN.replace('https://', 'https://evil.'),
  'plain http': APP_ORIGIN.replace('https:', 'http:'),
  'another port': `${APP_ORIGIN}:8443`,
  'the opaque origin': 'null',
  empty: '',
  missing: null,
};

describe('[F2.1][B-5] state-changing requests need our own Origin', () => {
  const getApi = useApi();

  it('[F2.1][B-5] every route that changes state refuses a foreign or missing Origin with 403', async () => {
    const api = getApi();
    await api.app.ready();
    const routes = listRoutes(api.app).filter((route) => route.method !== 'GET');
    expect(routes.map((route) => `${route.method} ${route.url}`)).toEqual(
      expect.arrayContaining([
        'POST /register',
        'POST /login',
        'POST /logout',
        'POST /password',
        'POST /households',
        'PATCH /households/:householdId',
        'POST /register/invitation',
        'POST /invitations/accept',
        'DELETE /households/:householdId/members/:userId',
        'POST /password/reset',
        'DELETE /account',
      ]),
    );
    const { client, householdId } = await api.founder();
    for (const route of routes) {
      const url = route.url.replace(':householdId', householdId);
      // The same session from a new address for every route: the request limit stays out of it.
      const browser = client.copy();
      for (const [name, origin] of Object.entries(FOREIGN)) {
        const reply = await browser.send(route.method as Method, url, { origin, body: {} });
        expectStatus(reply, 403, `${route.method} ${route.url}, ${name}`);
      }
    }
    // Among them was POST /logout: the session is still there.
    expectStatus(await client.send('GET', '/session'), 200, 'session');
  });

  it('[F2.1][B-5] a refused request changes nothing, the same one with our Origin does', async () => {
    const api = getApi();
    const { client, householdId } = await api.founder('Przed zmianą');
    const url = `/households/${householdId}`;
    const name = async (): Promise<string | undefined> => {
      const [row] = await api.admin<{ name: string }[]>`
        select name from households where id = ${householdId}`;
      return row?.name;
    };
    const body = { name: 'Po zmianie' };
    const foreign = await client.send('PATCH', url, { origin: 'https://evil.example', body });
    expectStatus(foreign, 403, 'foreign');
    expect(await name()).toBe('Przed zmianą');
    expectStatus(await client.send('PATCH', url, { body }), 200, 'our own');
    expect(await name()).toBe('Po zmianie');
  });

  it('[F2.1][B-5] a foreign login creates no session and does not count as an attempt', async () => {
    const api = getApi();
    const { username } = await api.account();
    const client = api.client();
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const reply = await client.send('POST', '/login', {
        origin: 'https://evil.example',
        body: { username, password: 'to nie jest to haslo' },
      });
      expectStatus(reply, 403, 'foreign login');
      expect(reply.setCookie).toEqual([]);
    }
    // Otherwise any page could lock the account.
    expectStatus(await client.login(username), 200, 'login from our own page');
  });

  it('[F2.1][B-5] reading needs no Origin', async () => {
    const { client } = await getApi().account();
    expectStatus(await client.send('GET', '/session', { origin: null }), 200, 'GET');
  });
});

describe('[F2.1][B-10] request size', () => {
  const getApi = useApi();

  it('[F2.1][B-10] a body over 64 KiB is refused with 413 and does nothing', async () => {
    const api = getApi();
    const username = uniqueUsername();
    const { body } = await api.registration({ username, padding: 'a'.repeat(64 * 1024) });
    const client = api.client();
    expectStatus(await client.send('POST', '/register', { body }), 413, 'register');
    expect(await api.countUsers(username)).toBe(0);
    const login = { username, password: PASSWORD, padding: 'a'.repeat(64 * 1024) };
    expectStatus(await client.send('POST', '/login', { body: login }), 413, 'login');
    // Control: without the padding the same registration works.
    const { body: normal } = await api.registration({ username });
    expectStatus(await client.send('POST', '/register', { body: normal }), 201, 'normal size');
  });
});
