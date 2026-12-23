// PLAN F2.1 block A2: signing in and out, changing the password, what ends up in logs and in the
// audit log (SPEC A-1, D-4, B-9; ZN7).
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  APP_ORIGIN,
  Client,
  COOKIE,
  DAY,
  expectStatus,
  PASSWORD,
  pausedPasswords,
  SECOND,
  useApi,
  type Reply,
} from '../helpers/api.ts';

const NEW_PASSWORD = 'niebieski czajnik gwizdze cicho';

/** The only session cookie of a reply, taken apart. */
function sessionCookie(reply: Reply): { value: string; attributes: string[] } {
  const lines = reply.setCookie.filter((line) => line.startsWith(`${COOKIE}=`));
  expect(lines).toHaveLength(1);
  const [pair = '', ...attributes] = (lines[0] ?? '').split(';').map((part) => part.trim());
  return {
    value: pair.slice(COOKIE.length + 1),
    attributes: attributes.map((part) => part.toLowerCase()),
  };
}

describe('[F2.1][A-1] signing in and out', () => {
  const getApi = useApi();

  it('[F2.1][A-1] the session cookie is __Host-, HttpOnly, Secure and SameSite=Strict', async () => {
    const api = getApi();
    const { username } = await api.account();
    const reply = await api.client().login(username);
    expectStatus(reply, 200, 'login');
    const { value, attributes } = sessionCookie(reply);
    expect(attributes).toEqual(
      expect.arrayContaining(['httponly', 'secure', 'samesite=strict', 'path=/']),
    );
    // Kept as long as the session can last; the server ends it earlier when it is not used.
    expect(attributes).toContain(`max-age=${String((30 * DAY) / SECOND)}`);
    // With Domain the browser would reject a __Host- cookie.
    expect(attributes.filter((part) => part.startsWith('domain'))).toEqual([]);
    // At least 256 random bits, and nothing readable in the body.
    expect(value).toMatch(/^[A-Za-z0-9_-]{43,}$/);
    expect(reply.text).not.toContain(value);
    // Every cookie of the API, not only this one.
    expect(reply.setCookie).toHaveLength(1);
  });

  it('[F2.1][A-1] the database holds only the SHA-256 of the session token', async () => {
    const api = getApi();
    const { id, client } = await api.account();
    const token = client.cookie ?? '';
    const rows = await api.admin<{ token_hash: Buffer; row: string }[]>`
      select token_hash, to_jsonb(sessions)::text as row from sessions where user_id = ${id}`;
    expect(rows.map((row) => row.token_hash.toString('hex'))).toEqual([
      createHash('sha256').update(token).digest('hex'),
    ]);
    const forms = [
      token,
      Buffer.from(token, 'utf8').toString('hex'),
      Buffer.from(token, 'base64url').toString('hex'),
    ];
    for (const form of forms) expect(rows[0]?.row.includes(form)).toBe(false);
  });

  it('[F2.1][A-1] a wrong password gives 401 and no cookie', async () => {
    const api = getApi();
    const { username } = await api.account();
    const client = api.client();
    for (const wrong of [`${PASSWORD} `, PASSWORD.toUpperCase(), 'x', '']) {
      const reply = await client.login(username, wrong);
      // An empty password may already fail validation.
      expect(wrong === '' ? [400, 401] : [401], JSON.stringify(wrong)).toContain(reply.status);
      expect(reply.setCookie).toEqual([]);
    }
    expect((await client.send('GET', '/session')).status).toBe(401);
  });

  it('[F2.1][A-1] a malformed login is refused without an internal error', async () => {
    const api = getApi();
    for (const body of [
      {},
      { username: 'ala' },
      { username: "ala'; drop table users; --", password: PASSWORD },
      { username: ['ala'], password: PASSWORD },
      { username: 'x'.repeat(1000), password: PASSWORD },
      { username: 'ala\u0000kot', password: PASSWORD },
      { username: 'alakot', password: 'x'.repeat(5000) },
    ]) {
      const reply = await api.client().send('POST', '/login', { body });
      expect([400, 401], JSON.stringify(body).slice(0, 80)).toContain(reply.status);
      expect(reply.setCookie).toEqual([]);
    }
  });

  it('[F2.1][A-1] signing out ends the session on the server, not only in the browser', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const stolen = client.copy();
    const otherDevice = api.client();
    expectStatus(await otherDevice.login(username), 200, 'second device');
    expectStatus(await stolen.send('GET', '/session'), 200, 'the copy before signing out');

    const logout = await client.send('POST', '/logout');
    expectStatus(logout, 204, 'logout');
    const cleared = sessionCookie(logout);
    expect(cleared.value).toBe('');
    // A browser ignores a __Host- cookie without these, so the old one would stay.
    expect(cleared.attributes).toEqual(expect.arrayContaining(['secure', 'path=/', 'max-age=0']));
    expect(client.cookie, 'cookie removed from the browser').toBeUndefined();
    expectStatus(await stolen.send('GET', '/session'), 401, 'the copy after signing out');
    expectStatus(await otherDevice.send('GET', '/session'), 200, 'the other device');
  });

  it('[F2.1][ZN7] no answer may be cached', async () => {
    const api = getApi();
    const { client } = await api.account();
    const replies = {
      session: await client.send('GET', '/session'),
      'no session': await api.client().send('GET', '/session'),
      'failed login': await api.client().login('nikt-taki'),
      'foreign origin': await client.send('POST', '/logout', { origin: 'https://evil.example' }),
      'unknown route': await client.send('GET', '/nope'),
    };
    expect(Object.values(replies).map((reply) => reply.status)).toEqual([200, 401, 401, 403, 404]);
    for (const [name, reply] of Object.entries(replies)) {
      expect(String(reply.headers['cache-control']), name).toMatch(/\bno-store\b/);
    }
  });
});

describe('[F2.1][A-1] changing the password', () => {
  const getApi = useApi();

  const change = (client: Client, currentPassword: string, newPassword: string): Promise<Reply> =>
    client.send('POST', '/password', { body: { currentPassword, newPassword } });

  it('[F2.1][A-1] ends every other session and keeps the current one', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const others = [api.client(), api.client()];
    for (const other of others) expectStatus(await other.login(username), 200, 'other device');
    const { client: stranger } = await api.account();

    expectStatus(await change(client, PASSWORD, NEW_PASSWORD), 204, 'change');
    for (const other of others) {
      expectStatus(await other.send('GET', '/session'), 401, 'other device after the change');
    }
    expectStatus(await client.send('GET', '/session'), 200, 'the current session');
    expectStatus(await stranger.send('GET', '/session'), 200, 'another account');

    expectStatus(await api.client().login(username, PASSWORD), 401, 'the old password');
    expectStatus(await api.client().login(username, NEW_PASSWORD), 200, 'the new password');
  });

  it('[F2.1][A-1] a copy of the current session ends too: the identifier changes', async () => {
    const api = getApi();
    const { client } = await api.account();
    const stolen = client.copy();
    expectStatus(await change(client, PASSWORD, NEW_PASSWORD), 204, 'change');
    expect(client.cookie).toBeDefined();
    expectStatus(await stolen.send('GET', '/session'), 401, 'the copy');
    expectStatus(await client.send('GET', '/session'), 200, 'the browser of the owner');
  });

  it('[F2.1][A-1] a login with the old password, checked just before the change, gives no session', async () => {
    const api = getApi();
    const { id, username, client } = await api.account();
    const { passwords, reached, release } = pausedPasswords();
    const late = new Client(api.newApp({ passwords }));
    const login = late.login(username, PASSWORD);
    await reached;
    expectStatus(await change(client, PASSWORD, NEW_PASSWORD), 204, 'change');
    release();
    const reply = await login;
    expectStatus(reply, 401, 'the login that was under way');
    expect(reply.setCookie).toEqual([]);
    const sessions = await api.admin`select 1 from sessions where user_id = ${id}`;
    expect(sessions, 'only the session that changed the password').toHaveLength(1);
  });

  it('[F2.1][A-1] of two changes from the same old password only the first one counts', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const { passwords, reached, release } = pausedPasswords();
    const second = new Client(api.newApp({ passwords }));
    second.cookie = client.cookie;
    const late = change(second, PASSWORD, 'trzecie haslo do lodowki');
    await reached;
    expectStatus(await change(client, PASSWORD, NEW_PASSWORD), 204, 'the first change');
    release();
    const reply = await late;
    expectStatus(reply, 403, 'the second change');
    expect(reply.body).toMatchObject({ error: 'wrong_password' });
    expectStatus(await api.client().login(username, NEW_PASSWORD), 200, 'the first new password');
    expectStatus(await client.send('GET', '/session'), 200, 'the session of the first change');
  });

  it('[F2.1][A-1] needs the current password', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    const other = api.client();
    expectStatus(await other.login(username), 200, 'other device');
    const wrong = await change(client, 'to nie jest to haslo', NEW_PASSWORD);
    expectStatus(wrong, 403, 'wrong current password');
    expect(wrong.body).toMatchObject({ error: 'wrong_password' });
    const missing = await client.send('POST', '/password', { body: { newPassword: NEW_PASSWORD } });
    expectStatus(missing, 400, 'no current password');
    expectStatus(await other.send('GET', '/session'), 200, 'sessions untouched');
    expectStatus(await api.client().login(username, PASSWORD), 200, 'password unchanged');
  });

  it('[F2.1][A-1] applies the same rules to the new password', async () => {
    const api = getApi();
    const { username, client } = await api.account();
    for (const [password, reason] of [
      ['za krotkie', 'too_short'],
      ['x '.repeat(65), 'too_long'],
      ['12345678901234', 'common'],
      ['moje myfridge haslo', 'contains_app_name'],
      [`tajne ${username} haslo`, 'contains_username'],
    ] as const) {
      const reply = await change(client, PASSWORD, password);
      expectStatus(reply, 400, reason);
      expect(reply.body).toMatchObject({ error: 'weak_password', reason });
    }
    expectStatus(await api.client().login(username, PASSWORD), 200, 'password unchanged');
  });

  it('[F2.1][A-1] needs a session', async () => {
    expectStatus(await change(getApi().client(), PASSWORD, NEW_PASSWORD), 401, 'no session');
  });
});

describe('[F2.1][D-4] audit log and server logs', () => {
  const getApi = useApi();

  it('[F2.1][D-4] authentication events are recorded without the login or the address', async () => {
    const api = getApi();
    const account = await api.account();
    const { id, username, client } = account;
    const guest = api.client();
    expectStatus(await guest.login(username, 'to nie jest to haslo'), 401, 'wrong password');
    expectStatus(
      await client.send('POST', '/password', {
        body: { currentPassword: PASSWORD, newPassword: NEW_PASSWORD },
      }),
      204,
      'change',
    );
    expectStatus(await client.send('POST', '/logout'), 204, 'logout');

    const events = await api.admin<{ event_type: string; actor: string | null; row: string }[]>`
      select event_type, actor_user_id as actor, to_jsonb(audit_events)::text as row
      from audit_events`;
    for (const type of [
      'auth.registered',
      'auth.login_succeeded',
      'auth.password_changed',
      'auth.logged_out',
    ]) {
      const own = events.filter((event) => event.event_type === type && event.actor === id);
      expect(own, type).toHaveLength(1);
    }
    expect(events.filter((event) => event.event_type === 'auth.login_failed')).toHaveLength(1);
    for (const { row } of events) {
      for (const personal of [username, 'Ala', client.ip, guest.ip]) {
        expect(row.includes(personal), `${personal} in the audit log`).toBe(false);
      }
    }
  });

  it('[F2.1][B-9] logs hold no password, code, token or hash, also after a database error', async () => {
    const api = getApi();
    const lines: string[] = [];
    const app = api.newApp({ logger: { stream: { write: (line) => void lines.push(line) } } });
    const client = new Client(app);
    const { username, body } = await api.registration();
    expectStatus(await client.send('POST', '/register', { body }), 201, 'register');
    expectStatus(await client.login(username, 'to nie jest to haslo'), 401, 'wrong password');
    expectStatus(await client.login(username), 200, 'login');
    const token = client.cookie ?? '';
    expectStatus(await client.send('GET', '/session'), 200, 'session');

    // Drizzle puts the query parameters, here the password hash, into its error message.
    const failing = await api.registration();
    await api.admin`revoke insert on user_credentials from myfridge_app`;
    let failure: Reply;
    try {
      failure = await new Client(app).send('POST', '/register', { body: failing.body });
    } finally {
      await api.admin`grant insert on user_credentials to myfridge_app`;
    }
    expectStatus(failure, 500, 'database error');
    expect(failure.text).not.toMatch(/insert|user_credentials|permission|argon2/i);
    expect(await api.countUsers(failing.username), 'half an account').toBe(0);

    const log = lines.join('');
    // Guard against an empty log: requests are logged, and so is the failure.
    expect(log).toContain('/login');
    expect(log).toMatch(/"level":50/);
    const secrets = {
      password: PASSWORD,
      'wrong password': 'to nie jest to haslo',
      token,
      'founder code': String(body.founderCode),
      'second founder code': String(failing.body.founderCode),
      hash: '$argon2id$',
    };
    for (const [name, secret] of Object.entries(secrets)) {
      expect(secret, name).not.toBe('');
      expect(log.includes(secret), `${name} in the log`).toBe(false);
    }
  });

  it('[F2.1][B-5] control: the origin the tests use is the configured one', async () => {
    const { client } = await getApi().account();
    expectStatus(await client.send('POST', '/logout', { origin: APP_ORIGIN }), 204, 'logout');
  });
});
