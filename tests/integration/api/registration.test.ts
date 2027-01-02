// PLAN F2.1 block A2: closed registration with a founder code and the password rules (SPEC A-1,
// D20, D23). Real API on a real PostgreSQL.
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { argon2Passwords } from '../../../apps/api/src/password.ts';
import {
  Client,
  DAY,
  expectStatus,
  HOUR,
  MINUTE,
  PASSWORD,
  SECOND,
  uniqueUsername,
  useApi,
  type Reply,
} from '../helpers/api.ts';

const COMMON_PASSWORDS = fileURLToPath(
  new URL('../../../apps/api/data/common-passwords.txt', import.meta.url),
);

describe('[F2.1][A-1] registration with a founder code', () => {
  const getApi = useApi();

  it('[F2.1][A-1] a valid code creates the account, which can then sign in', async () => {
    const api = getApi();
    const client = api.client();
    const { username, body } = await api.registration({ displayName: 'Żaneta Łąka' });
    expectStatus(await client.send('POST', '/register', { body }), 201, 'register');
    expectStatus(await client.login(username), 200, 'login');
    const session = await client.send('GET', '/session');
    expectStatus(session, 200, 'session');
    // The account only: the household is created later, in the application (D-F2-3).
    expect(session.body).toMatchObject({
      user: { username, displayName: 'Żaneta Łąka' },
      household: null,
    });
  });

  it('[F2.1][A-1] the password is stored only as an Argon2id hash with its own salt', async () => {
    const api = getApi();
    const accounts = [await api.account(), await api.account()];
    const hashes: string[] = [];
    for (const { id } of accounts) {
      const [row] = await api.admin<{ password_hash: string }[]>`
        select password_hash from user_credentials where user_id = ${id}`;
      hashes.push(row?.password_hash ?? '');
    }
    for (const hash of hashes) {
      const parameters = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(hash);
      expect(parameters, 'an encoded Argon2id hash').not.toBeNull();
      // OWASP Password Storage Cheat Sheet: at least 19 MiB with two passes.
      expect(Number(parameters?.[1])).toBeGreaterThanOrEqual(19_456);
      expect(Number(parameters?.[2])).toBeGreaterThanOrEqual(2);
    }
    // The same password twice, two different hashes.
    expect(new Set(hashes).size).toBe(2);
    // No column of any table holds the password itself.
    const tables = await api.admin<{ name: string }[]>`
      select tablename as name from pg_tables where schemaname = 'public'`;
    expect(tables.length).toBeGreaterThan(0);
    for (const { name } of tables) {
      const rows = await api.admin<{ row: string }[]>`
        select to_jsonb(t)::text as row from ${api.admin(name)} t`;
      expect(
        rows.some(({ row }) => row.includes(PASSWORD)),
        name,
      ).toBe(false);
    }
  });

  /** Tries to register and expects a refusal that leaves no account behind. */
  const refused = async (overrides: Record<string, unknown>, status: number): Promise<Reply> => {
    const api = getApi();
    const { username, body } = await api.registration(overrides);
    const reply = await api.client().send('POST', '/register', { body });
    expectStatus(reply, status, 'register');
    expect(await api.countUsers(username), 'accounts created').toBe(0);
    return reply;
  };

  it('[F2.1][A-1] without a code there is no account', async () => {
    await refused({ founderCode: undefined }, 400);
    await refused({ founderCode: '' }, 400);
    await refused({ founderCode: null }, 400);
  });

  it('[F2.1][A-1] an unknown code is refused', async () => {
    const reply = await refused({ founderCode: 'A'.repeat(43) }, 403);
    expect(reply.body).toMatchObject({ error: 'invalid_founder_code' });
  });

  it('[F2.1][A-1] a used code is refused', async () => {
    const api = getApi();
    const founderCode = await api.founderCode();
    const { body } = await api.registration({ founderCode });
    expectStatus(await api.client().send('POST', '/register', { body }), 201, 'first use');
    await refused({ founderCode }, 403);
  });

  it('[F2.1][A-1] a code works for 24 hours and not longer', async () => {
    const api = getApi();
    const inTime = await api.founderCode();
    const late = await api.founderCode();
    api.clock.advance(24 * HOUR - 5 * MINUTE);
    const { body } = await api.registration({ founderCode: inTime });
    expectStatus(await api.client().send('POST', '/register', { body }), 201, 'before 24 h');
    api.clock.advance(5 * MINUTE + SECOND);
    await refused({ founderCode: late }, 403);
  });

  it('[F2.1][ZN6] an unknown, a used and an expired code get the same answer, also for a taken username', async () => {
    const api = getApi();
    const { username: taken } = await api.account();
    const expired = await api.founderCode();
    const used = await api.founderCode();
    const { body } = await api.registration({ founderCode: used });
    expectStatus(await api.client().send('POST', '/register', { body }), 201, 'first use');
    api.clock.advance(DAY + MINUTE);
    const answers = new Set<string>();
    for (const founderCode of ['A'.repeat(43), used, expired]) {
      for (const username of [uniqueUsername(), taken]) {
        const { body: attempt } = await api.registration({ founderCode, username });
        const reply = await api.client().send('POST', '/register', { body: attempt });
        answers.add(`${String(reply.status)} ${reply.text}`);
      }
    }
    // Without a valid code nobody learns which usernames exist (ZN6).
    expect([...answers]).toHaveLength(1);
    expect([...answers][0]).toMatch(/^403 .*invalid_founder_code/);
  });

  it('[F2.1][B-10] a registration without a valid code costs no hashing', async () => {
    const api = getApi();
    let hashed = 0;
    const app = api.newApp({
      passwords: {
        hash: (password) => {
          hashed += 1;
          return argon2Passwords.hash(password);
        },
        verify: (hash, password) => argon2Passwords.verify(hash, password),
      },
    });
    // The application may hash something for itself when it starts.
    await app.ready();
    const atStart = hashed;
    const { body } = await api.registration({ founderCode: 'A'.repeat(43) });
    expectStatus(await new Client(app).send('POST', '/register', { body }), 403, 'unknown code');
    expect(hashed - atStart).toBe(0);
    const valid = await api.registration();
    const reply = await new Client(app).send('POST', '/register', { body: valid.body });
    expectStatus(reply, 201, 'valid code');
    expect(hashed - atStart).toBe(1);
  });

  it('[F2.1][A-1] two simultaneous uses of one code give exactly one account', async () => {
    const api = getApi();
    for (let round = 0; round < 5; round += 1) {
      const founderCode = await api.founderCode();
      const attempts = [
        await api.registration({ founderCode }),
        await api.registration({ founderCode }),
      ];
      const replies = await Promise.all(
        attempts.map(({ body }) => api.client().send('POST', '/register', { body })),
      );
      expect(replies.map((reply) => reply.status).sort()).toEqual([201, 403]);
      const created = await Promise.all(attempts.map(({ username }) => api.countUsers(username)));
      expect(created.sort()).toEqual([0, 1]);
    }
  });

  it('[F2.1][A-1] a taken username is refused and does not use up the code', async () => {
    const api = getApi();
    const { username } = await api.account();
    const founderCode = await api.founderCode();
    const taken = await api.registration({ founderCode, username });
    const reply = await api.client().send('POST', '/register', { body: taken.body });
    expectStatus(reply, 409, 'taken username');
    expect(reply.body).toMatchObject({ error: 'username_taken' });
    expect(await api.countUsers(username)).toBe(1);

    const retry = await api.registration({ founderCode });
    expectStatus(
      await api.client().send('POST', '/register', { body: retry.body }),
      201,
      'the same code again',
    );
  });

  it('[F2.1][A-1] the username is case-insensitive', async () => {
    const api = getApi();
    const lower = uniqueUsername('kasia');
    const { body } = await api.registration({ username: lower.toUpperCase() });
    expectStatus(await api.client().send('POST', '/register', { body }), 201, 'upper case');
    expect(await api.countUsers(lower)).toBe(1);
    expectStatus(await api.client().login(lower), 200, 'login in lower case');
    expectStatus(await api.client().login(lower.toUpperCase()), 200, 'login in upper case');
  });

  it('[F2.1][A-1] a malformed username or display name is refused', async () => {
    for (const username of ['ab', 'a'.repeat(33), '.ala', 'ala kot', "ala'--", 'zażółć']) {
      await refused({ username }, 400);
    }
    for (const displayName of ['', 'x'.repeat(101), 'Ala\u0000', 'Ala\nKot', 'Ala\u202e'])
      await refused({ displayName }, 400);
  });

  it('[F10.1][A-1] a display name that nobody can see is refused, one with an emoji is not', async () => {
    const invisible = [
      // Zero width, joiners, marks of direction, soft hyphen, variation selector, fillers.
      ...[
        '\u200b',
        '\u2060\u200d',
        '\u200e',
        '\u00ad',
        '\ufe0f',
        '\u034f',
        '\u115f',
        '\u3164',
        '\uffa0',
      ],
      // Letters and symbols whose shape is empty: Braille, Khitan, a note head, two hieroglyphs.
      ...['\u2800', '\u{16fe4}', '\u{1d159}', '\u{13441}', '\u{13442}'],
      // An accent without a letter, and several of them with spaces.
      ...['\u0301', '\u200b \u200b'],
    ];
    for (const displayName of invisible) await refused({ displayName }, 400);
    const api = getApi();
    for (const displayName of ['👩‍🌾', 'Ola 👨‍👩‍👧', 'Żółć', '?']) {
      const { body } = await api.registration({ displayName });
      const reply = await api.client().send('POST', '/register', { body });
      expectStatus(reply, 201, displayName);
      expect(reply.body).toMatchObject({ user: { displayName } });
    }
  });
});

describe('[F2.1][A-1] password rules (D23)', () => {
  const getApi = useApi();

  const register = async (
    password: string,
    overrides: Record<string, unknown> = {},
  ): Promise<{ reply: Reply; username: string; founderCode: unknown }> => {
    const api = getApi();
    const { username, body } = await api.registration({ password, ...overrides });
    const reply = await api.client().send('POST', '/register', { body });
    return { reply, username, founderCode: body.founderCode };
  };

  const expectRefused = async (
    password: string,
    reason: string,
    overrides: Record<string, unknown> = {},
  ): Promise<void> => {
    const { reply, username } = await register(password, overrides);
    expectStatus(reply, 400, reason);
    expect(reply.body).toMatchObject({ error: 'weak_password', reason });
    expect(reply.text).not.toContain(password);
    expect(await getApi().countUsers(username)).toBe(0);
  };

  const expectAccepted = async (password: string): Promise<void> => {
    const { reply, username } = await register(password);
    expectStatus(reply, 201, `${String(Array.from(password).length)} characters`);
    // The whole password counts: nothing was cut off or changed on the way.
    const client = new Client(getApi().app);
    expectStatus(await client.login(username, password.slice(0, -1)), 401, 'one character less');
    expectStatus(await client.login(username, password), 200, 'the exact password');
  };

  /** Random-looking text of the given length, on no list of popular passwords. */
  const text = (length: number): string =>
    'wq xk ułbż nvćt pzgr ojęm hdśy fcab '.repeat(5).slice(0, length - 1) + 'k';

  it('[F2.1][A-1] 13 characters are too few, 129 too many; 14 and 128 are accepted', async () => {
    await expectRefused(text(13), 'too_short');
    await expectRefused(text(129), 'too_long');
    await expectAccepted(text(14));
    await expectAccepted(text(128));
  });

  it('[F2.1][A-1] length counts characters, not bytes', async () => {
    // 13 characters, 26 bytes in UTF-8.
    await expectRefused('żółćęśąźńżółć', 'too_short');
    // 128 characters, 256 bytes.
    await expectAccepted('żółćęśąź'.repeat(16));
  });

  it('[F2.1][A-1] the same letters typed on another keyboard are the same password', async () => {
    // One device sends "ż" as one code point, another as "z" and a combining dot.
    const [composed, decomposed] = [
      'zażółć gęślą jaźń'.normalize('NFC'),
      'zażółć gęślą jaźń'.normalize('NFD'),
    ];
    expect(composed).not.toBe(decomposed);
    for (const [chosen, typed] of [
      [composed, decomposed],
      [decomposed, composed],
    ] as const) {
      const { reply, username } = await register(chosen);
      expectStatus(reply, 201, 'register');
      expectStatus(await getApi().client().login(username, typed), 200, 'the other form');
    }
    // Still 13 letters, although twice as many code points.
    await expectRefused('żółćęśąźńżółć'.normalize('NFD'), 'too_short');
  });

  it('[F2.1][A-1] lower case letters with spaces and Polish letters are enough', async () => {
    await expectAccepted('kot pije mleko rano');
    await expectAccepted('zażółć gęślą jaźń');
  });

  it('[F2.1][A-1] a popular password is refused', async () => {
    await expectRefused('12345678901234', 'common');
    await expectRefused('11111111111111', 'common');
    // Entries from all over the list in the repository, not only the obvious ones.
    expect(existsSync(COMMON_PASSWORDS), 'list of popular passwords exists').toBe(true);
    const list = readFileSync(COMMON_PASSWORDS, 'utf8').trim().split('\n');
    const samples = [0.1, 0.35, 0.6, 0.85].map((at) => list[Math.floor(list.length * at)] ?? '');
    for (const entry of samples) await expectRefused(entry, 'common');
    const word = list.find((entry) => /^[a-z]+$/.test(entry)) ?? '';
    expect(word).not.toBe('');
    await expectRefused(word.toUpperCase(), 'common');
  });

  it('[F2.1][A-1] a password with the name of the application is refused, whatever the case', async () => {
    await expectRefused('moje myfridge haslo', 'contains_app_name');
    await expectRefused('Otwieram MyFridge rano', 'contains_app_name');
  });

  it('[F2.1][A-1] a password with the username is refused, whatever the case', async () => {
    const username = uniqueUsername('zenon');
    await expectRefused(`tajne ${username} haslo`, 'contains_username', { username });
    await expectRefused(`tajne ${username.toUpperCase()} haslo`, 'contains_username', { username });
  });

  it('[F2.1][A-1] a refused password does not use up the founder code', async () => {
    const { reply, founderCode } = await register('za krotkie');
    expectStatus(reply, 400, 'short password');
    const retry = await register(PASSWORD, { founderCode });
    expectStatus(retry.reply, 201, 'the same code again');
  });
});
