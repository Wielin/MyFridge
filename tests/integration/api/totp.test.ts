// PLAN F2.3: setting TOTP up, setting it up again on a new phone, backup codes, and what the
// database, the logs and the audit log hold of them (SPEC A-3, A-4, B-9, D-4, D21; ZN10).
// The login itself, the limits and the step-up are in tests/security/api/totp.test.ts.
import { createHash, randomBytes } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import {
  Client,
  expectStatus,
  PASSWORD,
  TOTP_KEY,
  useApi,
  type ApiHarness,
  type Reply,
  type TotpAccount,
} from '../helpers/api.ts';
import { errorOf, holdingLocks } from '../helpers/db.ts';
import { Authenticator } from '../helpers/totp.ts';

const post = (client: Client, url: string, body: Record<string, unknown> = {}): Promise<Reply> =>
  client.send('POST', url, { body });

/** Status of a whole login with this code. */
async function loginWith(api: ApiHarness, username: string, code: string): Promise<number> {
  return (await post(await api.passwordOnly(username), '/login/totp', { code })).status;
}

/** Starts a setup or a replacement and puts the secret in a phone, without confirming it. */
async function newPhone(
  api: ApiHarness,
  client: Client,
  url: '/totp/setup' | '/totp/replace',
): Promise<Authenticator> {
  const reply = await post(client, url, url === '/totp/setup' ? { password: PASSWORD } : {});
  expectStatus(reply, 200, url);
  return new Authenticator((reply.body as { secret: string }).secret, api.clock);
}

const backupCodesOf = (reply: Reply): string[] => {
  expectStatus(reply, 200, 'backup codes');
  return (reply.body as { backupCodes: string[] }).backupCodes;
};

const first = (codes: string[]): string => {
  const [code] = codes;
  if (code === undefined) throw new Error('no backup codes');
  return code;
};

/** Every row of every table as text, as the superuser sees it: `table: row`. */
async function dump(api: ApiHarness): Promise<string[]> {
  const tables = await api.admin<{ name: string }[]>`
    select tablename as name from pg_tables where schemaname = 'public' order by 1`;
  const lines: string[] = [];
  for (const { name } of tables) {
    const rows = await api.admin<{ row: string }[]>`
      select to_jsonb(t)::text as row from ${api.admin(name)} t`;
    lines.push(...rows.map(({ row }) => `${name}: ${row}`));
  }
  return lines;
}

/** The ways a value could be stored so that reading the table gives it back. */
const readable = (value: string | Buffer): string[] => {
  const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value;
  return [
    ...(typeof value === 'string' ? [value] : []),
    bytes.toString('hex'),
    bytes.toString('base64').replace(/=+$/, ''),
    bytes.toString('base64url'),
  ];
};

describe('[F2.3][A-3] setting TOTP up', () => {
  const getApi = useApi();

  it('[F2.3][A-3] gives a secret any authenticator app takes, as text and as an otpauth address', async () => {
    const api = getApi();
    const { client, username } = await api.account();
    const reply = await post(client, '/totp/setup', { password: PASSWORD });
    expectStatus(reply, 200, 'setup');
    const { secret, uri } = reply.body as { secret: string; uri: string };
    // RFC 4226 recommends 160 bits.
    expect(new Authenticator(secret, api.clock).key.length).toBeGreaterThanOrEqual(20);
    const address = new URL(uri);
    expect(`${address.protocol}//${address.host}`).toBe('otpauth://totp');
    expect(decodeURIComponent(address.pathname)).toContain(username);
    const parameters = address.searchParams;
    expect(parameters.get('secret')).toBe(secret);
    expect(parameters.get('issuer')).toBe('MyFridge');
    // Many apps ignore these and always use the defaults, so nothing else would work.
    expect(parameters.get('algorithm') ?? 'SHA1').toBe('SHA1');
    expect(parameters.get('digits') ?? '6').toBe('6');
    expect(parameters.get('period') ?? '30').toBe('30');

    const other = await newPhone(api, (await api.account()).client, '/totp/setup');
    expect(other.secret, 'a secret of its own for every account').not.toBe(secret);
  });

  it('[F2.3][A-3] starts only with the password: a stolen session cannot lock the owner out', async () => {
    const api = getApi();
    const { id, client } = await api.account();
    const thief = client.copy();
    expectStatus(await post(thief, '/totp/setup'), 400, 'without a password');
    const wrong = await post(thief, '/totp/setup', { password: 'to nie jest to haslo' });
    expectStatus(wrong, 403, 'with a wrong one');
    expect(wrong.body).toEqual({ error: 'wrong_password' });
    const started = await api.admin`select from totp_credentials where user_id = ${id}`;
    expect(started, 'nothing was started').toHaveLength(0);
    expectStatus(await post(thief, '/totp/confirm', { code: '123456' }), 409, 'confirm');
    // Control: the owner can.
    await newPhone(api, client, '/totp/setup');
  });

  it('[F2.3][A-3] changes nothing until a code from the phone confirms it', async () => {
    const api = getApi();
    const { client, username } = await api.account();
    const phone = await newPhone(api, client, '/totp/setup');
    const wrong = await post(client, '/totp/confirm', { code: phone.wrong() });
    expectStatus(wrong, 403, 'a wrong code');
    expect(wrong.body).toMatchObject({ error: 'invalid_code' });
    // Otherwise a mistake in the setup would lock the account.
    const before = await api.client().login(username);
    expectStatus(before, 200, 'login before the confirmation');
    expect(before.body).toMatchObject({ totpRequired: false });
    expect((await client.send('GET', '/session')).body).toMatchObject({ totpEnabled: false });

    backupCodesOf(await post(client, '/totp/confirm', { code: phone.code() }));
    expect((await client.send('GET', '/session')).body).toMatchObject({ totpEnabled: true });
    expect(await loginWith(api, username, phone.fresh())).toBe(200);
  });

  it('[F2.3][A-3] only the latest secret can be confirmed', async () => {
    const api = getApi();
    const { client } = await api.account();
    const abandoned = await newPhone(api, client, '/totp/setup');
    const latest = await newPhone(api, client, '/totp/setup');
    const old = await post(client, '/totp/confirm', { code: abandoned.code() });
    expectStatus(old, 403, 'the abandoned secret');
    backupCodesOf(await post(client, '/totp/confirm', { code: latest.code() }));
  });

  it('[F2.3][A-3] there is nothing to confirm before a setup or after it', async () => {
    const api = getApi();
    const { client } = await api.account();
    const early = await post(client, '/totp/confirm', { code: '123456' });
    expectStatus(early, 409, 'before the setup');
    expect(early.body).toMatchObject({ error: 'no_totp_setup' });
    const { phone } = await api.enableTotp(client);
    const again = await post(client, '/totp/confirm', { code: phone.fresh() });
    expectStatus(again, 409, 'after it');
    expect(again.body).toMatchObject({ error: 'no_totp_setup' });
  });

  it('[F2.3][A-4] with TOTP on, the first setup is closed: a stolen session cannot change the phone', async () => {
    const api = getApi();
    const { client, username, phone } = await api.totpAccount();
    const reply = await post(client, '/totp/setup', { password: PASSWORD });
    expectStatus(reply, 409, 'setup');
    expect(reply.body).toMatchObject({ error: 'totp_already_set' });
    expect(reply.text).not.toContain(phone.secret);
    expect(await loginWith(api, username, phone.fresh()), 'the phone still works').toBe(200);
  });

  it('[F2.3][A-3] turning TOTP on ends the sessions opened with the password alone', async () => {
    const api = getApi();
    const { client, username } = await api.founderWithoutTotp();
    const otherDevice = api.client();
    expectStatus(await otherDevice.login(username), 200, 'another device, before TOTP');
    const copy = client.copy();
    await api.enableTotp(client);
    // Either would otherwise get the rights of an admin without ever showing a code.
    expectStatus(await otherDevice.send('GET', '/session'), 401, 'another device');
    expectStatus(await copy.send('GET', '/session'), 401, 'a copy of the old identifier');
    expectStatus(await client.send('GET', '/session'), 200, 'the browser that did the setup');
  });

  it('[F2.3][A-3] a login with the password alone that is just being stored ends too', async () => {
    const api = getApi();
    const { id, client } = await api.account();
    const phone = await newPhone(api, client, '/totp/setup');
    const stored = randomBytes(32);
    let confirming: Promise<Reply> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      // What a login does: it holds the credentials until its session is stored.
      await tx`select from user_credentials where user_id = ${id} for update`;
      confirming = post(client, '/totp/confirm', { code: phone.code() });
      await waiting(1);
      const now = api.clock.now();
      await tx`
        insert into sessions (token_hash, user_id, created_at, last_seen_at, expires_at)
        values (${stored}, ${id}, ${now}, ${now}, ${new Date(now.getTime() + 60_000)})`;
    });
    expect((await confirming)?.status).toBe(200);
    const left = await api.admin`select from sessions where token_hash = ${stored}`;
    expect(left).toHaveLength(0);
  });
});

describe('[F2.3][A-4] setting TOTP up again on a new phone', () => {
  const getApi = useApi();

  it('[F2.3][A-4] after it the old secret and the old backup codes do not work, the new ones do', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const { client, username, phone: oldPhone, backupCodes: oldCodes } = account;
    await api.stepUp(account);
    const phone = await newPhone(api, client, '/totp/replace');
    expect(phone.secret).not.toBe(oldPhone.secret);
    // Not confirmed yet: whoever gives up halfway keeps the old phone.
    expect(await loginWith(api, username, oldPhone.fresh()), 'old phone, before').toBe(200);
    expect(await loginWith(api, username, phone.fresh()), 'new phone, before').toBe(401);

    const code = phone.fresh();
    const backupCodes = backupCodesOf(await post(client, '/totp/confirm', { code }));
    expect(await loginWith(api, username, oldPhone.fresh()), 'old phone').toBe(401);
    expect(await loginWith(api, username, first(oldCodes)), 'old backup code').toBe(401);
    expect(await loginWith(api, username, phone.fresh()), 'new phone').toBe(200);
    expect(await loginWith(api, username, first(backupCodes)), 'new backup code').toBe(200);
  });

  it('[F2.3][A-4] ends the other sessions: the lost phone may still be signed in', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const lost = await api.signIn(account);
    const waiting = await api.passwordOnly(account.username);
    await api.stepUp(account);
    const phone = await newPhone(api, account.client, '/totp/replace');
    const copy = account.client.copy();
    expectStatus(await lost.send('GET', '/session'), 200, 'the lost phone, before');
    backupCodesOf(await post(account.client, '/totp/confirm', { code: phone.code() }));
    expectStatus(await lost.send('GET', '/session'), 401, 'the lost phone');
    expectStatus(await copy.send('GET', '/session'), 401, 'a copy of the old identifier');
    const code = phone.fresh();
    expectStatus(await post(waiting, '/login/totp', { code }), 401, 'a login left halfway');
    expectStatus(await account.client.send('GET', '/session'), 200, 'the browser that did it');
  });

  it('[F2.3][A-4] a replacement left halfway cannot be finished without a step-up', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    // Signed in, but without a step-up: what a stolen cookie gives.
    const thief = await api.signIn(account);
    await api.stepUp(account);
    const phone = await newPhone(api, account.client, '/totp/replace');
    const refused = async (client: Client, who: string): Promise<void> => {
      // The right code: whoever saw the QR code has it.
      const reply = await post(client, '/totp/confirm', { code: phone.fresh() });
      expectStatus(reply, 403, who);
      expect(reply.body, who).toMatchObject({ error: 'step_up_required' });
    };
    await refused(thief, 'another session');
    api.clock.advance(5 * 60_000);
    await refused(account.client, 'the same session after the step-up ended');
    const { username } = account;
    expect(await loginWith(api, username, account.phone.fresh()), 'the old phone').toBe(200);
    await api.stepUp(account);
    backupCodesOf(await post(account.client, '/totp/confirm', { code: phone.fresh() }));
  });

  it('[F2.3][A-3] a lost phone: backup codes open the login and the step-up for a new one', async () => {
    const api = getApi();
    const { username, backupCodes } = await api.totpAccount();
    const [forLogin = '', forStepUp = ''] = backupCodes;
    const client = await api.passwordOnly(username);
    expectStatus(await post(client, '/login/totp', { code: forLogin }), 200, 'login');
    const stepUp = await post(client, '/step-up', { password: PASSWORD, code: forStepUp });
    expectStatus(stepUp, 204, 'step-up');
    const phone = await newPhone(api, client, '/totp/replace');
    backupCodesOf(await post(client, '/totp/confirm', { code: phone.code() }));
    expect(await loginWith(api, username, phone.fresh()), 'the new phone').toBe(200);
  });
});

describe('[F2.3][A-3] backup codes', () => {
  const getApi = useApi();

  it('[F2.3][A-3] each works once; using one leaves the others', async () => {
    const api = getApi();
    const { username, backupCodes } = await api.totpAccount();
    expect(backupCodes.length).toBeGreaterThanOrEqual(8);
    expect(new Set(backupCodes).size).toBe(backupCodes.length);
    const [one = '', two = '', three = ''] = backupCodes;
    expect(await loginWith(api, username, one), 'first use').toBe(200);
    expect(await loginWith(api, username, one), 'second use').toBe(401);
    expect(await loginWith(api, username, two), 'another code').toBe(200);

    const client = await api.passwordOnly(username);
    expectStatus(await post(client, '/login/totp', { code: three }), 200, 'login');
    const reused = await post(client, '/step-up', { password: PASSWORD, code: three });
    expectStatus(reused, 403, 'a used code in a step-up');
  });

  it('[F2.3][A-3] is accepted as people copy it: in small letters and with or without separators', async () => {
    const api = getApi();
    const { username, backupCodes } = await api.totpAccount();
    const [one = '', two = '', three = ''] = backupCodes;
    expect(await loginWith(api, username, one.toLowerCase())).toBe(200);
    expect(await loginWith(api, username, two.replaceAll('-', ''))).toBe(200);
    expect(await loginWith(api, username, ` ${three.replaceAll('-', ' ')} `)).toBe(200);
  });

  it('[F2.3][A-3] of simultaneous logins with one code exactly one succeeds', async () => {
    const api = getApi();
    const { username, backupCodes } = await api.totpAccount();
    for (const code of backupCodes.slice(0, 2)) {
      const clients = await Promise.all([1, 2, 3].map(() => api.passwordOnly(username)));
      const replies = await Promise.all(
        clients.map((client) => post(client, '/login/totp', { code })),
      );
      expect(replies.map((reply) => reply.status).sort()).toEqual([200, 401, 401]);
    }
  });

  it('[F2.3][A-4] new ones replace all the old ones', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    await api.stepUp(account);
    const renewed = backupCodesOf(await post(account.client, '/totp/backup-codes'));
    expect(renewed).toHaveLength(account.backupCodes.length);
    expect(renewed.filter((code) => account.backupCodes.includes(code))).toEqual([]);
    const { username } = account;
    expect(await loginWith(api, username, first(account.backupCodes)), 'an old one').toBe(401);
    expect(await loginWith(api, username, first(renewed)), 'a new one').toBe(200);
    expect(await loginWith(api, username, account.phone.fresh()), 'the phone').toBe(200);
  });

  it('[F10.1][A-4] new ones end the other sessions: somebody may have come in with an old one', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const intruder = await api.passwordOnly(account.username);
    const code = first(account.backupCodes);
    expectStatus(await post(intruder, '/login/totp', { code }), 200, 'an old code');
    const stranger = await api.totpAccount();
    await api.stepUp(account);
    expectStatus(await post(account.client, '/totp/backup-codes'), 200, 'renewal');
    expect((await intruder.send('GET', '/session')).status, 'the other session').toBe(401);
    expect((await account.client.send('GET', '/session')).status, 'this session').toBe(200);
    expect((await stranger.client.send('GET', '/session')).status, 'another account').toBe(200);
  });

  it('[F10.1][A-4] a login with an old code that is just being stored ends too', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    await api.stepUp(account);
    const stored = randomBytes(32);
    let renewing: Promise<Reply> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      // What a login does: it holds the credentials until its session is stored.
      await tx`select from user_credentials where user_id = ${account.id} for update`;
      renewing = post(account.client, '/totp/backup-codes');
      await waiting(1);
      const now = api.clock.now();
      await tx`
        insert into sessions (token_hash, user_id, created_at, last_seen_at, expires_at)
        values (${stored}, ${account.id}, ${now}, ${now}, ${new Date(now.getTime() + 60_000)})`;
    });
    expect((await renewing)?.status).toBe(200);
    expect(await api.admin`select from sessions where token_hash = ${stored}`).toHaveLength(0);
  });

  it('[F2.3][A-4] two renewals at once leave one set', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    for (let round = 0; round < 5; round += 1) {
      await api.stepUp(account);
      const replies = await Promise.all(
        [1, 2].map(() => post(account.client.copy(), '/totp/backup-codes')),
      );
      expect(replies.map((reply) => reply.status)).toEqual([200, 200]);
      const left = await api.admin`
        select from backup_codes where user_id = ${account.id}`;
      expect(left).toHaveLength(account.backupCodes.length);
    }
  });

  it('[F2.3][A-3] the database holds them only as hashes, which cannot be guessed back', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    await api.stepUp(account);
    const renewed = backupCodesOf(await post(account.client, '/totp/backup-codes'));
    // Exactly this and nothing else: SHA-256 of the code without separators.
    const stored = await api.admin<{ hash: string }[]>`
      select encode(code_hash, 'hex') as hash from backup_codes where user_id = ${account.id}`;
    const hashes = renewed.map((code) =>
      createHash('sha256').update(code.replaceAll('-', '')).digest('hex'),
    );
    expect(stored.map(({ hash }) => hash).sort()).toEqual(hashes.sort());
    const rows = (await dump(api)).join('\n').toLowerCase();
    for (const code of [...account.backupCodes, ...renewed]) {
      const bare = code.replace(/[^A-Za-z0-9]/g, '');
      // Also without the separators and in the other case.
      const spellings = [code, bare, bare.toLowerCase(), bare.toUpperCase()];
      for (const form of spellings.flatMap(readable)) {
        expect(rows.includes(form.toLowerCase()), 'a readable code in the database').toBe(false);
      }
      // ASVS 6.5.2: a plain fast hash is enough only from 112 bits of randomness. At most 5 bits
      // for a character of base32, the densest alphabet people can copy by hand.
      if (bare.length * 5 >= 112) continue;
      for (const text of spellings) {
        for (const algorithm of ['sha1', 'sha256', 'sha512']) {
          const hash = createHash(algorithm).update(text).digest('hex');
          expect(rows.includes(hash), `a bare ${algorithm} of a short code`).toBe(false);
        }
      }
    }
  });
});

describe('[F2.3][B-9] the secret in the database', () => {
  const getApi = useApi();

  it('[F2.3][B-9] is not readable there, neither before nor after the confirmation', async () => {
    const api = getApi();
    const { client } = await api.account();
    const phone = await newPhone(api, client, '/totp/setup');
    const check = async (when: string): Promise<void> => {
      const rows = (await dump(api)).join('\n').toLowerCase();
      for (const form of [
        ...readable(phone.secret),
        ...readable(phone.key),
        ...readable(TOTP_KEY),
      ]) {
        expect(rows.includes(form.toLowerCase()), when).toBe(false);
      }
    };
    await check('waiting for the confirmation');
    backupCodesOf(await post(client, '/totp/confirm', { code: phone.code() }));
    await check('in use');
  });

  it('[F2.3][B-9] every encryption has a nonce of its own', async () => {
    const api = getApi();
    for (let i = 0; i < 3; i += 1) await api.totpAccount();
    // With a repeated nonce AES-GCM gives away the secrets and lets anybody forge them.
    const [row] = await api.admin<{ secrets: number; nonces: number }[]>`
      select count(*)::int as secrets, count(distinct substring(secret from 1 for 12))::int as nonces
      from totp_credentials where secret is not null`;
    expect(row?.secrets).toBeGreaterThanOrEqual(3);
    expect(row?.nonces).toBe(row?.secrets);
  });

  it('[F2.3][B-9] works after a restart with the same key and not with another one', async () => {
    const api = getApi();
    const { username, phone } = await api.totpAccount();
    const login = async (totpKey: Buffer): Promise<Reply> => {
      const client = new Client(api.newApp({ totpKey }));
      expectStatus(await client.login(username), 200, 'the password');
      return post(client, '/login/totp', { code: phone.fresh() });
    };
    const other = await login(randomBytes(32));
    expect(other.status, 'another key').toBeGreaterThanOrEqual(400);
    expect(other.setCookie).toEqual([]);
    expectStatus(await login(TOTP_KEY), 200, 'the same key');
  });

  it('[F2.3][B-9] after the key is lost, backup codes let people in to set TOTP up again', async () => {
    const api = getApi();
    const { username, backupCodes } = await api.totpAccount();
    const [forLogin = '', forStepUp = ''] = backupCodes;
    const app = api.newApp({ totpKey: randomBytes(32) });
    const client = new Client(app);
    expectStatus(await client.login(username), 200, 'the password');
    expectStatus(await post(client, '/login/totp', { code: forLogin }), 200, 'login');
    const stepUp = await post(client, '/step-up', { password: PASSWORD, code: forStepUp });
    expectStatus(stepUp, 204, 'step-up');
    const phone = await newPhone(api, client, '/totp/replace');
    backupCodesOf(await post(client, '/totp/confirm', { code: phone.code() }));
    const again = new Client(app);
    expectStatus(await again.login(username), 200, 'the password again');
    expectStatus(await post(again, '/login/totp', { code: phone.fresh() }), 200, 'the new phone');
  });

  it('[F2.3][B-9] a secret copied to another account in the database does not work there', async () => {
    const api = getApi();
    const [attacker, victim] = [await api.totpAccount(), await api.totpAccount()];
    await api.admin`
      update totp_credentials set secret =
        (select secret from totp_credentials where user_id = ${attacker.id})
      where user_id = ${victim.id}`;
    const status = await loginWith(api, victim.username, attacker.phone.fresh());
    expect(status).toBeGreaterThanOrEqual(400);
    // Control: it is the right code for the secret itself.
    expect(await loginWith(api, attacker.username, attacker.phone.code())).toBe(200);
  });

  it('[F2.3][D21] the admin of the household cannot see or remove the TOTP of a member', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const before = await dump(api);
    const totp = await api.enableTotp(member.client);
    // Whatever tables the setup wrote to, without those an admin may read (ADR 0006).
    const added = (await dump(api)).filter(
      (line) => !before.includes(line) && !/^(sessions|audit_events): /.test(line),
    );
    const tables = new Set(added.map((line) => line.slice(0, line.indexOf(':'))));
    expect([...tables].sort()).toEqual(['backup_codes', 'totp_credentials']);
    for (const table of tables) {
      const seen: string[] = [];
      // No right to the table at all is as good as an empty answer; any other error is not.
      const refused = /^$|permission denied|row-level security/;
      const reading = await errorOf(
        api.database.withHousehold(founder.householdId, founder.id, async (tx) => {
          const rows = await tx.execute<{ row: string }>(
            sql`select to_jsonb(t)::text as row from ${sql.identifier(table)} t`,
          );
          seen.push(...rows.map(({ row }) => `${table}: ${row}`));
        }),
      );
      expect(reading).toMatch(refused);
      expect(
        seen.filter((line) => added.includes(line)),
        `visible in ${table}`,
      ).toEqual([]);
      const deleting = await errorOf(
        api.database.withHousehold(founder.householdId, founder.id, (tx) =>
          tx.execute(sql`delete from ${sql.identifier(table)}`),
        ),
      );
      expect(deleting).toMatch(refused);
    }
    expect((await dump(api)).filter((line) => added.includes(line)).sort()).toEqual(added.sort());
    expect(await loginWith(api, member.username, totp.phone.fresh())).toBe(200);
  });
});

describe('[F2.3][D-4] audit log and server logs', () => {
  const getApi = useApi();

  /** Everything a person can do with TOTP; returns every secret that went through the API. */
  const goThroughAll = async (api: ApiHarness, account: TotpAccount): Promise<string[]> => {
    const { client, username, phone, backupCodes } = account;
    const used = first(backupCodes);
    expect(await loginWith(api, username, used)).toBe(200);
    const wrong = phone.wrong();
    expect(await loginWith(api, username, wrong)).toBe(401);
    const code = phone.fresh();
    expectStatus(await post(client, '/step-up', { password: PASSWORD, code }), 204, 'step-up');
    const renewed = backupCodesOf(await post(client, '/totp/backup-codes'));
    const next = await newPhone(api, client, '/totp/replace');
    const confirmation = next.code();
    const latest = backupCodesOf(await post(client, '/totp/confirm', { code: confirmation }));
    return [phone.secret, next.secret, ...backupCodes, ...renewed, ...latest];
  };

  it('[F2.3][D-4] changes of TOTP, its failures and used backup codes are recorded, without any code', async () => {
    const api = getApi();
    const account = await api.totpAccount();
    const secrets = await goThroughAll(api, account);
    const events = await api.admin<{ type: string; row: string }[]>`
      select event_type as type, to_jsonb(audit_events)::text as row
      from audit_events where actor_user_id = ${account.id}`;
    const count = (type: string): number => events.filter((event) => event.type === type).length;
    expect({
      enabled: count('auth.totp_enabled'),
      replaced: count('auth.totp_replaced'),
      renewed: count('auth.backup_codes_renewed'),
      used: count('auth.backup_code_used'),
      failed: count('auth.totp_failed'),
      steppedUp: count('auth.stepped_up'),
    }).toEqual({ enabled: 1, replaced: 1, renewed: 1, used: 1, failed: 1, steppedUp: 1 });
    const text = events.map((event) => event.row).join('\n');
    for (const secret of [...secrets, account.username]) expect(text.includes(secret)).toBe(false);
  });

  it('[F2.3][D-4] a login counts as one only after the code; a wrong password in a step-up is recorded', async () => {
    const api = getApi();
    const { id, username, client, phone } = await api.totpAccount();
    const count = async (type: string): Promise<number> => {
      const rows = await api.admin`
        select from audit_events where actor_user_id = ${id} and event_type = ${type}`;
      return rows.length;
    };
    const before = await count('auth.login_succeeded');
    const waiting = await api.passwordOnly(username);
    expect(await count('auth.login_succeeded'), 'after the password').toBe(before);
    expectStatus(await post(waiting, '/login/totp', { code: phone.fresh() }), 200, 'the code');
    expect(await count('auth.login_succeeded'), 'after the code').toBe(before + 1);

    // Somebody guessing the password with a stolen session leaves a trace.
    const guess = { password: 'to nie jest to haslo', code: phone.fresh() };
    expectStatus(await post(client, '/step-up', guess), 403, 'a wrong password');
    expect(await count('auth.step_up_failed')).toBe(1);
  });

  it('[F2.3][B-9] logs hold no secret, code, backup code or key', async () => {
    const api = getApi();
    const lines: string[] = [];
    const app = api.newApp({ logger: { stream: { write: (line) => void lines.push(line) } } });
    const { username, client: browser } = await api.account();
    const client = new Client(app);
    client.cookie = browser.cookie;
    const { phone, backupCodes } = await api.enableTotp(client);
    const login = new Client(app);
    expectStatus(await login.login(username), 200, 'the password');
    // A code in the address would be logged with it, so it must not be taken from there.
    const code = phone.fresh();
    const inAddress = await login.send('POST', `/login/totp?code=${phone.wrong()}`, { body: {} });
    expectStatus(inAddress, 400, 'a code in the address only');
    expectStatus(await post(login, '/login/totp', { code }), 200, 'the code');
    const forStepUp = first(backupCodes);
    const stepUp = await post(login, '/step-up', { password: PASSWORD, code: forStepUp });
    expectStatus(stepUp, 204, 'step-up');
    const renewed = backupCodesOf(await post(login, '/totp/backup-codes'));

    const log = lines.join('');
    // Guard against an empty log.
    expect(log).toContain('/totp/confirm');
    expect(log).toContain('/step-up');
    const secrets = [phone.secret, ...backupCodes, ...renewed, ...readable(TOTP_KEY), PASSWORD];
    for (const secret of secrets) expect(log.includes(secret)).toBe(false);
    expect(log).not.toMatch(new RegExp(`\\b${code}\\b`));
  });
});
