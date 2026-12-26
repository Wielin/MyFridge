// PLAN F2.5: attacks on reset codes (SPEC A-9, A-2, B-9, B-10; threat model ZM3, ZN5, ZN6):
// guessing, using a code for somebody else, reusing it at the same moment, reading it from the
// database or the log. Time comes from the test clock.
import { createHash, randomBytes } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  Client,
  expectStatus,
  MINUTE,
  NEW_PASSWORD,
  PASSWORD,
  SECOND,
  secondsToWait,
  uniqueIp,
  uniqueUsername,
  useApi,
  type ApiHarness,
  type HouseholdAccount,
  type Reply,
} from '../../integration/helpers/api.ts';
import { argon2Passwords } from '../../../apps/api/src/password.ts';
import { holdingLocks } from '../../integration/helpers/db.ts';

const wrongCode = (): string => randomBytes(32).toString('base64url');
const statuses = (replies: Reply[]): number[] => replies.map((reply) => reply.status);

/** A member with a valid code. */
const withCode = async (api: ApiHarness): Promise<HouseholdAccount & { code: string }> => {
  const founder = await api.founder();
  const member = await api.member(founder.householdId);
  const { code } = await api.resetCode(founder, member.id);
  return { ...member, code };
};

/** One login and code of every kind that must not work. */
const badCodes = async (api: ApiHarness): Promise<Record<string, [string, string]>> => {
  const expired = await withCode(api);
  api.clock.advance(15 * MINUTE + SECOND);
  const used = await withCode(api);
  expectStatus(await api.resetPassword(used.username, used.code), 204, 'use');
  const member = await withCode(api);
  const { username: without } = await api.account();
  return {
    'wrong code': [member.username, wrongCode()],
    'account without a code': [without, wrongCode()],
    'unknown login': [uniqueUsername('nikt'), wrongCode()],
    'unknown login, real code': [uniqueUsername('nikt'), member.code],
    'code of somebody else': [without, member.code],
    used: [used.username, used.code],
    expired: [expired.username, expired.code],
  };
};

describe('[F2.5][A-9] reset codes', () => {
  const getApi = useApi();

  it('[F2.5][A-9] every kind of bad code and login gives an identical answer (ZN6)', async () => {
    const api = getApi();
    const cases = Object.entries(await badCodes(api));
    expect(cases).toHaveLength(7);
    const answers: [string, unknown][] = [];
    for (const [kind, [username, code]] of cases) {
      const reply = await api.resetPassword(username, code);
      expectStatus(reply, 403, kind);
      expect(reply.body, kind).toEqual({ error: 'invalid_reset_code' });
      answers.push([
        kind,
        {
          text: reply.text,
          headers: Object.keys(reply.headers).sort(),
          setCookie: reply.setCookie,
        },
      ]);
    }
    for (const [kind, answer] of answers) expect(answer, kind).toEqual(answers[0]?.[1]);
  });

  it('[F2.5][D-4] every refused code is in the audit log, without the login or the code', async () => {
    const api = getApi();
    const failures = (): Promise<{ row: string }[]> =>
      api.admin<{ row: string }[]>`
        select to_jsonb(audit_events)::text as row from audit_events
        where event_type = 'auth.password_reset_failed'`;
    const cases = Object.values(await badCodes(api));
    const before = (await failures()).length;
    for (const [username, code] of cases) {
      expectStatus(await api.resetPassword(username, code), 403, 'refused');
    }
    const rows = await failures();
    expect(rows).toHaveLength(before + cases.length);
    for (const { row } of rows) {
      for (const text of cases.flat()) expect(row).not.toContain(text);
    }
  });

  it('[F2.5][A-9] a code changes only the password it was made for', async () => {
    const api = getApi();
    const [owner, victim] = [await withCode(api), await withCode(api)];
    expectStatus(await api.resetPassword(victim.username, owner.code), 403, 'for the victim');
    expectStatus(await api.client().login(victim.username, PASSWORD), 200, 'the victim');
    expectStatus(await victim.client.send('GET', '/session'), 200, 'the session of the victim');
    // Control: both codes were good ones and have not been used up by the attempt.
    expectStatus(await api.resetPassword(owner.username, owner.code), 204, 'the owner');
    expectStatus(await api.resetPassword(victim.username, victim.code), 204, 'the victim');
  });

  it('[F2.5][B-10] a bad code does not make the server hash a password', async () => {
    const api = getApi();
    let hashed = 0;
    const app = api.newApp({
      passwords: {
        ...argon2Passwords,
        hash: (password) => {
          // Not the hash of a random password that an application makes for itself.
          if (password === NEW_PASSWORD) hashed += 1;
          return argon2Passwords.hash(password);
        },
      },
    });
    const reset = (username: string, code: string): Promise<Reply> =>
      api.resetPassword(username, code, NEW_PASSWORD, new Client(app));
    for (const [kind, [username, code]] of Object.entries(await badCodes(api))) {
      expectStatus(await reset(username, code), 403, kind);
      expect(hashed, kind).toBe(0);
    }
    // Control: the counter works.
    const { username, code } = await withCode(api);
    expectStatus(await reset(username, code), 204, 'valid');
    expect(hashed).toBe(1);
  });

  it('[F2.5][A-9] the database holds only the SHA-256 of the code, in no table the code itself', async () => {
    const api = getApi();
    const { id, username, code } = await withCode(api);
    const [row] = await api.admin<{ hash: string }[]>`
      select encode(code_hash, 'hex') as hash from password_reset_codes where user_id = ${id}`;
    expect(row?.hash).toBe(createHash('sha256').update(code).digest('hex'));
    const tables = await api.admin<{ name: string }[]>`
      select tablename as name from pg_tables where schemaname = 'public'`;
    expect(tables.length).toBeGreaterThan(0);
    for (const { name } of tables) {
      const rows = await api.admin<{ row: string }[]>`
        select to_jsonb(t)::text as row from ${api.admin(name)} t`;
      for (const { row: text } of rows) {
        expect(text.includes(code), name).toBe(false);
        expect(text.includes(Buffer.from(code).toString('hex')), name).toBe(false);
      }
    }
    // The hash from a stolen database opens nothing.
    expectStatus(await api.resetPassword(username, row?.hash ?? ''), 403, 'the hash as a code');
  });

  it('[F2.5][B-9] the log holds neither the code nor the new password', async () => {
    const api = getApi();
    const lines: string[] = [];
    const app = api.newApp({ logger: { stream: { write: (line) => void lines.push(line) } } });
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const browser = new Client(app);
    browser.cookie = founder.client.cookie;
    const { code } = await api.resetCode({ ...founder, client: browser }, member.id);
    const reset = (): Promise<Reply> =>
      api.resetPassword(member.username, code, NEW_PASSWORD, new Client(app));
    expectStatus(await reset(), 204, 'use');
    expectStatus(await reset(), 403, 'use again');
    const log = lines.join('');
    // Guard against an empty log.
    expect(log).toContain('/password/reset');
    expect(log).toContain('/reset-code');
    for (const secret of [code, createHash('sha256').update(code).digest('hex'), NEW_PASSWORD]) {
      expect(log).not.toContain(secret);
    }
  });
});

describe('[F2.5][A-9] guessing a code (ZN5)', () => {
  const getApi = useApi();

  /** Wrong codes one after another, each from a new address, so only the account counts. */
  const guess = async (username: string, times: number): Promise<Reply[]> => {
    const replies: Reply[] = [];
    for (let i = 0; i < times; i += 1) {
      replies.push(await getApi().resetPassword(username, wrongCode()));
    }
    return replies;
  };

  it('[F2.5][A-9] the 6th wrong code is blocked, and so is the right one until the block ends', async () => {
    const api = getApi();
    const { username, code } = await withCode(api);
    expect(statuses(await guess(username, 6))).toEqual([403, 403, 403, 403, 403, 429]);
    const correct = await api.resetPassword(username, code);
    expectStatus(correct, 429, 'the right code during the block');
    expectStatus(await api.client().login(username, NEW_PASSWORD), 429, 'nothing was changed');
    api.clock.advance(secondsToWait(correct) * SECOND + SECOND);
    expectStatus(await api.resetPassword(username, code), 204, 'the right code after the block');
  });

  it('[F2.5][A-9] a login that does not exist is blocked exactly like a real one (ZN6)', async () => {
    const api = getApi();
    const { username } = await withCode(api);
    const answers = (replies: Reply[]): unknown[] =>
      replies.map(({ status, text, headers }) => ({
        status,
        text,
        retryAfter: headers['retry-after'],
      }));
    const real = answers(await guess(username, 7));
    expect(answers(await guess(uniqueUsername('nikt'), 7))).toEqual(real);
    expect(real[0]).toMatchObject({ status: 403 });
    expect(real[6]).toMatchObject({ status: 429 });
  });

  it('[F2.5][A-9] parallel guesses do not get past the limit', async () => {
    const api = getApi();
    const { username } = await withCode(api);
    const replies = await Promise.all(
      Array.from({ length: 20 }, () => api.resetPassword(username, wrongCode())),
    );
    const count = (status: number): number =>
      replies.filter((reply) => reply.status === status).length;
    expect({ checked: count(403), blocked: count(429) }).toEqual({ checked: 5, blocked: 15 });
  });

  it('[F2.5][A-9] the counter survives a restart of the application', async () => {
    const api = getApi();
    const { username, code } = await withCode(api);
    expect(statuses(await guess(username, 5))).toEqual([403, 403, 403, 403, 403]);
    const restarted = new Client(api.newApp());
    const reply = await api.resetPassword(username, code, NEW_PASSWORD, restarted);
    expectStatus(reply, 429, 'after a restart');
  });

  it('[F2.5][A-9] one address trying many logins is blocked after 5, another address is not', async () => {
    const api = getApi();
    const { username, code } = await withCode(api);
    const ip = uniqueIp();
    const replies: Reply[] = [];
    for (let i = 0; i < 6; i += 1) {
      const login = uniqueUsername('nikt');
      replies.push(await api.resetPassword(login, wrongCode(), NEW_PASSWORD, api.client(ip)));
    }
    expect(statuses(replies)).toEqual([403, 403, 403, 403, 403, 429]);
    expectStatus(await api.resetPassword(username, code), 204, 'another address');
  });
});

describe('[F2.5][A-9] at the same moment', () => {
  const getApi = useApi();

  beforeAll(async () => {
    // Lets a test stop a request right after it stored a session, before the commit.
    await getApi().admin.unsafe(`
      create function wait_for_test() returns trigger language plpgsql as $$
        begin perform pg_advisory_xact_lock_shared(1); return null; end $$;
      create trigger wait_for_test after insert on sessions
        for each row execute function wait_for_test();`);
  });

  it('[F2.5][A-9] two uses of one code: exactly one password is set', async () => {
    const api = getApi();
    const { id, username, code } = await withCode(api);
    const passwords = [NEW_PASSWORD, 'trzecie haslo do lodowki'];
    let pending: Promise<Reply[]> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      // Both have then already seen the code as valid, if they look before using it up.
      await tx`select 1 from password_reset_codes where user_id = ${id} for update`;
      await tx`select 1 from user_credentials where user_id = ${id} for update`;
      pending = Promise.all(passwords.map((one) => api.resetPassword(username, code, one)));
      await waiting(2);
    });
    const results = statuses((await pending) ?? []);
    expect(results.toSorted()).toEqual([204, 403]);
    const winner = passwords[results.indexOf(204)];
    expectStatus(await api.client().login(username, winner), 200, 'the password that was set');
  });

  it('[F2.5][A-9] a code that expires while the reset waits is refused', async () => {
    const api = getApi();
    const { username, code } = await withCode(api);
    let resetting: Promise<Reply> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      await tx`select pg_advisory_xact_lock(1)`;
      // A login that is storing its session holds the account.
      const login = api.client().login(username, PASSWORD);
      await waiting(1);
      resetting = api.resetPassword(username, code);
      await waiting(2);
      api.clock.advance(15 * MINUTE + SECOND);
      void login;
    });
    const reply = await resetting;
    expect(reply?.status, reply?.text).toBe(403);
    expect(reply?.body).toEqual({ error: 'invalid_reset_code' });
    expectStatus(await api.client().login(username, PASSWORD), 200, 'the old password');
  });

  it('[F2.5][A-1] the reset also ends a session that is just being stored with the old password', async () => {
    const api = getApi();
    const { id, username, code } = await withCode(api);
    const thief = api.client();
    let storing: Promise<Reply> | undefined;
    let resetting: Promise<Reply> | undefined;
    await holdingLocks(api.admin, async (tx, waiting) => {
      await tx`select pg_advisory_xact_lock(1)`;
      storing = thief.login(username, PASSWORD);
      await waiting(1);
      resetting = api.resetPassword(username, code);
      await waiting(2);
    });
    expect((await storing)?.status).toBe(200);
    expect((await resetting)?.status).toBe(204);
    expectStatus(await thief.send('GET', '/session'), 401, 'the session of the thief');
    expect(await api.admin`select 1 from sessions where user_id = ${id}`).toHaveLength(0);
  });
});
