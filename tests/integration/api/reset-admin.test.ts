// PLAN F2.5: the emergency procedure for an only admin who lost the password, or the phone
// together with the backup codes (SPEC A-10, K5, D-4, B-9). The server owner runs the real CLI
// process, connected as myfridge_app; the code it prints is then used through the API.
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  expectStatus,
  MINUTE,
  NEW_PASSWORD,
  SECOND,
  uniqueUsername,
  useApi,
  type ApiHarness,
} from '../helpers/api.ts';
import { pgEnv, runEntryPoint, type ProcessResult } from '../helpers/process.ts';

const resetAdmin = (api: ApiHarness, ...args: string[]): Promise<ProcessResult> =>
  runEntryPoint('cli.ts', pgEnv(api.appUrl), ['reset-admin', ...args]);

describe('[F2.5][A-10] CLI: reset-admin', () => {
  const getApi = useApi();

  const codeFor = async (username: string): Promise<string> => {
    const result = await resetAdmin(getApi(), username);
    expect(result.status, result.stderr).toBe(0);
    // One code and nothing else; stderr may end up in a log, so the code is not there.
    expect(result.stdout).toMatch(/^[A-Za-z0-9_-]{22,}\n$/);
    const code = result.stdout.trim();
    expect(result.stderr).not.toContain(code);
    return code;
  };
  /** Everything the command could change. */
  const state = async (): Promise<unknown[]> => [
    ...(await getApi().admin`
      select (select jsonb_agg(to_jsonb(r) order by r.user_id) from password_reset_codes r) as codes,
        (select jsonb_agg(to_jsonb(c) order by c.user_id) from user_credentials c) as passwords,
        (select jsonb_agg(jsonb_build_array(t.user_id, t.secret) order by t.user_id)
          from totp_credentials t) as totp,
        (select count(*)::int from backup_codes) as backup_codes,
        (select count(*)::int from sessions) as sessions,
        (select count(*)::int from audit_events) as events`),
  ];

  it('[F2.5][A-10] the only admin, without password and phone, gets back into the household', async () => {
    const api = getApi();
    const founder = await api.founder();
    // A new phone that was never confirmed: its secret must go too.
    await api.stepUp(founder);
    const replace = await founder.client.send('POST', '/totp/replace', { body: {} });
    expectStatus(replace, 200, 'a waiting secret');
    // The owner of the server may write the login in capitals, like at the login screen (A-1).
    const code = await codeFor(founder.username.toUpperCase());
    expectStatus(await api.resetPassword(founder.username, code), 204, 'reset');
    expectStatus(await founder.client.send('GET', '/session'), 401, 'the old session');
    // Seen only in the database: setting TOTP up again would replace what was left behind.
    const [second] = await api.admin`
      select secret, pending_secret, (select count(*)::int from backup_codes b
        where b.user_id = t.user_id) as backup_codes
      from totp_credentials t where user_id = ${founder.id}`;
    expect(second).toEqual({ secret: null, pending_secret: null, backup_codes: 0 });

    const client = api.client();
    const login = await client.login(founder.username, NEW_PASSWORD);
    expectStatus(login, 200, 'the new password');
    expect(login.body, 'no code from the lost phone').toMatchObject({ totpRequired: false });
    expect((await client.send('GET', '/session')).body).toMatchObject({
      user: { id: founder.id },
      household: { id: founder.householdId, role: 'admin' },
      totpEnabled: false,
    });

    // Still an admin without TOTP (A-3): sets it up again before doing anything else.
    const url = `/households/${founder.householdId}`;
    const early = await client.send('PATCH', url, { body: { name: 'Znowu mój' } });
    expectStatus(early, 403, 'before TOTP');
    expect(early.body).toMatchObject({ error: 'totp_setup_required' });
    await api.enableTotp(client, NEW_PASSWORD);
    expectStatus(await client.send('PATCH', url, { body: { name: 'Znowu mój' } }), 200, 'after');

    // Whoever found the old phone or the old sheet of backup codes has nothing.
    for (const old of [founder.phone.fresh(), ...founder.backupCodes.slice(0, 2)]) {
      const reply = await client.send('POST', '/step-up', {
        body: { password: NEW_PASSWORD, code: old },
      });
      expectStatus(reply, 403, 'an old second factor');
    }
  });

  it('[F2.5][A-10] the code lives 15 minutes, works once and is stored only as a hash', async () => {
    const api = getApi();
    const [late, once] = [await api.founder(), await api.founder()];
    const code = await codeFor(late.username);
    const [row] = await api.admin<{ hash: string; seconds: number; age: number }[]>`
      select encode(code_hash, 'hex') as hash,
        extract(epoch from expires_at - created_at)::float8 as seconds,
        extract(epoch from now() - created_at)::float8 as age
      from password_reset_codes where user_id = ${late.id}`;
    expect(row?.hash).toBe(createHash('sha256').update(code).digest('hex'));
    expect(row?.seconds).toBe(15 * 60);
    // Created now, not back- or post-dated.
    expect(Math.abs(row?.age ?? Infinity)).toBeLessThan(60);

    const second = await codeFor(once.username);
    expectStatus(await api.resetPassword(once.username, second), 204, 'first use');
    expectStatus(await api.resetPassword(once.username, second), 403, 'second use');
    api.clock.advance(15 * MINUTE + SECOND);
    expectStatus(await api.resetPassword(late.username, code), 403, 'after 15 minutes');
  });

  it('[F2.5][A-10] running it is in the audit log, before the code is used: whose access, no names', async () => {
    const api = getApi();
    const founder = await api.founder();
    const code = await codeFor(founder.username);
    const events = await api.admin<{ actor: string | null; household: string; row: string }[]>`
      select actor_user_id as actor, household_id as household, to_jsonb(audit_events)::text as row
      from audit_events where event_type = 'auth.admin_reset' and subject_id = ${founder.id}`;
    expect(events).toHaveLength(1);
    // Nobody signed in did it, and the household can see that it happened.
    expect(events[0]).toMatchObject({ actor: null, household: founder.householdId });
    for (const secret of [founder.username, 'Ala', code]) {
      expect(events[0]?.row).not.toContain(secret);
    }
  });

  it('[F2.5][A-10] without the audit entry there is no code', async () => {
    const api = getApi();
    const founder = await api.founder();
    const before = await state();
    await api.admin`revoke insert on audit_events from myfridge_app`;
    let result: ProcessResult;
    try {
      result = await resetAdmin(api, founder.username);
    } finally {
      await api.admin`grant insert on audit_events to myfridge_app`;
    }
    expect(result.status).toBeGreaterThan(0);
    expect(result.stdout).toBe('');
    expect(result.stderr).toMatch(/permission denied/);
    expect(await state()).toEqual(before);
  });

  it('[F2.5][A-10] only for an admin: a member, an account without a household and an unknown login change nothing', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    await api.enableTotp(member.client);
    const alone = await api.totpAccount();
    const before = await state();
    for (const [what, args] of [
      ['a member', [member.username]],
      ['no household', [alone.username]],
      ['unknown', [uniqueUsername('nikt')]],
      ['no login', []],
      ['two logins', [founder.username, member.username]],
    ] as [string, string[]][]) {
      const result = await resetAdmin(api, ...args);
      expect(result.status, what).toBeGreaterThan(0);
      expect(result.stdout, what).toBe('');
      expect(result.stderr, what).toMatch(/admin/);
      // A reason for a person, not a stack trace.
      expect(result.stderr, what).not.toMatch(/^\s+at /m);
      expect(await state(), what).toEqual(before);
    }
    // Control: the same command works for the admin.
    await codeFor(founder.username);
  });
});
