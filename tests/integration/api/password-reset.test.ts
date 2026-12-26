// PLAN F2.5: a forgotten password (SPEC A-9, A-4, A-1, D23, D-4). The admin of the household hands
// over a one-time code; the person sets a new password with it. Attacks are in
// tests/security/api/password-reset.test.ts.
import { createHash, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  expectStatus,
  MINUTE,
  NEW_PASSWORD,
  PASSWORD,
  SECOND,
  useApi,
  type ApiHarness,
  type Client,
  type HouseholdAccount,
  type Reply,
  type SessionInfo,
} from '../helpers/api.ts';

const session = (client: Client): Promise<Reply> => client.send('GET', '/session');
const createCode = ({ client, householdId }: HouseholdAccount, userId: string): Promise<Reply> =>
  client.send('POST', `/households/${householdId}/members/${userId}/reset-code`, { body: {} });
const storedCodes = async (api: ApiHarness): Promise<unknown[]> => [
  ...(await api.admin`select * from password_reset_codes order by user_id`),
];

describe('[F2.5][A-9] a reset code from the admin', () => {
  const getApi = useApi();

  it('[F2.5][A-9] a member sets a new password with the code and signs in with it', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const { code } = await api.resetCode(founder, member.id);

    const browser = api.client();
    const reply = await api.resetPassword(member.username, code, NEW_PASSWORD, browser);
    expectStatus(reply, 204, 'reset');
    // The code replaces the password, it does not sign anybody in.
    expect(reply.setCookie).toEqual([]);
    expectStatus(await session(browser), 401, 'no session from the reset');

    expectStatus(await api.client().login(member.username, PASSWORD), 401, 'the old password');
    expectStatus(await browser.login(member.username, NEW_PASSWORD), 200, 'the new password');
    const info = (await session(browser)).body as SessionInfo;
    expect(info.user.id).toBe(member.id);
    expect(info.household).toMatchObject({ id: founder.householdId, role: 'member' });
  });

  it('[F2.5][A-9] the code is random, long and different every time', async () => {
    const api = getApi();
    const founder = await api.founder();
    const codes: string[] = [];
    for (let i = 0; i < 3; i += 1) {
      const member = await api.member(founder.householdId);
      codes.push((await api.resetCode(founder, member.id)).code);
    }
    expect(new Set(codes).size).toBe(3);
    // At least 112 random bits (22 characters of base64url, or more in a smaller alphabet), or a
    // plain SHA-256 would not be enough in the database (ASVS 6.5.2, ADR 0008).
    for (const code of codes) expect(code).toMatch(/^[A-Za-z0-9_-]{22,}$/);
  });

  it('[F2.5][A-4] without a step-up no code is made: 403', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const before = await storedCodes(api);
    const reply = await createCode(founder, member.id);
    expectStatus(reply, 403, 'no step-up');
    expect(reply.body).toEqual({ error: 'step_up_required' });
    expect(await storedCodes(api)).toEqual(before);
  });

  it('[F2.5][B-1] no code for a person from outside the household: the same 404 as for nobody', async () => {
    const api = getApi();
    const founder = await api.founder();
    const other = await api.founder();
    const stranger = await api.member(other.householdId);
    const alone = await api.account();
    await api.stepUp(founder);
    const before = await storedCodes(api);
    const missing = await createCode(founder, randomUUID());
    expectStatus(missing, 404, 'unknown');
    // An unknown route answers differently, which would prove nothing here.
    expect(missing.body).toMatchObject({ error: 'not_found' });
    for (const id of [stranger.id, other.id, alone.id, 'abc']) {
      const reply = await createCode(founder, id);
      expectStatus(reply, 404, id);
      expect(reply.text).toBe(missing.text);
    }
    expect(await storedCodes(api)).toEqual(before);
    // Control: the same session makes one for a person inside.
    const member = await api.member(founder.householdId);
    expectStatus(await createCode(founder, member.id), 201, 'a member');
  });

  it('[F2.5][A-9] the code works for 15 minutes: at 14:59 yes, at 15:01 no', async () => {
    const api = getApi();
    const founder = await api.founder();
    for (const [age, status] of [
      [15 * MINUTE - SECOND, 204],
      [15 * MINUTE + SECOND, 403],
    ] as const) {
      const member = await api.member(founder.householdId);
      const { code, expiresAt } = await api.resetCode(founder, member.id);
      expect(Date.parse(expiresAt) - api.clock.now().getTime()).toBe(15 * MINUTE);
      api.clock.advance(age);
      const reply = await api.resetPassword(member.username, code);
      expectStatus(reply, status, `after ${String(age / SECOND)} s`);
      const valid = status === 204 ? NEW_PASSWORD : PASSWORD;
      expectStatus(await api.client().login(member.username, valid), 200, 'the password');
    }
  });

  it('[F2.5][A-9] a code works once', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const { code } = await api.resetCode(founder, member.id);
    expectStatus(await api.resetPassword(member.username, code), 204, 'first use');
    const again = await api.resetPassword(member.username, code, 'trzecie haslo do lodowki');
    expectStatus(again, 403, 'second use');
    expect(again.body).toEqual({ error: 'invalid_reset_code' });
    expectStatus(await api.client().login(member.username, NEW_PASSWORD), 200, 'unchanged');
  });

  it('[F2.5][A-9] a newer code replaces the earlier one', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const first = await api.resetCode(founder, member.id);
    const second = await api.resetCode(founder, member.id);
    expectStatus(await api.resetPassword(member.username, first.code), 403, 'the earlier one');
    expectStatus(await api.resetPassword(member.username, second.code), 204, 'the newer one');
  });

  it('[F2.5][A-9] after the reset every old session of that person ends, nobody else is signed out', async () => {
    const api = getApi();
    const founder = await api.founder();
    const bystander = await api.member(founder.householdId);
    const member = await api.member(founder.householdId);
    const otherBrowser = api.client();
    expectStatus(await otherBrowser.login(member.username), 200, 'second browser');
    const { code } = await api.resetCode(founder, member.id);
    // Making the code is not yet the reset.
    for (const client of [member.client, otherBrowser]) {
      expectStatus(await session(client), 200, 'before the reset');
    }
    // Also the browser that sends the code, if it still has a session.
    expectStatus(
      await api.resetPassword(member.username, code, NEW_PASSWORD, member.client),
      204,
      'reset',
    );
    for (const client of [member.client, otherBrowser]) {
      expectStatus(await session(client), 401, 'an old session');
    }
    expect(await api.admin`select 1 from sessions where user_id = ${member.id}`).toHaveLength(0);
    expectStatus(await session(bystander.client), 200, 'another member');
    expectStatus(await session(founder.client), 200, 'the admin');
  });

  it('[F2.5][D23] a password that breaks the rules is refused with the reason and leaves the code valid', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const { code } = await api.resetCode(founder, member.id);
    for (const [reason, password] of [
      ['too_short', 'trzynascie zn'],
      ['too_long', 'ż'.repeat(129)],
      ['contains_app_name', 'moje myfridge w kuchni'],
      ['contains_username', `haslo dla ${member.username}`],
    ] as const) {
      const reply = await api.resetPassword(member.username, code, password);
      expectStatus(reply, 400, reason);
      expect(reply.body).toEqual({ error: 'weak_password', reason });
    }
    expectStatus(await session(member.client), 200, 'nothing has changed');
    expectStatus(await api.resetPassword(member.username, code), 204, 'a good password');
  });

  it('[F2.5][D23] a password with Polish letters works, however the keyboard encodes them', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const { code } = await api.resetCode(founder, member.id);
    const password = 'żółta łódź płynie';
    const decomposed = password.normalize('NFD');
    expect(decomposed).not.toBe(password.normalize('NFC'));
    expectStatus(await api.resetPassword(member.username, code, decomposed), 204, 'reset');
    const login = await api.client().login(member.username, password.normalize('NFC'));
    expectStatus(login, 200, 'login');
  });

  it('[F2.5][A-3] the reset does not switch TOTP off: the admin cannot open the account alone (D21)', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const { phone, backupCodes } = await api.enableTotp(member.client);
    const { code } = await api.resetCode(founder, member.id);
    expectStatus(await api.resetPassword(member.username, code), 204, 'reset');

    const browser = api.client();
    const login = await browser.login(member.username, NEW_PASSWORD);
    expectStatus(login, 200, 'the new password');
    expect(login.body).toMatchObject({ totpRequired: true });
    expectStatus(await session(browser), 401, 'the password alone');
    const second = await browser.send('POST', '/login/totp', { body: { code: phone.fresh() } });
    expectStatus(second, 200, 'the phone from before');

    const lostPhone = api.client();
    expectStatus(await lostPhone.login(member.username, NEW_PASSWORD), 200, 'another browser');
    const backup = await lostPhone.send('POST', '/login/totp', { body: { code: backupCodes[0] } });
    expectStatus(backup, 200, 'a backup code from before');
  });

  it('[F2.5][K5] a second admin helps the first one, who keeps the role', async () => {
    const api = getApi();
    const founder = await api.founder();
    const second = await api.member(founder.householdId);
    await api.admin`update memberships set role = 'admin' where user_id = ${second.id}`;
    const phone = await api.enableTotp(second.client);
    const { code } = await api.resetCode({ ...second, ...phone }, founder.id);
    expectStatus(await api.resetPassword(founder.username, code), 204, 'reset');
    expect(await api.membershipsOf(founder.id)).toEqual([
      { householdId: founder.householdId, role: 'admin' },
    ]);
    expectStatus(await api.client().login(founder.username, NEW_PASSWORD), 200, 'login');
  });

  it('[F2.5][A-9] a code made before leaving or being removed is dead, also after coming back', async () => {
    const api = getApi();
    const founder = await api.founder();
    for (const way of ['leave', 'remove'] as const) {
      const member = await api.member(founder.householdId);
      const { code } = await api.resetCode(founder, member.id);
      const url = `/households/${founder.householdId}`;
      const reply =
        way === 'leave'
          ? await member.client.send('POST', `${url}/leave`, { body: {} })
          : await founder.client.send('DELETE', `${url}/members/${member.id}`, { body: {} });
      expectStatus(reply, 204, way);
      const outside = await api.resetPassword(member.username, code);
      expectStatus(outside, 403, `${way}: outside the household`);
      expect(outside.body, way).toEqual({ error: 'invalid_reset_code' });

      await api.admin`
        insert into memberships (household_id, user_id, role)
        values (${founder.householdId}, ${member.id}, 'member')`;
      expectStatus(await api.resetPassword(member.username, code), 403, `${way}: back again`);
      expectStatus(await api.client().login(member.username, PASSWORD), 200, `${way}: password`);
      // Control: a new code works.
      const fresh = await api.resetCode(founder, member.id);
      expectStatus(await api.resetPassword(member.username, fresh.code), 204, `${way}: new code`);
    }
  });

  it('[F2.5][A-9] an admin who is demoted, removed, leaves or deletes the account takes every open code along', async () => {
    // Otherwise a former admin has 15 minutes to take over an account (owner's decision, F2.5).
    const api = getApi();
    const elsewhere = await api.founder();
    const neighbour = await api.member(elsewhere.householdId);
    const others = await api.resetCode(elsewhere, neighbour.id);
    for (const way of ['demote', 'remove', 'leave', 'delete'] as const) {
      const founder = await api.founder();
      const leaving = await api.member(founder.householdId);
      await api.admin`update memberships set role = 'admin' where user_id = ${leaving.id}`;
      const second = { ...leaving, ...(await api.enableTotp(leaving.client)) };
      const victims = [
        await api.member(founder.householdId),
        await api.member(founder.householdId),
      ] as const;
      // Also the code of the other admin: the one who goes may have seen it.
      const codes = [
        await api.resetCode(second, victims[0].id),
        await api.resetCode(founder, victims[1].id),
      ] as const;
      if (way === 'delete') await api.stepUp(second);
      const url = `/households/${founder.householdId}`;
      const target = `${url}/members/${second.id}`;
      const reply = await {
        demote: () => founder.client.send('POST', `${target}/demote`, { body: {} }),
        remove: () => founder.client.send('DELETE', target, { body: {} }),
        leave: () => second.client.send('POST', `${url}/leave`, { body: {} }),
        delete: () => second.client.send('DELETE', '/account', { body: { password: PASSWORD } }),
      }[way]();
      expectStatus(reply, 204, way);
      for (const [i, victim] of victims.entries()) {
        const code = codes[i]?.code ?? '';
        const refused = await api.resetPassword(victim.username, code);
        expectStatus(refused, 403, `${way}: a code from before`);
        expect(refused.body, way).toEqual({ error: 'invalid_reset_code' });
        expectStatus(await session(victim.client), 200, `${way}: the session of the member`);
      }
      // Control: a new code of the admin who stays works.
      const fresh = await api.resetCode(founder, victims[0].id);
      expectStatus(await api.resetPassword(victims[0].username, fresh.code), 204, `${way}: new`);
    }
    expectStatus(await api.resetPassword(neighbour.username, others.code), 204, 'another house');
  });

  it('[F2.5][A-9] a plain member who is promoted, removed or leaves ends no code of somebody else', async () => {
    const api = getApi();
    const founder = await api.founder();
    const [one, two, three, forgetful] = [
      await api.member(founder.householdId),
      await api.member(founder.householdId),
      await api.member(founder.householdId),
      await api.member(founder.householdId),
    ];
    const { code } = await api.resetCode(founder, forgetful.id);
    const url = `/households/${founder.householdId}`;
    const promote = `${url}/members/${one.id}/promote`;
    expectStatus(await founder.client.send('POST', promote, { body: {} }), 204, 'promote');
    const remove = `${url}/members/${two.id}`;
    expectStatus(await founder.client.send('DELETE', remove, { body: {} }), 204, 'remove');
    expectStatus(await three.client.send('POST', `${url}/leave`, { body: {} }), 204, 'leave');
    expectStatus(await api.resetPassword(forgetful.username, code), 204, 'the code');
  });

  it('[F2.5][D-4] the audit log says who made a code, for whom, and that it was used; no names, no code', async () => {
    const api = getApi();
    const founder = await api.founder();
    const member = await api.member(founder.householdId);
    const { code } = await api.resetCode(founder, member.id);
    expectStatus(await api.resetPassword(member.username, code), 204, 'reset');
    const events = await api.admin<
      {
        type: string;
        household: string | null;
        actor: string | null;
        subject: string | null;
        row: string;
      }[]
    >`
      select event_type as type, household_id as household, actor_user_id as actor,
        subject_id as subject, to_jsonb(audit_events)::text as row
      from audit_events
      where event_type in ('auth.reset_code_created', 'auth.password_reset')
        and ${member.id} in (actor_user_id, subject_id)
      order by event_type desc`;
    expect(events.map(({ type }) => type)).toEqual([
      'auth.reset_code_created',
      'auth.password_reset',
    ]);
    expect(events[0]).toMatchObject({
      household: founder.householdId,
      actor: founder.id,
      subject: member.id,
    });
    for (const { row } of events) {
      const hash = createHash('sha256').update(code).digest('hex');
      for (const secret of [member.username, founder.username, 'Ala', code, hash]) {
        expect(row).not.toContain(secret);
      }
    }
  });
});
