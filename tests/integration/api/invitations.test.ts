// PLAN F2.4: inviting to a household and joining it (SPEC A-6, A-1, A-5, D-4, D20-D22).
// Bad tokens, forged headers and simultaneous uses are in tests/security/api/invitations.test.ts.
import { describe, expect, it } from 'vitest';
import {
  APP_ORIGIN,
  DAY,
  expectStatus,
  HOUR,
  PASSWORD,
  SECOND,
  useApi,
  type Client,
  type HouseholdAccount,
  type Invitation,
  type Reply,
  type SessionInfo,
} from '../helpers/api.ts';

const accept = (client: Client, token: string): Promise<Reply> =>
  client.send('POST', '/invitations/accept', { body: { token } });
const listOf = ({ client, householdId }: HouseholdAccount): Promise<Reply> =>
  client.send('GET', `/households/${householdId}/invitations`);
const revoke = (admin: HouseholdAccount, { id }: Invitation): Promise<Reply> =>
  admin.client.send('DELETE', `/households/${admin.householdId}/invitations/${id}`, { body: {} });

describe('[F2.4][A-6] creating and revoking an invitation', () => {
  const getApi = useApi();

  it('[F2.4][A-6] the admin gets a link of our own address, with a random token only after #', async () => {
    const api = getApi();
    const founder = await api.founder();
    const [one, two] = [await api.invite(founder), await api.invite(founder)];
    for (const { url, token } of [one, two]) {
      const link = new URL(url);
      expect(link.origin).toBe(APP_ORIGIN);
      // 256 bits in base64url. After # it is not sent to any server, so it is in no access log.
      expect(token).toMatch(/^[A-Za-z0-9_-]{43,}$/);
      expect(url.indexOf(token)).toBeGreaterThan(url.indexOf('#'));
      expect(link.search).toBe('');
    }
    expect(two.token).not.toBe(one.token);
    expect(two.id).not.toBe(one.id);
  });

  it('[F2.4][A-6] it is valid for 24 hours', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { expiresAt } = await api.invite(founder);
    // The clock moves before the invitation is made (the step-up), not after it.
    expect(Date.parse(expiresAt)).toBe(api.clock.now().getTime() + DAY);
  });

  it('[F2.4][A-6] the admin sees the invitations that can still be used, without their tokens', async () => {
    const api = getApi();
    const founder = await api.founder();
    const expired = await api.invite(founder);
    api.clock.advance(23 * HOUR);
    const [open, used, revoked] = [
      await api.invite(founder),
      await api.invite(founder),
      await api.invite(founder),
    ];
    api.clock.advance(HOUR + SECOND);
    // Still in the database: the list leaves it out, not a cleanup (creating one cleans up).
    expect(await api.admin`select 1 from invitations where id = ${expired.id}`).toHaveLength(1);
    const all = await listOf(founder);
    expectStatus(all, 200, 'list');
    const seen = (all.body as { invitations: { id: string }[] }).invitations;
    expect(seen.map(({ id }) => id).sort()).toEqual([open.id, used.id, revoked.id].sort());

    expectStatus((await api.registerInvited(used.token)).reply, 201, 'use one');
    expectStatus(await revoke(founder, revoked), 204, 'revoke one');
    const left = await listOf(founder);
    expect(left.body).toEqual({ invitations: [{ id: open.id, expiresAt: open.expiresAt }] });
    expect(left.text).not.toContain(open.token);
    expect(left.text).not.toContain(expired.id);
  });

  it('[F2.4][A-6] expired invitations are deleted with the next one, without a trace of revoking', async () => {
    const api = getApi();
    const founder = await api.founder();
    await api.invite(founder);
    api.clock.advance(DAY + SECOND);
    const next = await api.invite(founder);
    const rows = await api.admin<{ id: string }[]>`
      select id from invitations where household_id = ${founder.householdId}`;
    expect(rows.map(({ id }) => id)).toEqual([next.id]);
    const revoked = await api.admin`
      select 1 from audit_events
      where household_id = ${founder.householdId} and event_type = 'invitation.revoked'`;
    expect(revoked).toHaveLength(0);
  });

  it('[F2.4][B-1] the invitation of another household cannot be revoked from the own one', async () => {
    const api = getApi();
    const [founder, stranger] = [await api.founder(), await api.founder()];
    const invitation = await api.invite(founder);
    const reply = await revoke(stranger, invitation);
    expectStatus(reply, 404, 'revoke');
    expect(reply.body).toEqual({ error: 'not_found' });
    expectStatus((await api.registerInvited(invitation.token)).reply, 201, 'still valid');
  });

  it('[F2.4][A-6] revoking one leaves the others, and a second time gives 404', async () => {
    const api = getApi();
    const founder = await api.founder();
    const [one, two] = [await api.invite(founder), await api.invite(founder)];
    expectStatus(await revoke(founder, one), 204, 'revoke');
    expectStatus(await revoke(founder, one), 404, 'again');
    expectStatus((await api.registerInvited(two.token)).reply, 201, 'the other one');
  });
});

describe('[F2.4][A-6] joining with an invitation', () => {
  const getApi = useApi();

  it('[F2.4][A-6] a new person sets login, name and password and becomes a plain member', async () => {
    const api = getApi();
    const founder = await api.founder('Nasz dom');
    const { token } = await api.invite(founder);
    const { username, client, reply } = await api.registerInvited(token, { displayName: 'Ola' });
    expectStatus(reply, 201, 'register');

    const login = await client.login(username);
    expectStatus(login, 200, 'login with the chosen password');
    const session = await client.send('GET', '/session');
    expect(session.body).toMatchObject({
      user: { username, displayName: 'Ola' },
      household: { id: founder.householdId, name: 'Nasz dom', role: 'member' },
    });
    const [stored] = await api.admin<{ hash: string }[]>`
      select c.password_hash as hash from user_credentials c join users u on u.id = c.user_id
      where u.username = ${username}`;
    expect(stored?.hash).toMatch(/^\$argon2id\$/);
  });

  it('[F2.4][A-6] a person with an account joins after signing in, and gets a new session identifier', async () => {
    const api = getApi();
    const founder = await api.founder('Nasz dom');
    const { id, username, client } = await api.account();
    const before = client.copy();
    const otherBrowser = api.client();
    expectStatus(await otherBrowser.login(username), 200, 'second browser');
    const { token } = await api.invite(founder);
    const reply = await accept(client, token);
    expectStatus(reply, 200, 'accept');
    const household = { id: founder.householdId, name: 'Nasz dom', role: 'member' };
    expect(reply.body).toEqual(household);
    expect(await api.membershipsOf(id)).toEqual([
      { householdId: founder.householdId, role: 'member' },
    ]);
    expect((await client.send('GET', '/session')).body).toMatchObject({ household });
    // New rights, new identifier (A-1).
    expectStatus(await before.send('GET', '/session'), 401, 'the old identifier');
    // A session opened before must not get the household without a new login either.
    expectStatus(await otherBrowser.send('GET', '/session'), 401, 'the second browser');
  });

  it('[F2.4][A-6] second use: neither a new account nor an existing one gets in', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { token } = await api.invite(founder);
    expectStatus((await api.registerInvited(token)).reply, 201, 'first use');

    const second = await api.registerInvited(token);
    expectStatus(second.reply, 403, 'second use, new account');
    expect(second.reply.body).toMatchObject({ error: 'invalid_invitation' });
    expect(await api.countUsers(second.username)).toBe(0);
    const { id, client } = await api.account();
    expectStatus(await accept(client, token), 403, 'second use, existing account');
    expect(await api.membershipsOf(id)).toEqual([]);
  });

  it('[F2.4][A-6] an invitation accepted by an existing account is used up too', async () => {
    const api = getApi();
    const { token } = await api.invite(await api.founder());
    expectStatus(await accept((await api.account()).client, token), 200, 'first use');
    const { username, reply } = await api.registerInvited(token);
    expectStatus(reply, 403, 'second use');
    expect(await api.countUsers(username)).toBe(0);
  });

  it('[F2.4][A-6] TTL: it works a second before 24 hours have passed and not a second after', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { id, client } = await api.account();
    // All at the same moment.
    await api.stepUp(founder);
    const [inTime, late, lateToo] = [
      await api.inviteSteppedUp(founder),
      await api.inviteSteppedUp(founder),
      await api.inviteSteppedUp(founder),
    ];
    api.clock.advance(DAY - SECOND);
    expectStatus((await api.registerInvited(inTime.token)).reply, 201, '23:59:59');
    api.clock.advance(2 * SECOND);
    const refused = await api.registerInvited(late.token);
    expectStatus(refused.reply, 403, '24:00:01, new account');
    expect(refused.reply.body).toEqual({ error: 'invalid_invitation' });
    expect(await api.countUsers(refused.username)).toBe(0);
    const lateReply = await accept(client, lateToo.token);
    expectStatus(lateReply, 403, '24:00:01, existing account');
    expect(lateReply.body).toEqual({ error: 'invalid_invitation' });
    expect(await api.membershipsOf(id)).toEqual([]);
  });

  it('[F2.4][A-6] after it was revoked nobody gets in', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { id, client } = await api.account();
    const invitation = await api.invite(founder);
    expectStatus(await revoke(founder, invitation), 204, 'revoke');
    const refused = await api.registerInvited(invitation.token);
    expectStatus(refused.reply, 403, 'new account');
    expect(await api.countUsers(refused.username)).toBe(0);
    expectStatus(await accept(client, invitation.token), 403, 'existing account');
    expect(await api.membershipsOf(id)).toEqual([]);
  });

  it('[F2.4][A-6] whoever belongs to a household gets 409, and the invitation stays unused', async () => {
    const api = getApi();
    const founder = await api.founder();
    const other = await api.founder();
    const { token } = await api.invite(founder);
    const people = [
      ['admin of another household', other],
      ['member of another household', await api.member(other.householdId)],
      ['member of this household', await api.member(founder.householdId)],
    ] as const;
    for (const [who, { id, client }] of people) {
      const before = await api.membershipsOf(id);
      expect(before).toHaveLength(1);
      const reply = await accept(client, token);
      expectStatus(reply, 409, who);
      expect(reply.body, who).toMatchObject({ error: 'already_in_household' });
      expect(await api.membershipsOf(id), who).toEqual(before);
    }
    expectStatus((await api.registerInvited(token)).reply, 201, 'the same invitation');
  });

  it('[F2.4][A-6] a taken login or a weak password is refused and leaves the invitation unused', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { token } = await api.invite(founder);
    const taken = await api.registerInvited(token, { username: founder.username });
    expectStatus(taken.reply, 409, 'taken login');
    expect(taken.reply.body).toMatchObject({ error: 'username_taken' });
    // The rules of D23 hold here as well.
    const weak = await api.registerInvited(token, { password: 'za krotkie' });
    expectStatus(weak.reply, 400, 'weak password');
    expect(weak.reply.body).toMatchObject({ error: 'weak_password', reason: 'too_short' });
    expect(await api.countUsers(weak.username)).toBe(0);
    expectStatus((await api.registerInvited(token)).reply, 201, 'the same invitation');
  });

  it('[F2.4][A-7] a role given by the newcomer is refused with 400 and leaves the invitation unused', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { token } = await api.invite(founder);
    for (const role of ['admin', 'member']) {
      const refused = await api.registerInvited(token, { role });
      expectStatus(refused.reply, 400, `new account as ${role}`);
      expect(await api.countUsers(refused.username)).toBe(0);
      const { id, client } = await api.account();
      const body = { token, role };
      const reply = await client.send('POST', '/invitations/accept', { body });
      expectStatus(reply, 400, `existing account as ${role}`);
      expect(await api.membershipsOf(id)).toEqual([]);
    }
    const { username, client, reply } = await api.registerInvited(token);
    expectStatus(reply, 201, 'without a role');
    expectStatus(await client.login(username), 200, 'login');
    const { household } = (await client.send('GET', '/session')).body as SessionInfo;
    expect(household).toMatchObject({ role: 'member' });
  });

  it('[F2.4][A-5] an invited person gets no right to create a household', async () => {
    const api = getApi();
    const founder = await api.founder();
    const { token } = await api.invite(founder);
    const { username, client, reply } = await api.registerInvited(token);
    expectStatus(reply, 201, 'register');
    expectStatus(await client.login(username, PASSWORD), 200, 'login');
    const left = await client.send('POST', `/households/${founder.householdId}/leave`, {
      body: {},
    });
    expectStatus(left, 204, 'leave');
    const created = await client.send('POST', '/households', { body: { name: 'Własny dom' } });
    expectStatus(created, 403, 'create a household');
    expect(created.body).toMatchObject({ error: 'founder_code_required' });
  });

  it('[F2.4][D-4] inviting, revoking and joining are in the audit log, without names or tokens', async () => {
    const api = getApi();
    const founder = await api.founder();
    const [used, accepted, revoked] = [
      await api.invite(founder),
      await api.invite(founder),
      await api.invite(founder),
    ];
    const guest = await api.registerInvited(used.token, { displayName: 'Tajna Ola' });
    expectStatus(guest.reply, 201, 'register');
    const account = await api.account();
    expectStatus(await accept(account.client, accepted.token), 200, 'accept');
    expectStatus(await revoke(founder, revoked), 204, 'revoke');

    const [newcomer] = await api.admin<{ id: string }[]>`
      select id from users where username = ${guest.username}`;
    const events = await api.admin<{ type: string; actor: string; row: string }[]>`
      select event_type as type, actor_user_id as actor, to_jsonb(audit_events)::text as row
      from audit_events where household_id = ${founder.householdId}
        and (event_type like 'invitation.%' or event_type like 'member.%')`;
    expect(events.map(({ type, actor }) => `${type} by ${actor}`).sort()).toEqual(
      [
        ...Array.from({ length: 3 }, () => `invitation.created by ${founder.id}`),
        `invitation.revoked by ${founder.id}`,
        `member.joined by ${String(newcomer?.id)}`,
        `member.joined by ${account.id}`,
      ].sort(),
    );
    for (const { row } of events) {
      expect(row).not.toMatch(/tajna/i);
      for (const secret of [guest.username, used.token, accepted.token, revoked.token]) {
        expect(row).not.toContain(secret);
      }
    }
  });
});
