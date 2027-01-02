// The API under test (PLAN F2.1-F2.5): the real application on a real PostgreSQL, with a clock
// the test controls, called the way `web` calls it.
//
// Contract of the routes (web serves them under /api). Errors are JSON `{ error: <code> }`.
//   POST  /register {founderCode, username, displayName, password}
//           201 | 400 | 403 invalid_founder_code | 409 username_taken
//           The code is used up and the account may create one household.
//   POST  /login {username, password}   200 {totpRequired} + cookie | 401 invalid_credentials
//           429 too_many_attempts
//           totpRequired: the session waits for a code; until then only /login/totp and /logout
//           accept it, every other route that needs a session answers 401.
//   POST  /login/totp {code}            200 + a new cookie | 401 invalid_code | 429
//   POST  /logout                       204
//   GET   /session                      200 {user: {id, username, displayName},
//                                            household: {id, name, role} | null, totpEnabled,
//                                            expiresAt} | 401
//   POST  /password {currentPassword, newPassword}   204 | 400 | 403 wrong_password | 429
//           With TOTP on it is sensitive too: 403 step_up_required.
//   POST  /households {name, founderCode?}           201 {id, name, role}
//           403 founder_code_required (no right from registration and no code)
//           403 invalid_founder_code | 409 already_in_household
//   GET   /households/:householdId                   200 {id, name, role} | 404
//   PATCH /households/:householdId {name}            200 {id, name, role} | 403 forbidden | 404
//   POST  /totp/setup {password}        200 {secret, uri} | 403 wrong_password
//           409 totp_already_set | 429
//           The first setup. The secret is base32 and works only after /totp/confirm.
//   POST  /totp/confirm {code}          200 {backupCodes} | 403 invalid_code | 409 no_totp_setup
//           429
//           Turns on the latest secret, from /totp/setup or /totp/replace. New cookie, and the
//           other sessions of the account end. With TOTP already on (a new phone) it is
//           sensitive too: 403 step_up_required.
//   POST  /step-up {password, code}     204 | 403 step_up_failed | 429
//           Opens the sensitive actions (A-4) for 5 minutes, in this session only.
//   POST  /totp/replace {}              200 {secret, uri}    sensitive
//   POST  /totp/backup-codes {}         200 {backupCodes}    sensitive
//           The other sessions of the account end: somebody may have come in with an old code.
//   POST  /households/:householdId/invitations {}    201 {id, url, expiresAt}
//           admin, sensitive.
//           url is `<APP_ORIGIN>/<page>#<token>`: what follows # never reaches a server. This
//           answer is the only place where the token appears. Valid for 24 hours, once.
//   GET   /households/:householdId/invitations       200 {invitations: [{id, expiresAt}]}
//           admin; only those that can still be used.
//   DELETE /households/:householdId/invitations/:invitationId {}   204 | 404     admin
//   POST  /register/invitation {token, username, displayName, password}
//           201 | 400 | 403 invalid_invitation | 409 username_taken
//           A new account that is a member of the household; no right to create one.
//   POST  /invitations/accept {token}   200 {id, name, role} + a new cookie
//           403 invalid_invitation | 409 already_in_household
//           An unknown, used, revoked and expired token give the same answer. A refusal with a
//           valid token leaves the invitation unused.
//   GET   /households/:householdId/members
//           200 {members: [{id, username, displayName, role}]}, for every member
//   POST  /households/:householdId/members/:userId/promote {}   204 | 404    admin, sensitive
//   POST  /households/:householdId/members/:userId/demote {}    204 | 404 | 409 last_admin
//           admin, sensitive. No route takes a role from the body (B-3). A change of role ends
//           all sessions of that person (A-1).
//   DELETE /households/:householdId/members/:userId {}          204 | 404 | 409 last_admin
//           admin, sensitive. Ends all sessions of that person (A-8).
//   POST  /households/:householdId/leave {}                     204 + a new cookie
//           409 last_admin
//   POST  /households/:householdId/members/:userId/reset-code {}   201 {code, expiresAt} | 404
//           admin, sensitive. This answer is the only place where the code appears. Valid for 15
//           minutes, once, for that person only; a newer code replaces it, and leaving or being
//           removed from the household ends it for good.
//   POST  /password/reset {username, code, newPassword}         204, without a session
//           400 weak_password (the code stays valid) | 403 invalid_reset_code | 429
//           Ends all sessions of the account. TOTP stays on: the admin of the household replaces a
//           forgotten password, not the second factor. An unknown login and an unknown, used,
//           replaced and expired code give the same answer. Wrong codes are limited like wrong
//           passwords (A-2), per account and per address.
//   DELETE /account {password}          204 + the cookie is cleared | 403 wrong_password
//           With TOTP on it is sensitive too: 403 step_up_required.
//           409 last_admin | 409 household_changed (created at the same moment; try again)
//           429
//   CLI: `cli reset-admin <username>` prints a code for /password/reset, and only the code, to
//           stdout. Only for an admin of a household. Using this code also turns TOTP off and
//           deletes the backup codes, so the admin sets TOTP up again (A-10).
//   An admin who loses the role or goes takes the open codes of the household along.
//   Audit: auth.reset_code_created, auth.password_reset, auth.password_reset_failed (by nobody),
//           auth.admin_reset (the CLI, by nobody),
//           account.deleted.
//   A sensitive route without a step-up: 403 step_up_required.
//   An admin without TOTP: 403 totp_setup_required everywhere except GET /session, /logout,
//   /totp/setup and /totp/confirm.
//   `code` is always a TOTP code or, except in /totp/confirm, a backup code. Wrong codes have one
//   counter per account, wherever they are typed, with the limits of A-2.
//   After 100 wrong codes in a row 403 totp_locked answers every code from the phone, also in
//   /step-up before the password is checked. Backup codes still work. A new password, by
//   /password or /password/reset, or a new phone unlocks it.
//   Checks of the password in a session (/password, /step-up, /totp/setup, DELETE /account) have
//   one counter per account with the limits of A-2, apart from the counters of the account and
//   the address at /login and /password/reset, which anybody can fill.
//   Registry: a sensitive route has `stepUp: true` in its access, a route for a session that
//   waits for a code `pendingTotp: true`.
//   A rejected password: 400 {error: 'weak_password', reason}, reason: too_short | too_long |
//   common | contains_app_name | contains_username.
//   429 carries Retry-After in seconds.
//
// Addresses: the chain is client -> reverse proxy -> web -> API. The peer of the API is always
// web, which appends its own peer to X-Forwarded-For.
import { randomBytes } from 'node:crypto';
import type { Sql } from 'postgres';
import { afterAll, beforeAll, expect } from 'vitest';
import { buildApp, type AppOptions } from '../../../apps/api/src/app.ts';
import { argon2Passwords, type PasswordHasher } from '../../../apps/api/src/password.ts';
import { createDatabase, type Database } from '../../../apps/api/src/db/context.ts';
import { migrate } from '../../../apps/api/src/db/migrate.ts';
import { createFounderCode, founderCodeHash } from '../../../apps/api/src/founder-code.ts';
import { useTestDatabase, type TestDatabase } from './db.ts';
import { Authenticator } from './totp.ts';

/** Fastify is a dependency of apps/api, not of the tests. */
type App = ReturnType<typeof buildApp>;

export const APP_ORIGIN = 'https://fridge.example';
export const COOKIE = '__Host-session';
/** The reverse proxy, as web sees it. */
export const PROXY = '192.0.2.10';
/** The web container, as the API sees it. */
const WEB = '172.18.0.4';

export const SECOND = 1000;
export const MINUTE = 60 * SECOND;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

export const PASSWORD = 'zielony rower jedzie nad morze';
export const NEW_PASSWORD = 'niebieski czajnik gwizdze cicho';

/** The key that encrypts TOTP secrets (B-9), the same for every application in one test file. */
export const TOTP_KEY = randomBytes(32);

/** Starts at the real time and then moves only when told to. */
export class TestClock {
  #now = Date.now();
  now = (): Date => new Date(this.#now);
  advance(ms: number): void {
    this.#now += ms;
  }
}

let addresses = 0;
/** A client address no other test uses, so limits per IP never leak between tests. */
export function uniqueIp(): string {
  addresses += 1;
  return `100.64.${String(addresses >> 8)}.${String(addresses & 255)}`;
}

export const uniqueUsername = (prefix = 'osoba'): string =>
  `${prefix}${randomBytes(4).toString('hex')}`;

export interface Reply {
  status: number;
  headers: Record<string, string | string[] | number | undefined>;
  /** The raw body. */
  text: string;
  /** The parsed body; undefined when it is empty or not JSON. */
  body: unknown;
  /** Raw Set-Cookie lines. */
  setCookie: string[];
}

export interface Call {
  body?: unknown;
  /** Null leaves the header out. */
  origin?: string | null;
  /** X-Forwarded-For as web sends it; default: this client behind the reverse proxy. */
  forwardedFor?: string;
  /** More headers, e.g. a forged Host. */
  headers?: Record<string, string>;
}

export type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/** A browser: one address and one cookie jar. */
export class Client {
  cookie: string | undefined;

  constructor(
    readonly app: App,
    readonly ip: string = uniqueIp(),
  ) {}

  async send(method: Method, url: string, call: Call = {}): Promise<Reply> {
    const origin = call.origin === undefined ? APP_ORIGIN : call.origin;
    const headers: Record<string, string> = {
      'x-forwarded-for': call.forwardedFor ?? `${this.ip}, ${PROXY}`,
      'x-forwarded-proto': 'https',
      ...call.headers,
    };
    // Browsers send no Origin with a same-origin GET.
    if (origin !== null && (method !== 'GET' || call.origin !== undefined)) headers.origin = origin;
    if (this.cookie !== undefined) headers.cookie = `${COOKIE}=${this.cookie}`;
    if (call.body !== undefined) headers['content-type'] = 'application/json';
    const response = await this.app.inject({
      method,
      url,
      headers,
      remoteAddress: WEB,
      ...(call.body === undefined ? {} : { payload: JSON.stringify(call.body) }),
    });
    const raw = response.headers['set-cookie'] ?? [];
    const setCookie = Array.isArray(raw) ? raw : [raw];
    for (const line of setCookie) {
      const [pair = '', ...attributes] = line.split(';');
      if (!pair.startsWith(`${COOKIE}=`)) continue;
      const value = pair.slice(COOKIE.length + 1);
      const expired = attributes.some((part) => {
        const [name = '', content = ''] = part.trim().split('=');
        return (
          (/^max-age$/i.test(name) && Number(content) <= 0) ||
          (/^expires$/i.test(name) && Date.parse(content) <= 0)
        );
      });
      this.cookie = value === '' || expired ? undefined : value;
    }
    let body: unknown;
    try {
      body = JSON.parse(response.body);
    } catch {
      body = undefined;
    }
    return {
      status: response.statusCode,
      headers: response.headers,
      text: response.body,
      body,
      setCookie,
    };
  }

  login(username: string, password: string = PASSWORD): Promise<Reply> {
    return this.send('POST', '/login', { body: { username, password } });
  }

  /** The same session in another browser: a copied cookie. */
  copy(): Client {
    const copy = new Client(this.app);
    copy.cookie = this.cookie;
    return copy;
  }
}

export interface SessionInfo {
  user: { id: string; username: string; displayName: string };
  household: { id: string; name: string; role: string } | null;
  totpEnabled: boolean;
  expiresAt: string;
}

export interface Account {
  id: string;
  username: string;
  client: Client;
}

export interface HouseholdAccount extends Account {
  householdId: string;
}

export interface Totp {
  phone: Authenticator;
  backupCodes: string[];
}

export type TotpAccount = Account & Totp;

export interface Invitation {
  id: string;
  url: string;
  expiresAt: string;
  /** The part of the link after `#`. */
  token: string;
}

export interface ResetCode {
  code: string;
  expiresAt: string;
}

/** Fails with the body, so a red test says what the API answered. */
export function expectStatus(reply: Reply, status: number, what: string): void {
  expect(reply.status, `${what}: ${reply.text}`).toBe(status);
}

export const secondsToWait = (reply: Reply): number => {
  const value = Number(reply.headers['retry-after']);
  expect(value, 'Retry-After in seconds').toBeGreaterThan(0);
  return value;
};

/**
 * The real hasher, except that every verification waits, after the password was checked, until
 * `release`. Opens the gap between checking a password and acting on it.
 */
export function pausedPasswords(): {
  passwords: PasswordHasher;
  /** Resolves when a password has been checked. */
  reached: Promise<void>;
  release: () => void;
} {
  let checked = (): void => undefined;
  const reached = new Promise<void>((resolve) => (checked = resolve));
  let release = (): void => undefined;
  const released = new Promise<void>((resolve) => (release = resolve));
  return {
    passwords: {
      hash: (password) => argon2Passwords.hash(password),
      verify: async (hash, password) => {
        const matches = await argon2Passwords.verify(hash, password);
        checked();
        await released;
        return matches;
      },
    },
    reached,
    release,
  };
}

export class ApiHarness {
  readonly clock = new TestClock();
  readonly database: Database;
  readonly admin: Sql;
  /** The connection the CLI gets: myfridge_app on the same database. */
  readonly appUrl: string;
  #apps: App[] = [];
  #app: App | undefined;

  constructor(db: TestDatabase) {
    this.admin = db.admin;
    this.appUrl = db.urls.app;
    this.database = createDatabase(db.app);
  }

  /** Another instance on the same database and clock, e.g. after a restart. */
  newApp(options: Partial<AppOptions> & { totpKey?: Buffer } = {}): App {
    const settings = {
      database: this.database,
      appOrigin: APP_ORIGIN,
      trustedProxy: PROXY,
      now: this.clock.now,
      totpKey: TOTP_KEY,
      ...options,
    };
    const app = buildApp(settings);
    this.#apps.push(app);
    return app;
  }

  get app(): App {
    this.#app ??= this.newApp();
    return this.#app;
  }

  client(ip?: string): Client {
    return new Client(this.app, ip);
  }

  async close(): Promise<void> {
    await Promise.all(this.#apps.map((app) => app.close()));
  }

  /** What `cli founder-code` prints, created at the present moment of the test clock. */
  async founderCode(): Promise<string> {
    const code = await createFounderCode(this.database);
    // The database stamps a code with its own clock; move it along with the test clock.
    const ahead = this.clock.now().getTime() - Date.now();
    await this.admin`
      update founder_codes
      set created_at = created_at + ${ahead} * interval '1 millisecond',
          expires_at = expires_at + ${ahead} * interval '1 millisecond'
      where code_hash = ${founderCodeHash(code)}`;
    return code;
  }

  async registration(
    overrides: Record<string, unknown> = {},
  ): Promise<{ username: string; body: Record<string, unknown> }> {
    const username = uniqueUsername();
    const body = {
      founderCode: await this.founderCode(),
      username,
      displayName: 'Ala',
      password: PASSWORD,
      ...overrides,
    };
    return { username: body.username, body };
  }

  /** Registers with a fresh code and signs in, all through the API. */
  async account(password: string = PASSWORD): Promise<Account> {
    const client = this.client();
    const { username, body } = await this.registration({ password });
    expectStatus(await client.send('POST', '/register', { body }), 201, 'register');
    expectStatus(await client.login(username, password), 200, 'login');
    const [row] = await this.admin<{ id: string }[]>`
      select id from users where username = ${username}`;
    if (row === undefined) throw new Error('registered account not found');
    return { id: row.id, username, client };
  }

  /** Turns TOTP on through the API, as a person with a phone does. */
  async enableTotp(client: Client, password: string = PASSWORD): Promise<Totp> {
    const setup = await client.send('POST', '/totp/setup', { body: { password } });
    expectStatus(setup, 200, 'TOTP setup');
    const phone = new Authenticator((setup.body as { secret: string }).secret, this.clock);
    const confirm = await client.send('POST', '/totp/confirm', { body: { code: phone.code() } });
    expectStatus(confirm, 200, 'TOTP confirmation');
    return { phone, backupCodes: (confirm.body as { backupCodes: string[] }).backupCodes };
  }

  /** An account with TOTP and no household. */
  async totpAccount(): Promise<TotpAccount> {
    const account = await this.account();
    return { ...account, ...(await this.enableTotp(account.client)) };
  }

  /** A new browser after the password alone: its session waits for a code. */
  async passwordOnly(username: string): Promise<Client> {
    const client = this.client();
    const reply = await client.login(username);
    expectStatus(reply, 200, 'the password');
    expect(reply.body, 'the login asks for a code').toMatchObject({ totpRequired: true });
    return client;
  }

  /** A new browser after both steps of the login. */
  async signIn({ username, phone }: TotpAccount): Promise<Client> {
    const client = await this.passwordOnly(username);
    const reply = await client.send('POST', '/login/totp', { body: { code: phone.fresh() } });
    expectStatus(reply, 200, 'the code');
    return client;
  }

  /** Opens the sensitive actions in the session of the account. */
  async stepUp({ client, phone }: TotpAccount): Promise<void> {
    const body = { password: PASSWORD, code: phone.fresh() };
    expectStatus(await client.send('POST', '/step-up', { body }), 204, 'step-up');
  }

  /** An admin able to act: the household and TOTP, both set up through the API. */
  async founder(name = 'Dom'): Promise<HouseholdAccount & Totp> {
    const founder = await this.founderWithoutTotp(name);
    return { ...founder, ...(await this.enableTotp(founder.client)) };
  }

  /** An account that created its household through the API and is its admin, still without TOTP. */
  async founderWithoutTotp(name = 'Dom'): Promise<HouseholdAccount> {
    const account = await this.account();
    const reply = await account.client.send('POST', '/households', { body: { name } });
    expectStatus(reply, 201, 'create household');
    return { ...account, householdId: (reply.body as { id: string }).id };
  }

  /** A plain member. Seeded, so that only the tests of invitations depend on them. */
  async member(householdId: string): Promise<HouseholdAccount> {
    const account = await this.account();
    await this.admin`
      insert into memberships (household_id, user_id, role)
      values (${householdId}, ${account.id}, 'member')`;
    return { ...account, householdId };
  }

  /** An invitation created by an admin through the API; includes the step-up. */
  async invite(admin: HouseholdAccount & Totp): Promise<Invitation> {
    await this.stepUp(admin);
    return this.inviteSteppedUp(admin);
  }

  /** The same right after a step-up; does not move the clock. */
  async inviteSteppedUp({ client, householdId }: HouseholdAccount): Promise<Invitation> {
    const reply = await client.send('POST', `/households/${householdId}/invitations`, { body: {} });
    expectStatus(reply, 201, 'create an invitation');
    const invitation = reply.body as Omit<Invitation, 'token'>;
    return { ...invitation, token: new URL(invitation.url).hash.slice(1) };
  }

  /** A code that lets somebody in the household set a new password; includes the step-up. */
  async resetCode(admin: HouseholdAccount & Totp, userId: string): Promise<ResetCode> {
    await this.stepUp(admin);
    const url = `/households/${admin.householdId}/members/${userId}/reset-code`;
    const reply = await admin.client.send('POST', url, { body: {} });
    expectStatus(reply, 201, 'create a reset code');
    return reply.body as ResetCode;
  }

  /** What a person who forgot the password sends, by default from a new browser. */
  resetPassword(
    username: string,
    code: string,
    newPassword: string = NEW_PASSWORD,
    client: Client = this.client(),
  ): Promise<Reply> {
    return client.send('POST', '/password/reset', { body: { username, code, newPassword } });
  }

  /** What a person without an account sends after opening the link. */
  async registerInvited(
    token: string,
    overrides: Record<string, unknown> = {},
  ): Promise<{ username: string; client: Client; reply: Reply }> {
    const client = this.client();
    const body = {
      token,
      username: uniqueUsername('gosc'),
      displayName: 'Ola',
      password: PASSWORD,
      ...overrides,
    };
    const reply = await client.send('POST', '/register/invitation', { body });
    return { username: body.username, client, reply };
  }

  /** The household and role of an account, as the superuser sees them. */
  async membershipsOf(userId: string): Promise<{ householdId: string; role: string }[]> {
    const rows = await this.admin<{ householdId: string; role: string }[]>`
      select household_id as "householdId", role from memberships where user_id = ${userId}`;
    return [...rows];
  }

  async countUsers(username: string): Promise<number> {
    const [row] = await this.admin<{ n: number }[]>`
      select count(*)::int as n from users where username = ${username}`;
    return row?.n ?? -1;
  }
}

/**
 * The API on a migrated database of its own, for one describe block. The getter throws if setup
 * failed.
 */
export function useApi(): () => ApiHarness {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let api: ApiHarness | undefined;
  beforeAll(() => {
    api = new ApiHarness(getDb());
  });
  afterAll(async () => {
    await api?.close();
  });
  return () => {
    if (api === undefined) throw new Error('the API harness was not created');
    return api;
  };
}
