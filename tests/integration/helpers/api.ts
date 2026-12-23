// The API under test (PLAN F2.1, F2.2): the real application on a real PostgreSQL, with a clock
// the test controls, called the way `web` calls it.
//
// Contract of the routes (web serves them under /api). Errors are JSON `{ error: <code> }`.
//   POST  /register {founderCode, username, displayName, password}
//           201 | 400 | 403 invalid_founder_code | 409 username_taken
//           The code is used up and the account may create one household.
//   POST  /login {username, password}   200 + cookie | 401 invalid_credentials | 429 too_many_attempts
//   POST  /logout                       204
//   GET   /session                      200 {user: {id, username, displayName},
//                                            household: {id, name, role} | null, expiresAt} | 401
//   POST  /password {currentPassword, newPassword}   204 | 400 | 403 wrong_password
//   POST  /households {name, founderCode?}           201 {id, name, role}
//           403 founder_code_required (no right from registration and no code)
//           403 invalid_founder_code | 409 already_in_household
//   GET   /households/:householdId                   200 {id, name, role} | 404
//   PATCH /households/:householdId {name}            200 {id, name, role} | 403 forbidden | 404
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
  #apps: App[] = [];
  #app: App | undefined;

  constructor(db: TestDatabase) {
    this.admin = db.admin;
    this.database = createDatabase(db.app);
  }

  /** Another instance on the same database and clock, e.g. after a restart. */
  newApp(options: Partial<AppOptions> = {}): App {
    const app = buildApp({
      database: this.database,
      appOrigin: APP_ORIGIN,
      trustedProxy: PROXY,
      now: this.clock.now,
      ...options,
    });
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

  /** An account that created its household through the API and is its admin. */
  async founder(name = 'Dom'): Promise<HouseholdAccount> {
    const account = await this.account();
    const reply = await account.client.send('POST', '/households', { body: { name } });
    expectStatus(reply, 201, 'create household');
    return { ...account, householdId: (reply.body as { id: string }).id };
  }

  /** A plain member; joining by invitation comes in F2.4, so the membership is seeded. */
  async member(householdId: string): Promise<HouseholdAccount> {
    const account = await this.account();
    await this.admin`
      insert into memberships (household_id, user_id, role)
      values (${householdId}, ${account.id}, 'member')`;
    return { ...account, householdId };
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
