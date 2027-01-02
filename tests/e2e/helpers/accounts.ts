// Accounts for the E2E tests, made over the API as the application will: a founder code from the
// CLI in the image, registration, login. Only the preparation goes this way; what a test checks, it
// does in the browser.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { Authenticator } from '../../integration/helpers/totp.ts';
import { appOrigin, webPort } from './stack.ts';

export const password = 'zielony rower jedzie nad morze';

export interface Account {
  username: string;
  displayName: string;
  password: string;
}

/** One client of the API that keeps its session cookie. */
export class ApiClient {
  #cookie: string | undefined;

  constructor(cookie?: string) {
    this.#cookie = cookie;
  }

  async send(method: string, path: string, body?: unknown): Promise<Response> {
    const response = await fetch(`http://127.0.0.1:${String(webPort)}/api${path}`, {
      method,
      headers: {
        origin: appOrigin,
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        ...(this.#cookie === undefined ? {} : { cookie: this.#cookie }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const [cookie] = response.headers.getSetCookie();
    if (cookie !== undefined) this.#cookie = cookie.split(';')[0];
    return response;
  }

  /** A step of the preparation: any refusal is an error of the test itself. */
  async post(path: string, body: unknown): Promise<unknown> {
    const response = await this.send('POST', path, body);
    const text = await response.text();
    if (!response.ok) throw new Error(`POST ${path}: ${String(response.status)} ${text}`);
    return text === '' ? undefined : JSON.parse(text);
  }
}

/** From the CLI, as the owner of the server gets it (D20). */
export function founderCode(): string {
  const container = process.env.E2E_API_CONTAINER;
  if (container === undefined) throw new Error('the stack is not running (global-setup.ts)');
  return execFileSync(
    'docker',
    ['exec', container, '/nodejs/bin/node', 'dist/cli.js', 'founder-code'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  ).trim();
}

/** Details of a person who has no account yet. */
export const newPerson = (displayName: string): Account => ({
  username: `e2e-${randomBytes(6).toString('hex')}`,
  displayName,
  password,
});

/** A new account that may found a household. */
export async function createAccount(displayName = 'Ala z Lasu'): Promise<Account> {
  const account = newPerson(displayName);
  await new ApiClient().post('/register', { ...account, founderCode: founderCode() });
  return account;
}

export async function signIn(account: Account): Promise<ApiClient> {
  const client = new ApiClient();
  await client.post('/login', { username: account.username, password: account.password });
  return client;
}

/** An authenticator app holding this secret, on the real clock. */
export const phoneWith = (secret: string): Authenticator =>
  new Authenticator(secret, {
    now: () => new Date(),
    advance: () => {
      throw new Error('E2E tests run on the real clock');
    },
  });

/** Turns TOTP on; the phone has shown its present code, so the next one is `code(1)`. */
export async function enableTotp(
  client: ApiClient,
  account: Account,
): Promise<{ phone: Authenticator; backupCodes: string[] }> {
  const setup = (await client.post('/totp/setup', { password: account.password })) as {
    secret: string;
  };
  const phone = phoneWith(setup.secret);
  const { backupCodes } = (await client.post('/totp/confirm', { code: phone.code() })) as {
    backupCodes: string[];
  };
  return { phone, backupCodes };
}

export interface Household {
  id: string;
  admin: Account;
  client: ApiClient;
  /** Backup codes of the admin: one per login or step-up, with no waiting for the next step. */
  codes: string[];
}

/** A household whose admin has TOTP on and has just stepped up, so that `invite` works. */
export async function createHousehold(name: string, adminName = 'Ala'): Promise<Household> {
  const admin = await createAccount(adminName);
  const client = await signIn(admin);
  const { id } = (await client.post('/households', { name })) as { id: string };
  const { phone, backupCodes } = await enableTotp(client, admin);
  await client.post('/step-up', { password: admin.password, code: phone.code(1) });
  return { id, admin, client, codes: backupCodes };
}

/** The address an admin gives to one new person. */
export async function invite({ id, client }: Household): Promise<string> {
  const { url } = (await client.post(`/households/${id}/invitations`, {})) as { url: string };
  return url;
}

export async function addMember(household: Household, displayName: string): Promise<Account> {
  const member = newPerson(displayName);
  const token = new URL(await invite(household)).hash.slice(1);
  await new ApiClient().post('/register/invitation', { ...member, token });
  return member;
}

/** Names and roles as the server has them, sorted by name. */
export async function membersOf({ id, client }: Household): Promise<string[]> {
  const response = await client.send('GET', `/households/${id}/members`);
  const { members } = (await response.json()) as {
    members: { displayName: string; role: string }[];
  };
  return members.map(({ displayName, role }) => `${displayName}: ${role}`).sort();
}
