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

function founderCode(): string {
  const container = process.env.E2E_API_CONTAINER;
  if (container === undefined) throw new Error('the stack is not running (global-setup.ts)');
  return execFileSync(
    'docker',
    ['exec', container, '/nodejs/bin/node', 'dist/cli.js', 'founder-code'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  ).trim();
}

/** A new account that may found a household. */
export async function createAccount(displayName = 'Ala z Lasu'): Promise<Account> {
  const account = { username: `e2e-${randomBytes(6).toString('hex')}`, displayName, password };
  await new ApiClient().post('/register', { ...account, founderCode: founderCode() });
  return account;
}

export async function signIn(account: Account): Promise<ApiClient> {
  const client = new ApiClient();
  await client.post('/login', { username: account.username, password: account.password });
  return client;
}

/** Turns TOTP on; the phone has shown its present code, so the next one is `code(1)`. */
export async function enableTotp(
  client: ApiClient,
  account: Account,
): Promise<{ phone: Authenticator; backupCodes: string[] }> {
  const setup = (await client.post('/totp/setup', { password: account.password })) as {
    secret: string;
  };
  const phone = new Authenticator(setup.secret, {
    now: () => new Date(),
    advance: () => {
      throw new Error('E2E tests run on the real clock');
    },
  });
  const { backupCodes } = (await client.post('/totp/confirm', { code: phone.code() })) as {
    backupCodes: string[];
  };
  return { phone, backupCodes };
}
