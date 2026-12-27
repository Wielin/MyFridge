// Calls to the API. `web` serves it under /api on the same address, so the session cookie goes with
// every request and no script ever sees it (SPEC A-1).

/** A refusal of the API, or no usable answer at all. */
export class RequestError extends Error {
  /** The code of the API (apps/api/src/errors.ts), `offline` or `unexpected`. */
  readonly code: string;
  /** 0 when there was no answer. */
  readonly status: number;
  /** Seconds to wait before the next attempt (A-2). */
  readonly retryAfter: number | undefined;

  constructor(code: string, status = 0, retryAfter?: number) {
    super(code);
    this.name = 'RequestError';
    this.code = code;
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

async function errorOf(response: Response): Promise<RequestError> {
  // Not every error comes from the API: with the API down, web or the reverse proxy sends a page.
  const body: unknown = await response.json().catch(() => undefined);
  const code =
    typeof body === 'object' && body !== null && 'error' in body && typeof body.error === 'string'
      ? body.error
      : 'unexpected';
  const seconds = Number.parseInt(response.headers.get('retry-after') ?? '', 10);
  return new RequestError(code, response.status, Number.isNaN(seconds) ? undefined : seconds);
}

async function send(method: string, path: string, body?: unknown): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      ...(body === undefined
        ? {}
        : { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }),
    });
  } catch {
    throw new RequestError('offline');
  }
  if (!response.ok) throw await errorOf(response);
  if (response.status === 204) return undefined;
  return response.json().catch(() => {
    throw new RequestError('unexpected', response.status);
  });
}

/** GET /session */
export interface Session {
  user: { id: string; username: string; displayName: string };
  household: { id: string; name: string; role: 'admin' | 'member' } | null;
  totpEnabled: boolean;
  expiresAt: string;
}

/** The present session, or undefined when nobody is signed in or a login waits for its code. */
export async function getSession(): Promise<Session | undefined> {
  try {
    return (await send('GET', '/session')) as Session;
  } catch (error) {
    if (error instanceof RequestError && error.status === 401) return undefined;
    throw error;
  }
}

export async function logIn(
  username: string,
  password: string,
): Promise<{ totpRequired: boolean }> {
  return (await send('POST', '/login', { username, password })) as { totpRequired: boolean };
}

/** The second step of the login: a code from the phone or a backup code (A-3). */
export async function confirmLogin(code: string): Promise<void> {
  await send('POST', '/login/totp', { code });
}

/** Ends the session on the server; also fine when it is over already. */
export async function endSession(): Promise<void> {
  try {
    await send('POST', '/logout', {});
  } catch (error) {
    if (!(error instanceof RequestError && error.status === 401)) throw error;
  }
}
