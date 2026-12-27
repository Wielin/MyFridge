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
  /** Which rule a new password breaks (D23). */
  readonly reason: string | undefined;

  constructor(code: string, status = 0, retryAfter?: number, reason?: string) {
    super(code);
    this.name = 'RequestError';
    this.code = code;
    this.status = status;
    this.retryAfter = retryAfter;
    this.reason = reason;
  }
}

async function errorOf(response: Response): Promise<RequestError> {
  // Not every error comes from the API: with the API down, web or the reverse proxy sends a page.
  const body: unknown = await response.json().catch(() => undefined);
  const text = (name: string): string | undefined => {
    if (typeof body !== 'object' || body === null) return undefined;
    const value = (body as Record<string, unknown>)[name];
    return typeof value === 'string' ? value : undefined;
  };
  const seconds = Number.parseInt(response.headers.get('retry-after') ?? '', 10);
  return new RequestError(
    text('error') ?? 'unexpected',
    response.status,
    Number.isNaN(seconds) ? undefined : seconds,
    text('reason'),
  );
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

export interface NewAccount {
  username: string;
  displayName: string;
  password: string;
}

/** With a code from the owner of the server (D20). The account still has to sign in. */
export async function register(account: NewAccount, founderCode: string): Promise<void> {
  await send('POST', '/register', { ...account, founderCode });
}

/** With the secret of an invitation; the new account is a member at once (A-6). */
export async function registerInvited(account: NewAccount, token: string): Promise<void> {
  await send('POST', '/register/invitation', { ...account, token });
}

export async function acceptInvitation(token: string): Promise<void> {
  await send('POST', '/invitations/accept', { token });
}

export async function resetPassword(
  username: string,
  code: string,
  newPassword: string,
): Promise<void> {
  await send('POST', '/password/reset', { username, code, newPassword });
}

export async function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  await send('POST', '/password', { currentPassword, newPassword });
}

export async function deleteAccount(password: string): Promise<void> {
  await send('DELETE', '/account', { password });
}

/** Opens sensitive actions for some minutes (A-4). */
export async function stepUp(password: string, code: string): Promise<void> {
  await send('POST', '/step-up', { password, code });
}

export interface TotpSetup {
  /** Base32, for typing in. */
  secret: string;
  /** otpauth://, for the QR code. */
  uri: string;
}

export async function setUpTotp(password: string): Promise<TotpSetup> {
  return (await send('POST', '/totp/setup', { password })) as TotpSetup;
}

/** Needs a step-up. The old phone works until the new one is confirmed. */
export async function replaceTotp(): Promise<TotpSetup> {
  return (await send('POST', '/totp/replace', {})) as TotpSetup;
}

/** Turns on what `setUpTotp` or `replaceTotp` began; returns the backup codes, shown only now. */
export async function confirmTotp(code: string): Promise<string[]> {
  return ((await send('POST', '/totp/confirm', { code })) as { backupCodes: string[] }).backupCodes;
}

/** Needs a step-up. The codes so far stop working. */
export async function renewBackupCodes(): Promise<string[]> {
  return ((await send('POST', '/totp/backup-codes', {})) as { backupCodes: string[] }).backupCodes;
}

/** Without a founder code only right after registering with one (A-5). */
export async function createHousehold(name: string, founderCode?: string): Promise<void> {
  await send('POST', '/households', {
    name,
    ...(founderCode === undefined ? {} : { founderCode }),
  });
}

export interface Member {
  id: string;
  username: string;
  displayName: string;
  role: 'admin' | 'member';
}

export async function getMembers(householdId: string): Promise<Member[]> {
  return ((await send('GET', `/households/${householdId}/members`)) as { members: Member[] })
    .members;
}

export async function leaveHousehold(householdId: string): Promise<void> {
  await send('POST', `/households/${householdId}/leave`, {});
}

/** The API gives an invitation without its link: the server does not know it any more (ZN6). */
export interface Invitation {
  id: string;
  expiresAt: string;
}

export async function getInvitations(householdId: string): Promise<Invitation[]> {
  return (
    (await send('GET', `/households/${householdId}/invitations`)) as { invitations: Invitation[] }
  ).invitations;
}

export async function createInvitation(householdId: string): Promise<Invitation & { url: string }> {
  return (await send('POST', `/households/${householdId}/invitations`, {})) as Invitation & {
    url: string;
  };
}

export async function revokeInvitation(householdId: string, invitationId: string): Promise<void> {
  await send('DELETE', `/households/${householdId}/invitations/${invitationId}`, {});
}

// Actions of an admin on another member; all need a step-up (A-4).
const memberPath = (householdId: string, userId: string): string =>
  `/households/${householdId}/members/${userId}`;

export async function setRole(
  householdId: string,
  userId: string,
  role: Member['role'],
): Promise<void> {
  const change = role === 'admin' ? 'promote' : 'demote';
  await send('POST', `${memberPath(householdId, userId)}/${change}`, {});
}

export async function removeMember(householdId: string, userId: string): Promise<void> {
  await send('DELETE', memberPath(householdId, userId), {});
}

export async function createResetCode(
  householdId: string,
  userId: string,
): Promise<{ code: string; expiresAt: string }> {
  return (await send('POST', `${memberPath(householdId, userId)}/reset-code`, {})) as {
    code: string;
    expiresAt: string;
  };
}
