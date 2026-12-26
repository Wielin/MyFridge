// Server-side sessions (SPEC A-1, ZN5; PLAN F2.1). The cookie holds a random token, the database
// only its SHA-256. `expires_at` is always the nearer of the two limits.
import { createHash, randomBytes } from 'node:crypto';
import { and, eq, lte, ne } from 'drizzle-orm';
import { lockAccount, type Database, type Tx } from './db/context.ts';
import { sessions, userCredentials } from './db/schema.ts';
import { unauthorized } from './errors.ts';

const DAY = 24 * 60 * 60 * 1000;
const IDLE = 7 * DAY;
const TOTAL = 30 * DAY;
/** Time to give the code after the password (A-3): enough to find the phone. */
const PENDING = 10 * 60 * 1000;
/** How long a step-up opens the sensitive actions (A-4); using it does not extend it. */
const STEP_UP = 5 * 60 * 1000;
/** How stale `last_seen_at` may get: not every request needs a write. */
const TOUCH_AFTER = 60 * 1000;

/** `__Host-`: the browser accepts it only with Secure, Path=/ and no Domain (ASVS 3.3.1). */
const COOKIE = '__Host-session';
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

/** What a session may do besides the ordinary. */
interface Standing {
  /** Waits for the TOTP code: good for nothing but giving it or signing out. */
  totpPending: boolean;
  steppedUpAt: Date | null;
}

export interface Session extends Standing {
  tokenHash: Buffer;
  userId: string;
  createdAt: Date;
  expiresAt: Date;
}

export interface NewSession extends Session {
  /** The only copy: it goes to the browser and is not kept. */
  token: string;
}

const hashOf = (token: string): Buffer => createHash('sha256').update(token).digest();
const expiry = (createdAt: Date, now: Date): Date =>
  new Date(Math.min(createdAt.getTime() + TOTAL, now.getTime() + IDLE));

export const isSteppedUp = ({ steppedUpAt }: Session, now: Date): boolean =>
  steppedUpAt !== null && now.getTime() - steppedUpAt.getTime() < STEP_UP;

/** The hash of the token in a Cookie header; undefined when there is none that could be ours. */
export function sessionTokenHash(cookieHeader: string | undefined): Buffer | undefined {
  for (const pair of (cookieHeader ?? '').split(';')) {
    const [name, value = ''] = pair.trim().split('=');
    if (name === COOKIE) return TOKEN.test(value) ? hashOf(value) : undefined;
  }
  return undefined;
}

const ATTRIBUTES = 'Path=/; HttpOnly; Secure; SameSite=Strict';

export function sessionCookie(session: NewSession, now: Date): string {
  const seconds = Math.floor((session.createdAt.getTime() + TOTAL - now.getTime()) / 1000);
  return `${COOKIE}=${session.token}; ${ATTRIBUTES}; Max-Age=${String(seconds)}`;
}

export const clearedSessionCookie = `${COOKIE}=; ${ATTRIBUTES}; Max-Age=0`;

type NewSessionOptions = Partial<Standing & { createdAt: Date }>;

/**
 * Starts a session in a context of its user. `createdAt` is the time of the login: a session
 * that only gets a new identifier keeps its 30 days.
 */
export async function insertSession(
  tx: Tx,
  userId: string,
  now: Date,
  { createdAt = now, totpPending = false, steppedUpAt = null }: NewSessionOptions = {},
): Promise<NewSession> {
  const token = randomBytes(32).toString('base64url');
  const session = {
    tokenHash: hashOf(token),
    userId,
    createdAt,
    expiresAt: totpPending ? new Date(now.getTime() + PENDING) : expiry(createdAt, now),
    totpPending,
    steppedUpAt,
  };
  await tx.insert(sessions).values({ ...session, lastSeenAt: now });
  return { ...session, token };
}

/**
 * First in every transaction that acts on the rights of a session it was given: changes of one
 * account wait for each other, and a session that ended in the meantime is refused. A login, a
 * password change and an admin who ends the sessions of a member take the same lock, so the last
 * two also end a session that another request is just storing.
 */
export async function lockSession(tx: Tx, session: Session): Promise<void> {
  await lockAccount(tx, session.userId);
  await tx
    .select({ userId: userCredentials.userId })
    .from(userCredentials)
    .where(eq(userCredentials.userId, session.userId))
    .for('update');
  // A statement of its own: it sees what was committed while this one waited.
  const [row] = await tx
    .select({ userId: sessions.userId })
    .from(sessions)
    .where(eq(sessions.tokenHash, session.tokenHash));
  if (row === undefined) throw unauthorized();
}

/**
 * Replaces the identifier of a session, in a context of its user (A-1: after a change of
 * rights). The new one waits for no code, and only `steppedUpAt` gives it a step-up. Undefined:
 * the session is gone, e.g. a parallel request has just replaced it.
 */
export async function rotateSession(
  tx: Tx,
  session: Session,
  now: Date,
  { steppedUpAt = null }: { steppedUpAt?: Date | null } = {},
): Promise<NewSession | undefined> {
  const gone = await tx
    .delete(sessions)
    .where(eq(sessions.tokenHash, session.tokenHash))
    .returning({ createdAt: sessions.createdAt });
  const [old] = gone;
  if (old === undefined) return undefined;
  return insertSession(tx, session.userId, now, { createdAt: old.createdAt, steppedUpAt });
}

/** The valid session of a token hash; being used moves its limit of inactivity. */
export function findSession(
  database: Database,
  tokenHash: Buffer,
  now: Date,
): Promise<Session | undefined> {
  return database.withSession(tokenHash, async (tx) => {
    const own = eq(sessions.tokenHash, tokenHash);
    const [row] = await tx.select().from(sessions).where(own);
    if (row === undefined) return undefined;
    if (row.expiresAt <= now) {
      await tx.delete(sessions).where(own);
      return undefined;
    }
    const { userId, createdAt, totpPending, steppedUpAt } = row;
    let { expiresAt } = row;
    // The time to give the code is fixed; trying does not extend it.
    if (!totpPending && now.getTime() - row.lastSeenAt.getTime() >= TOUCH_AFTER) {
      expiresAt = expiry(createdAt, now);
      await tx.update(sessions).set({ lastSeenAt: now, expiresAt }).where(own);
    }
    return { tokenHash, userId, createdAt, expiresAt, totpPending, steppedUpAt };
  });
}

export async function deleteSession(database: Database, tokenHash: Buffer): Promise<void> {
  await database.withSession(tokenHash, (tx) =>
    tx.delete(sessions).where(eq(sessions.tokenHash, tokenHash)),
  );
}

/** In a context of the user. */
export async function deleteOtherSessions(tx: Tx, session: Session): Promise<void> {
  await tx
    .delete(sessions)
    .where(and(eq(sessions.userId, session.userId), ne(sessions.tokenHash, session.tokenHash)));
}

/** In a context of the user: sessions that ended without anybody coming back to them. */
export async function deleteExpiredSessions(tx: Tx, userId: string, now: Date): Promise<void> {
  await tx.delete(sessions).where(and(eq(sessions.userId, userId), lte(sessions.expiresAt, now)));
}
