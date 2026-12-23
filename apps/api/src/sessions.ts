// Server-side sessions (SPEC A-1, ZN5; PLAN F2.1). The cookie holds a random token, the database
// only its SHA-256. `expires_at` is always the nearer of the two limits.
import { createHash, randomBytes } from 'node:crypto';
import { and, eq, lte, ne } from 'drizzle-orm';
import type { Database, Tx } from './db/context.ts';
import { sessions } from './db/schema.ts';

const DAY = 24 * 60 * 60 * 1000;
const IDLE = 7 * DAY;
const TOTAL = 30 * DAY;
/** How stale `last_seen_at` may get: not every request needs a write. */
const TOUCH_AFTER = 60 * 1000;

/** `__Host-`: the browser accepts it only with Secure, Path=/ and no Domain (ASVS 3.3.1). */
const COOKIE = '__Host-session';
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

export interface Session {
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

/**
 * Starts a session in a context of its user. `createdAt` is the time of the login: a session
 * that only gets a new identifier keeps its 30 days.
 */
export async function insertSession(
  tx: Tx,
  userId: string,
  now: Date,
  createdAt: Date = now,
): Promise<NewSession> {
  const token = randomBytes(32).toString('base64url');
  const session = {
    tokenHash: hashOf(token),
    userId,
    createdAt,
    expiresAt: expiry(createdAt, now),
  };
  await tx.insert(sessions).values({ ...session, lastSeenAt: now });
  return { ...session, token };
}

/**
 * Replaces the identifier of a session, in a context of its user (A-1: after a change of
 * rights). Undefined: the session is gone, e.g. a parallel request has just replaced it.
 */
export async function rotateSession(
  tx: Tx,
  session: Session,
  now: Date,
): Promise<NewSession | undefined> {
  const gone = await tx
    .delete(sessions)
    .where(eq(sessions.tokenHash, session.tokenHash))
    .returning({ createdAt: sessions.createdAt });
  const [old] = gone;
  if (old === undefined) return undefined;
  return insertSession(tx, session.userId, now, old.createdAt);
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
    let { expiresAt } = row;
    if (now.getTime() - row.lastSeenAt.getTime() >= TOUCH_AFTER) {
      expiresAt = expiry(row.createdAt, now);
      await tx.update(sessions).set({ lastSeenAt: now, expiresAt }).where(own);
    }
    return { tokenHash, userId: row.userId, createdAt: row.createdAt, expiresAt };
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
