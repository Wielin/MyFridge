// What the routes share: the database, the clock and the password check with its limits.
import { createHash, randomBytes } from 'node:crypto';
import { eq } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import type { Database, Tx } from './db/context.ts';
import { auditEvents, loginAttempts, userCredentials } from './db/schema.ts';
import { tooMany, unauthorized } from './errors.ts';
import { AddressAttempts, countAttempt, type Attempt } from './limits.ts';
import { normalizePassword, type PasswordHasher } from './password.ts';
import type { Session } from './sessions.ts';
import type { Totp } from './totp.ts';

declare module 'fastify' {
  interface FastifyRequest {
    /** Set by app.ts before the handler of every route that is not public. */
    session: Session | null;
  }
}

/** The session of a request; a route that is not public always has one. */
export function sessionOf(request: FastifyRequest): Session {
  if (request.session === null) throw unauthorized();
  return request.session;
}

export type AuditEvent =
  | 'auth.registered'
  | 'auth.login_succeeded'
  | 'auth.login_failed'
  | 'auth.logged_out'
  | 'auth.password_changed'
  | 'auth.password_reset'
  | 'auth.password_reset_failed'
  | 'auth.reset_code_created'
  | 'auth.admin_reset'
  | 'auth.totp_enabled'
  | 'auth.totp_replaced'
  | 'auth.totp_failed'
  | 'auth.totp_locked'
  | 'auth.backup_codes_renewed'
  | 'auth.backup_code_used'
  | 'auth.stepped_up'
  | 'auth.step_up_failed'
  | 'account.deleted'
  | 'household.created'
  | 'household.renamed'
  | 'invitation.created'
  | 'invitation.revoked'
  | 'member.joined'
  | 'member.left'
  | 'member.promoted'
  | 'member.demoted'
  | 'member.removed';

/** Identifiers and the event type only (D-4). No RETURNING: the app cannot read some of them. */
export async function audit(
  tx: Tx,
  eventType: AuditEvent,
  who: { actorUserId?: string; householdId?: string; subjectId?: string } = {},
): Promise<void> {
  await tx.insert(auditEvents).values({ eventType, ...who });
}

/** The account whose password was right, with the hash it was checked against. */
export interface Verified {
  userId: string;
  passwordHash: string;
}

export interface Services {
  database: Database;
  /** The address of the application, for links (ZN3); never taken from a request. */
  appOrigin: string;
  now: () => Date;
  passwords: PasswordHasher;
  passwordCheck: PasswordCheck;
  totp: Totp;
}

/**
 * The one place that checks passwords and reset codes, so that every check is limited (A-2, ZN5).
 * Without a session the limits are per login and per address, and do not show whether the account
 * exists (ZN6). Anybody can fill those counters, so somebody signed in has another one: otherwise
 * a member could keep the admin from every sensitive action, also from being removed.
 */
export class PasswordCheck {
  readonly #database: Database;
  readonly #passwords: PasswordHasher;
  readonly #now: () => Date;
  readonly #addresses = new AddressAttempts();
  /** Verified for accounts that do not exist; nobody knows its password. */
  #decoy: Promise<string> | undefined;

  constructor(database: Database, passwords: PasswordHasher, now: () => Date) {
    this.#database = database;
    this.#passwords = passwords;
    this.#now = now;
  }

  /** Prepared at the start, or the first unknown account would take longer to answer. */
  async prepare(): Promise<void> {
    this.#decoy ??= this.#passwords.hash(randomBytes(32).toString('base64url'));
    await this.#decoy;
  }

  /**
   * Counts an attempt and runs `check`; undefined from it is a failure. Throws 429 when the limit
   * is reached, without running it.
   */
  async limited<T>(
    username: string,
    ip: string,
    check: () => Promise<T | undefined>,
  ): Promise<T | undefined> {
    const now = this.#now();
    const byAddress = this.#addresses.count(ip, now);
    if (!byAddress.allowed) throw tooMany('too_many_attempts', byAddress.retryAfterSeconds);

    const attempt = await this.#database.withLogin(username, (tx) =>
      countAccountAttempt(tx, username, now),
    );
    if (!attempt.allowed) {
      // Nothing was checked, so this is not a failure of the address.
      this.#addresses.takeBack(ip);
      throw tooMany('too_many_attempts', attempt.retryAfterSeconds);
    }

    const result = await check();
    if (result === undefined) return undefined;
    this.#addresses.takeBack(ip);
    // Without WHERE: the policy leaves the counter of this account and the ones over a day old.
    await this.#database.withLogin(username, (tx) => tx.delete(loginAttempts));
    return result;
  }

  /** Undefined: wrong password or no such account. Throws 429 when the limit is reached. */
  verify(username: string, password: string, ip: string): Promise<Verified | undefined> {
    return this.limited(username, ip, () => this.#match(username, password));
  }

  /**
   * The same for the account of a session, which must not serve to guess the password. No limit
   * per address: whoever has the session guesses only this one password. With `thenCode` a right
   * password clears nothing yet: the caller does it after the code (forgetOwnAttempts), or the
   * attempts that are left would tell that the password was right.
   */
  async verifyOwn(
    user: { id: string; username: string },
    password: string,
    { thenCode = false }: { thenCode?: boolean } = {},
  ): Promise<Verified | undefined> {
    const attempt = await this.#database.withUser(user.id, (tx) =>
      countAccountAttempt(tx, `session:${user.id}`, this.#now()),
    );
    if (!attempt.allowed) throw tooMany('too_many_attempts', attempt.retryAfterSeconds);
    const verified = await this.#match(user.username, password);
    if (verified !== undefined && !thenCode) {
      await this.#database.withUser(user.id, forgetOwnAttempts);
    }
    return verified;
  }

  /** After an account is gone: the key of its counter is a hash of the login (A-11). */
  async forgetLogin(username: string): Promise<void> {
    await this.#database.withLogin(username, (tx) => tx.delete(loginAttempts));
  }

  async #match(username: string, password: string): Promise<Verified | undefined> {
    // The login context sees at most this one account.
    const [account] = await this.#database.withLogin(username, (tx) =>
      tx.select().from(userCredentials),
    );
    await this.prepare();
    const encoded = account?.passwordHash ?? (await this.#decoy) ?? '';
    const matches = await this.#passwords.verify(encoded, normalizePassword(password));
    if (!matches || account === undefined) return undefined;
    return { userId: account.userId, passwordHash: account.passwordHash };
  }
}

/** In a context of the user. Without WHERE: the policy leaves only the own counter and old ones. */
export async function forgetOwnAttempts(tx: Tx): Promise<void> {
  await tx.delete(loginAttempts);
}

/**
 * Counts in the database, one attempt at a time per key: a username in its login context or
 * `session:<user id>` in a context of that user. The policies compute the same keys.
 */
async function countAccountAttempt(tx: Tx, key: string, now: Date): Promise<Attempt> {
  const keyHash = createHash('sha256').update(key).digest();
  // The row exists before it is locked, so that two first attempts wait for each other too.
  await tx
    .insert(loginAttempts)
    .values({ keyHash, failures: 0, lastFailureAt: now, blockedUntil: null })
    .onConflictDoNothing();
  const own = eq(loginAttempts.keyHash, keyHash);
  const [row] = await tx.select().from(loginAttempts).where(own).for('update');
  const attempt = countAttempt(row, now);
  if (!attempt.allowed) return attempt;
  if (row !== undefined) await tx.update(loginAttempts).set(attempt.counted).where(own);
  // A successful login has just deleted the row between the two statements.
  else
    await tx
      .insert(loginAttempts)
      .values({ keyHash, ...attempt.counted })
      .onConflictDoNothing();
  return attempt;
}
