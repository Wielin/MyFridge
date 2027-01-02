// TOTP and backup codes (SPEC A-3, A-4, B-9; PLAN F2.3, ADR 0008). Everything here runs in a
// context of the account holder (withUser).
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { and, eq, isNotNull, isNull } from 'drizzle-orm';
import { Secret, TOTP } from 'otpauth';
import type { Tx } from './db/context.ts';
import { backupCodes, totpCredentials } from './db/schema.ts';
import { ApiError, tooMany } from './errors.ts';
import { countAttempt, type Failures } from './limits.ts';
import { audit } from './services.ts';

/** What every authenticator app supports; many ignore other values. */
const PARAMETERS = { algorithm: 'SHA1', digits: 6, period: 30 };
const ISSUER = 'MyFridge';
/** Codes one step early or late are accepted: clocks of phones differ. */
const WINDOW = 1;
/** 160 bits, as RFC 4226 recommends. */
const SECRET_BYTES = 20;

const CIPHER = 'aes-256-gcm';
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

/**
 * After so many wrong codes without a right one the phone is locked (NIST SP 800-63B-4, 3.2.2): the
 * limits of A-2 alone leave about 450 guesses a day to somebody who has the password.
 */
const MAX_FAILURES_IN_A_ROW = 100;

const BACKUP_CODES = 10;
/** 120 bits: 24 characters of base32. */
const BACKUP_CODE_BYTES = 15;
const BACKUP_CODE = /^[A-Z2-7]{24}$/;

export interface TotpSetup {
  /** Base32, for typing in. */
  secret: string;
  /** otpauth://, for the QR code. */
  uri: string;
}

const totpOf = (secret: Buffer, label = ''): TOTP =>
  new TOTP({
    ...PARAMETERS,
    issuer: ISSUER,
    label,
    // A copy with a buffer of its own: small Node buffers share one.
    secret: new Secret({ buffer: new Uint8Array(secret).buffer }),
  });

/** The step of the time window the code belongs to; undefined for a wrong code. */
function matchingStep(secret: Buffer, code: string, now: Date): number | undefined {
  if (!/^\d{6}$/.test(code)) return undefined;
  const timestamp = now.getTime();
  const delta = totpOf(secret).validate({ token: code, timestamp, window: WINDOW });
  if (delta === null) return undefined;
  return Math.floor(timestamp / (PARAMETERS.period * 1000)) + delta;
}

/** Codes are shown in groups and typed by hand: separators and letter case do not matter. */
function backupCodeHash(code: string): Buffer | undefined {
  const bare = code.replace(/[\s-]/g, '').toUpperCase();
  return BACKUP_CODE.test(bare) ? createHash('sha256').update(bare).digest() : undefined;
}

function newBackupCode(): string {
  const text = new Secret({ buffer: new Uint8Array(randomBytes(BACKUP_CODE_BYTES)).buffer }).base32;
  return (text.match(/.{4}/g) ?? []).join('-');
}

export class Totp {
  readonly #key: Buffer;

  constructor(key: Buffer) {
    this.#key = key;
  }

  /** Bound to the account: a secret copied to another row does not decrypt there. */
  #encrypt(secret: Buffer, userId: string): Buffer {
    const nonce = randomBytes(NONCE_BYTES);
    const cipher = createCipheriv(CIPHER, this.#key, nonce).setAAD(Buffer.from(userId));
    return Buffer.concat([nonce, cipher.update(secret), cipher.final(), cipher.getAuthTag()]);
  }

  /** Throws when the key is not the one the secret was encrypted with (ZN10). */
  #decrypt(stored: Buffer, userId: string): Buffer {
    const nonce = stored.subarray(0, NONCE_BYTES);
    const decipher = createDecipheriv(CIPHER, this.#key, nonce, { authTagLength: TAG_BYTES })
      .setAAD(Buffer.from(userId))
      .setAuthTag(stored.subarray(-TAG_BYTES));
    return Buffer.concat([
      decipher.update(stored.subarray(NONCE_BYTES, -TAG_BYTES)),
      decipher.final(),
    ]);
  }

  /**
   * Stores a new secret that waits for `confirm`; a secret in use goes on working until then.
   * `replacing` says whether TOTP must be on already. Undefined: it is the other way round.
   */
  async start(
    tx: Tx,
    user: { id: string; username: string },
    replacing: boolean,
  ): Promise<TotpSetup | undefined> {
    const secret = randomBytes(SECRET_BYTES);
    const pendingSecret = this.#encrypt(secret, user.id);
    const { secret: inUse, userId } = totpCredentials;
    if (!replacing) {
      await tx.insert(totpCredentials).values({ userId: user.id }).onConflictDoNothing();
    }
    const stored = await tx
      .update(totpCredentials)
      .set({ pendingSecret })
      .where(and(eq(userId, user.id), replacing ? isNotNull(inUse) : isNull(inUse)))
      .returning({ userId });
    if (stored.length === 0) return undefined;
    const totp = totpOf(secret, user.username);
    return { secret: totp.secret.base32, uri: totp.toString() };
  }

  /**
   * Turns on the waiting secret with a code from the phone; returns new backup codes. Undefined:
   * a wrong code, counted together with those of `useCode`, so the caller must let the
   * transaction commit. Replacing a secret in use takes a step-up: whoever has seen a QR code
   * that was left waiting must not be able to finish with a session alone.
   */
  async confirm(
    tx: Tx,
    userId: string,
    code: string,
    now: Date,
    steppedUp: boolean,
  ): Promise<{ codes: string[]; replaced: boolean } | undefined> {
    const row = await lockedRow(tx, userId);
    if (row?.pendingSecret == null) throw new ApiError(409, 'no_totp_setup');
    if (row.secret !== null && !steppedUp) throw new ApiError(403, 'step_up_required');
    const counted = countedAttempt(row, now);
    const step = matchingStep(this.#decrypt(row.pendingSecret, userId), code, now);
    if (step === undefined) {
      await saveFailure(tx, row, counted);
      return undefined;
    }
    await tx
      .update(totpCredentials)
      .set({ secret: row.pendingSecret, pendingSecret: null, lastUsedStep: step, ...NO_FAILURES })
      .where(eq(totpCredentials.userId, userId));
    return { codes: await renewBackupCodes(tx, userId), replaced: row.secret !== null };
  }

  /**
   * Checks and uses up a TOTP or a backup code, with one counter of wrong ones per account.
   * False: a wrong code, already counted, so the caller must let the transaction commit. Throws
   * 429 when the limit is reached, and 403 for a code from a locked phone; backup codes cannot be
   * guessed, so they work on. The lock on the row puts parallel attempts in a queue.
   */
  async useCode(tx: Tx, userId: string, code: string, now: Date): Promise<boolean> {
    const row = await lockedRow(tx, userId);
    if (row?.secret == null) return false;
    refuseLocked(row, code);
    const counted = countedAttempt(row, now);

    const save = (values: Partial<typeof totpCredentials.$inferInsert>): Promise<unknown> =>
      tx.update(totpCredentials).set(values).where(eq(totpCredentials.userId, userId));

    const codeHash = backupCodeHash(code);
    if (codeHash !== undefined) {
      const used = await tx
        .delete(backupCodes)
        .where(and(eq(backupCodes.userId, userId), eq(backupCodes.codeHash, codeHash)))
        .returning({ userId: backupCodes.userId });
      if (used.length > 0) {
        // Whoever was guessing still has the password, so a locked phone stays locked.
        const { failuresInARow } = isLocked(row) ? row : NO_FAILURES;
        await save({ ...NO_FAILURES, failuresInARow });
        await audit(tx, 'auth.backup_code_used', { actorUserId: userId });
        return true;
      }
    } else {
      const step = matchingStep(this.#decrypt(row.secret, userId), code, now);
      if (step !== undefined && step > (row.lastUsedStep ?? -1)) {
        await save({ ...NO_FAILURES, lastUsedStep: step });
        return true;
      }
    }
    await saveFailure(tx, row, counted);
    return false;
  }
}

const NO_FAILURES = { failures: 0, failuresInARow: 0, lastFailureAt: null, blockedUntil: null };

type Credentials = typeof totpCredentials.$inferSelect;

const isLocked = (row: Credentials): boolean => row.failuresInARow >= MAX_FAILURES_IN_A_ROW;

function refuseLocked(row: Credentials, code: string): void {
  if (isLocked(row) && backupCodeHash(code) === undefined) throw new ApiError(403, 'totp_locked');
}

/** For a step-up, before the password: the refusal must not tell whether that was right. */
export async function refuseLockedPhone(tx: Tx, userId: string, code: string): Promise<void> {
  const [row] = await tx.select().from(totpCredentials).where(eq(totpCredentials.userId, userId));
  if (row !== undefined) refuseLocked(row, code);
}

/** With a new password: whoever was guessing codes no longer gets as far as the code. */
export async function forgetWrongCodes(tx: Tx, userId: string): Promise<void> {
  await tx.update(totpCredentials).set(NO_FAILURES).where(eq(totpCredentials.userId, userId));
}

/** The counter as it will be if this attempt fails. Throws 429 when the limit is reached. */
function countedAttempt(row: Credentials, now: Date): Failures {
  const { failures, lastFailureAt, blockedUntil } = row;
  const attempt = countAttempt(
    lastFailureAt === null ? undefined : { failures, lastFailureAt, blockedUntil },
    now,
  );
  if (!attempt.allowed) throw tooMany('too_many_attempts', attempt.retryAfterSeconds);
  return attempt.counted;
}

async function saveFailure(tx: Tx, row: Credentials, counted: Failures): Promise<void> {
  const { userId } = row;
  const failuresInARow = row.failuresInARow + 1;
  await tx
    .update(totpCredentials)
    .set({ ...counted, failuresInARow })
    .where(eq(totpCredentials.userId, userId));
  await audit(tx, 'auth.totp_failed', { actorUserId: userId });
  if (failuresInARow === MAX_FAILURES_IN_A_ROW) {
    await audit(tx, 'auth.totp_locked', { actorUserId: userId });
  }
}

async function lockedRow(tx: Tx, userId: string): Promise<Credentials | undefined> {
  const [row] = await tx
    .select()
    .from(totpCredentials)
    .where(eq(totpCredentials.userId, userId))
    .for('update');
  return row;
}

/** Whether the account needs a code to sign in. */
export async function isTotpEnabled(tx: Tx, userId: string): Promise<boolean> {
  const rows = await tx
    .select({ userId: totpCredentials.userId })
    .from(totpCredentials)
    .where(and(eq(totpCredentials.userId, userId), isNotNull(totpCredentials.secret)));
  return rows.length > 0;
}

/** Only for a code from the CLI (A-10): the phone and the backup codes are lost. */
export async function turnTotpOff(tx: Tx, userId: string): Promise<void> {
  await tx
    .update(totpCredentials)
    .set({ secret: null, pendingSecret: null, lastUsedStep: null, ...NO_FAILURES })
    .where(eq(totpCredentials.userId, userId));
  await tx.delete(backupCodes).where(eq(backupCodes.userId, userId));
}

/** Replaces all backup codes; the only moment the new ones exist in the clear. */
export async function renewBackupCodes(tx: Tx, userId: string): Promise<string[]> {
  // Two renewals at once would otherwise leave both sets valid.
  await lockedRow(tx, userId);
  const codes = Array.from({ length: BACKUP_CODES }, newBackupCode);
  await tx.delete(backupCodes).where(eq(backupCodes.userId, userId));
  await tx.insert(backupCodes).values(
    codes.map((code) => {
      const codeHash = backupCodeHash(code);
      if (codeHash === undefined) throw new Error('a generated backup code has a wrong form');
      return { userId, codeHash };
    }),
  );
  return codes;
}
