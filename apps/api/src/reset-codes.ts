// Reset codes (SPEC A-9, A-10; PLAN F2.5; ADR 0010): one-time, valid for 15 minutes, stored as a
// hash, one per account.
import { createHash, randomBytes } from 'node:crypto';
import { eq, sql } from 'drizzle-orm';
import type { Database, Member, Tx } from './db/context.ts';
import { passwordResetCodes } from './db/schema.ts';
import { audit } from './services.ts';

const TTL = 15 * 60 * 1000;

/** 256 bits: a plain SHA-256 is enough, there is nothing to guess (unlike a password). */
const newCode = (): string => randomBytes(32).toString('base64url');
export const resetCodeHash = (code: string): Buffer => createHash('sha256').update(code).digest();

const deleteCodeOf = (tx: Tx, userId: string): Promise<unknown> =>
  tx.delete(passwordResetCodes).where(eq(passwordResetCodes.userId, userId));

/** When an admin loses the role or goes, or they could still take over the account of a member. */
export async function revokeAllResetCodes(tx: Tx, householdId: string): Promise<void> {
  await tx.delete(passwordResetCodes).where(eq(passwordResetCodes.householdId, householdId));
}

/** For a member of the admin's household. The code is returned once and kept nowhere. */
export async function createResetCode(
  tx: Tx,
  { householdId, userId: actorUserId }: Member,
  userId: string,
  now: Date,
): Promise<{ code: string; expiresAt: Date }> {
  const code = newCode();
  const expiresAt = new Date(now.getTime() + TTL);
  await deleteCodeOf(tx, userId);
  await tx
    .insert(passwordResetCodes)
    .values({ userId, householdId, codeHash: resetCodeHash(code), createdAt: now, expiresAt });
  await audit(tx, 'auth.reset_code_created', { actorUserId, householdId, subjectId: userId });
  return { code, expiresAt };
}

/** For the CLI: a code that also turns TOTP off. Without the audit entry there is no code. */
export async function createAdminResetCode(database: Database, username: string): Promise<string> {
  const code = newCode();
  await database.withAdminReset(username, async (tx, { householdId, userId }) => {
    await deleteCodeOf(tx, userId);
    await tx.insert(passwordResetCodes).values({
      userId,
      householdId,
      codeHash: resetCodeHash(code),
      // The database clock on both ends: created_at defaults to the same now().
      expiresAt: sql`now() + interval '15 minutes'`,
      clearsTotp: true,
    });
    await audit(tx, 'auth.admin_reset', { householdId, subjectId: userId });
  });
  return code;
}
