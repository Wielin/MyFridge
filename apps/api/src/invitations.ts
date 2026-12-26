// Invitations (SPEC A-6; PLAN F2.4; ADR 0009): one-time links, valid for 24 hours, stored as a
// hash. Every function runs in a context of the household or of the invitation itself.
import { createHash, randomBytes } from 'node:crypto';
import { and, eq, lte } from 'drizzle-orm';
import type { Invitation, Member, Tx } from './db/context.ts';
import { invitations, memberships } from './db/schema.ts';
import { invalidInvitation } from './errors.ts';
import { audit } from './services.ts';

const TTL = 24 * 60 * 60 * 1000;

/** 256 bits: a plain SHA-256 is enough, there is nothing to guess (unlike a password). */
const newToken = (): string => randomBytes(32).toString('base64url');
export const invitationTokenHash = (token: string): Buffer =>
  createHash('sha256').update(token).digest();

export const isExpired = (invitation: Invitation, now: Date): boolean =>
  invitation.expiresAt <= now;

const deleteExpired = (tx: Tx, householdId: string, now: Date): Promise<unknown> =>
  tx
    .delete(invitations)
    .where(and(eq(invitations.householdId, householdId), lte(invitations.expiresAt, now)));

/** The token is returned once and kept nowhere. */
export async function createInvitation(
  tx: Tx,
  { householdId, userId }: Member,
  now: Date,
): Promise<{ id: string; token: string; expiresAt: Date }> {
  await deleteExpired(tx, householdId, now);
  const token = newToken();
  const expiresAt = new Date(now.getTime() + TTL);
  const [created] = await tx
    .insert(invitations)
    .values({ householdId, tokenHash: invitationTokenHash(token), createdAt: now, expiresAt })
    .returning({ id: invitations.id });
  if (created === undefined) throw new Error('the invitation was not stored');
  await audit(tx, 'invitation.created', {
    actorUserId: userId,
    householdId,
    subjectId: created.id,
  });
  return { id: created.id, token, expiresAt };
}

/** When an admin loses the role or goes, or they would come back with a link made beforehand. */
export async function revokeAllInvitations(
  tx: Tx,
  { householdId, userId }: Member,
  now: Date,
): Promise<void> {
  await deleteExpired(tx, householdId, now);
  const revoked = await tx
    .delete(invitations)
    .where(eq(invitations.householdId, householdId))
    .returning({ id: invitations.id });
  for (const { id } of revoked) {
    await audit(tx, 'invitation.revoked', { actorUserId: userId, householdId, subjectId: id });
  }
}

/** Makes the user of a joining context a plain member and uses the invitation up. */
export async function joinHousehold(
  tx: Tx,
  { id, householdId }: Invitation,
  userId: string,
): Promise<void> {
  // First the membership: its policy asks for the invitation, which must still be there.
  await tx.insert(memberships).values({ householdId, userId, role: 'member' });
  const used = await tx
    .delete(invitations)
    .where(eq(invitations.id, id))
    .returning({ id: invitations.id });
  if (used.length === 0) throw invalidInvitation();
  await audit(tx, 'member.joined', { actorUserId: userId, householdId, subjectId: id });
}
