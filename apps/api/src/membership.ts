// Rules for whoever stops being an admin or a member (SPEC A-7, A-6; ADR 0009, 0010). Everything here
// needs the household exclusively.
import { and, eq } from 'drizzle-orm';
import type { Member, Tx } from './db/context.ts';
import { memberships } from './db/schema.ts';
import { ApiError } from './errors.ts';
import { revokeAllInvitations } from './invitations.ts';
import { revokeAllResetCodes } from './reset-codes.ts';

/**
 * Before an admin loses the role or goes, in whatever way: refuses to take the only one away (A-7)
 * and closes what a former admin could still use. `actor` is the admin who does it.
 */
export async function releaseAdmin(tx: Tx, actor: Member, now: Date): Promise<void> {
  const admins = await tx
    .select({ userId: memberships.userId })
    .from(memberships)
    .where(and(eq(memberships.householdId, actor.householdId), eq(memberships.role, 'admin')));
  if (admins.length < 2) throw new ApiError(409, 'last_admin');
  await revokeAllInvitations(tx, actor, now);
  await revokeAllResetCodes(tx, actor.householdId);
}
