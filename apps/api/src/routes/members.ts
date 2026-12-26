// Members of a household: roles, removing, leaving and reset codes (SPEC A-7, A-8, A-9, A-1, A-4;
// PLAN F2.4, F2.5; ADR 0009, 0010). Every change holds the household exclusively, so there is
// always an admin left.
import { emptyBody, householdParams, memberParams } from '@myfridge/schemas';
import { and, eq } from 'drizzle-orm';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { lockAccount, type Member, type Role, type Tx } from '../db/context.ts';
import { memberships, sessions, users } from '../db/schema.ts';
import { notFound, unauthorized } from '../errors.ts';
import { householdAccess } from '../household-access.ts';
import { releaseAdmin } from '../membership.ts';
import { createResetCode } from '../reset-codes.ts';
import { audit, sessionOf, type Services } from '../services.ts';
import { deleteOtherSessions, lockSession, rotateSession, sessionCookie } from '../sessions.ts';

const membershipOf = (householdId: string, userId: string) =>
  and(eq(memberships.householdId, householdId), eq(memberships.userId, userId));

export function memberRoutes(app: FastifyInstance, services: Services): void {
  const { database, now } = services;
  const reading = householdAccess(database, householdParams);
  const leaving = householdAccess(database, householdParams, { exclusive: true });
  const managing = householdAccess(database, memberParams, { exclusive: true });
  const ids = ['params.householdId'] as const;
  const access = {
    kind: 'household',
    role: 'admin',
    ids: [...ids, 'params.userId'],
    stepUp: true,
  } as const;

  /** Runs `change` on the member in the path, with their present role. */
  const onMember = <T>(
    request: FastifyRequest,
    change: (tx: Tx, admin: Member, target: { userId: string; role: Role }) => Promise<T>,
  ): Promise<T> => {
    emptyBody.parse(request.body ?? {});
    return managing(request, async (tx, admin, { userId }) => {
      await lockSession(tx, sessionOf(request));
      const [target] = await tx
        .select({ userId: memberships.userId, role: memberships.role })
        .from(memberships)
        .where(membershipOf(admin.householdId, userId));
      if (target === undefined) throw notFound();
      return change(tx, admin, target);
    });
  };

  /**
   * Ends every session of the member, also one that is just being stored: the admin cannot give
   * somebody else's session a new identifier (A-1). The policy allows it only while the
   * membership exists.
   */
  const signOut = async (tx: Tx, userId: string): Promise<void> => {
    await lockAccount(tx, userId);
    await tx.delete(sessions).where(eq(sessions.userId, userId));
  };

  const changeRole = (request: FastifyRequest, role: Role): Promise<void> =>
    onMember(request, async (tx, admin, target) => {
      if (target.role === role) return;
      const { householdId, userId: actorUserId } = admin;
      if (role === 'member') await releaseAdmin(tx, admin, now());
      await signOut(tx, target.userId);
      await tx.update(memberships).set({ role }).where(membershipOf(householdId, target.userId));
      await audit(tx, role === 'admin' ? 'member.promoted' : 'member.demoted', {
        actorUserId,
        householdId,
        subjectId: target.userId,
      });
    });

  app.get(
    '/households/:householdId/members',
    { config: { access: { kind: 'household', role: 'member', ids } } },
    (request) =>
      reading(request, async (tx, { householdId }) => ({
        members: await tx
          .select({
            id: users.id,
            username: users.username,
            displayName: users.displayName,
            role: memberships.role,
          })
          .from(memberships)
          .innerJoin(users, eq(users.id, memberships.userId))
          .where(eq(memberships.householdId, householdId))
          .orderBy(memberships.createdAt, users.username),
      })),
  );

  app.post(
    '/households/:householdId/members/:userId/promote',
    { config: { access } },
    async (request, reply) => {
      await changeRole(request, 'admin');
      return reply.code(204).send();
    },
  );

  app.post(
    '/households/:householdId/members/:userId/demote',
    { config: { access } },
    async (request, reply) => {
      await changeRole(request, 'member');
      return reply.code(204).send();
    },
  );

  app.delete(
    '/households/:householdId/members/:userId',
    { config: { access } },
    async (request, reply) => {
      await onMember(request, async (tx, admin, target) => {
        const { householdId, userId: actorUserId } = admin;
        if (target.role === 'admin') await releaseAdmin(tx, admin, now());
        await signOut(tx, target.userId);
        await tx.delete(memberships).where(membershipOf(householdId, target.userId));
        await audit(tx, 'member.removed', {
          actorUserId,
          householdId,
          subjectId: target.userId,
        });
      });
      return reply.code(204).send();
    },
  );

  app.post(
    '/households/:householdId/members/:userId/reset-code',
    { config: { access } },
    async (request, reply) => {
      const { code, expiresAt } = await onMember(request, (tx, admin, target) =>
        createResetCode(tx, admin, target.userId, now()),
      );
      return reply.code(201).send({ code, expiresAt: expiresAt.toISOString() });
    },
  );

  app.post(
    '/households/:householdId/leave',
    { config: { access: { kind: 'household', role: 'member', ids } } },
    async (request, reply) => {
      emptyBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const at = now();
      const rotated = await leaving(request, async (tx, member) => {
        const { householdId, userId, role } = member;
        await lockSession(tx, session);
        if (role === 'admin') await releaseAdmin(tx, member, at);
        await tx.delete(memberships).where(membershipOf(householdId, userId));
        await audit(tx, 'member.left', { actorUserId: userId, householdId });
        // Other rights: a new identifier here, a new login everywhere else (A-1).
        await deleteOtherSessions(tx, session);
        const fresh = await rotateSession(tx, session, at);
        if (fresh === undefined) throw unauthorized();
        return fresh;
      });
      return reply.code(204).header('set-cookie', sessionCookie(rotated, at)).send();
    },
  );
}
