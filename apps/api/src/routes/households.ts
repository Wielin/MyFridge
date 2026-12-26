// Creating a household and working in it (SPEC A-5, B-1, B-3, D20-D22; PLAN F2.2).
import { createHouseholdBody, householdParams, renameHouseholdBody } from '@myfridge/schemas';
import { and, eq, gt } from 'drizzle-orm';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { Member, Tx } from '../db/context.ts';
import { founderCodes, householdGrants, households, memberships } from '../db/schema.ts';
import { ApiError, isUniqueViolation, notFound, unauthorized } from '../errors.ts';
import { founderCodeHash } from '../founder-code.ts';
import { audit, sessionOf, type Services } from '../services.ts';
import { lockSession, rotateSession, sessionCookie } from '../sessions.ts';
import { invalidFounderCode } from './accounts.ts';

export function householdRoutes(app: FastifyInstance, services: Services): void {
  const { database, now } = services;

  /**
   * Runs `work` as a member of the household in the path. Membership and role come from the
   * database at every request; the role needed is the one in the registry (`config.access`).
   */
  const inHousehold = <T>(
    request: FastifyRequest,
    work: (tx: Tx, member: Member) => Promise<T>,
  ): Promise<T> => {
    const { access } = request.routeOptions.config;
    if (access?.kind !== 'household') throw new Error('not marked as a household route');
    const params = householdParams.safeParse(request.params);
    if (!params.success) throw notFound();
    const { userId } = sessionOf(request);
    return database.withHousehold(params.data.householdId, userId, (tx, member) => {
      if (access.role === 'admin' && member.role !== 'admin') throw new ApiError(403, 'forbidden');
      return work(tx, member);
    });
  };

  app.post(
    '/households',
    {
      config: {
        access: {
          kind: 'account',
          reason: 'the household does not exist yet; needs a right (D20)',
        },
      },
    },
    async (request, reply) => {
      const { name, founderCode } = createHouseholdBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      const at = now();
      const codeHash = founderCode === undefined ? undefined : founderCodeHash(founderCode);
      const alreadyMember = (): ApiError => new ApiError(409, 'already_in_household');

      /** The right from registration, or else the code; whichever is taken is used up. */
      const takeRight = async (tx: Tx): Promise<void> => {
        const granted = await tx
          .delete(householdGrants)
          .where(eq(householdGrants.userId, userId))
          .returning();
        if (granted.length > 0) return;
        if (codeHash === undefined) throw new ApiError(403, 'founder_code_required');
        const used = await tx
          .delete(founderCodes)
          .where(and(eq(founderCodes.codeHash, codeHash), gt(founderCodes.expiresAt, at)))
          .returning();
        if (used.length === 0) throw invalidFounderCode();
      };

      try {
        const created = await database.withNewHousehold(
          userId,
          async (tx, id) => {
            await lockSession(tx, session);
            const [membership] = await tx
              .select({ role: memberships.role })
              .from(memberships)
              .where(eq(memberships.userId, userId));
            if (membership !== undefined) throw alreadyMember();
            await takeRight(tx);
            await tx.insert(households).values({ id, name });
            await tx.insert(memberships).values({ householdId: id, userId, role: 'admin' });
            await audit(tx, 'household.created', { actorUserId: userId, householdId: id });
            // New rights, new identifier (A-1).
            const rotated = await rotateSession(tx, session, at);
            if (rotated === undefined) throw unauthorized();
            return { household: { id, name, role: 'admin' }, session: rotated };
          },
          codeHash,
        );
        return await reply
          .code(201)
          .header('set-cookie', sessionCookie(created.session, at))
          .send(created.household);
      } catch (error) {
        // Two simultaneous requests: the database keeps one membership (D22).
        if (isUniqueViolation(error, 'memberships_one_household')) throw alreadyMember();
        throw error;
      }
    },
  );

  const ids = ['params.householdId'] as const;

  app.get(
    '/households/:householdId',
    { config: { access: { kind: 'household', role: 'member', ids } } },
    (request) =>
      inHousehold(request, async (tx, { householdId, role }) => {
        const [household] = await tx
          .select({ id: households.id, name: households.name })
          .from(households)
          .where(eq(households.id, householdId));
        if (household === undefined) throw notFound();
        return { ...household, role };
      }),
  );

  app.patch(
    '/households/:householdId',
    { config: { access: { kind: 'household', role: 'admin', ids } } },
    (request) => {
      const { name } = renameHouseholdBody.parse(request.body ?? {});
      return inHousehold(request, async (tx, { householdId, userId, role }) => {
        const [household] = await tx
          .update(households)
          .set({ name })
          .where(eq(households.id, householdId))
          .returning({ id: households.id, name: households.name });
        if (household === undefined) throw notFound();
        await audit(tx, 'household.renamed', { actorUserId: userId, householdId });
        return { ...household, role };
      });
    },
  );
}
