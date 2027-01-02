// Inviting to a household and joining it (SPEC A-6, A-1, D20-D22; PLAN F2.4; ADR 0009).
import {
  acceptInvitationBody,
  emptyBody,
  householdParams,
  invitationParams,
  registerInvitedBody,
} from '@myfridge/schemas';
import { and, eq, gt } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { households, invitations, memberships, userCredentials, users } from '../db/schema.ts';
import {
  ApiError,
  invalidInvitation,
  isUniqueViolation,
  notFound,
  unauthorized,
} from '../errors.ts';
import { householdAccess } from '../household-access.ts';
import { createInvitation, invitationTokenHash, isExpired, joinHousehold } from '../invitations.ts';
import { checkNewPassword, normalizePassword } from '../password.ts';
import { audit, sessionOf, type Services } from '../services.ts';
import { deleteOtherSessions, lockSession, rotateSession, sessionCookie } from '../sessions.ts';

export function invitationRoutes(app: FastifyInstance, services: Services): void {
  const { database, appOrigin, now, passwords } = services;
  const reading = householdAccess(database, householdParams);
  // Exclusive: an admin who is being removed cannot slip an invitation in.
  const creating = householdAccess(database, householdParams, { exclusive: true });
  const revoking = householdAccess(database, invitationParams, { exclusive: true });
  const ids = ['params.householdId'] as const;

  app.post(
    '/households/:householdId/invitations',
    // Sensitive: whoever comes in stays, also after the admin ends a stolen session.
    { config: { access: { kind: 'household', role: 'admin', ids, stepUp: true } } },
    async (request, reply) => {
      emptyBody.parse(request.body ?? {});
      const { id, token, expiresAt } = await creating(request, async (tx, member) => {
        await lockSession(tx, sessionOf(request));
        return createInvitation(tx, member, now());
      });
      // After `#` the token is sent to no server, so it is in no access log. The address comes
      // from the configuration, never from the request (ZN3).
      const url = `${appOrigin}/invitation#${token}`;
      return reply.code(201).send({ id, url, expiresAt: expiresAt.toISOString() });
    },
  );

  app.get(
    '/households/:householdId/invitations',
    { config: { access: { kind: 'household', role: 'admin', ids } } },
    (request) =>
      reading(request, async (tx, { householdId }) => {
        const open = await tx
          .select({ id: invitations.id, expiresAt: invitations.expiresAt })
          .from(invitations)
          .where(and(eq(invitations.householdId, householdId), gt(invitations.expiresAt, now())))
          .orderBy(invitations.expiresAt);
        return {
          invitations: open.map(({ id, expiresAt }) => ({
            id,
            expiresAt: expiresAt.toISOString(),
          })),
        };
      }),
  );

  app.delete(
    '/households/:householdId/invitations/:invitationId',
    {
      config: {
        access: { kind: 'household', role: 'admin', ids: [...ids, 'params.invitationId'] },
      },
    },
    async (request, reply) => {
      emptyBody.parse(request.body ?? {});
      await revoking(request, async (tx, { householdId, userId }, { invitationId }) => {
        await lockSession(tx, sessionOf(request));
        const revoked = await tx
          .delete(invitations)
          .where(and(eq(invitations.householdId, householdId), eq(invitations.id, invitationId)))
          .returning({ id: invitations.id });
        if (revoked.length === 0) throw notFound();
        await audit(tx, 'invitation.revoked', {
          actorUserId: userId,
          householdId,
          subjectId: invitationId,
        });
      });
      return reply.code(204).send();
    },
  );

  app.post(
    '/register/invitation',
    {
      config: {
        access: { kind: 'public', reason: 'an account does not exist yet; needs a token (A-6)' },
      },
    },
    async (request, reply) => {
      const body = registerInvitedBody.parse(request.body ?? {});
      const { username, displayName } = body;
      checkNewPassword(body.password, username);
      const tokenHash = invitationTokenHash(body.token);
      const at = now();
      // Before hashing: without an invitation nobody makes the server work.
      const [found] = await database.withInvitation(tokenHash, (tx) =>
        tx.select().from(invitations),
      );
      if (found === undefined || isExpired(found, at)) throw invalidInvitation();
      const passwordHash = await passwords.hash(normalizePassword(body.password));

      try {
        const user = await database.withInvitedRegistration(
          username,
          tokenHash,
          async (tx, id, invitation) => {
            if (isExpired(invitation, now())) throw invalidInvitation();
            await tx.insert(users).values({ id, username, displayName });
            await tx.insert(userCredentials).values({ userId: id, passwordHash });
            await audit(tx, 'auth.registered', { actorUserId: id });
            await joinHousehold(tx, invitation, id);
            return { id, username, displayName };
          },
        );
        return await reply.code(201).send({ user });
      } catch (error) {
        // The transaction is undone, so the invitation can still be used.
        if (isUniqueViolation(error, 'users_username_key')) {
          throw new ApiError(409, 'username_taken');
        }
        throw error;
      }
    },
  );

  app.post(
    '/invitations/accept',
    {
      config: {
        access: { kind: 'account', reason: 'not a member yet; the token names the household' },
      },
    },
    async (request, reply) => {
      const { token } = acceptInvitationBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      const at = now();
      const joined = await database.withJoining(
        userId,
        invitationTokenHash(token),
        async (tx, invitation) => {
          await lockSession(tx, session);
          // After every wait, or it could expire during one.
          if (isExpired(invitation, now())) throw invalidInvitation();
          const [current] = await tx
            .select({ householdId: memberships.householdId })
            .from(memberships)
            .where(eq(memberships.userId, userId));
          // D22: whoever belongs to a household leaves it first.
          if (current !== undefined) throw new ApiError(409, 'already_in_household');
          await joinHousehold(tx, invitation, userId);
          const [household] = await tx
            .select({ id: households.id, name: households.name })
            .from(households)
            .where(eq(households.id, invitation.householdId));
          // New rights: a new identifier here, a new login everywhere else (A-1).
          await deleteOtherSessions(tx, session);
          const rotated = await rotateSession(tx, session, at);
          if (household === undefined || rotated === undefined) throw unauthorized();
          return { household: { ...household, role: 'member' }, session: rotated };
        },
      );
      return reply.header('set-cookie', sessionCookie(joined.session, at)).send(joined.household);
    },
  );
}
