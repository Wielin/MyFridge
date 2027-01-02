// Accounts and sessions (SPEC A-1, A-2, D20, D23; PLAN F2.1).
import { changePasswordBody, loginBody, logoutBody, registerBody } from '@myfridge/schemas';
import { and, eq, gt } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { lockAccount } from '../db/context.ts';
import {
  founderCodes,
  householdGrants,
  households,
  memberships,
  userCredentials,
  users,
} from '../db/schema.ts';
import { ApiError, isUniqueViolation, unauthorized } from '../errors.ts';
import { founderCodeHash } from '../founder-code.ts';
import { checkNewPassword, normalizePassword } from '../password.ts';
import { audit, sessionOf, type Services } from '../services.ts';
import {
  clearedSessionCookie,
  deleteExpiredSessions,
  deleteOtherSessions,
  deleteSession,
  insertSession,
  isSteppedUp,
  rotateSession,
  sessionCookie,
  sessionTokenHash,
} from '../sessions.ts';
import { forgetWrongCodes, isTotpEnabled } from '../totp.ts';

/** The same for an unknown, a used and an expired code. */
export const invalidFounderCode = (): ApiError => new ApiError(403, 'invalid_founder_code');

export function accountRoutes(app: FastifyInstance, services: Services): void {
  const { database, now, passwords, passwordCheck } = services;

  app.post(
    '/register',
    { config: { access: { kind: 'public', reason: 'an account does not exist yet (D20)' } } },
    async (request, reply) => {
      const body = registerBody.parse(request.body ?? {});
      const { username, displayName } = body;
      checkNewPassword(body.password, username);
      const codeHash = founderCodeHash(body.founderCode);
      const usable = and(eq(founderCodes.codeHash, codeHash), gt(founderCodes.expiresAt, now()));
      // Before hashing: without a code nobody makes the server work.
      const [code] = await database.withFounderCode(codeHash, (tx) =>
        tx.select().from(founderCodes).where(usable),
      );
      if (code === undefined) throw invalidFounderCode();
      const passwordHash = await passwords.hash(normalizePassword(body.password));

      try {
        const user = await database.withRegistration(username, codeHash, async (tx, id) => {
          // Of two simultaneous uses one finds nothing to delete. A failure below, e.g. a taken
          // username, brings the code back with the whole transaction.
          const used = await tx.delete(founderCodes).where(usable).returning();
          if (used.length === 0) throw invalidFounderCode();
          await tx.insert(users).values({ id, username, displayName });
          await tx.insert(userCredentials).values({ userId: id, passwordHash });
          await tx.insert(householdGrants).values({ userId: id });
          await audit(tx, 'auth.registered', { actorUserId: id });
          return { id, username, displayName };
        });
        return await reply.code(201).send({ user });
      } catch (error) {
        if (isUniqueViolation(error, 'users_username_key')) {
          throw new ApiError(409, 'username_taken');
        }
        throw error;
      }
    },
  );

  app.post(
    '/login',
    { config: { access: { kind: 'public', reason: 'there is no session before the login' } } },
    async (request, reply) => {
      const { username, password } = loginBody.parse(request.body ?? {});
      const invalid = (): ApiError => new ApiError(401, 'invalid_credentials');
      const account = await passwordCheck.verify(username, password, request.ip);
      if (account === undefined) {
        await database.withLogin(username, (tx) => audit(tx, 'auth.login_failed'));
        throw invalid();
      }
      const { userId } = account;
      const at = now();
      const session = await database.withUser(userId, async (tx) => {
        // Locked until the session is stored: a password change either comes first, and this
        // login is refused, or waits and then ends this session with the others.
        await lockAccount(tx, userId);
        const [current] = await tx
          .select({ passwordHash: userCredentials.passwordHash })
          .from(userCredentials)
          .where(eq(userCredentials.userId, userId))
          .for('update');
        if (current?.passwordHash !== account.passwordHash) throw invalid();
        await deleteExpiredSessions(tx, userId, at);
        const totpPending = await isTotpEnabled(tx, userId);
        // With TOTP the login has not succeeded yet.
        if (!totpPending) await audit(tx, 'auth.login_succeeded', { actorUserId: userId });
        return insertSession(tx, userId, at, { totpPending });
      });
      // The session this browser had before, whoever it belonged to.
      const previous = sessionTokenHash(request.headers.cookie);
      if (previous !== undefined) await deleteSession(database, previous);
      return reply
        .header('set-cookie', sessionCookie(session, at))
        .send({ totpRequired: session.totpPending });
    },
  );

  app.post(
    '/logout',
    {
      config: {
        access: {
          kind: 'account',
          reason: 'ends only the own session',
          pendingTotp: true,
          adminWithoutTotp: true,
        },
      },
    },
    async (request, reply) => {
      logoutBody.parse(request.body ?? {});
      const { tokenHash, userId } = sessionOf(request);
      await deleteSession(database, tokenHash);
      await database.withUser(userId, (tx) =>
        audit(tx, 'auth.logged_out', { actorUserId: userId }),
      );
      return reply.code(204).header('set-cookie', clearedSessionCookie).send();
    },
  );

  app.get(
    '/session',
    {
      config: {
        access: { kind: 'account', reason: 'shows only the own account', adminWithoutTotp: true },
      },
    },
    async (request) => {
      const { userId, expiresAt } = sessionOf(request);
      return database.withUser(userId, async (tx) => {
        const [user] = await tx
          .select({ id: users.id, username: users.username, displayName: users.displayName })
          .from(users)
          .where(eq(users.id, userId));
        if (user === undefined) throw unauthorized();
        const [household] = await tx
          .select({ id: households.id, name: households.name, role: memberships.role })
          .from(memberships)
          .innerJoin(households, eq(households.id, memberships.householdId))
          .where(eq(memberships.userId, userId));
        return {
          user,
          household: household ?? null,
          totpEnabled: await isTotpEnabled(tx, userId),
          expiresAt: expiresAt.toISOString(),
        };
      });
    },
  );

  app.post(
    '/password',
    { config: { access: { kind: 'account', reason: 'changes only the own password' } } },
    async (request, reply) => {
      const body = changePasswordBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      const user = await database.withUser(userId, async (tx) => {
        const [row] = await tx
          .select({ id: users.id, username: users.username })
          .from(users)
          .where(eq(users.id, userId));
        return row && { ...row, hasTotp: await isTotpEnabled(tx, userId) };
      });
      if (user === undefined) throw unauthorized();
      checkNewPassword(body.newPassword, user.username);
      // Not in the route registry: an account without TOTP cannot step up. Turning TOTP on in
      // the meantime ends this session, and then it cannot be rotated below.
      if (user.hasTotp && !isSteppedUp(session, now())) {
        throw new ApiError(403, 'step_up_required');
      }
      const wrong = (): ApiError => new ApiError(403, 'wrong_password');
      const account = await passwordCheck.verifyOwn(user, body.currentPassword);
      if (account === undefined) throw wrong();
      const passwordHash = await passwords.hash(normalizePassword(body.newPassword));
      const at = now();
      const rotated = await database.withUser(userId, async (tx) => {
        await lockAccount(tx, userId);
        const changed = await tx
          .update(userCredentials)
          .set({ passwordHash, updatedAt: at })
          .where(
            and(
              eq(userCredentials.userId, userId),
              eq(userCredentials.passwordHash, account.passwordHash),
            ),
          )
          .returning({ userId: userCredentials.userId });
        // Another change was faster, so the password given here is no longer the current one.
        if (changed.length === 0) throw wrong();
        await forgetWrongCodes(tx, userId);
        await deleteOtherSessions(tx, session);
        await audit(tx, 'auth.password_changed', { actorUserId: userId });
        // Somebody may hold a copy of this very cookie: that is often why a password is changed.
        const fresh = await rotateSession(tx, session, at);
        if (fresh === undefined) throw unauthorized();
        return fresh;
      });
      return reply.code(204).header('set-cookie', sessionCookie(rotated, at)).send();
    },
  );
}
