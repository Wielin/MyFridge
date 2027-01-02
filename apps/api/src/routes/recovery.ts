// A forgotten password and deleting the own account (SPEC A-9, A-10, A-11, A-7; PLAN F2.5;
// ADR 0010). The code itself comes from an admin (members.ts) or from the CLI.
import { deleteAccountBody, resetPasswordBody } from '@myfridge/schemas';
import { eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import {
  lockAccount,
  ResetCodeNotFoundError,
  type Member,
  type ResetCode,
  type Tx,
} from '../db/context.ts';
import { memberships, passwordResetCodes, sessions, userCredentials, users } from '../db/schema.ts';
import { ApiError, invalidResetCode, unauthorized } from '../errors.ts';
import { releaseAdmin } from '../membership.ts';
import { checkNewPassword, normalizePassword } from '../password.ts';
import { resetCodeHash } from '../reset-codes.ts';
import { audit, sessionOf, type Services } from '../services.ts';
import { clearedSessionCookie, isSteppedUp, lockSession } from '../sessions.ts';
import { forgetWrongCodes, isTotpEnabled, turnTotpOff } from '../totp.ts';

export function recoveryRoutes(app: FastifyInstance, services: Services): void {
  const { database, now, passwords, passwordCheck } = services;

  app.post(
    '/password/reset',
    {
      config: {
        access: { kind: 'public', reason: 'the password is forgotten; needs a reset code (A-9)' },
      },
    },
    async (request, reply) => {
      const { username, code, newPassword } = resetPasswordBody.parse(request.body ?? {});
      checkNewPassword(newPassword, username);
      const codeHash = resetCodeHash(code);
      const isUsable = ({ expiresAt }: ResetCode): boolean => expiresAt > now();

      // Before hashing: without a code nobody makes the server work.
      const usable = await passwordCheck.limited(username, request.ip, async () => {
        try {
          const found = await database.withPasswordReset(username, codeHash, (_tx, row) =>
            Promise.resolve(row),
          );
          return isUsable(found) ? true : undefined;
        } catch (error) {
          if (error instanceof ResetCodeNotFoundError) return undefined;
          throw error;
        }
      });
      if (usable === undefined) {
        await database.withLogin(username, (tx) => audit(tx, 'auth.password_reset_failed'));
        throw invalidResetCode();
      }
      const passwordHash = await passwords.hash(normalizePassword(newPassword));

      await database.withPasswordReset(username, codeHash, async (tx, row) => {
        const { userId, clearsTotp } = row;
        // Waits for a login that is just storing its session, which then ends with the others.
        await lockAccount(tx, userId);
        // After every wait, or it could expire during one.
        if (!isUsable(row)) throw invalidResetCode();
        await tx.delete(passwordResetCodes).where(eq(passwordResetCodes.userId, userId));
        await tx
          .update(userCredentials)
          .set({ passwordHash, updatedAt: now() })
          .where(eq(userCredentials.userId, userId));
        if (clearsTotp) await turnTotpOff(tx, userId);
        else await forgetWrongCodes(tx, userId);
        await tx.delete(sessions).where(eq(sessions.userId, userId));
        await audit(tx, 'auth.password_reset', { actorUserId: userId });
      });
      return reply.code(204).send();
    },
  );

  app.delete(
    '/account',
    { config: { access: { kind: 'account', reason: 'deletes only the own account (A-11)' } } },
    async (request, reply) => {
      const { password } = deleteAccountBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      const user = await database.withUser(userId, async (tx) => {
        const [row] = await tx
          .select({ username: users.username, householdId: memberships.householdId })
          .from(users)
          .leftJoin(memberships, eq(memberships.userId, users.id))
          .where(eq(users.id, userId));
        return row && { ...row, hasTotp: await isTotpEnabled(tx, userId) };
      });
      if (user === undefined) throw unauthorized();
      // Not in the route registry: an account without TOTP cannot step up. Turning TOTP on in
      // the meantime ends this session, which lockSession notices below.
      if (user.hasTotp && !isSteppedUp(session, now())) {
        throw new ApiError(403, 'step_up_required');
      }
      const account = await passwordCheck.verifyOwn(
        { id: userId, username: user.username },
        password,
      );
      if (account === undefined) throw new ApiError(403, 'wrong_password');

      const remove = async (tx: Tx, member?: Member): Promise<void> => {
        await lockSession(tx, session);
        // Again, now that nothing can change it: creating a household in another browser leaves this
        // session alive, and that household must not lose its only admin.
        const [current] = await tx
          .select({ householdId: memberships.householdId })
          .from(memberships)
          .where(eq(memberships.userId, userId));
        if ((current?.householdId ?? null) !== user.householdId) {
          throw new ApiError(409, 'household_changed');
        }
        if (member?.role === 'admin') await releaseAdmin(tx, member, now());
        await audit(tx, 'account.deleted', {
          actorUserId: userId,
          ...(member === undefined ? {} : { householdId: member.householdId }),
        });
        // Everything else about the account goes with it (ON DELETE CASCADE).
        await tx.delete(users).where(eq(users.id, userId));
      };
      if (user.householdId === null) await database.withUser(userId, (tx) => remove(tx));
      else await database.withHousehold(user.householdId, userId, remove, { exclusive: true });
      await passwordCheck.forgetLogin(user.username);
      return reply.code(204).header('set-cookie', clearedSessionCookie).send();
    },
  );
}
