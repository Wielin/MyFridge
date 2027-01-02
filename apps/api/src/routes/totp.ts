// The second step of the login, setting TOTP up and the step-up before sensitive actions
// (SPEC A-3, A-4; PLAN F2.3, ADR 0008).
import { codeBody, emptyBody, stepUpBody, totpSetupBody } from '@myfridge/schemas';
import { eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import type { Tx } from '../db/context.ts';
import { users } from '../db/schema.ts';
import { ApiError, unauthorized } from '../errors.ts';
import { audit, forgetOwnAttempts, sessionOf, type Services } from '../services.ts';
import {
  deleteOtherSessions,
  isSteppedUp,
  lockSession,
  rotateSession,
  sessionCookie,
} from '../sessions.ts';
import { refuseLockedPhone, renewBackupCodes } from '../totp.ts';

async function ownAccount(tx: Tx, userId: string): Promise<{ id: string; username: string }> {
  const [user] = await tx
    .select({ id: users.id, username: users.username })
    .from(users)
    .where(eq(users.id, userId));
  if (user === undefined) throw unauthorized();
  return user;
}

export function totpRoutes(app: FastifyInstance, services: Services): void {
  const { database, now, passwordCheck, totp } = services;

  app.post(
    '/login/totp',
    {
      config: {
        access: { kind: 'account', reason: 'finishes the own login', pendingTotp: true },
      },
    },
    async (request, reply) => {
      const { code } = codeBody.parse(request.body ?? {});
      const session = sessionOf(request);
      if (!session.totpPending) throw unauthorized();
      const { userId } = session;
      const at = now();
      const full = await database.withUser(userId, async (tx) => {
        await lockSession(tx, session);
        if (!(await totp.useCode(tx, userId, code, at))) return undefined;
        const rotated = await rotateSession(tx, session, at);
        // Signed out in the meantime. The whole transaction is undone, so the code stays unused.
        if (rotated === undefined) throw unauthorized();
        await audit(tx, 'auth.login_succeeded', { actorUserId: userId });
        return rotated;
      });
      if (full === undefined) throw new ApiError(401, 'invalid_code');
      return reply.header('set-cookie', sessionCookie(full, at)).send({ ok: true });
    },
  );

  app.post(
    '/step-up',
    { config: { access: { kind: 'account', reason: 'confirms the own identity again' } } },
    async (request, reply) => {
      const { password, code } = stepUpBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      // The same for a wrong password and a wrong code.
      const failed = (): ApiError => new ApiError(403, 'step_up_failed');
      const account = await database.withUser(userId, async (tx) => {
        await refuseLockedPhone(tx, userId, code);
        return ownAccount(tx, userId);
      });
      const verified = await passwordCheck.verifyOwn(account, password, { thenCode: true });
      if (verified === undefined) {
        await database.withUser(userId, (tx) =>
          audit(tx, 'auth.step_up_failed', { actorUserId: userId }),
        );
        throw failed();
      }
      const at = now();
      const raised = await database.withUser(userId, async (tx) => {
        await lockSession(tx, session);
        if (!(await totp.useCode(tx, userId, code, at))) return undefined;
        await forgetOwnAttempts(tx);
        // New rights, new identifier (A-1): a copy of the cookie does not get them.
        const rotated = await rotateSession(tx, session, at, { steppedUpAt: at });
        if (rotated === undefined) throw unauthorized();
        await audit(tx, 'auth.stepped_up', { actorUserId: userId });
        return rotated;
      });
      if (raised === undefined) throw failed();
      return reply.code(204).header('set-cookie', sessionCookie(raised, at)).send();
    },
  );

  app.post(
    '/totp/setup',
    {
      config: {
        access: {
          kind: 'account',
          reason: 'first setup of the own TOTP',
          adminWithoutTotp: true,
        },
      },
    },
    async (request) => {
      const { password } = totpSetupBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      const account = await database.withUser(userId, (tx) => ownAccount(tx, userId));
      // Without it a stolen session could put TOTP on another phone and lock the owner out.
      if ((await passwordCheck.verifyOwn(account, password)) === undefined) {
        throw new ApiError(403, 'wrong_password');
      }
      const setup = await database.withUser(userId, async (tx) => {
        await lockSession(tx, session);
        return totp.start(tx, account, false);
      });
      if (setup === undefined) throw new ApiError(409, 'totp_already_set');
      return setup;
    },
  );

  app.post(
    '/totp/replace',
    { config: { access: { kind: 'account', reason: 'moves the own TOTP', stepUp: true } } },
    async (request) => {
      emptyBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      const setup = await database.withUser(userId, async (tx) => {
        await lockSession(tx, session);
        return totp.start(tx, await ownAccount(tx, userId), true);
      });
      // A session cannot be stepped up without TOTP, so only a removal in between leads here.
      if (setup === undefined) throw new ApiError(409, 'no_totp_setup');
      return setup;
    },
  );

  app.post(
    '/totp/confirm',
    {
      config: {
        access: {
          kind: 'account',
          reason: 'turns on the own TOTP',
          adminWithoutTotp: true,
        },
      },
    },
    async (request, reply) => {
      const { code } = codeBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      const at = now();
      const done = await database.withUser(userId, async (tx) => {
        // A login that saw no TOTP stores its session before this goes on, so it ends below.
        await lockSession(tx, session);
        const confirmed = await totp.confirm(tx, userId, code, at, isSteppedUp(session, at));
        if (confirmed === undefined) return undefined;
        const { codes, replaced } = confirmed;
        // They were opened with the password alone, or with a phone that may be lost.
        await deleteOtherSessions(tx, session);
        const rotated = await rotateSession(tx, session, at);
        if (rotated === undefined) throw unauthorized();
        await audit(tx, replaced ? 'auth.totp_replaced' : 'auth.totp_enabled', {
          actorUserId: userId,
        });
        return { codes, session: rotated };
      });
      if (done === undefined) throw new ApiError(403, 'invalid_code');
      return reply
        .header('set-cookie', sessionCookie(done.session, at))
        .send({ backupCodes: done.codes });
    },
  );

  app.post(
    '/totp/backup-codes',
    { config: { access: { kind: 'account', reason: 'renews the own codes', stepUp: true } } },
    async (request) => {
      emptyBody.parse(request.body ?? {});
      const session = sessionOf(request);
      const { userId } = session;
      const codes = await database.withUser(userId, async (tx) => {
        await lockSession(tx, session);
        // Somebody may have come in with one of the old codes.
        await deleteOtherSessions(tx, session);
        await audit(tx, 'auth.backup_codes_renewed', { actorUserId: userId });
        return renewBackupCodes(tx, userId);
      });
      return { backupCodes: codes };
    },
  );
}
