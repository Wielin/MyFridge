// The only way to the database for application code (SPEC B-2, PLAN F1.2, ADR 0006). Every
// unit of work is one transaction that first sets its RLS context with
// set_config(..., is_local = true), so the context ends with the transaction and never leaks to
// the next user of a pooled connection (K2). Without a context every policy hides every row.
//
// Outside apps/api/src/db the driver, raw SQL and context settings are rejected by the linter
// (eslint.config.js), so this module is the single access point. It exports no client.
//
// Contexts (policies in apps/api/migrations/0002_rls.sql and later):
//   withHousehold     a member acting in one household; membership and role are read from the
//                     database first, a non-member is refused before any work runs
//   withNewHousehold  a signed-in user creating a household and becoming its admin (A-5),
//                     optionally with a founder code to use up
//   withUser          a signed-in user before choosing a household: own memberships
//   withLogin         password check: exactly the account with that login and its counter
//   withSession       session lookup by token hash: exactly that session
//   withFounderCode   founder code by its hash: exactly that code (D20)
//   withRegistration  a new account and the founder code it uses up, in one transaction (A-1)
//   withInvitation    an invitation by the hash of its token: exactly that one (A-6)
//   withJoining       a signed-in user joining the household of an invitation
//   withInvitedRegistration  a new account joining the household of an invitation
//   withPasswordReset a person with a reset code: that code and the account it was made for (A-9)
//   withAdminReset    the CLI making a reset code for an admin of a household (A-10)
import { randomUUID } from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import { drizzle, type PostgresJsDatabase } from 'drizzle-orm/postgres-js';
import type { Sql } from 'postgres';
import * as schema from './schema.ts';

export type Tx = Parameters<Parameters<PostgresJsDatabase<typeof schema>['transaction']>[0]>[0];
export type Role = 'admin' | 'member';
export interface Member {
  householdId: string;
  userId: string;
  role: Role;
}
export type Invitation = typeof schema.invitations.$inferSelect;
export type ResetCode = typeof schema.passwordResetCodes.$inferSelect;
type Work<T> = (tx: Tx) => Promise<T>;

export interface HouseholdOptions {
  /**
   * For changes of members, roles and invitations: one at a time per household. The role is read
   * after the wait, so two admins cannot act on each other at once (A-7).
   */
  exclusive?: boolean;
}

export interface Database {
  withHousehold: <T>(
    householdId: string,
    userId: string,
    fn: (tx: Tx, member: Member) => Promise<T>,
    options?: HouseholdOptions,
  ) => Promise<T>;
  withNewHousehold: <T>(
    userId: string,
    fn: (tx: Tx, householdId: string) => Promise<T>,
    founderCodeHash?: Uint8Array,
  ) => Promise<T>;
  withUser: <T>(userId: string, fn: Work<T>) => Promise<T>;
  withLogin: <T>(username: string, fn: Work<T>) => Promise<T>;
  withSession: <T>(tokenHash: Uint8Array, fn: Work<T>) => Promise<T>;
  withFounderCode: <T>(codeHash: Uint8Array, fn: Work<T>) => Promise<T>;
  withRegistration: <T>(
    username: string,
    codeHash: Uint8Array,
    fn: (tx: Tx, userId: string) => Promise<T>,
  ) => Promise<T>;
  withInvitation: <T>(tokenHash: Uint8Array, fn: Work<T>) => Promise<T>;
  /**
   * Both joining contexts refuse a token without an invitation (InvitationNotFoundError) before
   * any work runs, and hold the household exclusively. Whether the invitation has expired is
   * for the caller to check.
   */
  withJoining: <T>(
    userId: string,
    tokenHash: Uint8Array,
    fn: (tx: Tx, invitation: Invitation) => Promise<T>,
  ) => Promise<T>;
  withInvitedRegistration: <T>(
    username: string,
    tokenHash: Uint8Array,
    fn: (tx: Tx, userId: string, invitation: Invitation) => Promise<T>,
  ) => Promise<T>;
  /**
   * Refuses a code that was not made for the account with this login (ResetCodeNotFoundError)
   * before any work runs; then acts as that account and holds its household exclusively. Whether
   * the code has expired is for the caller to check.
   */
  withPasswordReset: <T>(
    username: string,
    codeHash: Uint8Array,
    fn: (tx: Tx, code: ResetCode) => Promise<T>,
  ) => Promise<T>;
  /** Only for the CLI. Refuses anybody but an admin of a household (NotAnAdminError). */
  withAdminReset: <T>(
    username: string,
    fn: (tx: Tx, admin: { householdId: string; userId: string }) => Promise<T>,
  ) => Promise<T>;
}

export class NotAMemberError extends Error {
  constructor() {
    super('user is not a member of this household');
    this.name = 'NotAMemberError';
  }
}

export class InvitationNotFoundError extends Error {
  constructor() {
    super('there is no invitation with this token');
    this.name = 'InvitationNotFoundError';
  }
}

export class ResetCodeNotFoundError extends Error {
  constructor() {
    super('there is no such reset code for this account');
    this.name = 'ResetCodeNotFoundError';
  }
}

export class NotAnAdminError extends Error {
  constructor() {
    super('no admin of a household has this login');
    this.name = 'NotAnAdminError';
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Same rule as the users.username CHECK constraint (SPEC A-1). */
const USERNAME = /^[a-z0-9][a-z0-9._-]{2,31}$/;

type Setting =
  | 'app.household_id'
  | 'app.household_role'
  | 'app.user_id'
  | 'app.login_username'
  | 'app.session_token_hash'
  | 'app.founder_code_hash'
  | 'app.invitation_token_hash'
  | 'app.reset_code_hash'
  | 'app.admin_reset_user_id';
type Settings = Partial<Record<Setting, string>>;

function uuid(value: string, what: string): string {
  if (!UUID.test(value)) throw new TypeError(`${what} must be a UUID`);
  return value.toLowerCase();
}

/** A SHA-256 hash as the hex text the SQL accessors decode. */
function sha256Hex(value: Uint8Array, what: string): string {
  if (value.length !== 32) throw new TypeError(`${what} must be 32 bytes`);
  return Buffer.from(value).toString('hex');
}

function loginName(value: string): string {
  if (!USERNAME.test(value)) throw new TypeError('invalid username');
  return value;
}

async function apply(tx: Tx, settings: Settings): Promise<void> {
  for (const [name, value] of Object.entries(settings)) {
    // is_local = true: SET LOCAL semantics, undone at COMMIT or ROLLBACK.
    await tx.execute(sql`select set_config(${name}, ${value}, true)`);
  }
}

/**
 * One change of members at a time per household, until the end of the transaction. An advisory
 * lock, because a plain member or an invited person may not lock the row of the household. It is
 * always taken before the lock of an account (lockSession), so the two never deadlock.
 */
async function lockHousehold(tx: Tx, householdId: string): Promise<void> {
  await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${householdId}, 0))`);
}

/**
 * One change of the sessions of an account at a time, until the end of the transaction. An
 * advisory lock, because an admin who ends the sessions of a member may not lock their row. After
 * the lock of the household. Only somebody who holds the household takes two of these.
 */
export async function lockAccount(tx: Tx, userId: string): Promise<void> {
  await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${userId}, 1))`);
}

/** The invitation named in the context, with its household locked and set as the current one. */
async function enterInvitation(tx: Tx): Promise<Invitation> {
  const [found] = await tx.select().from(schema.invitations);
  if (found === undefined) throw new InvitationNotFoundError();
  await lockHousehold(tx, found.householdId);
  // Again: it may have been used or revoked during the wait.
  const [invitation] = await tx.select().from(schema.invitations);
  if (invitation === undefined) throw new InvitationNotFoundError();
  await apply(tx, { 'app.household_id': invitation.householdId });
  return invitation;
}

/** The code named in the context, with the household of its owner locked. */
async function enterPasswordReset(tx: Tx): Promise<ResetCode> {
  const [found] = await tx.select().from(schema.passwordResetCodes);
  if (found === undefined) throw new ResetCodeNotFoundError();
  await lockHousehold(tx, found.householdId);
  // Again: it may have been used or revoked during the wait.
  const [code] = await tx.select().from(schema.passwordResetCodes);
  if (code === undefined) throw new ResetCodeNotFoundError();
  await apply(tx, { 'app.user_id': code.userId });
  return code;
}

/** The admin with the login in the context, with the household locked and set as the current one. */
async function enterAdminReset(tx: Tx): Promise<{ householdId: string; userId: string }> {
  // The login context sees at most this one account.
  const [user] = await tx.select({ id: schema.users.id }).from(schema.users);
  if (user === undefined) throw new NotAnAdminError();
  const householdOfAdmin = async (): Promise<string> => {
    const [found] = await tx
      .select({ householdId: schema.memberships.householdId })
      .from(schema.memberships)
      .where(and(eq(schema.memberships.userId, user.id), eq(schema.memberships.role, 'admin')));
    if (found === undefined) throw new NotAnAdminError();
    return found.householdId;
  };
  await apply(tx, { 'app.user_id': user.id });
  await lockHousehold(tx, await householdOfAdmin());
  // Again: the role may have changed during the wait.
  const householdId = await householdOfAdmin();
  // Nobody has signed in, so the rights of the account itself end here, with those of its login.
  await apply(tx, {
    'app.user_id': '',
    'app.login_username': '',
    'app.household_id': householdId,
    'app.admin_reset_user_id': user.id,
  });
  return { householdId, userId: user.id };
}

export function createDatabase(client: Sql): Database {
  const db = drizzle(client, { schema });

  /** Validates the inputs first (no query at all on bad input), then runs one transaction. */
  const run = <T>(settings: () => Settings, fn: Work<T>): Promise<T> => {
    let values: Settings;
    try {
      values = settings();
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
    return db.transaction(async (tx) => {
      await apply(tx, values);
      return fn(tx);
    });
  };

  return {
    withHousehold: (householdId, userId, fn, { exclusive = false } = {}) =>
      run(
        () => ({
          'app.household_id': uuid(householdId, 'householdId'),
          'app.user_id': uuid(userId, 'userId'),
        }),
        async (tx) => {
          // Visible through memberships_select (own membership). No row: not a member.
          const ownMembership = async (): Promise<{ role: Role }> => {
            const [found] = await tx
              .select({ role: schema.memberships.role })
              .from(schema.memberships)
              .where(
                and(
                  eq(schema.memberships.householdId, householdId.toLowerCase()),
                  eq(schema.memberships.userId, userId.toLowerCase()),
                ),
              );
            if (found === undefined) throw new NotAMemberError();
            return found;
          };
          // Before the lock, so that a stranger cannot hold up the changes of a household.
          let membership = await ownMembership();
          if (exclusive) {
            await lockHousehold(tx, householdId.toLowerCase());
            // Again: the role may have changed during the wait.
            membership = await ownMembership();
          }
          await apply(tx, { 'app.household_role': membership.role });
          return fn(tx, {
            householdId: householdId.toLowerCase(),
            userId: userId.toLowerCase(),
            role: membership.role,
          });
        },
      ),
    withNewHousehold: (userId, fn, founderCodeHash) => {
      const householdId = randomUUID();
      return run(
        () => ({
          'app.household_id': householdId,
          'app.household_role': 'admin',
          'app.user_id': uuid(userId, 'userId'),
          ...(founderCodeHash === undefined
            ? {}
            : { 'app.founder_code_hash': sha256Hex(founderCodeHash, 'founder code hash') }),
        }),
        (tx) => fn(tx, householdId),
      );
    },
    withUser: (userId, fn) => run(() => ({ 'app.user_id': uuid(userId, 'userId') }), fn),
    withLogin: (username, fn) => run(() => ({ 'app.login_username': loginName(username) }), fn),
    withSession: (tokenHash, fn) =>
      run(() => ({ 'app.session_token_hash': sha256Hex(tokenHash, 'session token hash') }), fn),
    withFounderCode: (codeHash, fn) =>
      run(() => ({ 'app.founder_code_hash': sha256Hex(codeHash, 'founder code hash') }), fn),
    withRegistration: (username, codeHash, fn) => {
      // The id exists before the row, so the account is the author of its own audit event.
      const userId = randomUUID();
      return run(
        () => ({
          'app.login_username': loginName(username),
          'app.founder_code_hash': sha256Hex(codeHash, 'founder code hash'),
          'app.user_id': userId,
        }),
        (tx) => fn(tx, userId),
      );
    },
    withInvitation: (tokenHash, fn) =>
      run(() => ({ 'app.invitation_token_hash': sha256Hex(tokenHash, 'invitation hash') }), fn),
    withJoining: (userId, tokenHash, fn) =>
      run(
        () => ({
          'app.user_id': uuid(userId, 'userId'),
          'app.invitation_token_hash': sha256Hex(tokenHash, 'invitation hash'),
        }),
        async (tx) => fn(tx, await enterInvitation(tx)),
      ),
    withInvitedRegistration: (username, tokenHash, fn) => {
      const userId = randomUUID();
      return run(
        () => ({
          'app.login_username': loginName(username),
          'app.user_id': userId,
          'app.invitation_token_hash': sha256Hex(tokenHash, 'invitation hash'),
        }),
        async (tx) => fn(tx, userId, await enterInvitation(tx)),
      );
    },
    withPasswordReset: (username, codeHash, fn) =>
      run(
        () => ({
          'app.login_username': loginName(username),
          'app.reset_code_hash': sha256Hex(codeHash, 'reset code hash'),
        }),
        async (tx) => fn(tx, await enterPasswordReset(tx)),
      ),
    withAdminReset: (username, fn) =>
      run(
        () => ({ 'app.login_username': loginName(username) }),
        async (tx) => fn(tx, await enterAdminReset(tx)),
      ),
  };
}
