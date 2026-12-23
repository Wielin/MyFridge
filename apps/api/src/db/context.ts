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
type Work<T> = (tx: Tx) => Promise<T>;

export interface Database {
  withHousehold: <T>(
    householdId: string,
    userId: string,
    fn: (tx: Tx, member: Member) => Promise<T>,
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
}

export class NotAMemberError extends Error {
  constructor() {
    super('user is not a member of this household');
    this.name = 'NotAMemberError';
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
  | 'app.founder_code_hash';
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
    withHousehold: (householdId, userId, fn) =>
      run(
        () => ({
          'app.household_id': uuid(householdId, 'householdId'),
          'app.user_id': uuid(userId, 'userId'),
        }),
        async (tx) => {
          // Visible through memberships_select (own membership). No row: not a member.
          const [membership] = await tx
            .select({ role: schema.memberships.role })
            .from(schema.memberships)
            .where(
              and(
                eq(schema.memberships.householdId, householdId.toLowerCase()),
                eq(schema.memberships.userId, userId.toLowerCase()),
              ),
            );
          if (membership === undefined) throw new NotAMemberError();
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
  };
}
