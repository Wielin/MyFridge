// Test data (PLAN F1.3): factories and the fixture "two households, each with an admin and a
// member". Seeding runs as the superuser, which is not subject to RLS, so fixtures never depend
// on the policies they are used to test.
import { createHash, randomBytes } from 'node:crypto';
import type { Sql } from 'postgres';

let sequence = 0;
/** Unique, valid login name (SPEC A-1: lower case, digits, `.`, `_`, `-`, 3-32 characters). */
const uniqueName = (prefix: string): string =>
  `${prefix}${String(++sequence)}${randomBytes(3).toString('hex')}`;

export interface UserRow {
  id: string;
  username: string;
  displayName: string;
}

export interface HouseholdRow {
  id: string;
  name: string;
}

export interface SessionRow {
  token: Buffer;
  tokenHash: Buffer;
  userId: string;
}

export async function createUser(
  admin: Sql,
  overrides: Partial<{ username: string; displayName: string; passwordHash: string }> = {},
): Promise<UserRow> {
  const username = overrides.username ?? uniqueName('user');
  const displayName = overrides.displayName ?? `Użytkownik ${username}`;
  const [row] = await admin<{ id: string }[]>`
    insert into users (username, display_name) values (${username}, ${displayName}) returning id`;
  if (row === undefined) throw new Error('createUser: no row');
  await admin`
    insert into user_credentials (user_id, password_hash)
    values (${row.id}, ${overrides.passwordHash ?? 'argon2id-test-hash'})`;
  return { id: row.id, username, displayName };
}

export async function createHousehold(
  admin: Sql,
  overrides: Partial<{ name: string }> = {},
): Promise<HouseholdRow> {
  const name = overrides.name ?? `Dom ${uniqueName('h')}`;
  const [row] = await admin<{ id: string }[]>`
    insert into households (name) values (${name}) returning id`;
  if (row === undefined) throw new Error('createHousehold: no row');
  return { id: row.id, name };
}

export async function addMember(
  admin: Sql,
  householdId: string,
  userId: string,
  role: 'admin' | 'member',
): Promise<void> {
  await admin`
    insert into memberships (household_id, user_id, role) values (${householdId}, ${userId}, ${role})`;
}

export async function createSession(admin: Sql, userId: string): Promise<SessionRow> {
  const token = randomBytes(32);
  const tokenHash = createHash('sha256').update(token).digest();
  await admin`
    insert into sessions (token_hash, user_id, expires_at)
    values (${tokenHash}, ${userId}, now() + interval '1 day')`;
  return { token, tokenHash, userId };
}

export async function createAuditEvent(
  admin: Sql,
  householdId: string | null,
  overrides: Partial<{ eventType: string; occurredAt: Date }> = {},
): Promise<string> {
  const [row] = await admin<{ id: string }[]>`
    insert into audit_events (household_id, event_type, occurred_at)
    values (${householdId}, ${overrides.eventType ?? 'test.event'},
            ${overrides.occurredAt ?? new Date()})
    returning id`;
  if (row === undefined) throw new Error('createAuditEvent: no row');
  return row.id;
}

/** A founder code (D20) that is valid for an hour; only its hash exists. */
export async function createFounderCode(admin: Sql): Promise<Buffer> {
  const codeHash = randomBytes(32);
  await admin`
    insert into founder_codes (code_hash, expires_at)
    values (${codeHash}, now() + interval '1 hour')`;
  return codeHash;
}

/** The right to create a household (D-F2-3), as registration gives it. */
export async function createHouseholdGrant(admin: Sql, userId: string): Promise<void> {
  await admin`insert into household_grants (user_id) values (${userId})`;
}

/** A counter of failed logins (A-2); returns its key. */
export async function createLoginAttempts(
  admin: Sql,
  username: string,
  lastFailureAt: Date = new Date(),
): Promise<Buffer> {
  const keyHash = createHash('sha256').update(username).digest();
  await admin`
    insert into login_attempts (key_hash, failures, last_failure_at)
    values (${keyHash}, 3, ${lastFailureAt})`;
  return keyHash;
}

/** TOTP that is on, with one backup code; random bytes of the right length (PLAN F2.3). */
export async function createTotp(admin: Sql, userId: string): Promise<void> {
  await admin`
    insert into totp_credentials (user_id, secret, last_used_step)
    values (${userId}, ${randomBytes(48)}, 1)`;
  await admin`
    insert into backup_codes (user_id, code_hash) values (${userId}, ${randomBytes(32)})`;
}

/**
 * An invitation (A-6), valid for an hour unless `expiresAt` says otherwise; only its hash exists.
 * Using or revoking one deletes the row, like a founder code.
 */
export async function createInvitation(
  admin: Sql,
  householdId: string,
  expiresAt: Date = new Date(Date.now() + 60 * 60 * 1000),
): Promise<{ id: string; tokenHash: Buffer }> {
  const tokenHash = randomBytes(32);
  const createdAt = new Date(expiresAt.getTime() - 24 * 60 * 60 * 1000);
  const [row] = await admin<{ id: string }[]>`
    insert into invitations (household_id, token_hash, created_at, expires_at)
    values (${householdId}, ${tokenHash}, ${createdAt}, ${expiresAt}) returning id`;
  if (row === undefined) throw new Error('createInvitation: no row');
  return { id: row.id, tokenHash };
}

/** A reset code (A-9) for a member, valid for 10 minutes; only its hash exists. */
export async function createResetCode(
  admin: Sql,
  householdId: string,
  userId: string,
): Promise<Buffer> {
  const codeHash = randomBytes(32);
  await admin`
    insert into password_reset_codes (user_id, household_id, code_hash, created_at, expires_at)
    values (${userId}, ${householdId}, ${codeHash}, now(), now() + interval '10 minutes')`;
  return codeHash;
}

export interface HouseholdFixture {
  household: HouseholdRow;
  admin: UserRow;
  member: UserRow;
  sessions: { admin: SessionRow; member: SessionRow };
  auditEventId: string;
}

async function household(admin: Sql, label: string): Promise<HouseholdFixture> {
  const row = await createHousehold(admin, { name: `Dom ${label}` });
  const householdAdmin = await createUser(admin, { username: uniqueName(`admin${label}`) });
  const member = await createUser(admin, { username: uniqueName(`member${label}`) });
  await addMember(admin, row.id, householdAdmin.id, 'admin');
  await addMember(admin, row.id, member.id, 'member');
  for (const { id, username } of [householdAdmin, member]) {
    await createHouseholdGrant(admin, id);
    await createLoginAttempts(admin, username);
    await createTotp(admin, id);
  }
  return {
    household: row,
    admin: householdAdmin,
    member,
    sessions: {
      admin: await createSession(admin, householdAdmin.id),
      member: await createSession(admin, member.id),
    },
    auditEventId: await createAuditEvent(admin, row.id),
  };
}

/**
 * Households A and B, each with an admin, a member, their sessions, rights to create a household,
 * login counters, TOTP and one audit event.
 */
export async function twoHouseholds(
  admin: Sql,
): Promise<{ a: HouseholdFixture; b: HouseholdFixture }> {
  return { a: await household(admin, 'a'), b: await household(admin, 'b') };
}
