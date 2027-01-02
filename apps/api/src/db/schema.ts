// Drizzle schema (PLAN F1.1, SPEC D1). Mirrors apps/api/migrations/*.sql, which are the source
// of truth for the database; tests/integration/db/schema-roles.test.ts fails on any drift.
import {
  bigint,
  boolean,
  customType,
  foreignKey,
  integer,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';

const bytea = customType<{ data: Buffer }>({ dataType: () => 'bytea' });
const createdAt = () => timestamp('created_at', { withTimezone: true }).notNull().defaultNow();

export const households = pgTable('households', {
  id: uuid('id').primaryKey().defaultRandom(),
  name: text('name').notNull(),
  createdAt: createdAt(),
});

export const users = pgTable('users', {
  id: uuid('id').primaryKey().defaultRandom(),
  username: text('username').notNull().unique(),
  displayName: text('display_name').notNull(),
  createdAt: createdAt(),
});

/** Kept apart from users: household members see each other's accounts, never the hashes. */
export const userCredentials = pgTable('user_credentials', {
  userId: uuid('user_id')
    .primaryKey()
    .references(() => users.id, { onDelete: 'cascade' }),
  passwordHash: text('password_hash').notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const memberships = pgTable(
  'memberships',
  {
    householdId: uuid('household_id')
      .notNull()
      .references(() => households.id, { onDelete: 'cascade' }),
    // Unique: one household per account (D22).
    userId: uuid('user_id')
      .notNull()
      .unique()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role', { enum: ['admin', 'member'] }).notNull(),
    createdAt: createdAt(),
  },
  (table) => [primaryKey({ columns: [table.householdId, table.userId] })],
);

export const sessions = pgTable('sessions', {
  tokenHash: bytea('token_hash').primaryKey(),
  userId: uuid('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  createdAt: createdAt(),
  lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  /** The password was right, the TOTP code is still missing (A-3). */
  totpPending: boolean('totp_pending').notNull().default(false),
  /** When the user confirmed their identity again in this session (A-4). */
  steppedUpAt: timestamp('stepped_up_at', { withTimezone: true }),
});

/** TOTP of an account (A-3): encrypted secrets, the last used code and wrong attempts. */
export const totpCredentials = pgTable('totp_credentials', {
  userId: uuid('user_id')
    .primaryKey()
    .references(() => users.id, { onDelete: 'cascade' }),
  secret: bytea('secret'),
  pendingSecret: bytea('pending_secret'),
  lastUsedStep: bigint('last_used_step', { mode: 'number' }),
  failures: integer('failures').notNull().default(0),
  failuresInARow: integer('failures_in_a_row').notNull().default(0),
  lastFailureAt: timestamp('last_failure_at', { withTimezone: true }),
  blockedUntil: timestamp('blocked_until', { withTimezone: true }),
});

/** Unused backup codes (A-3), only as hashes; using one deletes it. */
export const backupCodes = pgTable(
  'backup_codes',
  {
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    codeHash: bytea('code_hash').notNull(),
  },
  (table) => [primaryKey({ columns: [table.userId, table.codeHash] })],
);

/** One-time codes for household founders (D20), created by the CLI; only the hash is stored. */
export const founderCodes = pgTable('founder_codes', {
  codeHash: bytea('code_hash').primaryKey(),
  createdAt: createdAt(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
});

/** Links for new members (A-6); only the hash of the token. Using or revoking one deletes it. */
export const invitations = pgTable('invitations', {
  id: uuid('id').primaryKey().defaultRandom(),
  householdId: uuid('household_id')
    .notNull()
    .references(() => households.id, { onDelete: 'cascade' }),
  tokenHash: bytea('token_hash').notNull().unique(),
  createdAt: createdAt(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
});

/**
 * Codes for a forgotten password (A-9, A-10), one per account; only the hash. Using one deletes it,
 * and so does the end of the membership.
 */
export const passwordResetCodes = pgTable(
  'password_reset_codes',
  {
    userId: uuid('user_id').primaryKey(),
    householdId: uuid('household_id').notNull(),
    codeHash: bytea('code_hash').notNull().unique(),
    createdAt: createdAt(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    /** From the CLI: using the code also turns TOTP off. */
    clearsTotp: boolean('clears_totp').notNull().default(false),
  },
  (table) => [
    foreignKey({
      columns: [table.householdId, table.userId],
      foreignColumns: [memberships.householdId, memberships.userId],
    }).onDelete('cascade'),
  ],
);

/** The right to create one household, from registering with a founder code (D-F2-3). */
export const householdGrants = pgTable('household_grants', {
  userId: uuid('user_id')
    .primaryKey()
    .references(() => users.id, { onDelete: 'cascade' }),
  createdAt: createdAt(),
});

/** Failed logins per account name (A-2); the key is the SHA-256 of the username. */
export const loginAttempts = pgTable('login_attempts', {
  keyHash: bytea('key_hash').primaryKey(),
  failures: integer('failures').notNull(),
  lastFailureAt: timestamp('last_failure_at', { withTimezone: true }).notNull(),
  blockedUntil: timestamp('blocked_until', { withTimezone: true }),
});

export const auditEvents = pgTable('audit_events', {
  id: uuid('id').primaryKey().defaultRandom(),
  householdId: uuid('household_id'),
  actorUserId: uuid('actor_user_id'),
  eventType: text('event_type').notNull(),
  subjectId: uuid('subject_id'),
  occurredAt: timestamp('occurred_at', { withTimezone: true }).notNull().defaultNow(),
});
