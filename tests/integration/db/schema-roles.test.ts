// PLAN F1.1: schema and database roles (SPEC B-2, D-4, D1). Real PostgreSQL 16, no mocks.
// The app role is checked straight in pg_catalog (helpers/role-check.ts), independently of the
// bootstrap code that creates it.
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { is } from 'drizzle-orm';
import { getTableConfig, PgTable } from 'drizzle-orm/pg-core';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createDatabase, type Database } from '../../../apps/api/src/db/context.ts';
import { migrate, MIGRATIONS_DIR } from '../../../apps/api/src/db/migrate.ts';
import { bootstrapRoles } from '../../../apps/api/src/db/roles.ts';
import * as schema from '../../../apps/api/src/db/schema.ts';
import { auditEvents, sessions } from '../../../apps/api/src/db/schema.ts';
import { createTestDatabase, errorOf, useTestDatabase, type TestDatabase } from '../helpers/db.ts';
import { roleProblems } from '../helpers/role-check.ts';

const TABLES = [
  'audit_events',
  'backup_codes',
  'founder_codes',
  'household_grants',
  'households',
  'invitations',
  'login_attempts',
  'memberships',
  'password_reset_codes',
  'sessions',
  'totp_credentials',
  'user_credentials',
  'users',
];
const migrationNames = (): string[] =>
  readdirSync(MIGRATIONS_DIR)
    .filter((name) => name.endsWith('.sql'))
    .sort()
    .map((name) => name.replace(/\.sql$/, ''));

const publicTables = async (db: TestDatabase): Promise<string[]> =>
  (
    await db.admin<{ table_name: string }[]>`
      select table_name from information_schema.tables
      where table_schema = 'public' order by table_name`
  ).map((row) => row.table_name);

/** A copy of the migrations in a temp dir, so a test can add or edit files. */
function migrationsCopy(): { dir: string; remove: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'myfridge-migrations-'));
  cpSync(MIGRATIONS_DIR, dir, { recursive: true });
  return {
    dir,
    remove: () => {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe('[F1.1][B-2] migrations', () => {
  const dbs: TestDatabase[] = [];
  const fresh = async (): Promise<TestDatabase> => {
    const db = await createTestDatabase();
    dbs.push(db);
    return db;
  };
  afterAll(async () => {
    await Promise.all(dbs.map((db) => db.end()));
  });

  it('[F1.1][B-2] apply to an empty database as myfridge_owner, then are a no-op', async () => {
    const db = await fresh();
    expect(await publicTables(db)).toEqual([]);
    expect(migrationNames().length).toBeGreaterThan(0);

    expect(await migrate(db.owner)).toEqual(migrationNames());
    expect(await publicTables(db)).toEqual(expect.arrayContaining(TABLES));
    expect(await migrate(db.owner)).toEqual([]);
  });

  it('[F1.1][B-2] refuse to run as a superuser (tables would not belong to myfridge_owner)', async () => {
    const db = await fresh();
    expect(await errorOf(migrate(db.admin))).toMatch(/superuser/i);
    expect(await publicTables(db)).toEqual([]);
  });

  it('[F1.1][B-2] a failing migration is rolled back and not recorded', async () => {
    const db = await fresh();
    const copy = migrationsCopy();
    try {
      writeFileSync(
        join(copy.dir, '9999_broken.sql'),
        'create table f11_partial (id int);\nselect 1 / 0;\n',
      );
      expect(await errorOf(migrate(db.owner, copy.dir))).toMatch(/division by zero/);
      expect(await publicTables(db)).not.toContain('f11_partial');
      // The good migrations before it stay applied; the broken one is not recorded.
      const journal = await db.admin<{ version: string }[]>`
        select version from schema_migrations order by version`;
      expect(journal.map((row) => row.version)).toEqual(migrationNames());
    } finally {
      copy.remove();
    }
  });

  it('[F1.1][B-2] an applied migration that was edited stops the runner', async () => {
    const db = await fresh();
    const copy = migrationsCopy();
    try {
      await migrate(db.owner, copy.dir);
      const first = join(copy.dir, `${migrationNames()[0] ?? ''}.sql`);
      writeFileSync(first, `${readFileSync(first, 'utf8')}\n-- edited after release\n`);
      expect(await errorOf(migrate(db.owner, copy.dir))).toMatch(/changed/i);
    } finally {
      copy.remove();
    }
  });

  it('[F1.1][B-2] refuse to run as a role with BYPASSRLS', async () => {
    const db = await fresh();
    await db.admin`alter role myfridge_owner bypassrls`;
    try {
      expect(await errorOf(migrate(db.owner))).toMatch(/BYPASSRLS/);
      expect(await publicTables(db)).toEqual([]);
    } finally {
      await db.admin`alter role myfridge_owner nobypassrls`;
    }
  });

  it('[F1.1][B-2] an applied migration whose file is gone stops the runner', async () => {
    const db = await fresh();
    const copy = migrationsCopy();
    try {
      writeFileSync(join(copy.dir, '9998_extra.sql'), 'select 1;\n');
      await migrate(db.owner, copy.dir);
      rmSync(join(copy.dir, '9998_extra.sql'));
      expect(await errorOf(migrate(db.owner, copy.dir))).toMatch(/9998_extra.*missing/);
    } finally {
      copy.remove();
    }
  });
});

describe('[F1.1][B-2] database roles', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  beforeAll(() => {
    db = getDb();
  });

  it('[F1.1][B-2] myfridge_app has no BYPASSRLS, no other elevated attribute and owns nothing', async () => {
    const [role] = await db.admin<{ rolbypassrls: boolean; rolsuper: boolean }[]>`
      select rolbypassrls, rolsuper from pg_roles where rolname = 'myfridge_app'`;
    expect(role).toEqual({ rolbypassrls: false, rolsuper: false });
    expect(await roleProblems(db.admin, 'myfridge_app')).toEqual([]);
  });

  it('[F1.1][B-2] every table belongs to myfridge_owner, which is not a superuser', async () => {
    const owners = await db.admin<{ tablename: string; tableowner: string }[]>`
      select tablename, tableowner from pg_tables where schemaname = 'public'`;
    expect(owners.length).toBeGreaterThanOrEqual(TABLES.length);
    for (const { tablename, tableowner } of owners) {
      expect(tableowner, tablename).toBe('myfridge_owner');
    }
    const [owner] = await db.admin<{ rolsuper: boolean; rolbypassrls: boolean }[]>`
      select rolsuper, rolbypassrls from pg_roles where rolname = 'myfridge_owner'`;
    expect(owner).toEqual({ rolsuper: false, rolbypassrls: false });
  });

  it('[F1.1][B-2] the role check fails for BYPASSRLS, ownership or a path to either (negative)', async () => {
    const id = randomBytes(4).toString('hex');
    const role = (name: string): string => `f11_${name}_${id}`;
    const roles = [
      'bypass',
      'super',
      'createrole',
      'createdb',
      'replication',
      'via_bypass',
      'table',
      'schema',
      'function',
      'member',
    ].map(role);
    const problemsOf = (name: string): Promise<string[]> => roleProblems(db.admin, role(name));
    try {
      for (const [name, attr] of [
        ['bypass', 'bypassrls'],
        ['super', 'superuser'],
        ['createrole', 'createrole'],
        ['createdb', 'createdb'],
        ['replication', 'replication'],
      ] as const) {
        await db.admin.unsafe(`create role ${role(name)} login ${attr}`);
      }
      await db.admin.unsafe(`create role ${role('via_bypass')} login in role ${role('bypass')}`);
      for (const name of ['table', 'schema', 'function']) {
        await db.admin.unsafe(`create role ${role(name)} login`);
      }
      await db.admin.unsafe(`create table ${role('t')} (id int)`);
      await db.admin.unsafe(`alter table ${role('t')} owner to ${role('table')}`);
      await db.admin.unsafe(`create schema ${role('s')} authorization ${role('schema')}`);
      await db.admin.unsafe(
        `create function ${role('fn')}() returns int language sql as 'select 1'`,
      );
      await db.admin.unsafe(`alter function ${role('fn')}() owner to ${role('function')}`);
      await db.admin.unsafe(`create role ${role('member')} login in role myfridge_owner`);

      expect(await problemsOf('bypass')).toContain(`${role('bypass')} has rolbypassrls`);
      expect(await problemsOf('super')).toContain(`${role('super')} has rolsuper`);
      expect(await problemsOf('createrole')).toContain(`${role('createrole')} has rolcreaterole`);
      expect(await problemsOf('createdb')).toContain(`${role('createdb')} has rolcreatedb`);
      expect(await problemsOf('replication')).toContain(
        `${role('replication')} has rolreplication`,
      );
      expect(await problemsOf('via_bypass')).toContain(
        `${role('via_bypass')} can become ${role('bypass')}, which is elevated`,
      );
      expect(await problemsOf('table')).toContain(`${role('table')} owns relation ${role('t')}`);
      expect(await problemsOf('schema')).toContain(`${role('schema')} owns schema ${role('s')}`);
      expect(await problemsOf('function')).toContain(
        `${role('function')} owns function ${role('fn')}`,
      );
      expect(await problemsOf('member')).toContain(
        `${role('member')} owns relation households through myfridge_owner`,
      );
    } finally {
      await db.admin.unsafe(`drop table if exists ${role('t')}`);
      await db.admin.unsafe(`drop schema if exists ${role('s')}`);
      await db.admin.unsafe(`drop function if exists ${role('fn')}()`);
      for (const name of [...roles].reverse()) {
        await db.admin.unsafe(`drop role if exists ${name}`);
      }
    }
  });

  it('[F1.1][B-2] myfridge_app cannot change the schema or become another role', async () => {
    expect(await errorOf(db.app`create table f11_new (id int)`)).toMatch(/permission denied/);
    expect(await errorOf(db.app`create temp table f11_tmp (id int)`)).toMatch(/permission denied/);
    expect(await errorOf(db.app`alter table households add column f11 int`)).toMatch(
      /must be owner/,
    );
    expect(await errorOf(db.app`drop table households`)).toMatch(/must be owner/);
    expect(await errorOf(db.app`truncate audit_events`)).toMatch(/permission denied/);
    expect(await errorOf(db.app`set role myfridge_owner`)).toMatch(/permission denied/);
    expect(await errorOf(db.app`select * from schema_migrations`)).toMatch(/permission denied/);
  });

  it('[F1.1][B-2] myfridge_app has exactly the planned privileges, directly or through PUBLIC', async () => {
    // has_*_privilege counts grants to PUBLIC and inherited roles, not only direct grants.
    const relations = await db.admin<{ relname: string; privileges: string[] }[]>`
      select c.relname,
        array(
          select p from unnest(array['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE',
                                     'REFERENCES', 'TRIGGER']) as p
          where has_table_privilege('myfridge_app', c.oid, p)
          order by p
        ) as privileges
      from pg_class c join pg_namespace n on n.oid = c.relnamespace
      where n.nspname = 'public' and c.relkind in ('r', 'p', 'v', 'm', 'S', 'f')`;
    const tableLevel = Object.fromEntries(relations.map((r) => [r.relname, r.privileges]));
    const readWrite = ['DELETE', 'INSERT', 'SELECT'];
    expect(tableLevel).toEqual({
      households: readWrite,
      users: readWrite,
      memberships: readWrite,
      sessions: readWrite,
      user_credentials: readWrite,
      // D-4: the audit log is append-only for the application.
      audit_events: ['INSERT', 'SELECT'],
      // D20: codes are created, looked up and used up (deleted); never changed.
      founder_codes: readWrite,
      // D-F2-3: given at registration, used up when a household is created; never changed.
      household_grants: readWrite,
      // A-6: created, looked up, then used up or revoked (deleted); never changed or extended.
      invitations: readWrite,
      // A-9: like invitations; not in the list of changeable columns below, so never extended.
      password_reset_codes: readWrite,
      login_attempts: readWrite,
      // A-3: using a backup code deletes it; TOTP is replaced, never switched off by the API.
      backup_codes: readWrite,
      totp_credentials: ['INSERT', 'SELECT'],
      schema_migrations: [],
    });

    // Nothing is granted to PUBLIC: every other role (present or future) gets no access.
    const toPublic = await db.admin<{ relname: string; privilege_type: string }[]>`
      select c.relname, a.privilege_type
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
      cross join lateral aclexplode(c.relacl) a
      where n.nspname = 'public' and a.grantee = 0`;
    expect(toPublic).toEqual([]);

    // UPDATE only on columns the application may change (no moving a session to another user).
    const updatable = await db.admin<{ table_name: string; column_name: string }[]>`
      select table_name, column_name from information_schema.columns
      where table_schema = 'public'
        and has_column_privilege('myfridge_app', format('%I', table_name), column_name, 'UPDATE')
      order by table_name, column_name`;
    const columns: Record<string, string[]> = {};
    for (const { table_name, column_name } of updatable) {
      (columns[table_name] ??= []).push(column_name);
    }
    expect(columns).toEqual({
      households: ['name'],
      login_attempts: ['blocked_until', 'failures', 'last_failure_at'],
      memberships: ['role'],
      // Not totp_pending or stepped_up_at: more rights always mean a new identifier (A-1).
      sessions: ['expires_at', 'last_seen_at'],
      totp_credentials: [
        'blocked_until',
        'failures',
        'failures_in_a_row',
        'last_failure_at',
        'last_used_step',
        'pending_secret',
        'secret',
      ],
      user_credentials: ['password_hash', 'updated_at'],
      users: ['display_name', 'username'],
    });
  });
});

describe('[F1.1] schema rules', () => {
  const getDb = useTestDatabase((created) => migrate(created.owner));
  let db: TestDatabase;
  let app: Database;
  beforeAll(() => {
    db = getDb();
    app = createDatabase(db.app);
  });

  // Seeding as the superuser: these tests are about constraints and grants, not RLS (F1.2).
  const newUser = async (username: string): Promise<string> => {
    const [user] = await db.admin<{ id: string }[]>`
      insert into users (username, display_name) values (${username}, 'Ala') returning id`;
    return user?.id ?? '';
  };
  const unique = (prefix: string): string => `${prefix}${randomBytes(4).toString('hex')}`;

  it('[F1.1][D-4] the audit log is append-only for myfridge_app', async () => {
    const user = await newUser(unique('audyt'));
    const [household] = await db.admin<{ id: string }[]>`
      insert into households (name) values ('Dom') returning id`;
    const householdId = household?.id ?? '';
    await db.admin`insert into memberships (household_id, user_id, role)
                   values (${householdId}, ${user}, 'member')`;
    const id = randomUUID();
    await app.withHousehold(householdId, user, (tx) =>
      tx.insert(auditEvents).values({ id, householdId, eventType: 'test.event' }),
    );
    // Each attempt in its own unit of work: a denied statement aborts its transaction.
    const attempts = {
      update: await errorOf(
        app.withHousehold(householdId, user, (tx) =>
          tx.update(auditEvents).set({ eventType: 'forged' }).where(eq(auditEvents.id, id)),
        ),
      ),
      delete: await errorOf(
        app.withHousehold(householdId, user, (tx) =>
          tx.delete(auditEvents).where(eq(auditEvents.id, id)),
        ),
      ),
    };
    expect(attempts.update).toMatch(/permission denied/);
    expect(attempts.delete).toMatch(/permission denied/);
    const [kept] = await db.admin<{ event_type: string }[]>`
      select event_type from audit_events where id = ${id}`;
    expect(kept?.event_type).toBe('test.event');
  });

  it('[F1.1][D-4] an audit event type is a short machine name, never free text', async () => {
    for (const type of ['Login', 'user logged in', 'a'.repeat(65), '', '1login']) {
      expect(
        await errorOf(db.admin`insert into audit_events (event_type) values (${type})`),
        type,
      ).toMatch(/check constraint/);
    }
    expect(
      await errorOf(db.admin`insert into audit_events (event_type) values ('session.revoked')`),
    ).toBe('');
  });

  it('[F1.1][D-4] the audit log has no column for personal data or receipt content', async () => {
    const columns = await db.admin<{ column_name: string }[]>`
      select column_name from information_schema.columns
      where table_schema = 'public' and table_name = 'audit_events' order by column_name`;
    expect(columns.map((c) => c.column_name)).toEqual([
      'actor_user_id',
      'event_type',
      'household_id',
      'id',
      'occurred_at',
      'subject_id',
    ]);
  });

  it('[F1.1][A-1] sessions keep only a 32-byte token hash, never the token', async () => {
    const columns = await db.admin<{ column_name: string }[]>`
      select column_name from information_schema.columns
      where table_schema = 'public' and table_name = 'sessions'`;
    expect(columns.map((c) => c.column_name)).toContain('token_hash');
    expect(columns.map((c) => c.column_name)).not.toContain('token');

    const userId = await newUser(unique('sesja'));
    const insert = (hash: Buffer): PromiseLike<unknown> =>
      db.admin`insert into sessions (token_hash, user_id, expires_at)
               values (${hash}, ${userId}, now() + interval '1 day')`;
    for (const size of [0, 16, 31, 33, 64]) {
      expect(await errorOf(insert(randomBytes(size))), `${String(size)} bytes`).toMatch(
        /check constraint/,
      );
    }
    expect(await errorOf(insert(randomBytes(32)))).toBe('');
  });

  it('[F1.1][A-1] a session cannot be moved to another user or given another token', async () => {
    const owner = await newUser(unique('wlasciciel'));
    const other = await newUser(unique('inny'));
    const hash = randomBytes(32);
    await db.admin`insert into sessions (token_hash, user_id, expires_at)
                   values (${hash}, ${owner}, now() + interval '1 day')`;
    const attempts = {
      move: await errorOf(
        app.withSession(hash, (tx) =>
          tx.update(sessions).set({ userId: other }).where(eq(sessions.tokenHash, hash)),
        ),
      ),
      rekey: await errorOf(
        app.withSession(hash, (tx) =>
          tx
            .update(sessions)
            .set({ tokenHash: randomBytes(32) })
            .where(eq(sessions.tokenHash, hash)),
        ),
      ),
    };
    expect(attempts.move).toMatch(/permission denied/);
    expect(attempts.rekey).toMatch(/permission denied/);
    const touched = await app.withSession(hash, (tx) =>
      tx
        .update(sessions)
        .set({ lastSeenAt: new Date() })
        .where(eq(sessions.tokenHash, hash))
        .returning({ userId: sessions.userId }),
    );
    expect(touched).toEqual([{ userId: owner }]);
  });

  it('[F1.1][A-7] a membership role is admin or member, nothing else', async () => {
    const [household] = await db.admin<{ id: string }[]>`
      insert into households (name) values ('Dom') returning id`;
    const join = async (role: string | null): Promise<string> => {
      const userId = await newUser(unique('rola'));
      return errorOf(
        db.admin`insert into memberships (household_id, user_id, role)
                 values (${household?.id ?? ''}, ${userId}, ${role})`,
      );
    };
    for (const role of ['owner', 'Admin', 'MEMBER', '']) {
      expect(await join(role), role).toMatch(/check constraint/);
    }
    expect(await join(null)).toMatch(/not-null constraint|null value/);
    expect(await join('admin')).toBe('');
    expect(await join('member')).toBe('');
  });

  it('[F1.1][A-1] the login is a unique lower-case name of 3-32 allowed characters', async () => {
    const name = unique('ala.kot_');
    await newUser(name);
    expect(await errorOf(newUser(name))).toMatch(/duplicate key|unique/);
    expect(await errorOf(newUser(unique('ola-pies.')))).toBe('');
    for (const bad of ['Ala', 'ab', 'a'.repeat(33), 'ala kot', 'ala@kot.pl', '.ala', '']) {
      expect(await errorOf(newUser(bad)), bad).toMatch(/check constraint/);
    }
    expect(await errorOf(newUser('a'.repeat(32)))).toBe('');
  });

  it('[F1.1][D1] the Drizzle schema matches the migrated database', async () => {
    const tables = Object.values(schema).filter((value) => is(value, PgTable));
    const nameOf = (table: PgTable): string => getTableConfig(table).name;
    const columnsFromDrizzle: Record<string, Record<string, string>> = {};
    const keysFromDrizzle: string[] = [];
    for (const table of tables) {
      const config = getTableConfig(table);
      columnsFromDrizzle[config.name] = Object.fromEntries(
        config.columns.map((c) => [
          c.name,
          [c.getSQLType(), c.notNull ? 'not null' : '', c.hasDefault ? 'default' : '']
            .filter(Boolean)
            .join(' '),
        ]),
      );
      const primary =
        config.primaryKeys[0]?.columns.map((c) => c.name) ??
        config.columns.filter((c) => c.primary).map((c) => c.name);
      keysFromDrizzle.push(`${config.name} pk (${primary.join(', ')})`);
      for (const fk of config.foreignKeys) {
        const ref = fk.reference();
        keysFromDrizzle.push(
          `${config.name} fk (${ref.columns.map((c) => c.name).join(', ')}) -> ` +
            `${nameOf(ref.foreignTable)} (${ref.foreignColumns.map((c) => c.name).join(', ')}) ` +
            `on delete ${fk.onDelete ?? 'no action'}`,
        );
      }
    }

    const rows = await db.admin<
      {
        table_name: string;
        column_name: string;
        data_type: string;
        is_nullable: string;
        column_default: string | null;
      }[]
    >`
      select table_name, column_name, data_type, is_nullable, column_default
      from information_schema.columns
      where table_schema = 'public' and table_name <> 'schema_migrations'`;
    const columnsFromDatabase: Record<string, Record<string, string>> = {};
    for (const row of rows) {
      (columnsFromDatabase[row.table_name] ??= {})[row.column_name] = [
        row.data_type,
        row.is_nullable === 'NO' ? 'not null' : '',
        row.column_default === null ? '' : 'default',
      ]
        .filter(Boolean)
        .join(' ');
    }
    const onDelete: Record<string, string> = {
      a: 'no action',
      r: 'restrict',
      c: 'cascade',
      n: 'set null',
      d: 'set default',
    };
    const constraints = await db.admin<
      {
        tbl: string;
        contype: string;
        cols: string[];
        ftbl: string | null;
        fcols: string[];
        del: string;
      }[]
    >`
      select c.conrelid::regclass::text as tbl, c.contype::text as contype,
        array(select a.attname::text from unnest(c.conkey) with ordinality k(num, ord)
              join pg_attribute a on a.attrelid = c.conrelid and a.attnum = k.num
              order by k.ord) as cols,
        c.confrelid::regclass::text as ftbl,
        array(select a.attname::text from unnest(coalesce(c.confkey, '{}')) with ordinality k(num, ord)
              join pg_attribute a on a.attrelid = c.confrelid and a.attnum = k.num
              order by k.ord) as fcols,
        c.confdeltype::text as del
      from pg_constraint c join pg_namespace n on n.oid = c.connamespace
      where n.nspname = 'public' and c.contype in ('p', 'f')
        and c.conrelid::regclass::text <> 'schema_migrations'`;
    const keysFromDatabase = constraints.map((c) =>
      c.contype === 'p'
        ? `${c.tbl} pk (${c.cols.join(', ')})`
        : `${c.tbl} fk (${c.cols.join(', ')}) -> ${c.ftbl ?? ''} (${c.fcols.join(', ')}) ` +
          `on delete ${onDelete[c.del] ?? c.del}`,
    );

    // CHECK constraints and indexes live only in the SQL migrations (ADR 0005).
    expect(Object.keys(columnsFromDrizzle).sort()).toEqual(TABLES);
    expect(columnsFromDrizzle).toEqual(columnsFromDatabase);
    expect(keysFromDrizzle.sort()).toEqual(keysFromDatabase.sort());
  });
});

describe('[F1.1][B-2] role bootstrap corrects drift', () => {
  // Own database and last in the file: roles are cluster-wide and the bootstrap resets passwords.
  const getDb = useTestDatabase((created) => migrate(created.owner));

  /** Roles myfridge_app is a direct member of; it must have none, elevated or not. */
  const grantedToApp = async (db: TestDatabase): Promise<string[]> =>
    (
      await db.admin<{ granted: string }[]>`
        select g.rolname as granted from pg_auth_members m
        join pg_roles g on g.oid = m.roleid
        join pg_roles r on r.oid = m.member
        where r.rolname = 'myfridge_app' order by g.rolname`
    ).map((row) => row.granted);

  it('[F1.1][B-2] a second run removes elevated attributes and granted roles', async () => {
    const db = getDb();
    expect(await grantedToApp(db)).toEqual([]);
    const restore = (): Promise<void> =>
      bootstrapRoles(db.admin, db.name, {
        owner: randomBytes(18).toString('base64url'),
        app: randomBytes(18).toString('base64url'),
      });
    try {
      await db.admin`alter role myfridge_app superuser bypassrls createdb createrole replication`;
      await db.admin`alter role myfridge_owner superuser bypassrls`;
      await db.admin`grant myfridge_owner, pg_read_server_files to myfridge_app`;
      expect(await roleProblems(db.admin, 'myfridge_app')).toContain(
        'myfridge_app has rolbypassrls',
      );
      expect(await grantedToApp(db)).toEqual(['myfridge_owner', 'pg_read_server_files']);

      await restore();
      expect(await roleProblems(db.admin, 'myfridge_app')).toEqual([]);
      expect(await grantedToApp(db)).toEqual([]);
      const [owner] = await db.admin<{ rolsuper: boolean; rolbypassrls: boolean }[]>`
        select rolsuper, rolbypassrls from pg_roles where rolname = 'myfridge_owner'`;
      expect(owner).toEqual({ rolsuper: false, rolbypassrls: false });
    } finally {
      // Later test files share the cluster: never leave the drift behind.
      await db.admin`revoke myfridge_owner, pg_read_server_files from myfridge_app`;
      await db.admin`alter role myfridge_app nosuperuser nobypassrls nocreatedb nocreaterole noreplication`;
      await db.admin`alter role myfridge_owner nosuperuser nobypassrls`;
    }
  });
});
