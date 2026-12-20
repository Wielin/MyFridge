// Migration runner (PLAN F1.1). Plain SQL files in apps/api/migrations, named
// NNNN_description.sql, applied in order, each in its own transaction. drizzle-kit is not used:
// it pulls in esbuild with an install script (SPEC B-7, docs/bezpieczenstwo/polityka-zaleznosci.md).
//
// Rules: runs as myfridge_owner (never a superuser or a BYPASSRLS role, so the owner of every
// table is the owner role); an applied migration must not change or disappear (SHA-256
// recorded); one runner at a time (advisory lock).
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Sql } from 'postgres';

export const MIGRATIONS_DIR = fileURLToPath(new URL('../../migrations/', import.meta.url));

const FILE = /^(\d{4}_[a-z0-9_]+)\.sql$/;
/** Arbitrary constant: key of the advisory lock held while migrating. */
const LOCK_KEY = 7_236_001;

interface Migration {
  version: string;
  sql: string;
  checksum: string;
}

function readMigrations(dir: string): Migration[] {
  return readdirSync(dir)
    .map((name) => FILE.exec(name)?.[1])
    .filter((version) => version !== undefined)
    .sort()
    .map((version) => {
      const sql = readFileSync(join(dir, `${version}.sql`), 'utf8');
      return { version, sql, checksum: createHash('sha256').update(sql).digest('hex') };
    });
}

/** Applies pending migrations; returns the versions applied by this call. */
export async function migrate(sql: Sql, dir: string = MIGRATIONS_DIR): Promise<string[]> {
  const [me] = await sql<{ rolsuper: boolean; rolbypassrls: boolean }[]>`
    select rolsuper, rolbypassrls from pg_roles where rolname = current_user`;
  if (me?.rolsuper !== false) {
    throw new Error('migrations must not run as a superuser: run them as myfridge_owner');
  }
  if (me.rolbypassrls) {
    throw new Error('migrations must not run as a role with BYPASSRLS: run them as myfridge_owner');
  }
  const migrations = readMigrations(dir);

  // Pass 1: ensure the journal exists and every applied migration is still on disk, unchanged.
  await sql.begin(async (tx) => {
    await tx`select pg_advisory_xact_lock(${LOCK_KEY})`;
    await tx`
      create table if not exists schema_migrations (
        version text primary key,
        checksum text not null,
        applied_at timestamptz not null default now()
      )`;
    const applied = await tx<{ version: string; checksum: string }[]>`
      select version, checksum from schema_migrations`;
    for (const row of applied) {
      const file = migrations.find((migration) => migration.version === row.version);
      if (file === undefined) {
        throw new Error(`migration ${row.version} was applied but its file is missing`);
      }
      if (file.checksum !== row.checksum) {
        throw new Error(`migration ${row.version} changed after it was applied`);
      }
    }
  });

  // Pass 2: one transaction per file. A failing file leaves no trace; earlier files stay.
  const done: string[] = [];
  for (const migration of migrations) {
    const applied = await sql.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(${LOCK_KEY})`;
      const [row] = await tx`select 1 from schema_migrations where version = ${migration.version}`;
      if (row !== undefined) return false;
      await tx.unsafe(migration.sql);
      await tx`
        insert into schema_migrations (version, checksum)
        values (${migration.version}, ${migration.checksum})`;
      return true;
    });
    if (applied) done.push(migration.version);
  }
  return done;
}
