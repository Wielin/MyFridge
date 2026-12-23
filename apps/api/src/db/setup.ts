// One-off database setup (PLAN F2.1, ADR 0005): the `migrate` service of infra/compose.yaml runs
// it from the API image before the API starts. The superuser only creates the roles; the
// migrations run as myfridge_owner. Safe to repeat: with nothing new it changes nothing.
import postgres, { type Sql } from 'postgres';
import { migrate } from './migrate.ts';
import { bootstrapRoles, OWNER_ROLE } from './roles.ts';

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') throw new Error(`${name} is not set`);
  return value;
}

/** Runs `work` on a single connection to the PGHOST server as the given role. */
async function connectedAs<T>(
  username: string,
  password: string,
  database: string,
  work: (sql: Sql) => Promise<T>,
): Promise<T> {
  const sql = postgres({
    username,
    password,
    database,
    max: 1,
    connect_timeout: 10,
    onnotice: () => undefined,
  });
  try {
    return await work(sql);
  } finally {
    await sql.end({ timeout: 5 });
  }
}

try {
  const database = required('PGDATABASE');
  const superuserPassword = required('POSTGRES_PASSWORD');
  const owner = required('MYFRIDGE_OWNER_PASSWORD');
  const app = required('MYFRIDGE_APP_PASSWORD');
  // The API holds `app`: equal to another one, it would open that role too (SPEC B-9).
  if (new Set([superuserPassword, owner, app]).size !== 3) {
    throw new Error(
      'POSTGRES_PASSWORD, MYFRIDGE_OWNER_PASSWORD and MYFRIDGE_APP_PASSWORD must be different',
    );
  }

  await connectedAs('postgres', superuserPassword, database, (sql) =>
    bootstrapRoles(sql, database, { owner, app }),
  );
  const applied = await connectedAs(OWNER_ROLE, owner, database, (sql) => migrate(sql));
  console.log(applied.length === 0 ? 'no new migrations' : `applied: ${applied.join(', ')}`);
} catch (error) {
  // The message only: no stack and no error properties (query, parameters) in the logs.
  console.error(`database setup failed: ${error instanceof Error ? error.message : 'unknown'}`);
  process.exitCode = 1;
}
