// Opens the application's connection pool (PLAN F2.1, ADR 0005). Host, database, user and
// password come from the standard PG* variables, set per service in infra/compose.yaml: the API
// and the CLI connect as myfridge_app. The client stays in this module; callers get only the
// context helpers (ADR 0006).
import postgres from 'postgres';
import { createDatabase, type Database } from './context.ts';
import { APP_ROLE } from './roles.ts';

export interface OpenDatabase {
  database: Database;
  close: () => Promise<void>;
}

/**
 * Connects at once, so a wrong configuration stops the process instead of the first request:
 * credentials that do not work, or a role that Row-Level Security does not bind (SPEC B-2).
 */
export async function openDatabase(): Promise<OpenDatabase> {
  const client = postgres({
    // Below max_connections=20 of the db service, with room for migrate and the CLI.
    max: 10,
    connect_timeout: 10,
    // Default: print notices to stdout, which belongs to the CLI's result.
    onnotice: () => undefined,
  });
  try {
    const [me] = await client<{ role: string; bypass: boolean }[]>`
      select rolname as role, rolsuper or rolbypassrls as bypass
      from pg_roles where rolname = current_user`;
    if (me?.role !== APP_ROLE) throw new Error(`the application must connect as ${APP_ROLE}`);
    if (me.bypass) throw new Error(`${APP_ROLE} must not be a superuser or have BYPASSRLS`);
  } catch (error) {
    await client.end({ timeout: 0 });
    throw error;
  }
  return { database: createDatabase(client), close: () => client.end({ timeout: 5 }) };
}
