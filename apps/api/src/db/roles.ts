// Database roles (SPEC B-2, PLAN F1.1). Run as a superuser, connected to the application
// database. Idempotent: attributes and grants are reset on every run, so drift is corrected.
//
//   myfridge_owner  owns the schema objects and runs migrations; not a superuser, no BYPASSRLS.
//   myfridge_app    what the API connects as: no BYPASSRLS, owns nothing, cannot change the
//                   schema; table privileges come from GRANTs in the migrations.
import type { Sql } from 'postgres';

export const OWNER_ROLE = 'myfridge_owner';
export const APP_ROLE = 'myfridge_app';

export interface RolePasswords {
  owner: string;
  app: string;
}

const LIMITED = 'login nosuperuser nobypassrls nocreatedb nocreaterole noreplication';

export async function bootstrapRoles(
  admin: Sql,
  database: string,
  passwords: RolePasswords,
): Promise<void> {
  const [me] = await admin<{ rolsuper: boolean }[]>`
    select rolsuper from pg_roles where rolname = current_user`;
  if (me?.rolsuper !== true) throw new Error('bootstrapRoles must run as a superuser');

  for (const [role, password] of [
    [OWNER_ROLE, passwords.owner],
    [APP_ROLE, passwords.app],
  ] as const) {
    const [exists] = await admin`select 1 from pg_roles where rolname = ${role}`;
    if (exists === undefined) await admin`create role ${admin(role)}`;
    // DDL takes no bind parameters: the server quotes the name (%I) and password (%L).
    // Statement logging is off for this transaction, so the password never reaches the log.
    const template = `alter role %I with ${LIMITED} password %L`;
    await admin.begin(async (tx) => {
      await tx`set local log_statement = 'none'`;
      await tx`set local log_min_error_statement = 'panic'`;
      await tx`set local password_encryption = 'scram-sha-256'`;
      const [statement] = await tx<{ sql: string }[]>`
        select format(${template}::text, ${role}::text, ${password}::text) as sql`;
      await tx.unsafe(statement?.sql ?? '');
    });
  }
  // No path from the app role to anything stronger (SET ROLE needs membership).
  const memberships = await admin<{ granted: string }[]>`
    select g.rolname as granted from pg_auth_members m
    join pg_roles g on g.oid = m.roleid
    join pg_roles r on r.oid = m.member
    where r.rolname = ${APP_ROLE}`;
  for (const { granted } of memberships) {
    await admin`revoke ${admin(granted)} from ${admin(APP_ROLE)}`;
  }

  const db = admin(database);
  await admin`revoke all on database ${db} from public`;
  await admin`grant connect on database ${db} to ${admin(OWNER_ROLE)}, ${admin(APP_ROLE)}`;
  await admin`revoke all on schema public from public`;
  await admin`grant usage, create on schema public to ${admin(OWNER_ROLE)}`;
  await admin`grant usage on schema public to ${admin(APP_ROLE)}`;
  // Functions created by future migrations are not executable by everyone by default.
  await admin`alter default privileges for role ${admin(OWNER_ROLE)} revoke execute on functions from public`;
}
