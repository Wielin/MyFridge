// Independent check of a role's power, straight from pg_catalog (SPEC B-2: the app role has no
// BYPASSRLS and no owner rights). Kept in the tests on purpose: it must not share code with the
// bootstrap it verifies. Run as a superuser, connected to the database in question.
import type { Sql } from 'postgres';

const ELEVATED = ['rolsuper', 'rolbypassrls', 'rolcreaterole', 'rolcreatedb', 'rolreplication'];

/** Every reason the role could read past RLS or change the schema; [] when there is none. */
export async function roleProblems(sql: Sql, role: string): Promise<string[]> {
  const problems: string[] = [];
  const [attrs] = await sql<Record<string, boolean>[]>`
    select rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication
    from pg_roles where rolname = ${role}`;
  if (attrs === undefined) return [`${role} does not exist`];
  for (const attr of ELEVATED) {
    if (attrs[attr] === true) problems.push(`${role} has ${attr}`);
  }

  // Roles it can become with SET ROLE (membership, direct or indirect), excluding itself.
  const reachable = await sql<{ rolname: string; elevated: boolean }[]>`
    select r.rolname, (r.rolsuper or r.rolbypassrls or r.rolcreaterole) as elevated
    from pg_roles r
    where r.rolname <> ${role} and pg_has_role(${role}, r.oid, 'MEMBER')`;
  for (const other of reachable) {
    if (other.elevated) problems.push(`${role} can become ${other.rolname}, which is elevated`);
  }

  // Objects owned by the role or by any role it can become.
  const owned = await sql<{ kind: string; name: string; owner: string }[]>`
    with member_of as (
      select r.oid, r.rolname from pg_roles r where pg_has_role(${role}, r.oid, 'MEMBER')
    )
    select 'relation' as kind, c.relname as name, m.rolname as owner
      from pg_class c
      join member_of m on m.oid = c.relowner
      join pg_namespace n on n.oid = c.relnamespace
      where n.nspname not in ('pg_catalog', 'information_schema') and n.nspname not like 'pg_toast%'
    union all
    select 'schema', n.nspname, m.rolname
      from pg_namespace n join member_of m on m.oid = n.nspowner
    union all
    select 'function', p.proname, m.rolname
      from pg_proc p
      join member_of m on m.oid = p.proowner
      join pg_namespace n on n.oid = p.pronamespace
      where n.nspname not in ('pg_catalog', 'information_schema')
    union all
    select 'database', d.datname, m.rolname
      from pg_database d join member_of m on m.oid = d.datdba
      where d.datname = current_database()`;
  for (const object of owned) {
    const through = object.owner === role ? '' : ` through ${object.owner}`;
    problems.push(`${role} owns ${object.kind} ${object.name}${through}`);
  }
  return problems;
}
