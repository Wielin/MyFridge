-- PLAN F1.2: Row-Level Security on every application table (SPEC B-2, K2, A-7, D-4; ADR 0006).
--
-- The context comes only from transaction-local settings written by
-- apps/api/src/db/context.ts (set_config(..., true)). withHousehold sets app.household_role only
-- after reading the membership from this database, so a household context always belongs to a
-- verified member. Without settings every function below returns NULL and every policy hides
-- every row. RLS is FORCED, so the owner role is bound by the policies too (it has none except
-- audit retention), and policies apply only to the roles they name.
--
-- RLS protects against mistakes in application logic, not against SQL injection: any role can
-- call set_config. Parameterised queries (Drizzle, postgres.js) are the defence against that.

-- Context accessors. Plain SQL functions (not SECURITY DEFINER), fixed search_path.
create function app_household_id() returns uuid
  language sql stable set search_path = pg_catalog
  as $$ select nullif(current_setting('app.household_id', true), '')::uuid $$;

create function app_household_role() returns text
  language sql stable set search_path = pg_catalog
  as $$ select nullif(current_setting('app.household_role', true), '') $$;

create function app_user_id() returns uuid
  language sql stable set search_path = pg_catalog
  as $$ select nullif(current_setting('app.user_id', true), '')::uuid $$;

create function app_login_username() returns text
  language sql stable set search_path = pg_catalog
  as $$ select nullif(current_setting('app.login_username', true), '') $$;

create function app_session_token_hash() returns bytea
  language sql stable set search_path = pg_catalog
  as $$ select decode(nullif(current_setting('app.session_token_hash', true), ''), 'hex') $$;

-- Execute on new functions is revoked from PUBLIC by default (bootstrapRoles).
grant execute on function app_household_id(), app_household_role(), app_user_id(),
  app_login_username(), app_session_token_hash() to myfridge_app;

alter table households enable row level security;
alter table households force row level security;
alter table users enable row level security;
alter table users force row level security;
alter table user_credentials enable row level security;
alter table user_credentials force row level security;
alter table memberships enable row level security;
alter table memberships force row level security;
alter table sessions enable row level security;
alter table sessions force row level security;
alter table audit_events enable row level security;
alter table audit_events force row level security;

-- memberships: the current household's members, and the signed-in user's own memberships.
-- Only an admin adds or changes members; an admin removes anyone, a member only themselves
-- (leaving). The last-admin rule (A-7) is checked by the API. Other people are added only to a
-- household that existed before this transaction (now() is the transaction start), so the
-- admin role of withNewHousehold covers only the creator's own membership.
-- (memberships_select references no other table, so the policies below can use memberships
-- without recursion.)
create policy memberships_select on memberships for select to myfridge_app
  using (household_id = app_household_id() or user_id = app_user_id());
create policy memberships_insert on memberships for insert to myfridge_app
  with check (
    household_id = app_household_id()
    and app_household_role() = 'admin'
    and (
      user_id = app_user_id()
      or exists (select 1 from households h where h.id = household_id and h.created_at < now())
    )
  );
create policy memberships_update on memberships for update to myfridge_app
  using (household_id = app_household_id() and app_household_role() = 'admin')
  with check (household_id = app_household_id() and app_household_role() = 'admin');
create policy memberships_delete on memberships for delete to myfridge_app
  using (
    household_id = app_household_id()
    and (app_household_role() = 'admin' or user_id = app_user_id())
  );

-- households: the current one, or those the signed-in user belongs to (choosing a household).
-- A new household is created by its future admin in the context of its new id (A-5); only an
-- admin renames or deletes it.
create policy households_select on households for select to myfridge_app
  using (
    id = app_household_id()
    or id in (select m.household_id from memberships m where m.user_id = app_user_id())
  );
create policy households_insert on households for insert to myfridge_app
  with check (
    id = app_household_id() and app_household_role() = 'admin' and app_user_id() is not null
  );
create policy households_update on households for update to myfridge_app
  using (id = app_household_id() and app_household_role() = 'admin')
  with check (id = app_household_id() and app_household_role() = 'admin');
create policy households_delete on households for delete to myfridge_app
  using (id = app_household_id() and app_household_role() = 'admin');

-- users: oneself, members of the current household, or the one account being logged in or
-- registered. Only the account holder changes or deletes it (A-11).
create policy users_select on users for select to myfridge_app
  using (
    id = app_user_id()
    or username = app_login_username()
    or id in (select m.user_id from memberships m where m.household_id = app_household_id())
  );
create policy users_insert on users for insert to myfridge_app
  with check (username = app_login_username());
create policy users_update on users for update to myfridge_app
  using (id = app_user_id())
  with check (id = app_user_id());
create policy users_delete on users for delete to myfridge_app
  using (id = app_user_id());

-- user_credentials: only the account holder and the login of that account; never other
-- household members.
create policy credentials_select on user_credentials for select to myfridge_app
  using (
    user_id = app_user_id()
    or user_id in (select u.id from users u where u.username = app_login_username())
  );
create policy credentials_insert on user_credentials for insert to myfridge_app
  with check (user_id in (select u.id from users u where u.username = app_login_username()));
create policy credentials_update on user_credentials for update to myfridge_app
  using (user_id = app_user_id())
  with check (user_id = app_user_id());
create policy credentials_delete on user_credentials for delete to myfridge_app
  using (user_id = app_user_id());

-- sessions: the one being looked up by token hash, or the signed-in user's own sessions.
-- An admin sees and signs out members of the current household (A-8: before removing the
-- membership; a DELETE with WHERE also needs the SELECT policy). A token hash cannot be used to
-- sign in, only the token itself.
create policy sessions_select on sessions for select to myfridge_app
  using (
    token_hash = app_session_token_hash()
    or user_id = app_user_id()
    or (
      app_household_role() = 'admin'
      and user_id in (select m.user_id from memberships m where m.household_id = app_household_id())
    )
  );
create policy sessions_insert on sessions for insert to myfridge_app
  with check (user_id = app_user_id());
create policy sessions_update on sessions for update to myfridge_app
  using (token_hash = app_session_token_hash() or user_id = app_user_id())
  with check (token_hash = app_session_token_hash() or user_id = app_user_id());
create policy sessions_delete on sessions for delete to myfridge_app
  using (
    token_hash = app_session_token_hash()
    or user_id = app_user_id()
    or (
      app_household_role() = 'admin'
      and user_id in (select m.user_id from memberships m where m.household_id = app_household_id())
    )
  );

-- audit_events (D-4): the app reads its household's events and writes events for its
-- household or for no household (e.g. a failed login), never naming someone else as the
-- author. Events without a household are read only outside the app, so they are written
-- without RETURNING. The owner deletes only past the 90-day retention (F6.1); a DELETE with a
-- WHERE clause also needs the matching SELECT policy.
create policy audit_select on audit_events for select to myfridge_app
  using (household_id = app_household_id());
create policy audit_insert on audit_events for insert to myfridge_app
  with check (
    (household_id is null or household_id = app_household_id())
    and (actor_user_id is null or actor_user_id = app_user_id())
  );
create policy audit_retention_select on audit_events for select to myfridge_owner
  using (occurred_at < now() - interval '90 days');
create policy audit_retention_delete on audit_events for delete to myfridge_owner
  using (occurred_at < now() - interval '90 days');
