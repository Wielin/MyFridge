-- PLAN F2.5: reset codes for a forgotten password, from an admin (SPEC A-9) or from the CLI on the
-- server for an admin who has nobody to ask (A-10); deleting an account (A-11). ADR 0010.

create table password_reset_codes (
  -- One code per account: a newer one replaces it.
  user_id uuid primary key,
  household_id uuid not null,
  -- SHA-256 of the code: a database leak opens no account (ZN5).
  code_hash bytea not null unique check (octet_length(code_hash) = 32),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  -- Using the code also turns TOTP off (A-10). Never in a code of an admin (D21).
  clears_totp boolean not null default false,
  -- At most 15 minutes (A-9) from the creation, a time that the application gives.
  check (expires_at > created_at and expires_at <= created_at + interval '15 minutes'),
  -- The code ends with the membership, however that ends, and does not come back with a new one.
  foreign key (household_id, user_id)
    references memberships (household_id, user_id) on delete cascade
);

create function app_reset_code_hash() returns bytea
  language sql stable set search_path = pg_catalog
  as $$ select decode(nullif(current_setting('app.reset_code_hash', true), ''), 'hex') $$;
-- The admin whose access the CLI restores. Only withAdminReset sets it, after reading the role.
create function app_admin_reset_user_id() returns uuid
  language sql stable set search_path = pg_catalog
  as $$ select nullif(current_setting('app.admin_reset_user_id', true), '')::uuid $$;
grant execute on function app_reset_code_hash(), app_admin_reset_user_id() to myfridge_app;

alter table password_reset_codes enable row level security;
alter table password_reset_codes force row level security;

-- No UPDATE: a code cannot be extended or moved. Using or revoking one deletes it.
grant select, insert, delete on password_reset_codes to myfridge_app;

-- The admins of the household, the CLI, and whoever holds the code and knows whose it is.
create policy password_reset_codes_select on password_reset_codes for select to myfridge_app
  using (
    (household_id = app_household_id() and app_household_role() = 'admin')
    or user_id = app_admin_reset_user_id()
    or (
      code_hash = app_reset_code_hash()
      and user_id in (select u.id from users u where u.username = app_login_username())
    )
  );
-- The foreign key makes sure that the person belongs to the household.
create policy password_reset_codes_insert on password_reset_codes for insert to myfridge_app
  with check (
    household_id = app_household_id()
    and (
      (app_household_role() = 'admin' and not clears_totp)
      or (user_id = app_admin_reset_user_id() and created_at = now())
    )
  );
create policy password_reset_codes_delete on password_reset_codes for delete to myfridge_app
  using (
    (household_id = app_household_id() and app_household_role() = 'admin')
    or user_id = app_admin_reset_user_id()
    or (
      code_hash = app_reset_code_hash()
      and user_id in (select u.id from users u where u.username = app_login_username())
    )
  );
