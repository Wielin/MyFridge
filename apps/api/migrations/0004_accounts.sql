-- PLAN F2.1, F2.2 (block A2): using founder codes, the right to create a household, one household
-- per account and login attempt counters (SPEC A-1, A-2, A-5, D20, D22; ADR 0006).

-- D22: an account belongs to at most one household at a time.
alter table memberships add constraint memberships_one_household unique (user_id);
-- Covered by the unique index above.
drop index memberships_user_id_idx;

-- Using a founder code deletes it, so of two simultaneous uses exactly one finds the row.
grant delete on founder_codes to myfridge_app;
create policy founder_codes_delete on founder_codes for delete to myfridge_app
  using (code_hash = app_founder_code_hash());

-- The right to create one household, given by registering with a founder code (D-F2-3) and
-- deleted when it is used.
create table household_grants (
  user_id uuid primary key references users (id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table household_grants enable row level security;
alter table household_grants force row level security;
grant select, insert, delete on household_grants to myfridge_app;
create policy household_grants_select on household_grants for select to myfridge_app
  using (user_id = app_user_id());
-- Only while an account is being registered, i.e. in the login context of its username, and
-- only for an account created in this very transaction (now() is the transaction start): a
-- signed-in user cannot give the right to themselves or to anyone else.
create policy household_grants_insert on household_grants for insert to myfridge_app
  with check (
    user_id in (
      select u.id from users u
      where u.username = app_login_username() and u.created_at = now()
    )
  );
create policy household_grants_delete on household_grants for delete to myfridge_app
  using (user_id = app_user_id());

-- Failed logins per account (A-2), kept here so that a restart does not clear them. Accounts
-- that do not exist are counted too (ZN6), so there is no foreign key. The key is the SHA-256 of
-- the username, so the table holds no login in the clear.
create table login_attempts (
  key_hash bytea primary key check (octet_length(key_hash) = 32),
  failures integer not null check (failures >= 0),
  last_failure_at timestamptz not null,
  blocked_until timestamptz
);
create index login_attempts_last_failure_at_idx on login_attempts (last_failure_at);

create function app_login_key_hash() returns bytea
  language sql stable set search_path = pg_catalog
  as $$ select sha256(convert_to(nullif(current_setting('app.login_username', true), ''), 'UTF8')) $$;
grant execute on function app_login_key_hash() to myfridge_app;

alter table login_attempts enable row level security;
alter table login_attempts force row level security;
grant select, insert, delete on login_attempts to myfridge_app;
grant update (failures, last_failure_at, blocked_until) on login_attempts to myfridge_app;
create policy login_attempts_select on login_attempts for select to myfridge_app
  using (key_hash = app_login_key_hash());
create policy login_attempts_insert on login_attempts for insert to myfridge_app
  with check (key_hash = app_login_key_hash());
create policy login_attempts_update on login_attempts for update to myfridge_app
  using (key_hash = app_login_key_hash())
  with check (key_hash = app_login_key_hash());
-- Besides the own counter any context may delete stale ones, so guessing names cannot fill the
-- table for good. A day is far more than the longest block.
create policy login_attempts_delete on login_attempts for delete to myfridge_app
  using (key_hash = app_login_key_hash() or last_failure_at < now() - interval '1 day');
