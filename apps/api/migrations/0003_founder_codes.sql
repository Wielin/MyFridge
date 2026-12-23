-- PLAN F2.1: founder codes (SPEC A-1, A-5, D20; ADR 0006). Registration is closed: a one-time
-- code created with the CLI on the server is what lets a founder in.

create table founder_codes (
  -- SHA-256 of the code: a database leak does not reveal usable codes (ZN10).
  code_hash bytea primary key check (octet_length(code_hash) = 32),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  -- At most 24 hours (A-1), whatever the application asks for.
  check (expires_at > created_at and expires_at <= created_at + interval '24 hours')
);

create function app_founder_code_hash() returns bytea
  language sql stable set search_path = pg_catalog
  as $$ select decode(nullif(current_setting('app.founder_code_hash', true), ''), 'hex') $$;
grant execute on function app_founder_code_hash() to myfridge_app;

alter table founder_codes enable row level security;
alter table founder_codes force row level security;

-- No UPDATE: a code cannot be extended.
grant select, insert on founder_codes to myfridge_app;

-- Exactly the code named in the context (withFounderCode), so no other context, a household
-- admin's included, can list or create codes. created_at is the transaction's own time: a
-- post-dated code would outlive its 24 hours.
create policy founder_codes_select on founder_codes for select to myfridge_app
  using (code_hash = app_founder_code_hash());
create policy founder_codes_insert on founder_codes for insert to myfridge_app
  with check (code_hash = app_founder_code_hash() and created_at = now());
