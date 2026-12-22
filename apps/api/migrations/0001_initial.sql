-- PLAN F1.1: households, users, memberships, sessions, audit log (SPEC B-2, D-4, A-1).
-- Runs as myfridge_owner. Privileges for myfridge_app are granted explicitly per table
-- (fail closed: a new table is unreachable for the app until a migration grants it).
-- Row-Level Security on tables with household_id comes in F1.2.

create table households (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 100),
  created_at timestamptz not null default now()
);

create table users (
  id uuid primary key default gen_random_uuid(),
  -- Login name (A-1, A-6); no e-mail addresses are stored. Lower case only (the API
  -- normalises input), so uniqueness is case-insensitive by construction.
  username text not null unique check (username ~ '^[a-z0-9][a-z0-9._-]{2,31}$'),
  display_name text not null check (char_length(display_name) between 1 and 100),
  created_at timestamptz not null default now()
);

-- Password hashes apart from users: household members may see each other's accounts, but RLS
-- (F1.2) shows a hash only to its owner and to the login of that account.
create table user_credentials (
  user_id uuid primary key references users (id) on delete cascade,
  -- Argon2id (A-1); never the password itself.
  password_hash text not null,
  updated_at timestamptz not null default now()
);

create table memberships (
  household_id uuid not null references households (id) on delete cascade,
  user_id uuid not null references users (id) on delete cascade,
  role text not null check (role in ('admin', 'member')),
  created_at timestamptz not null default now(),
  primary key (household_id, user_id)
);
create index memberships_user_id_idx on memberships (user_id);

create table sessions (
  -- SHA-256 of the session token: a database leak does not reveal live sessions (A-1).
  token_hash bytea primary key check (octet_length(token_hash) = 32),
  user_id uuid not null references users (id) on delete cascade,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index sessions_user_id_idx on sessions (user_id);
create index sessions_expires_at_idx on sessions (expires_at);

-- D-4: identifiers, event type and time only; no personal data, no receipt content.
-- No foreign keys: entries outlive deleted users and households until the 90-day retention.
create table audit_events (
  id uuid primary key default gen_random_uuid(),
  household_id uuid,
  actor_user_id uuid,
  event_type text not null check (event_type ~ '^[a-z][a-z0-9_.]{0,63}$'),
  subject_id uuid,
  occurred_at timestamptz not null default now()
);
create index audit_events_occurred_at_idx on audit_events (occurred_at);
create index audit_events_household_id_idx on audit_events (household_id);

grant select, insert, delete on households, users, user_credentials, memberships, sessions
  to myfridge_app;
-- UPDATE only on columns the application may change: a session cannot be moved to another
-- user or re-keyed (rotation = insert + delete), identifiers and timestamps stay fixed.
grant update (name) on households to myfridge_app;
grant update (username, display_name) on users to myfridge_app;
grant update (password_hash, updated_at) on user_credentials to myfridge_app;
grant update (role) on memberships to myfridge_app;
grant update (last_seen_at, expires_at) on sessions to myfridge_app;
-- Append-only for the application; retention cleanup runs as the owner (F6.1).
grant select, insert on audit_events to myfridge_app;
