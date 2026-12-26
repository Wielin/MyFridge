-- PLAN F2.3: TOTP, backup codes and the step-up (SPEC A-3, A-4, B-9; ADR 0008).

-- A session after the right password of an account with TOTP waits for a code; one after a
-- step-up may do sensitive things for a while. Neither column can be updated: both changes give
-- the session a new identifier, i.e. a new row.
alter table sessions
  add column totp_pending boolean not null default false,
  add column stepped_up_at timestamptz,
  add constraint sessions_no_step_up_before_code check (not totp_pending or stepped_up_at is null);

create table totp_credentials (
  user_id uuid primary key references users (id) on delete cascade,
  -- AES-256-GCM: nonce (12 bytes), encrypted secret (20), tag (16). The key is not in the
  -- database (B-9). Null: TOTP is not on yet.
  secret bytea check (octet_length(secret) = 48),
  -- Shown to the user, not yet confirmed with a code from the phone.
  pending_secret bytea check (octet_length(pending_secret) = 48),
  -- The 30-second step of the last accepted code: that code and older ones are used up.
  last_used_step bigint,
  -- Wrong codes, wherever they were typed; the same limits as for passwords (A-2, ZN5).
  failures integer not null default 0 check (failures >= 0),
  last_failure_at timestamptz,
  blocked_until timestamptz
);

-- One-time codes for a lost phone. 120 random bits each, so a plain SHA-256 is enough
-- (ASVS 6.5.2). Using a code deletes it, so of two simultaneous uses exactly one finds the row.
create table backup_codes (
  user_id uuid not null references users (id) on delete cascade,
  code_hash bytea not null check (octet_length(code_hash) = 32),
  primary key (user_id, code_hash)
);

alter table totp_credentials enable row level security;
alter table totp_credentials force row level security;
alter table backup_codes enable row level security;
alter table backup_codes force row level security;

grant select, insert on totp_credentials to myfridge_app;
grant update (secret, pending_secret, last_used_step, failures, last_failure_at, blocked_until)
  on totp_credentials to myfridge_app;
grant select, insert, delete on backup_codes to myfridge_app;

-- Only the account holder. The admin of the household is nobody special here (D21).
create policy totp_credentials_select on totp_credentials for select to myfridge_app
  using (user_id = app_user_id());
create policy totp_credentials_insert on totp_credentials for insert to myfridge_app
  with check (user_id = app_user_id());
create policy totp_credentials_update on totp_credentials for update to myfridge_app
  using (user_id = app_user_id())
  with check (user_id = app_user_id());
create policy backup_codes_select on backup_codes for select to myfridge_app
  using (user_id = app_user_id());
create policy backup_codes_insert on backup_codes for insert to myfridge_app
  with check (user_id = app_user_id());
create policy backup_codes_delete on backup_codes for delete to myfridge_app
  using (user_id = app_user_id());
