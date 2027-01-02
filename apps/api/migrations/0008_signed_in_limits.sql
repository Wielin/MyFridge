-- Security gate 1 (PLAN, before stage 3): a counter of wrong passwords for people who are signed in
-- (A-2, ADR 0007) and a lock after many wrong TOTP codes in a row (A-3, ADR 0008).

-- Anybody who knows a login can fill its counter. Checks of the password in a session therefore
-- have a counter of their own, which only that account reaches. A username holds no colon, so the
-- two kinds of keys cannot meet.
create function app_session_key_hash() returns bytea
  language sql stable set search_path = pg_catalog
  as $$
    select sha256(convert_to('session:' || nullif(current_setting('app.user_id', true), ''), 'UTF8'))
  $$;
grant execute on function app_session_key_hash() to myfridge_app;

alter policy login_attempts_select on login_attempts
  using (key_hash in (app_login_key_hash(), app_session_key_hash()));
alter policy login_attempts_insert on login_attempts
  with check (key_hash in (app_login_key_hash(), app_session_key_hash()));
alter policy login_attempts_update on login_attempts
  using (key_hash in (app_login_key_hash(), app_session_key_hash()))
  with check (key_hash in (app_login_key_hash(), app_session_key_hash()));
alter policy login_attempts_delete on login_attempts
  using (
    key_hash in (app_login_key_hash(), app_session_key_hash())
    or last_failure_at < now() - interval '1 day'
  );

-- `failures` starts again after 15 quiet minutes, so alone it lets a patient person guess for ever.
alter table totp_credentials
  add column failures_in_a_row integer not null default 0 check (failures_in_a_row >= 0);
grant update (failures_in_a_row) on totp_credentials to myfridge_app;
