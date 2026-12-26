-- PLAN F2.4: invitations, the only way into an existing household (SPEC A-6, D21, D22; ADR 0009).

create table invitations (
  id uuid primary key default gen_random_uuid(),
  household_id uuid not null references households (id) on delete cascade,
  -- SHA-256 of the token in the link: a database leak lets nobody in (ZM2).
  token_hash bytea not null unique check (octet_length(token_hash) = 32),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  -- At most 24 hours (A-6) from the creation, a time that the application gives.
  check (expires_at > created_at and expires_at <= created_at + interval '24 hours')
);
create index invitations_household_id_idx on invitations (household_id);

create function app_invitation_token_hash() returns bytea
  language sql stable set search_path = pg_catalog
  as $$ select decode(nullif(current_setting('app.invitation_token_hash', true), ''), 'hex') $$;
grant execute on function app_invitation_token_hash() to myfridge_app;

alter table invitations enable row level security;
alter table invitations force row level security;

-- No UPDATE: an invitation cannot be extended or moved. Using or revoking one deletes it.
grant select, insert, delete on invitations to myfridge_app;

-- The admins of the household, and whoever holds the token: exactly that invitation.
create policy invitations_select on invitations for select to myfridge_app
  using (
    token_hash = app_invitation_token_hash()
    or (household_id = app_household_id() and app_household_role() = 'admin')
  );
create policy invitations_insert on invitations for insert to myfridge_app
  with check (household_id = app_household_id() and app_household_role() = 'admin');
create policy invitations_delete on invitations for delete to myfridge_app
  using (
    token_hash = app_invitation_token_hash()
    or (household_id = app_household_id() and app_household_role() = 'admin')
  );

-- Everybody adds only themselves (D21): as the admin of a household created in this very
-- transaction (now() is the transaction start), or as a plain member with a valid invitation to
-- that household. Until now an admin could add anybody. The invitation is therefore used up
-- after the membership is stored, in the same transaction.
drop policy memberships_insert on memberships;
create policy memberships_insert on memberships for insert to myfridge_app
  with check (
    household_id = app_household_id()
    and user_id = app_user_id()
    and (
      (
        role = 'admin'
        and app_household_role() = 'admin'
        and exists (
          select 1 from households h where h.id = memberships.household_id and h.created_at = now()
        )
      )
      or (
        role = 'member'
        and exists (
          select 1 from invitations i
          where i.token_hash = app_invitation_token_hash()
            and i.household_id = memberships.household_id
            and i.expires_at > now()
        )
      )
    )
  );
