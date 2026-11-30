begin;

-- Unify account self-deletion, strict v2 QR direct rebinding, and v3-fenced
-- idempotent device unlinking so CN and GLOBAL deployments run the exact same
-- RPC contract without signature overloads.

-- 1. Account self-deletion: requires two distinct live sessions for the caller,
--    where the authenticating proof session used password AMR within 5 minutes.
create or replace function public.delete_my_account(p_original_session_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  caller uuid := auth.uid();
  claims jsonb := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
  proof uuid := (claims->>'session_id')::uuid;
begin
  if caller is null or proof is null or p_original_session_id is null
     or proof = p_original_session_id
     or not coalesce((claims->'amr') @> '[{"method":"password"}]'::jsonb, false) then
    raise exception 'account_reauthentication_required' using errcode = '42501';
  end if;

  -- Match the lock used by device binding commit/ack/rebind/unlink operations.
  perform pg_advisory_xact_lock(73141203);
  perform 1 from auth.sessions
    where id = p_original_session_id and user_id = caller
      and (not_after is null or not_after > statement_timestamp())
    for update;
  if not found then
    raise exception 'account_reauthentication_required' using errcode = '42501';
  end if;
  perform 1 from auth.sessions
    where id = proof and user_id = caller
      and created_at between statement_timestamp() - interval '5 minutes' and statement_timestamp()
      and (not_after is null or not_after > statement_timestamp())
    for update;
  if not found then
    raise exception 'account_reauthentication_required' using errcode = '42501';
  end if;

  -- Fence any in-flight v3 claim tickets for devices currently bound to caller.
  update account_devices_private.enrollment_roots as er
    set generation = nextval('account_devices_private.binding_versions')
    where er.device_id in (
      select b.device_id from account_devices_private.bindings as b where b.owner_id = caller
    );

  delete from account_devices_private.binding_events where owner_id = caller;
  -- Existing FKs remove Auth sessions, refresh tokens and active bindings.
  -- Device root keys and credential history remain for revocation proofs.
  delete from auth.users where id = caller;
  if not found then
    raise exception 'account_reauthentication_required' using errcode = '42501';
  end if;
end;
$$;

-- 2. Strict v2 QR direct binding & atomic cross-account replacement.
--    Drops any legacy DEFAULT NULL signature so cloud bindings and ESP32 always
--    share the exact device-generated 64-hex link_key.
drop function if exists public.bind_account_device(text, text);
create function public.bind_account_device(
  p_device_id text,
  p_link_key text
)
returns table(device_id text, binding_version text)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner uuid := auth.uid();
  v_version bigint;
begin
  if v_owner is null then
    raise exception 'account_session_changed' using errcode = '42501';
  end if;

  if p_device_id is null
     or p_device_id !~ '^WR(-[0-9A-F]{4}){4}$'
     or p_link_key is null
     or p_link_key !~ '^[0-9a-f]{64}$' then
    raise exception 'invalid_account_device' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(73141203);

  insert into account_devices_private.owner_epochs(owner_id)
  values (v_owner)
  on conflict do nothing;

  insert into account_devices_private.binding_events(owner_id, device_id, binding_version, reason)
  select b.owner_id, b.device_id, b.binding_version, 'replaced'
  from account_devices_private.bindings as b
  where b.owner_id = v_owner or b.device_id = p_device_id or b.link_key = p_link_key;

  update account_devices_private.owner_epochs as oe
  set epoch = oe.epoch + 1
  where oe.owner_id = v_owner
     or oe.owner_id in (
       select b.owner_id
       from account_devices_private.bindings as b
       where b.device_id = p_device_id or b.link_key = p_link_key
     );

  delete from account_devices_private.bindings as b
  where b.owner_id = v_owner or b.device_id = p_device_id or b.link_key = p_link_key;

  v_version := nextval('account_devices_private.binding_versions');

  insert into account_devices_private.bindings(owner_id, device_id, link_key, binding_version)
  values (v_owner, p_device_id, p_link_key, v_version);

  insert into account_devices_private.credential_history(device_id, binding_version, link_key)
  values (p_device_id, v_version, p_link_key);

  update account_devices_private.enrollment_roots
  set generation = v_version
  where account_devices_private.enrollment_roots.device_id = p_device_id;

  insert into account_devices_private.binding_events(owner_id, device_id, binding_version, reason)
  values (v_owner, p_device_id, v_version, 'paired');

  return query select p_device_id, v_version::text;
end;
$$;

-- 3. Unified unlink_my_device(text, text): drops any legacy bigint overload,
--    fences in-flight v3 claims by advancing enrollment_roots.generation, and
--    supports idempotent replay for the original owner.
drop function if exists public.unlink_my_device(text, bigint);
create or replace function public.unlink_my_device(
  p_device_id text,
  p_binding_version text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner uuid := auth.uid();
  v_version bigint;
  v_deleted_version bigint;
begin
  if v_owner is null then
    raise exception 'account_session_changed' using errcode = '42501';
  end if;

  if p_device_id is null
     or p_device_id !~ '^WR(-[0-9A-F]{4}){4}$'
     or p_binding_version is null
     or p_binding_version !~ '^[1-9][0-9]{0,18}$'
     or (length(p_binding_version) = 19 and p_binding_version > '9223372036854775807') then
    raise exception 'invalid_account_device' using errcode = '22023';
  end if;

  v_version := p_binding_version::bigint;

  perform pg_advisory_xact_lock(73141203);

  delete from account_devices_private.bindings as b
  where b.owner_id = v_owner
    and b.device_id = p_device_id
    and b.binding_version = v_version
  returning b.binding_version into v_deleted_version;

  if v_deleted_version is null then
    -- Only the original owner's completed unlink can replay successfully while
    -- neither the owner nor the device has a newer binding.
    return exists (
      select 1 from account_devices_private.binding_events as e
      where e.owner_id = v_owner
        and e.device_id = p_device_id
        and e.binding_version = v_version
        and e.reason = 'unlinked'
    ) and not exists (
      select 1 from account_devices_private.bindings as b
      where b.owner_id = v_owner or b.device_id = p_device_id
    );
  end if;

  insert into account_devices_private.owner_epochs(owner_id, epoch)
  values (v_owner, 1)
  on conflict (owner_id) do update
    set epoch = account_devices_private.owner_epochs.epoch + 1;

  update account_devices_private.enrollment_roots
  set generation = nextval('account_devices_private.binding_versions')
  where account_devices_private.enrollment_roots.device_id = p_device_id;

  insert into account_devices_private.binding_events(owner_id, device_id, binding_version, reason)
  values (v_owner, p_device_id, v_deleted_version, 'unlinked');

  return true;
end;
$$;

revoke all on function public.delete_my_account(uuid) from public, anon, authenticated;
grant execute on function public.delete_my_account(uuid) to authenticated;

revoke execute on function public.bind_account_device(text, text) from public, anon, authenticated;
grant execute on function public.bind_account_device(text, text) to authenticated;

revoke execute on function public.unlink_my_device(text, text) from public, anon, authenticated;
grant execute on function public.unlink_my_device(text, text) to authenticated;

notify pgrst, 'reload schema';

commit;
