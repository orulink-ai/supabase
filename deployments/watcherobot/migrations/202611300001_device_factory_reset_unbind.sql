begin;

-- Allow a physical ESP32 device performing a factory reset to unlink its own
-- active cloud binding using the 64-hex random link_key shared between the
-- device and account_devices_private.bindings (works for both v2 QR bindings
-- and v3 claim bindings without requiring factory enrollment_roots).
create or replace function public.unlink_device_by_key(
  p_device_id text,
  p_link_key text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_owner uuid;
  v_deleted_version bigint;
  v_stored_key text;
  v_next_generation bigint;
begin
  if p_device_id is null
     or p_device_id !~ '^WR(-[0-9A-F]{4}){4}$'
     or p_link_key is null
     or p_link_key !~ '^[0-9a-f]{64}$' then
    raise exception 'invalid_account_device' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(73141203);

  select b.owner_id, b.binding_version, b.link_key
    into v_owner, v_deleted_version, v_stored_key
  from account_devices_private.bindings as b
  where b.device_id = p_device_id
  for update;

  if not found
     or sha256(convert_to(v_stored_key, 'UTF8')) is distinct from sha256(convert_to(p_link_key, 'UTF8'))
     or v_stored_key is distinct from p_link_key then
    return false;
  end if;

  delete from account_devices_private.bindings as b
  where b.owner_id = v_owner
    and b.device_id = p_device_id
    and b.binding_version = v_deleted_version;

  insert into account_devices_private.owner_epochs(owner_id, epoch)
  values (v_owner, 1)
  on conflict (owner_id) do update
    set epoch = account_devices_private.owner_epochs.epoch + 1;

  v_next_generation := nextval('account_devices_private.binding_versions');
  update account_devices_private.enrollment_roots
  set generation = v_next_generation
  where account_devices_private.enrollment_roots.device_id = p_device_id;

  insert into account_devices_private.binding_events(owner_id, device_id, binding_version, reason)
  values (v_owner, p_device_id, v_deleted_version, 'factory_reset');

  return true;
end;
$$;

revoke execute on function public.unlink_device_by_key(text, text) from public, anon, authenticated;
grant execute on function public.unlink_device_by_key(text, text) to anon, authenticated;

notify pgrst, 'reload schema';

commit;
