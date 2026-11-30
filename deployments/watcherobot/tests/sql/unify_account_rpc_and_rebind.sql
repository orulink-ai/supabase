-- Verifies unified unlink_my_device(text, text) v3 fencing, idempotence, and single overload.
begin;
create function pg_temp.check_unify(ok boolean, label text) returns void language plpgsql as $$
begin if ok is distinct from true then raise exception 'failed: %', label; end if; end $$;

-- Exactly one unlink_my_device signature exists in public.
select pg_temp.check_unify(
  (select count(*) = 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public' and p.proname = 'unlink_my_device'),
  'single unlink_my_device overload'
);

do $$
declare
  owner_a uuid := gen_random_uuid();
  owner_b uuid := gen_random_uuid();
  dev text := 'WR-000B-0000-0000-0001';
  ver text;
  gen_before bigint;
  gen_after bigint;
begin
  insert into auth.users(id) values (owner_a), (owner_b);
  insert into account_devices_private.enrollment_roots(device_id, secret, generation)
  values (dev, repeat('bb', 32), 1);

  perform set_config('request.jwt.claim.sub', owner_a::text, true);
  select b.binding_version into ver from public.bind_account_device(dev, repeat('c1', 32)) as b;
  select generation into gen_before from account_devices_private.enrollment_roots where device_id = dev;

  -- Unlinking advances enrollment_roots.generation to fence in-flight v3 claims.
  perform pg_temp.check_unify(public.unlink_my_device(dev, ver), 'initial unlink succeeds');
  select generation into gen_after from account_devices_private.enrollment_roots where device_id = dev;
  perform pg_temp.check_unify(gen_after > gen_before, 'unlink advances enrollment_roots.generation');

  -- Idempotent replay by the same owner returns true while no new binding exists.
  perform pg_temp.check_unify(public.unlink_my_device(dev, ver), 'idempotent unlink replay succeeds');

  -- Another owner cannot replay owner_a's unlink.
  perform set_config('request.jwt.claim.sub', owner_b::text, true);
  perform pg_temp.check_unify(not public.unlink_my_device(dev, ver), 'other owner cannot replay unlink');

  -- Once device is rebound, owner_a's old unlink replay returns false.
  perform public.bind_account_device(dev, repeat('c2', 32));
  perform set_config('request.jwt.claim.sub', owner_a::text, true);
  perform pg_temp.check_unify(not public.unlink_my_device(dev, ver), 'stale unlink replay fails after rebind');

  -- Out-of-range bigint text is rejected cleanly.
  begin
    perform public.unlink_my_device(dev, '9999999999999999999');
    raise exception 'overflow binding_version was accepted';
  exception when invalid_parameter_value then null; end;
end $$;
rollback;
