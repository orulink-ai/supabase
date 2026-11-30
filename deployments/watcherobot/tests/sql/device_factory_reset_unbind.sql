-- Runs in a disposable database after all migrations.
\set ON_ERROR_STOP on

create function pg_temp.assert_eq(actual text, expected text, label text) returns void language plpgsql as $$
begin
  if actual is distinct from expected then
    raise exception 'assertion failed (%): expected %, got %', label, expected, actual;
  end if;
end $$;

insert into auth.users(id) values
  ('00000000-0000-0000-0000-0000000000b1'),
  ('00000000-0000-0000-0000-0000000000b2')
on conflict do nothing;

-- 1. Reject invalid arguments.
do $$ begin
  begin
    perform public.unlink_device_by_key('INVALID', repeat('c1', 32));
    raise exception 'invalid device_id was unexpectedly accepted';
  exception when invalid_parameter_value then null; end;

  begin
    perform public.unlink_device_by_key('WR-FACE-0001-0002-0003', 'short');
    raise exception 'invalid link_key was unexpectedly accepted';
  exception when invalid_parameter_value then null; end;
end $$;

-- 2. Bind device as account B1.
select set_config('request.jwt.claim.sub', '00000000-0000-0000-0000-0000000000b1', false);
select device_id as fr_device, binding_version as fr_ver
from public.bind_account_device('WR-FACE-0001-0002-0003', repeat('c1', 32)) \gset
select pg_temp.assert_eq(:'fr_device', 'WR-FACE-0001-0002-0003', 'setup bind succeeds');

-- 3. Unauthenticated (anon) call with wrong link_key returns false and keeps binding.
select set_config('request.jwt.claim.sub', '', false);
select pg_temp.assert_eq(
  public.unlink_device_by_key('WR-FACE-0001-0002-0003', repeat('ff', 32))::text,
  'false',
  'wrong link_key rejected cleanly'
);
select pg_temp.assert_eq(
  (select count(*)::text from account_devices_private.bindings where device_id = 'WR-FACE-0001-0002-0003'),
  '1',
  'wrong link_key does not delete binding'
);

-- 4. Anon call with exact link_key unlinks binding, records factory_reset event, and is idempotent.
select pg_temp.assert_eq(
  public.unlink_device_by_key('WR-FACE-0001-0002-0003', repeat('c1', 32))::text,
  'true',
  'matching link_key unlinks active binding'
);
select pg_temp.assert_eq(
  (select count(*)::text from account_devices_private.bindings where device_id = 'WR-FACE-0001-0002-0003'),
  '0',
  'binding deleted after factory reset unlink'
);
select pg_temp.assert_eq(
  (select count(*)::text from account_devices_private.binding_events
   where device_id = 'WR-FACE-0001-0002-0003' and reason = 'factory_reset'),
  '1',
  'factory_reset binding event recorded'
);
select pg_temp.assert_eq(
  public.unlink_device_by_key('WR-FACE-0001-0002-0003', repeat('c1', 32))::text,
  'false',
  'replaying old link_key is idempotent'
);

-- 5. Offline-reset replay protection: if B2 binds the device with a new key before
--    an offline factory-reset unbind flushes, replaying B1's old key must not touch B2.
select set_config('request.jwt.claim.sub', '00000000-0000-0000-0000-0000000000b2', false);
select device_id as fr_device2
from public.bind_account_device('WR-FACE-0001-0002-0003', repeat('d2', 32)) \gset
select set_config('request.jwt.claim.sub', '', false);
select pg_temp.assert_eq(
  public.unlink_device_by_key('WR-FACE-0001-0002-0003', repeat('c1', 32))::text,
  'false',
  'stale offline key cannot unlink new owner binding'
);
select pg_temp.assert_eq(
  (select count(*)::text from account_devices_private.bindings
   where device_id = 'WR-FACE-0001-0002-0003' and owner_id = '00000000-0000-0000-0000-0000000000b2'),
  '1',
  'new owner B2 binding remains intact'
);

-- 6. Verify anon role actually has EXECUTE privilege.
select pg_temp.assert_eq(
  has_function_privilege('anon', 'public.unlink_device_by_key(text, text)', 'EXECUTE')::text,
  'true',
  'anon can call unlink_device_by_key'
);
