-- Disposable auth fixtures mirror the GoTrue session FK and lifetime columns.
begin;
create table if not exists auth.sessions (
  id uuid primary key, user_id uuid references auth.users(id) on delete cascade,
  created_at timestamptz, not_after timestamptz
);
create function pg_temp.check_deletion(ok boolean, label text) returns void language plpgsql as $$
begin if ok is distinct from true then raise exception 'failed: %', label; end if; end $$;
select pg_temp.check_deletion(not has_function_privilege('anon','public.delete_my_account(uuid)','execute'),'no guest privilege');
select pg_temp.check_deletion(has_function_privilege('authenticated','public.delete_my_account(uuid)','execute'),'authenticated caller');
do $$
declare
  owner uuid := gen_random_uuid(); other_owner uuid := gen_random_uuid();
  original uuid := gen_random_uuid(); proof uuid := gen_random_uuid(); other_session uuid := gen_random_uuid();
  claims jsonb; candidate uuid;
  gen_before bigint; gen_after bigint;
begin
  insert into auth.users(id) values(owner),(other_owner);
  insert into auth.sessions(id,user_id,created_at) values(original,owner,now()-interval '3 hours'),(proof,owner,now()),(other_session,other_owner,now());
  insert into account_devices_private.bindings(owner_id,device_id,link_key) values(owner,'WR-000A-0000-0000-0000',repeat('ab',32));
  insert into account_devices_private.credential_history(device_id,binding_version,link_key)
    select device_id,binding_version,link_key from account_devices_private.bindings where owner_id=owner;
  insert into account_devices_private.enrollment_roots(device_id,secret)
    values('WR-000A-0000-0000-0000',repeat('ac',32));
  select generation into gen_before from account_devices_private.enrollment_roots where device_id='WR-000A-0000-0000-0000';
  insert into account_devices_private.binding_events(owner_id,device_id,binding_version,reason) values(owner,'WR-000A-0000-0000-0000',1,'test');
  perform set_config('request.jwt.claim.sub',owner::text,true);
  claims := jsonb_build_object('sub',owner,'session_id',proof,'amr',jsonb_build_array(jsonb_build_object('method','password','timestamp',extract(epoch from now())::bigint)));
  perform set_config('request.jwt.claims',claims::text,true);
  foreach candidate in array array[proof,other_session,gen_random_uuid(),null::uuid] loop
    begin perform public.delete_my_account(candidate); raise exception 'invalid session accepted';
    exception when insufficient_privilege then null; end;
  end loop;
  update auth.sessions set created_at = now()-interval '6 minutes' where id=proof;
  begin perform public.delete_my_account(original); raise exception 'old proof accepted';
  exception when insufficient_privilege then null; end;
  update auth.sessions set created_at=now() where id=proof;
  update auth.sessions set not_after=now()-interval '1 minute' where id=original;
  begin perform public.delete_my_account(original); raise exception 'expired original accepted';
  exception when insufficient_privilege then null; end;
  update auth.sessions set not_after=null where id=original;
  perform set_config('request.jwt.claims',(claims || '{"amr":[{"method":"otp"}]}'::jsonb)::text,true);
  begin perform public.delete_my_account(original); raise exception 'OTP-only proof accepted';
  exception when insufficient_privilege then null; end;
  perform set_config('request.jwt.claims',claims::text,true);
  -- Simulate an independently owned resource that restricts deletion.
  create table account_devices_private.deletion_test_blocker(owner_id uuid references auth.users(id));
  insert into account_devices_private.deletion_test_blocker values(owner);
  begin perform public.delete_my_account(original); raise exception 'constraint failure was swallowed';
  exception when foreign_key_violation then null; end;
  perform pg_temp.check_deletion(exists(select 1 from account_devices_private.binding_events where owner_id=owner),'transaction restored events');
  perform pg_temp.check_deletion((select count(*)=2 from auth.sessions where user_id=owner),'original and proof sessions survive failure');
  delete from account_devices_private.deletion_test_blocker where owner_id=owner;
  set local role authenticated;
  perform public.delete_my_account(original);
  reset role;
  select generation into gen_after from account_devices_private.enrollment_roots where device_id='WR-000A-0000-0000-0000';
  perform pg_temp.check_deletion(gen_after > gen_before,'enrollment root generation advanced on deletion');
  perform pg_temp.check_deletion(not exists(select 1 from auth.users where id=owner),'identity removed');
  perform pg_temp.check_deletion(not exists(select 1 from auth.sessions where user_id=owner),'all sessions removed');
  perform pg_temp.check_deletion(not exists(select 1 from account_devices_private.bindings where owner_id=owner),'binding removed');
  perform pg_temp.check_deletion(not exists(select 1 from account_devices_private.binding_events where owner_id=owner),'owner event removed');
  perform pg_temp.check_deletion(exists(select 1 from auth.users where id=other_owner),'other identity retained');
  perform pg_temp.check_deletion(exists(select 1 from account_devices_private.enrollment_roots where device_id='WR-000A-0000-0000-0000'),'hardware proof retained');
  perform pg_temp.check_deletion(exists(select 1 from account_devices_private.credential_history where device_id='WR-000A-0000-0000-0000'),'revocation history retained');
  perform pg_temp.check_deletion(not exists(select 1 from public.list_account_devices(owner)),'stale JWT cannot list devices');
  begin perform public.delete_my_account(original); raise exception 'stale JWT accepted after deletion';
  exception when insufficient_privilege then null; end;
end $$;
rollback;
