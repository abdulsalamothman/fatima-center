-- Fatima Center: tables, roles and access rules (run once in the Supabase SQL editor)
begin;
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;

create table public.profiles(
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique check (username ~ '^[a-z0-9_.-]{3,30}$'),
  full_name text not null,
  role text not null check (role in ('admin','teacher','viewer')),
  circle text,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  check (role <> 'teacher' or circle is not null));

create table public.students(
  id bigint generated always as identity (start with 1001) primary key,
  legacy_id text unique not null default gen_random_uuid()::text,
  name text not null check (length(trim(name)) > 0),
  birth date, gender text, phone text, address text, guardian text, guardian_phone text,
  circle text not null, teacher text, level text, status text not null default 'منتظم',
  previous text, notes text, created_at timestamptz not null default now());
create index on public.students(circle);

create table public.memorization(
  id bigint generated always as identity primary key,
  student_id bigint not null references public.students(id),
  date date not null, surah text not null, from_ayah int, to_ayah int,
  new_mem text, review text, rating text, notes text,
  created_by uuid default auth.uid(), created_at timestamptz not null default now());
create index on public.memorization(student_id, date);

create table public.attendance(
  id bigint generated always as identity primary key,
  student_id bigint not null references public.students(id),
  date date not null, status text not null, notes text,
  created_by uuid default auth.uid(), created_at timestamptz not null default now(),
  unique(student_id, date));

create table public.level_history(
  id bigint generated always as identity primary key,
  student_id bigint not null references public.students(id),
  date date not null, level text not null, notes text,
  created_by uuid default auth.uid(), created_at timestamptz not null default now());
create index on public.level_history(student_id, date);

create function private.my_role() returns text language sql stable security definer set search_path='' as
$$ select role from public.profiles where id=auth.uid() and active $$;
create function private.my_circle() returns text language sql stable security definer set search_path='' as
$$ select circle from public.profiles where id=auth.uid() and active and role='teacher' $$;
create function private.can_write(sid bigint) returns boolean language sql stable security definer set search_path='' as
$$ select coalesce(private.my_role()='admin' or exists(select 1 from public.students s where s.id=sid and s.circle=private.my_circle()),false) $$;

alter table public.profiles enable row level security;
alter table public.students enable row level security;
alter table public.memorization enable row level security;
alter table public.attendance enable row level security;
alter table public.level_history enable row level security;
revoke all on public.profiles, public.students, public.memorization, public.attendance, public.level_history from anon, authenticated;
grant select on public.profiles to authenticated;
grant select, insert, update on public.students to authenticated;
grant select, insert, update, delete on public.memorization, public.attendance, public.level_history to authenticated;

create policy p_read on public.profiles for select to authenticated using (id=auth.uid() or (select private.my_role())='admin');
create policy s_read on public.students for select to authenticated using ((select private.my_role()) in ('admin','viewer') or circle=(select private.my_circle()));
create policy s_add on public.students for insert to authenticated with check ((select private.my_role())='admin');
create policy s_edit on public.students for update to authenticated using ((select private.my_role())='admin') with check ((select private.my_role())='admin');

do $do$ declare t text; begin
  foreach t in array array['memorization','attendance','level_history'] loop
    -- visible exactly when the student is visible
    execute format('create policy r on public.%I for select to authenticated using (exists(select 1 from public.students s where s.id=student_id))', t);
    execute format('create policy a on public.%I for insert to authenticated with check (private.can_write(student_id) and created_by=auth.uid())', t);
    execute format('create policy u on public.%I for update to authenticated using (private.can_write(student_id)) with check (private.can_write(student_id) and created_by=auth.uid())', t);
    execute format('create policy d on public.%I for delete to authenticated using (private.can_write(student_id))', t);
  end loop; end $do$;

-- a student's current level is the latest one in the history
create function private.set_level() returns trigger language plpgsql security definer set search_path='' as $$
begin
  update public.students set level=(select h.level from public.level_history h where h.student_id=new.student_id order by h.date desc, h.id desc limit 1) where id=new.student_id;
  return null;
end $$;
create trigger set_level after insert on public.level_history for each row execute function private.set_level();

-- accounts: created only by an administrator, there is no public sign-up path to data
create function private.make_user(p_username text, p_name text, p_password text, p_role text, p_circle text) returns uuid
language plpgsql security definer set search_path='' as $$
declare u uuid := gen_random_uuid(); n text := lower(trim(p_username)); e text;
begin
  if n !~ '^[a-z0-9_.-]{3,30}$' then raise exception 'BAD_USERNAME'; end if;
  if length(coalesce(p_password,'')) < 8 or octet_length(p_password) > 72 then raise exception 'BAD_PASSWORD'; end if;
  if length(trim(coalesce(p_name,''))) = 0 then raise exception 'BAD_NAME'; end if;
  if exists(select 1 from public.profiles where username=n) then raise exception 'USERNAME_TAKEN'; end if;
  e := n || '@fatima-center.invalid';
  insert into auth.users(instance_id,id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at,confirmation_token,recovery_token,email_change_token_new,email_change)
  values('00000000-0000-0000-0000-000000000000',u,'authenticated','authenticated',e,extensions.crypt(p_password,extensions.gen_salt('bf',10)),now(),'{"provider":"email","providers":["email"]}','{}',now(),now(),'','','','');
  insert into auth.identities(id,user_id,provider_id,provider,identity_data,last_sign_in_at,created_at,updated_at)
  values(gen_random_uuid(),u,u::text,'email',jsonb_build_object('sub',u::text,'email',e,'email_verified',true),now(),now(),now());
  insert into public.profiles(id,username,full_name,role,circle) values(u,n,trim(p_name),p_role,case when p_role='teacher' then p_circle end);
  return u;
end $$;

create function public.admin_create_user(p_username text, p_name text, p_password text, p_role text, p_circle text) returns uuid
language plpgsql security definer set search_path='' as $$
begin
  if private.my_role() is distinct from 'admin' then raise exception 'NOT_ALLOWED'; end if;
  return private.make_user(p_username,p_name,p_password,p_role,p_circle);
end $$;

create function public.admin_update_user(p_id uuid, p_name text, p_role text, p_circle text, p_active boolean) returns void
language plpgsql security definer set search_path='' as $$
begin
  if private.my_role() is distinct from 'admin' then raise exception 'NOT_ALLOWED'; end if;
  if p_id=auth.uid() and (p_role<>'admin' or not p_active) then raise exception 'OWN_ACCOUNT'; end if;
  update public.profiles set full_name=trim(p_name), role=p_role, circle=case when p_role='teacher' then p_circle end, active=p_active where id=p_id;
  if not p_active then delete from auth.sessions where user_id=p_id; end if;
end $$;

create function public.admin_set_password(p_id uuid, p_password text) returns void
language plpgsql security definer set search_path='' as $$
begin
  if private.my_role() is distinct from 'admin' then raise exception 'NOT_ALLOWED'; end if;
  if length(coalesce(p_password,'')) < 8 or octet_length(p_password) > 72 then raise exception 'BAD_PASSWORD'; end if;
  if not exists(select 1 from public.profiles where id=p_id) then raise exception 'NOT_FOUND'; end if;
  update auth.users set encrypted_password=extensions.crypt(p_password,extensions.gen_salt('bf',10)), updated_at=now() where id=p_id;
  if p_id<>auth.uid() then delete from auth.sessions where user_id=p_id; end if;
end $$;

-- first administrator: needs the one-time code, and works only while there is no administrator
create table private.setup(code_hash text primary key);
create function public.first_admin(p_code text, p_username text, p_name text, p_password text) returns void
language plpgsql security definer set search_path='' as $$
begin
  delete from private.setup where code_hash=encode(extensions.digest(p_code,'sha256'),'hex');
  if not found or exists(select 1 from public.profiles where role='admin') then raise exception 'BAD_CODE'; end if;
  perform private.make_user(p_username,p_name,p_password,'admin',null);
end $$;

-- import of an old backup; students already imported are skipped, so repeating it is safe
create function public.admin_import(d jsonb) returns int
language plpgsql security definer set search_path='' as $$
declare s jsonb; r jsonb; sid bigint; n int := 0; old text;
begin
  if private.my_role() is distinct from 'admin' then raise exception 'NOT_ALLOWED'; end if;
  for s in select * from jsonb_array_elements(d->'students') loop
    old := s->>'id'; sid := null;
    insert into public.students(legacy_id,name,birth,gender,phone,address,guardian,guardian_phone,circle,teacher,level,status,previous,notes)
    values(old,s->>'name',nullif(s->>'birth','')::date,s->>'gender',s->>'phone',s->>'address',s->>'guardian',s->>'guardianPhone',coalesce(nullif(s->>'circle',''),'الحلقة الأولى'),s->>'teacher',s->>'level',coalesce(nullif(s->>'status',''),'منتظم'),s->>'previous',s->>'notes')
    on conflict(legacy_id) do nothing returning id into sid;
    continue when sid is null;
    n := n+1;
    for r in select x from jsonb_array_elements(coalesce(d->'levelHistory','[]')) x where x->>'student'=old loop
      insert into public.level_history(student_id,date,level,notes) values(sid,(r->>'date')::date,r->>'level',r->>'notes'); end loop;
    for r in select x from jsonb_array_elements(coalesce(d->'memorization','[]')) x where x->>'student'=old loop
      insert into public.memorization(student_id,date,surah,from_ayah,to_ayah,new_mem,review,rating,notes) values(sid,(r->>'date')::date,coalesce(r->>'surah',''),nullif(r->>'from','')::int,nullif(r->>'to','')::int,r->>'newMem',r->>'review',r->>'rating',r->>'notes'); end loop;
    for r in select x from jsonb_array_elements(coalesce(d->'attendance','[]')) x where x->>'student'=old loop
      insert into public.attendance(student_id,date,status,notes) values(sid,(r->>'date')::date,r->>'status',r->>'notes')
      on conflict(student_id,date) do update set status=excluded.status, notes=excluded.notes; end loop;
  end loop;
  return n;
end $$;

revoke all on all functions in schema private from public, anon;
grant execute on function private.my_role(), private.my_circle(), private.can_write(bigint) to authenticated;
revoke all on function public.admin_create_user(text,text,text,text,text), public.admin_update_user(uuid,text,text,text,boolean), public.admin_set_password(uuid,text), public.admin_import(jsonb), public.first_admin(text,text,text,text) from public, anon, authenticated;
grant execute on function public.admin_create_user(text,text,text,text,text), public.admin_update_user(uuid,text,text,text,boolean), public.admin_set_password(uuid,text), public.admin_import(jsonb) to authenticated;
grant execute on function public.first_admin(text,text,text,text) to anon;
commit;
