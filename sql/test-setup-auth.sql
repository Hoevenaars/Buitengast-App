-- Local-only stubs that mimic the live Supabase auth helpers and the
-- existing Beheer password functions. Not applied to production.

create extension if not exists pgcrypto;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then
    create role anon nologin;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then
    create role authenticated nologin;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role') then
    create role service_role nologin;
  end if;
end $$;

grant anon to current_user;
grant authenticated to current_user;
grant service_role to current_user;

create schema if not exists auth;

create or replace function auth.uid()
returns uuid
language sql
stable
as $$
  select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid;
$$;

create or replace function auth.jwt()
returns jsonb
language sql
stable
as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb;
$$;

grant usage on schema auth to anon, authenticated, service_role;
grant execute on function auth.uid() to anon, authenticated, service_role;
grant execute on function auth.jwt() to anon, authenticated, service_role;

create table if not exists public.beheer_geheim (
  id integer primary key default 1,
  hash text not null
);

insert into public.beheer_geheim (id, hash)
values (1, crypt('goed-beheer', gen_salt('bf')))
on conflict (id) do update set hash = excluded.hash;

create or replace function public.beheer_wachtwoord_klopt(pw text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.beheer_geheim
    where id = 1 and hash = crypt(pw, hash)
  );
$$;

create or replace function public.beheer_wachtwoord_zetten(pw text, huidig text)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if huidig is not null and not public.beheer_wachtwoord_klopt(huidig) then
    raise exception 'Huidig wachtwoord is onjuist';
  end if;
  update public.beheer_geheim
     set hash = crypt(pw, gen_salt('bf'))
   where id = 1;
end;
$$;

grant execute on function public.beheer_wachtwoord_klopt(text) to authenticated;
grant execute on function public.beheer_wachtwoord_zetten(text, text) to authenticated;
grant usage on schema public to anon, authenticated, service_role;
