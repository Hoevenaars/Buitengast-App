-- Auth lockout, audit, and Beheer sessions for Buitengast-App.
-- Apply this in the existing Supabase SQL editor. Do not put secrets here.
-- Requires the live functions:
--   public.beheer_wachtwoord_klopt(pw text)
--   public.beheer_wachtwoord_zetten(pw text, huidig text)

create extension if not exists pgcrypto;

create schema if not exists auth_guard;
revoke all on schema auth_guard from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Tables (persistent records)
-- ---------------------------------------------------------------------------

create table if not exists auth_guard.pogingen (
  id bigint generated always as identity primary key,
  poort text not null check (poort in ('toegang', 'beheer', 'administratie')),
  ip text not null,
  gelukt boolean not null,
  created_at timestamptz not null default now()
);

create index if not exists pogingen_ip_poort_tijd_idx
  on auth_guard.pogingen (ip, poort, created_at desc);

create table if not exists auth_guard.lockouts (
  id bigint generated always as identity primary key,
  poort text not null check (poort in ('toegang', 'beheer', 'administratie')),
  ip text not null,
  gestart_op timestamptz not null default now(),
  eindigt_op timestamptz not null,
  email_geclaimd_op timestamptz,
  email_verzonden_op timestamptz,
  opgeheven_op timestamptz,
  opgeheven_reden text
);

create unique index if not exists lockouts_actief_ip_poort_uidx
  on auth_guard.lockouts (ip, poort)
  where opgeheven_op is null;

create index if not exists lockouts_eindigt_idx
  on auth_guard.lockouts (eindigt_op)
  where opgeheven_op is null;

create table if not exists auth_guard.audit_log (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  gebeurtenis text not null,
  poort text,
  ip text,
  details jsonb not null default '{}'::jsonb
);

create index if not exists audit_log_tijd_idx
  on auth_guard.audit_log (created_at desc);

create table if not exists auth_guard.beheer_sessies (
  id bigint generated always as identity primary key,
  token_hash text not null unique,
  ip text,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz
);

create index if not exists beheer_sessies_geldig_idx
  on auth_guard.beheer_sessies (expires_at)
  where revoked_at is null;

create table if not exists auth_guard.administratie_geheim (
  id integer primary key default 1 check (id = 1),
  code_hash text not null,
  gezet_op timestamptz not null default now()
);

alter table auth_guard.pogingen enable row level security;
alter table auth_guard.lockouts enable row level security;
alter table auth_guard.audit_log enable row level security;
alter table auth_guard.beheer_sessies enable row level security;
alter table auth_guard.administratie_geheim enable row level security;

revoke all on all tables in schema auth_guard from public, anon, authenticated;
revoke all on all sequences in schema auth_guard from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Rename existing password functions so wrappers can enforce lockout
-- ---------------------------------------------------------------------------

do $$
begin
  if to_regprocedure('public.beheer_wachtwoord_klopt_intern(text)') is null then
    if to_regprocedure('public.beheer_wachtwoord_klopt(text)') is null then
      raise exception 'public.beheer_wachtwoord_klopt(text) ontbreekt. Zet eerst het bestaande Beheer-wachtwoord in de database.';
    end if;
    alter function public.beheer_wachtwoord_klopt(text) rename to beheer_wachtwoord_klopt_intern;
  end if;

  if to_regprocedure('public.beheer_wachtwoord_zetten_intern(text,text)') is null then
    if to_regprocedure('public.beheer_wachtwoord_zetten(text,text)') is null then
      raise exception 'public.beheer_wachtwoord_zetten(text,text) ontbreekt.';
    end if;
    alter function public.beheer_wachtwoord_zetten(text, text) rename to beheer_wachtwoord_zetten_intern;
  end if;
end $$;

revoke all on function public.beheer_wachtwoord_klopt_intern(text) from public, anon, authenticated;
revoke all on function public.beheer_wachtwoord_zetten_intern(text, text) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------

create or replace function auth_guard.normaliseer_ip(p_ip text)
returns text
language plpgsql
immutable
as $$
declare
  v text;
begin
  v := trim(both from coalesce(p_ip, ''));
  if v = '' then
    return 'unknown';
  end if;
  -- Keep the first hop if a list was supplied.
  v := trim(both from split_part(v, ',', 1));
  if v ~ '^\[.*\]$' then
    v := substring(v from 2 for char_length(v) - 2);
  end if;
  if char_length(v) > 80 then
    v := left(v, 80);
  end if;
  return v;
end;
$$;

create or replace function auth_guard.request_ip()
returns text
language plpgsql
stable
as $$
declare
  headers json;
  raw text;
begin
  begin
    headers := current_setting('request.headers', true)::json;
  exception when others then
    headers := null;
  end;
  if headers is null then
    return 'unknown';
  end if;
  raw := coalesce(
    headers->>'cf-connecting-ip',
    headers->>'x-real-ip',
    headers->>'x-forwarded-for'
  );
  return auth_guard.normaliseer_ip(raw);
end;
$$;

create or replace function auth_guard.is_service_role()
returns boolean
language plpgsql
stable
as $$
declare
  jwt_role text;
begin
  if current_user in ('postgres', 'service_role', 'supabase_admin') then
    return true;
  end if;
  if coalesce(current_setting('request.jwt.claim.role', true), '') = 'service_role' then
    return true;
  end if;
  begin
    jwt_role := auth.jwt() ->> 'role';
  exception when others then
    jwt_role := null;
  end;
  return coalesce(jwt_role, '') = 'service_role';
end;
$$;

create or replace function auth_guard.heeft_team_sessie()
returns boolean
language sql
stable
as $$
  select auth.uid() is not null;
$$;

create or replace function auth_guard.audit(
  p_gebeurtenis text,
  p_poort text,
  p_ip text,
  p_details jsonb default '{}'::jsonb
)
returns void
language plpgsql
security definer
set search_path = auth_guard, public
as $$
begin
  insert into auth_guard.audit_log (gebeurtenis, poort, ip, details)
  values (p_gebeurtenis, p_poort, p_ip, coalesce(p_details, '{}'::jsonb));
end;
$$;

create or replace function auth_guard.actieve_lockout(p_poort text, p_ip text)
returns auth_guard.lockouts
language plpgsql
stable
security definer
set search_path = auth_guard, public
as $$
declare
  r auth_guard.lockouts;
begin
  select * into r
  from auth_guard.lockouts
  where poort = p_poort
    and ip = p_ip
    and opgeheven_op is null
    and eindigt_op > now()
  order by eindigt_op desc
  limit 1;
  return r;
end;
$$;

create or replace function auth_guard.mislukte_pogingen(p_poort text, p_ip text)
returns integer
language sql
stable
security definer
set search_path = auth_guard, public
as $$
  select count(*)::integer
  from auth_guard.pogingen
  where poort = p_poort
    and ip = p_ip
    and gelukt = false
    and created_at > now() - interval '15 minutes';
$$;

-- Records one attempt under an IP lock. Returns JSON for the API/client.
create or replace function auth_guard.registreer_poging(
  p_poort text,
  p_ip text,
  p_gelukt boolean
)
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_ip text := auth_guard.normaliseer_ip(p_ip);
  v_lock auth_guard.lockouts;
  v_mislukt integer;
  v_lock_id bigint;
  v_eind timestamptz;
  v_moet_mailen boolean := false;
begin
  if p_poort not in ('toegang', 'beheer', 'administratie') then
    raise exception 'ongeldige poort';
  end if;

  perform pg_advisory_xact_lock(hashtext('auth_guard:' || p_poort || ':' || v_ip));

  -- Expire old lockouts so a new window can start.
  update auth_guard.lockouts
     set opgeheven_op = now(),
         opgeheven_reden = 'verlopen'
   where poort = p_poort
     and ip = v_ip
     and opgeheven_op is null
     and eindigt_op <= now();

  v_lock := auth_guard.actieve_lockout(p_poort, v_ip);
  if v_lock.id is not null then
    perform auth_guard.audit('poging_geweigerd_lockout', p_poort, v_ip, jsonb_build_object(
      'lockout_id', v_lock.id,
      'eindigt_op', v_lock.eindigt_op
    ));
    return jsonb_build_object(
      'ok', false,
      'locked', true,
      'lockout_id', v_lock.id,
      'eindigt_op', v_lock.eindigt_op,
      'moet_mailen', false,
      'mislukt', auth_guard.mislukte_pogingen(p_poort, v_ip)
    );
  end if;

  insert into auth_guard.pogingen (poort, ip, gelukt)
  values (p_poort, v_ip, p_gelukt);

  if p_gelukt then
    perform auth_guard.audit('login_gelukt', p_poort, v_ip, '{}'::jsonb);
    return jsonb_build_object(
      'ok', true,
      'locked', false,
      'moet_mailen', false,
      'mislukt', 0
    );
  end if;

  v_mislukt := auth_guard.mislukte_pogingen(p_poort, v_ip);
  perform auth_guard.audit('login_mislukt', p_poort, v_ip, jsonb_build_object('mislukt', v_mislukt));

  if v_mislukt >= 3 then
    v_eind := now() + interval '60 minutes';
    insert into auth_guard.lockouts (poort, ip, eindigt_op)
    values (p_poort, v_ip, v_eind)
    on conflict (ip, poort) where opgeheven_op is null
    do update set eindigt_op = excluded.eindigt_op
    returning id, eindigt_op into v_lock_id, v_eind;

    -- Claim the email slot once per lockout.
    update auth_guard.lockouts
       set email_geclaimd_op = now()
     where id = v_lock_id
       and email_geclaimd_op is null
    returning true into v_moet_mailen;

    perform auth_guard.audit('lockout_gestart', p_poort, v_ip, jsonb_build_object(
      'lockout_id', v_lock_id,
      'eindigt_op', v_eind,
      'mislukt', v_mislukt
    ));

    return jsonb_build_object(
      'ok', false,
      'locked', true,
      'lockout_id', v_lock_id,
      'eindigt_op', v_eind,
      'moet_mailen', coalesce(v_moet_mailen, false),
      'mislukt', v_mislukt
    );
  end if;

  return jsonb_build_object(
    'ok', false,
    'locked', false,
    'moet_mailen', false,
    'mislukt', v_mislukt,
    'resterend', 3 - v_mislukt
  );
end;
$$;

create or replace function auth_guard.markeer_email_verzonden(p_lockout_id bigint)
returns void
language plpgsql
security definer
set search_path = auth_guard, public
as $$
begin
  update auth_guard.lockouts
     set email_verzonden_op = now()
   where id = p_lockout_id;
  perform auth_guard.audit('lockout_email_verzonden', null, null, jsonb_build_object('lockout_id', p_lockout_id));
end;
$$;

create or replace function auth_guard.nieuwe_beheer_sessie(p_ip text)
returns text
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_token text;
  v_hash text;
begin
  v_token := encode(gen_random_bytes(32), 'hex');
  v_hash := encode(digest(v_token, 'sha256'), 'hex');
  insert into auth_guard.beheer_sessies (token_hash, ip, expires_at)
  values (v_hash, auth_guard.normaliseer_ip(p_ip), now() + interval '8 hours');
  perform auth_guard.audit('beheer_sessie_gestart', 'beheer', auth_guard.normaliseer_ip(p_ip), '{}'::jsonb);
  return v_token;
end;
$$;

create or replace function auth_guard.beheer_sessie_geldig_intern(p_token text)
returns boolean
language plpgsql
stable
security definer
set search_path = auth_guard, public
as $$
declare
  v_hash text;
begin
  if p_token is null or length(p_token) < 32 then
    return false;
  end if;
  v_hash := encode(digest(p_token, 'sha256'), 'hex');
  return exists (
    select 1
    from auth_guard.beheer_sessies
    where token_hash = v_hash
      and revoked_at is null
      and expires_at > now()
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- Public wrappers (authenticated team session required, except service helpers)
-- ---------------------------------------------------------------------------

create or replace function public.auth_poort_status(p_poort text)
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_ip text := auth_guard.request_ip();
  v_lock auth_guard.lockouts;
begin
  if p_poort <> 'toegang' and not auth_guard.heeft_team_sessie() then
    raise exception 'niet ingelogd';
  end if;
  v_lock := auth_guard.actieve_lockout(p_poort, v_ip);
  if v_lock.id is not null then
    return jsonb_build_object('locked', true, 'eindigt_op', v_lock.eindigt_op, 'ip_bekend', v_ip <> 'unknown');
  end if;
  return jsonb_build_object('locked', false, 'mislukt', auth_guard.mislukte_pogingen(p_poort, v_ip));
end;
$$;

create or replace function public.auth_toegang_mislukt()
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
begin
  -- Used only as fallback when the Edge Function is not deployed.
  -- Direct GoTrue calls can still skip this; see recovery docs.
  return auth_guard.registreer_poging('toegang', auth_guard.request_ip(), false);
end;
$$;

create or replace function public.auth_toegang_gelukt()
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
begin
  if not auth_guard.heeft_team_sessie() then
    raise exception 'niet ingelogd';
  end if;
  return auth_guard.registreer_poging('toegang', auth_guard.request_ip(), true);
end;
$$;

create or replace function public.beheer_wachtwoord_klopt(pw text)
returns boolean
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_ip text := auth_guard.request_ip();
  v_lock auth_guard.lockouts;
  v_ok boolean;
  v_res jsonb;
begin
  if not auth_guard.heeft_team_sessie() then
    raise exception 'niet ingelogd';
  end if;

  perform pg_advisory_xact_lock(hashtext('auth_guard:beheer:' || v_ip));
  v_lock := auth_guard.actieve_lockout('beheer', v_ip);
  if v_lock.id is not null then
    perform auth_guard.audit('poging_geweigerd_lockout', 'beheer', v_ip, jsonb_build_object('lockout_id', v_lock.id));
    raise exception 'Dit IP-adres is tijdelijk geblokkeerd voor Beheer tot %', to_char(v_lock.eindigt_op at time zone 'Europe/Amsterdam', 'DD-MM-YYYY HH24:MI');
  end if;

  v_ok := public.beheer_wachtwoord_klopt_intern(pw);
  v_res := auth_guard.registreer_poging('beheer', v_ip, v_ok);
  if v_ok then
    return true;
  end if;
  if coalesce((v_res->>'locked')::boolean, false) then
    raise exception 'Dit IP-adres is tijdelijk geblokkeerd voor Beheer tot %', to_char((v_res->>'eindigt_op')::timestamptz at time zone 'Europe/Amsterdam', 'DD-MM-YYYY HH24:MI');
  end if;
  return false;
end;
$$;

create or replace function public.auth_beheer_inloggen(pw text)
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_ip text := auth_guard.request_ip();
  v_lock auth_guard.lockouts;
  v_ok boolean;
  v_res jsonb;
  v_token text;
begin
  if not auth_guard.heeft_team_sessie() then
    raise exception 'niet ingelogd';
  end if;

  perform pg_advisory_xact_lock(hashtext('auth_guard:beheer:' || v_ip));
  v_lock := auth_guard.actieve_lockout('beheer', v_ip);
  if v_lock.id is not null then
    perform auth_guard.audit('poging_geweigerd_lockout', 'beheer', v_ip, jsonb_build_object('lockout_id', v_lock.id));
    return jsonb_build_object(
      'ok', false,
      'locked', true,
      'eindigt_op', v_lock.eindigt_op,
      'lockout_id', v_lock.id,
      'moet_mailen', false
    );
  end if;

  v_ok := public.beheer_wachtwoord_klopt_intern(pw);
  v_res := auth_guard.registreer_poging('beheer', v_ip, v_ok);
  if not v_ok then
    return v_res;
  end if;

  v_token := auth_guard.nieuwe_beheer_sessie(v_ip);
  return v_res || jsonb_build_object('token', v_token, 'verloopt_over_seconden', 8 * 3600);
end;
$$;

create or replace function public.beheer_wachtwoord_zetten(pw text, huidig text)
returns void
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_ip text := auth_guard.request_ip();
  v_lock auth_guard.lockouts;
  v_ok boolean;
  v_res jsonb;
begin
  if not auth_guard.heeft_team_sessie() then
    raise exception 'niet ingelogd';
  end if;

  -- Recovery (huidig is null) stays available: the reset mail is the recovery path.
  if huidig is not null then
    perform pg_advisory_xact_lock(hashtext('auth_guard:beheer:' || v_ip));
    v_lock := auth_guard.actieve_lockout('beheer', v_ip);
    if v_lock.id is not null then
      raise exception 'Dit IP-adres is tijdelijk geblokkeerd voor Beheer tot %', to_char(v_lock.eindigt_op at time zone 'Europe/Amsterdam', 'DD-MM-YYYY HH24:MI');
    end if;
    v_ok := public.beheer_wachtwoord_klopt_intern(huidig);
    v_res := auth_guard.registreer_poging('beheer', v_ip, v_ok);
    if not v_ok then
      if coalesce((v_res->>'locked')::boolean, false) then
        raise exception 'Dit IP-adres is tijdelijk geblokkeerd voor Beheer tot %', to_char((v_res->>'eindigt_op')::timestamptz at time zone 'Europe/Amsterdam', 'DD-MM-YYYY HH24:MI');
      end if;
      raise exception 'Huidig wachtwoord is onjuist';
    end if;
  else
    perform auth_guard.audit('beheer_wachtwoord_herstel', 'beheer', v_ip, '{}'::jsonb);
  end if;

  perform public.beheer_wachtwoord_zetten_intern(pw, huidig);
  perform auth_guard.audit('beheer_wachtwoord_gewijzigd', 'beheer', v_ip, jsonb_build_object('via_herstel', huidig is null));
end;
$$;

create or replace function public.beheer_sessie_geldig(p_token text)
returns boolean
language plpgsql
stable
security definer
set search_path = auth_guard, public
as $$
begin
  if not auth_guard.heeft_team_sessie() then
    return false;
  end if;
  return auth_guard.beheer_sessie_geldig_intern(p_token);
end;
$$;

create or replace function public.beheer_sessie_intrekken(p_token text)
returns void
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_hash text;
begin
  if p_token is null then
    return;
  end if;
  v_hash := encode(digest(p_token, 'sha256'), 'hex');
  update auth_guard.beheer_sessies
     set revoked_at = now()
   where token_hash = v_hash
     and revoked_at is null;
  perform auth_guard.audit('beheer_sessie_ingetrokken', 'beheer', auth_guard.request_ip(), '{}'::jsonb);
end;
$$;

create or replace function public.administratie_code_klopt(p_code text)
returns boolean
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_hash text;
  v_ip text := auth_guard.request_ip();
  v_lock auth_guard.lockouts;
  v_ok boolean;
  v_res jsonb;
begin
  if not auth_guard.heeft_team_sessie() then
    raise exception 'niet ingelogd';
  end if;

  select code_hash into v_hash from auth_guard.administratie_geheim where id = 1;
  if v_hash is null then
    raise exception 'Administratiecode is nog niet op de server gezet';
  end if;

  perform pg_advisory_xact_lock(hashtext('auth_guard:administratie:' || v_ip));
  v_lock := auth_guard.actieve_lockout('administratie', v_ip);
  if v_lock.id is not null then
    raise exception 'Dit IP-adres is tijdelijk geblokkeerd tot %', to_char(v_lock.eindigt_op at time zone 'Europe/Amsterdam', 'DD-MM-YYYY HH24:MI');
  end if;

  v_ok := v_hash = encode(digest(p_code, 'sha256'), 'hex');
  v_res := auth_guard.registreer_poging('administratie', v_ip, v_ok);
  if v_ok then
    return true;
  end if;
  if coalesce((v_res->>'locked')::boolean, false) then
    raise exception 'Dit IP-adres is tijdelijk geblokkeerd tot %', to_char((v_res->>'eindigt_op')::timestamptz at time zone 'Europe/Amsterdam', 'DD-MM-YYYY HH24:MI');
  end if;
  return false;
end;
$$;

create or replace function public.administratie_code_zetten(p_code text, p_beheer_token text)
returns void
language plpgsql
security definer
set search_path = auth_guard, public
as $$
begin
  if not auth_guard.heeft_team_sessie() then
    raise exception 'niet ingelogd';
  end if;
  if not auth_guard.beheer_sessie_geldig_intern(p_beheer_token) then
    raise exception 'geen geldige Beheer-sessie';
  end if;
  if p_code is null or length(trim(p_code)) < 4 then
    raise exception 'code te kort';
  end if;
  insert into auth_guard.administratie_geheim (id, code_hash, gezet_op)
  values (1, encode(digest(trim(p_code), 'sha256'), 'hex'), now())
  on conflict (id) do update
    set code_hash = excluded.code_hash,
        gezet_op = now();
  perform auth_guard.audit('administratie_code_gewijzigd', 'administratie', auth_guard.request_ip(), '{}'::jsonb);
end;
$$;

-- Service-role helpers for the Edge Function (trusted IP from the platform).
create or replace function public.auth_guard_service_poging(p_poort text, p_ip text, p_gelukt boolean)
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
begin
  if not auth_guard.is_service_role() then
    raise exception 'alleen server';
  end if;
  return auth_guard.registreer_poging(p_poort, p_ip, p_gelukt);
end;
$$;

create or replace function public.auth_guard_service_status(p_poort text, p_ip text)
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_lock auth_guard.lockouts;
  v_ip text := auth_guard.normaliseer_ip(p_ip);
begin
  if not auth_guard.is_service_role() then
    raise exception 'alleen server';
  end if;
  v_lock := auth_guard.actieve_lockout(p_poort, v_ip);
  if v_lock.id is not null then
    return jsonb_build_object('locked', true, 'eindigt_op', v_lock.eindigt_op, 'lockout_id', v_lock.id);
  end if;
  return jsonb_build_object('locked', false, 'mislukt', auth_guard.mislukte_pogingen(p_poort, v_ip));
end;
$$;

create or replace function public.auth_guard_service_beheer_inloggen(p_pw text, p_ip text)
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_ip text := auth_guard.normaliseer_ip(p_ip);
  v_lock auth_guard.lockouts;
  v_ok boolean;
  v_res jsonb;
  v_token text;
begin
  if not auth_guard.is_service_role() then
    raise exception 'alleen server';
  end if;

  perform pg_advisory_xact_lock(hashtext('auth_guard:beheer:' || v_ip));
  v_lock := auth_guard.actieve_lockout('beheer', v_ip);
  if v_lock.id is not null then
    perform auth_guard.audit('poging_geweigerd_lockout', 'beheer', v_ip, jsonb_build_object('lockout_id', v_lock.id));
    return jsonb_build_object('ok', false, 'locked', true, 'eindigt_op', v_lock.eindigt_op, 'lockout_id', v_lock.id, 'moet_mailen', false);
  end if;

  v_ok := public.beheer_wachtwoord_klopt_intern(p_pw);
  v_res := auth_guard.registreer_poging('beheer', v_ip, v_ok);
  if not v_ok then
    return v_res;
  end if;
  v_token := auth_guard.nieuwe_beheer_sessie(v_ip);
  return v_res || jsonb_build_object('token', v_token, 'verloopt_over_seconden', 8 * 3600);
end;
$$;

create or replace function public.auth_guard_service_administratie_klopt(p_code text, p_ip text)
returns jsonb
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_hash text;
  v_ip text := auth_guard.normaliseer_ip(p_ip);
  v_lock auth_guard.lockouts;
  v_ok boolean;
  v_res jsonb;
begin
  if not auth_guard.is_service_role() then
    raise exception 'alleen server';
  end if;

  select code_hash into v_hash from auth_guard.administratie_geheim where id = 1;
  if v_hash is null then
    return jsonb_build_object('ok', false, 'fallback', true, 'error', 'Administratiecode is nog niet op de server gezet');
  end if;

  perform pg_advisory_xact_lock(hashtext('auth_guard:administratie:' || v_ip));
  v_lock := auth_guard.actieve_lockout('administratie', v_ip);
  if v_lock.id is not null then
    return jsonb_build_object('ok', false, 'locked', true, 'eindigt_op', v_lock.eindigt_op, 'lockout_id', v_lock.id, 'moet_mailen', false);
  end if;

  v_ok := v_hash = encode(digest(coalesce(p_code, ''), 'sha256'), 'hex');
  v_res := auth_guard.registreer_poging('administratie', v_ip, v_ok);
  return v_res || jsonb_build_object('ok', v_ok);
end;
$$;

create or replace function public.auth_guard_service_email_verzonden(p_lockout_id bigint)
returns void
language plpgsql
security definer
set search_path = auth_guard, public
as $$
begin
  if not auth_guard.is_service_role() then
    raise exception 'alleen server';
  end if;
  perform auth_guard.markeer_email_verzonden(p_lockout_id);
end;
$$;

create or replace function public.auth_guard_ontgrendel(p_ip text, p_poort text default null)
returns integer
language plpgsql
security definer
set search_path = auth_guard, public
as $$
declare
  v_count integer;
begin
  if not auth_guard.is_service_role() then
    raise exception 'alleen server';
  end if;
  update auth_guard.lockouts
     set opgeheven_op = now(),
         opgeheven_reden = 'handmatig'
   where ip = auth_guard.normaliseer_ip(p_ip)
     and opgeheven_op is null
     and (p_poort is null or poort = p_poort);
  get diagnostics v_count = row_count;
  perform auth_guard.audit('lockout_handmatig_opgeheven', p_poort, auth_guard.normaliseer_ip(p_ip), jsonb_build_object('aantal', v_count));
  return v_count;
end;
$$;

-- Grants: wrappers only. Intern functions stay closed.
revoke all on function public.auth_poort_status(text) from public;
revoke all on function public.auth_toegang_mislukt() from public;
revoke all on function public.auth_toegang_gelukt() from public;
revoke all on function public.beheer_wachtwoord_klopt(text) from public;
revoke all on function public.auth_beheer_inloggen(text) from public;
revoke all on function public.beheer_wachtwoord_zetten(text, text) from public;
revoke all on function public.beheer_sessie_geldig(text) from public;
revoke all on function public.beheer_sessie_intrekken(text) from public;
revoke all on function public.administratie_code_klopt(text) from public;
revoke all on function public.administratie_code_zetten(text, text) from public;
revoke all on function public.auth_guard_service_poging(text, text, boolean) from public, anon, authenticated;
revoke all on function public.auth_guard_service_status(text, text) from public, anon, authenticated;
revoke all on function public.auth_guard_service_beheer_inloggen(text, text) from public, anon, authenticated;
revoke all on function public.auth_guard_service_administratie_klopt(text, text) from public, anon, authenticated;
revoke all on function public.auth_guard_service_email_verzonden(bigint) from public, anon, authenticated;
revoke all on function public.auth_guard_ontgrendel(text, text) from public, anon, authenticated;

grant execute on function public.auth_poort_status(text) to anon, authenticated;
grant execute on function public.auth_toegang_mislukt() to anon, authenticated;
grant execute on function public.auth_toegang_gelukt() to authenticated;
grant execute on function public.beheer_wachtwoord_klopt(text) to authenticated;
grant execute on function public.auth_beheer_inloggen(text) to authenticated;
grant execute on function public.beheer_wachtwoord_zetten(text, text) to authenticated;
grant execute on function public.beheer_sessie_geldig(text) to authenticated;
grant execute on function public.beheer_sessie_intrekken(text) to authenticated;
grant execute on function public.administratie_code_klopt(text) to authenticated;
grant execute on function public.administratie_code_zetten(text, text) to authenticated;

grant execute on function public.auth_guard_service_poging(text, text, boolean) to service_role;
grant execute on function public.auth_guard_service_status(text, text) to service_role;
grant execute on function public.auth_guard_service_beheer_inloggen(text, text) to service_role;
grant execute on function public.auth_guard_service_administratie_klopt(text, text) to service_role;
grant execute on function public.auth_guard_service_email_verzonden(bigint) to service_role;
grant execute on function public.auth_guard_ontgrendel(text, text) to service_role;

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'postgres') then
    grant usage on schema auth_guard to postgres;
  end if;
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    grant usage on schema auth_guard to service_role;
  end if;
end $$;
