-- Reproduit, sur un PostgreSQL local, ce que Supabase fournit d'office :
-- les rôles anon / authenticated / service_role et la fonction auth.jwt().
-- À n'utiliser QUE pour les tests : sur Supabase, tout cela existe déjà.
do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'anon')          then create role anon nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role')  then create role service_role nologin bypassrls; end if;
end $$;
-- Comme sur Supabase, les extensions vivent dans le schéma « extensions », pas dans « public »
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
grant usage on schema extensions to anon, authenticated, service_role;
create schema if not exists auth;
create or replace function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
grant usage on schema auth, public to anon, authenticated, service_role;
grant execute on function auth.jwt() to anon, authenticated, service_role;
-- Supabase accorde par défaut les droits SQL sur les tables de public ; seules les règles RLS filtrent
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
