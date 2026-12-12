-- ═══════════════════════════════════════════════════════════════════════════
-- AllinOne — règles d'accès (Row Level Security)
--
-- Le serveur de connexion (matricule + PIN) délivre un jeton qui porte le matricule
-- (claim « matricule »). Le rôle (collaborateur, manager, admin) et le périmètre de magasins
-- sont relus ICI, dans la table collaborateurs, à chaque requête : retirer un droit
-- dans la base prend effet tout de suite, sans attendre l'expiration du jeton.
--
-- Règle générale : une table sans règle = aucun accès depuis l'application.
-- Le rôle service_role (serveur, scripts de migration) n'est pas soumis à ces règles.
-- ═══════════════════════════════════════════════════════════════════════════

create schema if not exists app;
grant usage on schema app to authenticated;

-- ── Qui est connecté ? ─────────────────────────────────────────────────────

-- Matricule porté par le jeton (non vérifié : sert seulement à retrouver le collaborateur)
create or replace function app.jeton_matricule() returns text
language sql stable as $$
  select nullif(coalesce(auth.jwt() ->> 'matricule', ''), '')
$$;

-- security definer : ces fonctions lisent collaborateurs sans passer par ses propres règles.
-- Un collaborateur désactivé perd tout accès immédiatement, même avec un jeton encore valide.
create or replace function app.moi() returns collaborateurs
language sql stable security definer set search_path = public as $$
  select c.* from collaborateurs c where c.matricule = app.jeton_matricule() and c.actif
$$;

-- Matricule du collaborateur connecté ET actif (null sinon) : c'est lui qu'utilisent les règles
create or replace function app.matricule() returns text
language sql stable security definer set search_path = public as $$
  select (app.moi()).matricule
$$;

create or replace function app.est_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select est_admin from app.moi()), false)
$$;

create or replace function app.est_manager() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select est_manager or est_admin from app.moi()), false)
$$;

-- Magasins visibles : admin ou « TOUS » = tous ; manager = son périmètre ; tout le monde = son magasin principal
create or replace function app.voit_magasin(mid bigint) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from app.moi() m
    where m.est_admin or m.acces_tous_magasins
       or m.magasin_principal_id = mid
       or (m.est_manager and exists (select 1 from collaborateur_magasins cm
                                     where cm.matricule = m.matricule and cm.magasin_id = mid))
  )
$$;

create or replace function app.gere_magasin(mid bigint) returns boolean
language sql stable as $$
  select app.est_manager() and app.voit_magasin(mid)
$$;

grant execute on function app.jeton_matricule(), app.matricule(), app.moi(), app.est_admin(), app.est_manager(),
                          app.voit_magasin(bigint), app.gere_magasin(bigint) to authenticated;

-- ── Activation du RLS sur toutes les tables ────────────────────────────────

alter table societes               enable row level security;
alter table magasins               enable row level security;
alter table couts_magasin          enable row level security;
alter table couts_ponctuels        enable row level security;
alter table produits               enable row level security;
alter table collaborateurs         enable row level security;
alter table collaborateur_magasins enable row level security;
alter table collaborateurs_prive   enable row level security;   -- aucune règle : jamais lisible depuis l'app
alter table journees               enable row level security;
alter table ventes                 enable row level security;
alter table stocks                 enable row level security;
alter table commandes_stock        enable row level security;
alter table planning_affectations  enable row level security;
alter table disponibilites         enable row level security;
alter table notifications          enable row level security;
alter table logs                   enable row level security;

-- ── Référentiels : lisibles par tout collaborateur connecté ────────────────

create policy lecture on societes      for select to authenticated using (app.matricule() is not null);
create policy lecture on magasins      for select to authenticated using (app.matricule() is not null);
create policy lecture on produits      for select to authenticated using (app.matricule() is not null);
create policy lecture on notifications for select to authenticated using (app.matricule() is not null);

create policy ecriture_admin   on societes      for all to authenticated using (app.est_admin())   with check (app.est_admin());
create policy ecriture_manager on magasins      for all to authenticated using (app.est_manager()) with check (app.est_manager());
create policy ecriture_manager on produits      for all to authenticated using (app.est_manager()) with check (app.est_manager());
create policy ecriture_manager on notifications for all to authenticated using (app.est_manager()) with check (app.est_manager());

-- ── Coûts : managers, sur leur périmètre ───────────────────────────────────

create policy perimetre on couts_magasin   for all to authenticated
  using (app.gere_magasin(magasin_id)) with check (app.gere_magasin(magasin_id));
create policy perimetre on couts_ponctuels for all to authenticated
  using (app.gere_magasin(magasin_id)) with check (app.gere_magasin(magasin_id));

-- ── Collaborateurs ─────────────────────────────────────────────────────────

create policy soi_ou_manager on collaborateurs for select to authenticated
  using (matricule = app.matricule() or app.est_manager());
create policy manager_ecrit on collaborateurs for insert to authenticated with check (app.est_manager());
create policy manager_modifie on collaborateurs for update to authenticated
  using (app.est_manager()) with check (app.est_manager());
create policy admin_supprime on collaborateurs for delete to authenticated using (app.est_admin());

-- Un manager peut créer ou modifier un collaborateur, mais pas donner des droits qu'il n'a pas
create or replace function app.garde_droits() returns trigger
language plpgsql as $$
begin
  if app.est_admin() or current_user in ('service_role', 'postgres') then return new; end if;
  if tg_op = 'INSERT' then
    if new.est_admin or new.acces_tous_magasins then
      raise exception 'Seul un administrateur peut donner les droits administrateur ou « tous les magasins »';
    end if;
  elsif new.est_admin is distinct from old.est_admin
     or new.acces_tous_magasins is distinct from old.acces_tous_magasins then
    raise exception 'Seul un administrateur peut changer les droits administrateur ou « tous les magasins »';
  end if;
  return new;
end $$;
create trigger garde_droits before insert or update on collaborateurs
  for each row execute function app.garde_droits();

create policy soi_ou_manager on collaborateur_magasins for select to authenticated
  using (matricule = app.matricule() or app.est_manager());
create policy admin_ecrit on collaborateur_magasins for all to authenticated
  using (app.est_admin()) with check (app.est_admin());

-- ── Fins de journée et ventes ──────────────────────────────────────────────
-- Lecture : ses propres lignes, ou celles des magasins de son périmètre.
-- Saisie : à son propre nom (ou par un manager sur son périmètre).
-- Correction / suppression : managers sur leur périmètre.

create policy lecture on journees for select to authenticated
  using (matricule = app.matricule() or app.gere_magasin(magasin_id));
create policy saisie on journees for insert to authenticated
  with check (matricule = app.matricule() or app.gere_magasin(magasin_id));
create policy correction on journees for update to authenticated
  using (app.gere_magasin(magasin_id)) with check (app.gere_magasin(magasin_id));
create policy suppression on journees for delete to authenticated using (app.gere_magasin(magasin_id));

create policy lecture on ventes for select to authenticated
  using (matricule = app.matricule() or app.gere_magasin(magasin_id));
create policy saisie on ventes for insert to authenticated
  with check (matricule = app.matricule() or app.gere_magasin(magasin_id));
create policy correction on ventes for update to authenticated
  using (app.gere_magasin(magasin_id)) with check (app.gere_magasin(magasin_id));
create policy suppression on ventes for delete to authenticated using (app.gere_magasin(magasin_id));

-- ── Stocks ─────────────────────────────────────────────────────────────────
-- Lecture : magasins visibles. Écriture directe : managers. Une vente met le stock à jour
-- toute seule (déclencheur ci-dessous) : un collaborateur n'a pas besoin du droit d'écrire le stock.

create policy lecture on stocks for select to authenticated using (app.voit_magasin(magasin_id));
create policy manager_ecrit on stocks for all to authenticated
  using (app.gere_magasin(magasin_id)) with check (app.gere_magasin(magasin_id));

create or replace function app.stock_apres_vente() returns trigger
language plpgsql security definer set search_path = public as $$
declare delta numeric;
begin
  -- quantité à retirer : nouvelle ligne − ancienne ligne (insert, correction ou suppression)
  if tg_op in ('UPDATE', 'DELETE') and old.produit_id is not null then
    update stocks set total_vendu = total_vendu - old.quantite,
                      stock_actuel = stock_actuel + old.quantite, mis_a_jour = now()
     where produit_id = old.produit_id and magasin_id = old.magasin_id;
  end if;
  if tg_op in ('INSERT', 'UPDATE') and new.produit_id is not null then
    update stocks set total_vendu = total_vendu + new.quantite,
                      stock_actuel = stock_actuel - new.quantite, mis_a_jour = now()
     where produit_id = new.produit_id and magasin_id = new.magasin_id;
  end if;
  return coalesce(new, old);
end $$;
create trigger stock_apres_vente after insert or update or delete on ventes
  for each row execute function app.stock_apres_vente();

create policy lecture on commandes_stock for select to authenticated
  using (app.voit_magasin(magasin_id) or app.gere_magasin(magasin_envoi_id));
create policy demande on commandes_stock for insert to authenticated
  with check (app.voit_magasin(magasin_id));
create policy traitement on commandes_stock for update to authenticated
  using (app.gere_magasin(magasin_id) or app.gere_magasin(magasin_envoi_id))
  with check (app.gere_magasin(magasin_id) or app.gere_magasin(magasin_envoi_id));

-- ── Planning ───────────────────────────────────────────────────────────────

create policy lecture on planning_affectations for select to authenticated using (app.matricule() is not null);
create policy manager_ecrit on planning_affectations for all to authenticated
  using (app.gere_magasin(magasin_id)) with check (app.gere_magasin(magasin_id));

create policy lecture on disponibilites for select to authenticated
  using (matricule = app.matricule() or app.est_manager());
create policy saisie on disponibilites for insert to authenticated
  with check (matricule = app.matricule());
create policy retrait on disponibilites for delete to authenticated
  using (matricule = app.matricule() or app.est_manager());

-- ── Journal ────────────────────────────────────────────────────────────────

create policy ecrit_soi on logs for insert to authenticated with check (matricule = app.matricule());
create policy lecture_manager on logs for select to authenticated using (app.est_manager());
create policy purge_admin on logs for delete to authenticated using (app.est_admin());

-- ── Connexion : vérification du PIN (serveur uniquement) ───────────────────
-- crypt() et gen_salt() viennent de pgcrypto, installée dans le schéma « extensions » sur Supabase

create or replace function app.verifier_pin(p_matricule text, p_pin text) returns boolean
language sql stable security definer set search_path = public, extensions as $$
  select exists (
    select 1 from collaborateurs c join collaborateurs_prive p using (matricule)
    where c.matricule = upper(trim(p_matricule)) and c.actif
      and p.pin_hash is not null and p.pin_hash = crypt(p_pin, p.pin_hash)
  )
$$;
revoke execute on function app.verifier_pin(text, text) from public, anon, authenticated;   -- ni anon ni authenticated

create or replace function app.definir_pin(p_matricule text, p_pin text) returns void
language sql security definer set search_path = public, extensions as $$
  insert into collaborateurs_prive (matricule, pin_hash)
  values (upper(trim(p_matricule)), crypt(p_pin, gen_salt('bf')))
  on conflict (matricule) do update set pin_hash = excluded.pin_hash
$$;
revoke execute on function app.definir_pin(text, text) from public, anon, authenticated;
