-- ═══════════════════════════════════════════════════════════════════════════
-- Tests : règles d'accès, déclencheurs et calculs de reporting.
-- Chaque test écrit une ligne dans « resultats » ; le script échoue si un test échoue.
-- ═══════════════════════════════════════════════════════════════════════════
\pset footer off
create table resultats (n serial, nom text, ok boolean, info text);
grant all on resultats to authenticated, anon;
grant all on sequence resultats_n_seq to authenticated, anon;

-- ── Données de test (en tant que propriétaire, sans règles) ────────────────
insert into societes (nom) values ('FG développement');
insert into magasins (nom, code, societe_id) values ('Grasse','G',1), ('Nice','N',1), ('Antibes','A',1);
insert into couts_magasin (magasin_id, internet, eau, electricite, loyer, autres, pct_produit, tva_moyenne)
  values (1, 70, 20, 80, 1330, 50, 30, 20), (2, 0, 0, 0, 600, 0, 30, 5.5);
insert into produits (nom, type, quotite, tva, prix_ht, prix_ttc, seuil) values ('Bougie','Bougie','Unité',0.2,20,24,3);
insert into stocks (produit_id, magasin_id, stock_initial, stock_actuel) values (1, 1, 10, 10);
insert into collaborateurs (matricule, nom, prenom, magasin_principal_id, est_manager, est_admin, acces_tous_magasins, actif, salaire_horaire) values
  ('ADM','Admin','Alex',1,true,true,true,true,null),
  ('MGR','Manager','Marie',1,true,false,false,true,null),
  ('E1','Martin','Alice',1,false,false,false,true,12),
  ('E2','Durand','Bob',2,false,false,false,true,10),
  ('OUT','Parti','Paul',1,false,false,false,false,10);
insert into collaborateur_magasins values ('MGR', 1);
select app.definir_pin('e1', '4321');
insert into journees (matricule, nom_affiche, date, magasin_id, heures, ca, cb, especes)
  select 'E1', 'Alice Martin', d::date, 1, 8, 1200, 800, 400 from generate_series('2026-11-01'::date, '2026-11-30', '1 day') d;
insert into journees (matricule, nom_affiche, date, magasin_id, heures, ca)
  select 'E2', 'Bob Durand', d::date, 2, 5, 110 from generate_series('2026-11-01'::date, '2026-11-30', '1 day') d;
insert into journees (matricule, nom_affiche, date, magasin_id, heures, ca) values ('OUT','Paul Parti','2026-11-02',1,4,50);

-- ── Anonyme (aucun jeton) ──────────────────────────────────────────────────
set role anon;
insert into resultats (nom, ok, info) select 'Anonyme : ne lit aucune journée', count(*) = 0, count(*)::text from journees;
insert into resultats (nom, ok, info) select 'Anonyme : ne lit aucun collaborateur', count(*) = 0, count(*)::text from collaborateurs;
reset role;

-- ── Collaborateur E1 (Grasse) ──────────────────────────────────────────────
set role authenticated; select set_config('request.jwt.claims', '{"matricule":"E1"}', false) \g /dev/null
insert into resultats (nom, ok, info) select 'E1 : voit ses 30 journées, pas celles des autres', count(*) = 30 and bool_and(matricule = 'E1'), count(*)::text from journees;
insert into resultats (nom, ok, info) select 'E1 : ne voit pas les coûts des magasins', count(*) = 0, count(*)::text from couts_magasin;
insert into resultats (nom, ok, info) select 'E1 : ne voit pas les PIN ni les données personnelles', count(*) = 0, count(*)::text from collaborateurs_prive;
insert into resultats (nom, ok, info) select 'E1 : ne voit que sa propre fiche collaborateur', count(*) = 1, count(*)::text from collaborateurs;
insert into resultats (nom, ok, info) select 'E1 : lit le catalogue produits', count(*) = 1, count(*)::text from produits;
insert into journees (matricule, nom_affiche, date, magasin_id, heures, ca) values ('E1','Alice Martin','2026-12-01',1,8,500);
insert into resultats (nom, ok, info) select 'E1 : saisit sa fin de journée', count(*) = 31, count(*)::text from journees;
do $$ begin
  insert into journees (matricule, nom_affiche, date, magasin_id, ca) values ('E2','Bob Durand','2026-12-01',1,999);
  insert into resultats (nom, ok, info) values ('E1 : refus de saisir une journée au nom de E2', false, 'insertion acceptée');
exception when others then insert into resultats (nom, ok, info) values ('E1 : refus de saisir une journée au nom de E2', true, sqlstate);
end $$;
update journees set ca = 1 where matricule = 'E1' and date = '2026-12-01';
insert into ventes (numero_ticket, date, matricule, vendeur, magasin_id, produit_id, produit, quantite, prix_unit_ht, tva, total_ht, total_ttc, cb)
  values ('T1','2026-12-01','E1','Alice Martin',1,1,'Bougie',2,20,0.2,40,48,48);
update stocks set stock_actuel = 999;   -- doit être sans effet (pas le droit d'écrire le stock)
do $$ begin
  insert into logs (matricule, action) values ('MGR', 'usurpation');
  insert into resultats (nom, ok, info) values ('E1 : refus d''écrire dans le journal au nom d''un autre', false, 'insertion acceptée');
exception when others then insert into resultats (nom, ok, info) values ('E1 : refus d''écrire dans le journal au nom d''un autre', true, sqlstate);
end $$;
reset role;
insert into resultats (nom, ok, info) select 'E1 : ne peut pas corriger une journée (réservé aux managers)', ca = 500, ca::text from journees where matricule = 'E1' and date = '2026-12-01';
insert into resultats (nom, ok, info) select 'Vente de 2 bougies : stock 10 → 8, sans droit d''écriture direct sur le stock', stock_actuel = 8 and total_vendu = 2, stock_actuel::text || ' / ' || total_vendu from stocks;

-- ── Collaborateur désactivé (jeton encore valide) ──────────────────────────
set role authenticated; select set_config('request.jwt.claims', '{"matricule":"OUT"}', false) \g /dev/null
insert into resultats (nom, ok, info) select 'Désactivé : plus aucun accès, même à ses propres journées', count(*) = 0, count(*)::text from journees;
insert into resultats (nom, ok, info) select 'Désactivé : plus d''accès au catalogue', count(*) = 0, count(*)::text from produits;
reset role;

-- ── Manager de Grasse ──────────────────────────────────────────────────────
set role authenticated; select set_config('request.jwt.claims', '{"matricule":"MGR"}', false) \g /dev/null
insert into resultats (nom, ok, info) select 'Manager : voit les journées de Grasse uniquement', count(*) = 32 and bool_and(magasin_id = 1), count(*)::text from journees;
insert into resultats (nom, ok, info) select 'Manager : ne voit pas les PIN', count(*) = 0, count(*)::text from collaborateurs_prive;
insert into couts_ponctuels (date, magasin_id, libelle, montant) values ('2026-11-15', 1, 'Chalet marché de Noël', 1200.50);
insert into resultats (nom, ok, info) select 'Manager : ajoute un coût ponctuel à Grasse', count(*) = 1, count(*)::text from couts_ponctuels;
do $$ begin
  insert into couts_ponctuels (date, magasin_id, libelle, montant) values ('2026-11-15', 2, 'Hors périmètre', 10);
  insert into resultats (nom, ok, info) values ('Manager : refus d''un coût sur Nice (hors périmètre)', false, 'insertion acceptée');
exception when others then insert into resultats (nom, ok, info) values ('Manager : refus d''un coût sur Nice (hors périmètre)', true, sqlstate);
end $$;
do $$ begin
  update collaborateurs set est_admin = true where matricule = 'E1';
  insert into resultats (nom, ok, info) values ('Manager : ne peut pas nommer un administrateur', false, 'modification acceptée');
exception when others then insert into resultats (nom, ok, info) values ('Manager : ne peut pas nommer un administrateur', true, sqlerrm);
end $$;
update journees set ca = 600 where matricule = 'E1' and date = '2026-12-01';
insert into resultats (nom, ok, info) select 'Manager : corrige une journée de Grasse', ca = 600, ca::text from journees where matricule = 'E1' and date = '2026-12-01';
insert into resultats (nom, ok, info)
  select 'Rentabilité novembre (manager) : seul Grasse ; CA 36 050 TTC (dont 50 € d''un collaborateur parti depuis) → 30 041,67 HT, produits 9 012,50, fixes 1 550, ponctuel 1 200,50, salaires 2 920',
         count(*) = 1 and bool_and(magasin = 'Grasse' and ca_ttc = 36050 and ca_ht = 30041.67 and cout_produits = 9012.50
                                   and couts_fixes = 1550 and couts_ponctuels = 1200.50 and salaires = 2920),
         string_agg(format('%s ca_ht=%s prod=%s fixes=%s ponct=%s sal=%s marge=%s pct=%s', magasin, ca_ht, cout_produits, couts_fixes, couts_ponctuels, salaires, marge, rentabilite_pct), ' | ')
  from app.rentabilite('2026-11-01', '2026-11-30');
insert into resultats (nom, ok, info)
  select 'Rentabilité novembre : marge 15 358,67 €, rentabilité 51,12 %', marge = 15358.67 and rentabilite_pct = 51.12, marge || ' / ' || rentabilite_pct
  from app.rentabilite('2026-11-01', '2026-11-30');
reset role;

-- ── Administrateur ─────────────────────────────────────────────────────────
set role authenticated; select set_config('request.jwt.claims', '{"matricule":"ADM"}', false) \g /dev/null
insert into resultats (nom, ok, info) select 'Admin : voit toutes les journées (30 + 30 + 1 + 1)', count(*) = 62, count(*)::text from journees;
insert into resultats (nom, ok, info)
  select 'Rentabilité (admin) : Nice, TVA 5,5 % → CA HT 3 127,96, loyer 600', ca_ht = 3127.96 and couts_fixes = 600, ca_ht || ' / ' || couts_fixes
  from app.rentabilite('2026-11-01', '2026-11-30') where magasin = 'Nice';
reset role;

-- ── Connexion par PIN ──────────────────────────────────────────────────────
insert into resultats (nom, ok, info) select 'PIN : bon PIN accepté, mauvais refusé, matricule en minuscules toléré',
  app.verifier_pin('E1','4321') and not app.verifier_pin('E1','0000') and app.verifier_pin(' e1 ','4321'), '';
insert into resultats (nom, ok, info) select 'PIN : stocké haché, jamais en clair', pin_hash like '$2%' and pin_hash <> '4321', left(pin_hash, 4) from collaborateurs_prive;
set role authenticated; select set_config('request.jwt.claims', '{"matricule":"E1"}', false) \g /dev/null
do $$ begin
  perform app.verifier_pin('E2','1234');
  insert into resultats (nom, ok, info) values ('PIN : l''application ne peut pas tester des PIN elle-même', false, 'appel accepté');
exception when others then insert into resultats (nom, ok, info) values ('PIN : l''application ne peut pas tester des PIN elle-même', true, sqlstate);
end $$;
reset role;

-- ── Calculs ────────────────────────────────────────────────────────────────
insert into resultats (nom, ok, info) select 'Prorata : novembre complet = 1 mois', app.prorata_mois('2026-11-01','2026-11-30') = 1, app.prorata_mois('2026-11-01','2026-11-30')::text;
insert into resultats (nom, ok, info) select 'Prorata : 27/10 → 26/11 = 5/31 + 26/30', abs(app.prorata_mois('2026-10-27','2026-11-26') - (5.0/31 + 26.0/30)) < 1e-9, app.prorata_mois('2026-10-27','2026-11-26')::text;
insert into resultats (nom, ok, info) select 'Prorata : octobre + novembre = 2 mois', app.prorata_mois('2026-10-01','2026-11-30') = 2, app.prorata_mois('2026-10-01','2026-11-30')::text;
update stocks set stock_actuel = 2;
insert into resultats (nom, ok, info) select 'Stock : 2 bougies pour un seuil de 3 → « Bas », valeur TTC calculée', statut = 'Bas' and valeur_ttc = 48, statut || ' / ' || valeur_ttc from v_stocks;
delete from ventes where numero_ticket = 'T1';
insert into resultats (nom, ok, info) select 'Stock : supprimer la vente rend les 2 bougies', stock_actuel = 4 and total_vendu = 0, stock_actuel || ' / ' || total_vendu from stocks;

-- ── Bilan ──────────────────────────────────────────────────────────────────
select case when ok then '✅' else '❌' end || ' ' || nom || case when ok then '' else '  → ' || coalesce(info,'') end as "Résultat" from resultats order by n;
do $$ declare ko int; nb int; begin
  select count(*) filter (where not ok), count(*) into ko, nb from resultats;
  raise notice '% réussis, % échoués', nb - ko, ko;
  if ko > 0 then raise exception '% test(s) en échec', ko; end if;
end $$;
