-- ═══════════════════════════════════════════════════════════════════════════
-- AllinOne — vues et fonctions de reporting
-- Toutes en « security invoker » : elles respectent les règles d'accès de la personne
-- qui les interroge (un manager ne voit que les chiffres de son périmètre).
-- Les calculs reprennent ceux de l'application (V2.6.1) pour pouvoir comparer.
-- ═══════════════════════════════════════════════════════════════════════════

-- Stock avec valeur et statut (avant : colonnes calculées dans le Sheet)
create view v_stocks with (security_invoker = on) as
select s.produit_id, p.nom as produit, s.magasin_id, m.nom as magasin, p.type, p.quotite,
       s.stock_initial, s.total_vendu, s.stock_actuel, p.prix_ht,
       round(s.stock_actuel * coalesce(p.prix_ht, 0), 2)                    as valeur_ht,
       round(s.stock_actuel * coalesce(p.prix_ht, 0) * (1 + p.tva), 2)      as valeur_ttc,
       coalesce(s.seuil, p.seuil)                                           as seuil,
       case when s.stock_actuel <= 0 then 'Rupture'
            when coalesce(s.seuil, p.seuil) > 0 and s.stock_actuel <= coalesce(s.seuil, p.seuil) then 'Bas'
            else 'OK' end                                                   as statut
from stocks s join produits p on p.id = s.produit_id join magasins m on m.id = s.magasin_id;

-- CA déclaré par magasin et par jour (fins de journée)
create view v_ca_journalier with (security_invoker = on) as
select j.magasin_id, m.nom as magasin, j.date,
       sum(j.ca) as ca_ttc, sum(j.cb) as cb, sum(j.especes) as especes, sum(j.autres) as autres,
       sum(j.heures) as heures, count(*) as saisies
from journees j join magasins m on m.id = j.magasin_id
group by j.magasin_id, m.nom, j.date;

-- TVA collectée par magasin, mois et taux (tickets de vente)
create view v_tva_mensuelle with (security_invoker = on) as
select v.magasin_id, m.nom as magasin, date_trunc('month', v.date)::date as mois, v.tva as taux,
       sum(v.total_ht) as base_ht, sum(v.total_ttc - v.total_ht) as tva, sum(v.total_ttc) as ttc,
       count(distinct v.numero_ticket) as tickets
from ventes v join magasins m on m.id = v.magasin_id
group by v.magasin_id, m.nom, date_trunc('month', v.date), v.tva;

-- Nombre de mois (décimal) couverts par une période, au jour près : un mois complet = 1
create or replace function app.prorata_mois(du date, au date) returns numeric
language sql immutable as $$
  select coalesce(sum(
           ((least(au, (m + interval '1 month - 1 day')::date) - greatest(du, m::date) + 1)::numeric)
           / extract(day from (m + interval '1 month - 1 day'))::numeric), 0)
  from generate_series(date_trunc('month', du), date_trunc('month', au), interval '1 month') as m
  where au >= du
$$;

-- Rentabilité par magasin sur une période (même calcul que l'écran Rentabilité, V2.6.1)
--   CA HT = CA TTC déclaré ÷ (1 + TVA moyenne) ; coût produits = % × CA HT ;
--   coûts fixes = coûts mensuels × prorata_mois ; ponctuels datés dans la période ;
--   salaires = heures × salaire horaire ; rentabilité = marge ÷ CA HT.
create or replace function app.rentabilite(du date, au date)
returns table (magasin_id bigint, magasin text, ca_ttc numeric, ca_ht numeric, cout_produits numeric,
               couts_fixes numeric, couts_ponctuels numeric, salaires numeric, heures numeric,
               couts numeric, marge numeric, rentabilite_pct numeric, couts_connus boolean)
language sql stable security invoker set search_path = public as $$
  with j as (
    select j.magasin_id, sum(j.ca) as ca, sum(j.heures) as heures,
           sum(j.heures * coalesce(c.salaire_horaire, 0)) as salaires
    from journees j left join collaborateurs c on c.matricule = j.matricule
    where j.date between du and au
    group by j.magasin_id
  ), p as (
    select cp.magasin_id, sum(cp.montant) as montant
    from couts_ponctuels cp where cp.date between du and au group by cp.magasin_id
  ), base as (
    select m.id, m.nom,
           coalesce(j.ca, 0) as ca_ttc,
           coalesce(j.ca, 0) / (1 + coalesce(cm.tva_moyenne, 0) / 100) as ca_ht,
           coalesce(cm.pct_produit, 0) as pct,
           coalesce(cm.internet + cm.eau + cm.electricite + cm.loyer + cm.autres, 0) * app.prorata_mois(du, au) as fixes,
           coalesce(p.montant, 0) as ponct,
           coalesce(j.salaires, 0) as sal, coalesce(j.heures, 0) as h,
           cm.magasin_id is not null as connus
    from magasins m
    left join j  on j.magasin_id  = m.id
    left join p  on p.magasin_id  = m.id
    left join couts_magasin cm on cm.magasin_id = m.id
    where j.magasin_id is not null or p.magasin_id is not null or cm.magasin_id is not null
  )
  select id, nom, round(ca_ttc, 2), round(ca_ht, 2), round(ca_ht * pct / 100, 2),
         round(fixes, 2), round(ponct, 2), round(sal, 2), h,
         round(ca_ht * pct / 100 + fixes + ponct + sal, 2),
         round(ca_ht - (ca_ht * pct / 100 + fixes + ponct + sal), 2),
         case when ca_ht > 0 then round((ca_ht - (ca_ht * pct / 100 + fixes + ponct + sal)) / ca_ht * 100, 2) end,
         connus
  from base order by nom
$$;

grant execute on function app.prorata_mois(date, date), app.rentabilite(date, date) to authenticated;
