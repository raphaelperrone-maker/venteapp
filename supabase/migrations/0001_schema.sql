-- ═══════════════════════════════════════════════════════════════════════════
-- AllinOne — schéma Supabase (PostgreSQL)
-- Remplace, à terme, les deux Google Sheets (« Base de données » et « TdB »).
-- Rien ici n'est encore utilisé par l'application en production.
--
-- Principes :
--  • un magasin, un produit, un collaborateur = une ligne, référencée par identifiant
--    (plus de rapprochement par nom tapé à la main) ;
--  • les montants sont des numeric (jamais de texte « 1 435,34 € ») ;
--  • les données personnelles et le PIN sont dans une table à part, inaccessible depuis l'app ;
--  • chaque table a des règles d'accès (RLS) : voir 0002_acces.sql.
-- ═══════════════════════════════════════════════════════════════════════════

create extension if not exists pgcrypto;   -- gen_random_uuid(), crypt() pour les PIN

-- ── Référentiels ───────────────────────────────────────────────────────────

create table societes (
  id          bigint generated always as identity primary key,
  nom         text not null unique,
  adresse     text,
  siret       text,
  code_tva    text
);

create table magasins (
  id          bigint generated always as identity primary key,
  nom         text not null unique,
  code        text unique,
  societe_id  bigint references societes(id),
  type        text,
  region      text,
  actif       boolean not null default true
);

-- Coûts mensuels d'un magasin (onglet « Coût magasin »)
create table couts_magasin (
  magasin_id        bigint primary key references magasins(id) on delete cascade,
  internet          numeric(12,2) not null default 0,
  eau               numeric(12,2) not null default 0,
  electricite       numeric(12,2) not null default 0,
  loyer             numeric(12,2) not null default 0,
  salaire_indicatif numeric(12,2) not null default 0,   -- indicatif : les salaires réels viennent des heures
  autres            numeric(12,2) not null default 0,
  pct_produit       numeric(5,2)  not null default 0,   -- coût des marchandises, en % du CA HT
  tva_moyenne       numeric(5,2),                       -- en % (20, 10, 5.5) ; null = non renseignée
  check (pct_produit between 0 and 100),
  check (tva_moyenne is null or tva_moyenne between 0 and 100)
);

-- Dépenses datées (onglet « Coûts ponctuels »)
create table couts_ponctuels (
  id          bigint generated always as identity primary key,
  date        date not null,
  magasin_id  bigint not null references magasins(id),
  libelle     text not null,
  montant     numeric(12,2) not null check (montant > 0),
  saisi_par   text,
  saisi_le    timestamptz not null default now()
);

create table produits (
  id              bigint generated always as identity primary key,
  nom             text not null unique,
  type            text,
  categorie       text,
  quotite         text not null default 'Unité',        -- Unité, Kilogramme…
  tva             numeric(6,4) not null default 0.2,    -- fraction : 0.2 = 20 %
  prix_ht         numeric(12,2),
  prix_ttc        numeric(12,2),
  prix_achat_ht   numeric(12,2),
  seuil           numeric(12,3),
  code            text,
  check (tva between 0 and 1)
);

-- ── Collaborateurs ─────────────────────────────────────────────────────────

-- Ce que l'application peut lire (selon les règles d'accès)
create table collaborateurs (
  matricule            text primary key,
  nom                  text not null,
  prenom               text not null default '',
  magasin_principal_id bigint references magasins(id),
  est_manager          boolean not null default false,
  est_admin            boolean not null default false,
  acces_tous_magasins  boolean not null default false,  -- « TOUS » dans « Autorisation manager magasin »
  actif                boolean not null default true,
  mode_paiement        text,                            -- « A l'heure » / « au pourcentage »
  salaire_horaire      numeric(8,2),
  pct_ca               numeric(5,2)
);

-- Périmètre d'un manager : les magasins qu'il peut voir (colonne V)
create table collaborateur_magasins (
  matricule   text   references collaborateurs(matricule) on delete cascade,
  magasin_id  bigint references magasins(id) on delete cascade,
  primary key (matricule, magasin_id)
);

-- Données personnelles et PIN : jamais exposées à l'application (aucune règle d'accès = refus)
create table collaborateurs_prive (
  matricule       text primary key references collaborateurs(matricule) on delete cascade,
  pin_hash        text,          -- crypt(pin, gen_salt('bf')) : le PIN n'est plus stocké en clair
  date_naissance  date,
  sexe            text,
  numero_rue      text,
  type_rue        text,
  nom_rue         text,
  code_postal     text,
  ville           text
);

-- ── Activité ───────────────────────────────────────────────────────────────

-- Fin de journée (onglet « Suivi collaborateurs »)
create table journees (
  id          bigint generated always as identity primary key,
  matricule   text references collaborateurs(matricule),
  nom_affiche text not null,             -- « Prénom Nom » tel que saisi (historique)
  date        date not null,
  magasin_id  bigint not null references magasins(id),
  heures      numeric(6,2) not null default 0,
  horaires    text,
  ca          numeric(12,2) not null default 0,  -- CA TTC déclaré
  cb          numeric(12,2) not null default 0,
  especes     numeric(12,2) not null default 0,
  autres      numeric(12,2) not null default 0,
  photos      text[] not null default '{}',
  cree_le     timestamptz not null default now()
);
create index on journees (magasin_id, date);
create index on journees (matricule, date);

-- Lignes de vente (onglet « Données brutes vente produit ») : une ligne par produit vendu
create table ventes (
  id            bigint generated always as identity primary key,
  numero_ticket text not null,
  date          date not null,
  matricule     text references collaborateurs(matricule),
  vendeur       text not null,           -- nom tel que saisi (historique)
  magasin_id    bigint not null references magasins(id),
  produit_id    bigint references produits(id),
  produit       text not null,           -- nom au moment de la vente (le produit peut être renommé ou supprimé)
  type          text,
  quotite       text,
  quantite      numeric(12,3) not null,
  prix_unit_ht  numeric(12,4),           -- prix HT avant promotion
  tva           numeric(6,4) not null,   -- fraction
  total_ht      numeric(12,2) not null,  -- après promotion
  total_ttc     numeric(12,2) not null,  -- après promotion
  cb            numeric(12,2) not null default 0,
  especes       numeric(12,2) not null default 0,
  autres        numeric(12,2) not null default 0,
  taux_promo    numeric(5,2),
  cree_le       timestamptz not null default now(),
  check (tva between 0 and 1)
);
create index on ventes (magasin_id, date);
create index on ventes (numero_ticket);

-- Stock par produit et magasin (onglet « Stock Global ») ; valeurs et statut calculés dans une vue
create table stocks (
  produit_id     bigint references produits(id) on delete cascade,
  magasin_id     bigint references magasins(id) on delete cascade,
  stock_initial  numeric(12,3) not null default 0,
  total_vendu    numeric(12,3) not null default 0,
  stock_actuel   numeric(12,3) not null default 0,
  seuil          numeric(12,3),
  mis_a_jour     timestamptz not null default now(),
  primary key (produit_id, magasin_id)
);

create table commandes_stock (
  id                 bigint generated always as identity primary key,
  date               date not null,
  produit_id         bigint references produits(id),
  produit            text not null,
  magasin_id         bigint not null references magasins(id),           -- magasin qui demande
  demande_par        text,
  stock_actuel       numeric(12,3),
  vendu_2_semaines   numeric(12,3),
  quantite_demandee  numeric(12,3) not null,
  prix_unit_ht       numeric(12,4),
  statut             text not null default 'En cours',
  magasin_envoi_id   bigint references magasins(id),                    -- magasin qui envoie
  quantite_transferee numeric(12,3)
);

-- ── Planning ───────────────────────────────────────────────────────────────
-- Avant : 3 grilles collées dans un même onglet (S-1, S, S+1) et une rotation chaque semaine.
-- Ici : une ligne par (semaine, magasin, jour) ; plus de rotation, on lit la semaine voulue.

create table planning_affectations (
  semaine     date   not null check (extract(isodow from semaine) = 1),  -- lundi de la semaine
  magasin_id  bigint not null references magasins(id),
  jour        smallint not null check (jour between 0 and 6),           -- 0 = lundi
  personnes   text[] not null default '{}',                             -- noms affichés (jusqu'à 2 créneaux)
  publie_le   timestamptz not null default now(),
  primary key (semaine, magasin_id, jour)
);

create table disponibilites (
  id          bigint generated always as identity primary key,
  semaine     date   not null check (extract(isodow from semaine) = 1),  -- semaine visée (S+1)
  matricule   text references collaborateurs(matricule),
  nom         text not null,
  magasin_id  bigint references magasins(id),
  jours       smallint[] not null default '{}',                         -- 0 = lundi
  saisi_le    timestamptz not null default now()
);
create index on disponibilites (semaine);

-- ── Divers ─────────────────────────────────────────────────────────────────

create table notifications (
  id            bigint generated always as identity primary key,
  type          text not null check (type in ('Hebdo','Ponctuel')),
  jour_ou_date  text not null,           -- « Lundi » ou « 24/12/2026 »
  heure         time,
  message       text not null,
  destinataire  text not null default 'Tous' check (destinataire in ('Tous','Manager')),
  actif         boolean not null default true
);

create table logs (
  id          bigint generated always as identity primary key,
  horodatage  timestamptz not null default now(),
  matricule   text,
  nom         text,
  type        text,                      -- vente, auth, edit, delete, system
  action      text,
  detail      text
);
create index on logs (horodatage desc);
