# AllinOne — préparation de la migration vers Supabase

Ce dossier prépare le passage des données de **Google Sheets** vers **Supabase** (PostgreSQL).
**Il ne change rien à l'application en service** : elle continue de lire et d'écrire dans les Google Sheets.
Rien ici n'est chargé par `index.html`, `app.js` ni par le serveur.

## Contenu

| Fichier | Rôle |
|---|---|
| `migrations/0001_schema.sql` | Les tables : magasins, produits, collaborateurs, fins de journée, ventes, stocks, planning, coûts… |
| `migrations/0002_acces.sql` | Les règles d'accès (qui voit et modifie quoi), la mise à jour du stock à chaque vente, la vérification des PIN |
| `migrations/0003_reporting.sql` | Vues de reporting (CA par jour, TVA par mois, stock avec statut) et calcul de rentabilité identique à l'écran de l'app (V2.6.1) |
| `migration/transformer.mjs` | Conversion des onglets Google Sheets en lignes de tables, avec la liste des anomalies trouvées |
| `migration/migrer.mjs` | Script à lancer sur les deux Sheets exportés en `.xlsx` : produit `donnees.sql`, `pins.sql` et `rapport.md` |
| `tests/` | Tests sur un PostgreSQL local jetable : 32 contrôles d'accès et de calcul, 6 tests du script de migration (dont un import complet) |

## Ce qui change par rapport aux Google Sheets

- **Une ligne = un objet, avec un identifiant.** Un magasin n'est plus retrouvé par son nom tapé à la main : « Delame  Nice » (deux espaces) et « Delame Nice » ne font plus deux magasins.
- **Des nombres et des dates, pas du texte.** Fini « 1 435,34 € » à reconvertir partout.
- **Les PIN ne sont plus lisibles.** Ils sont hachés (bcrypt) dans une table à part, avec les données personnelles. Cette table n'est accessible ni à l'application, ni aux managers.
- **Le planning n'a plus de « rotation ».** Chaque affectation porte sa semaine ; on lit simplement la semaine voulue. Le bug des noms de la semaine précédente ne peut plus se produire.
- **Le stock se met à jour tout seul** quand une vente est enregistrée, corrigée ou supprimée, sans donner aux collaborateurs le droit d'écrire le stock.
- **Un collaborateur désactivé perd l'accès immédiatement**, même si son jeton de connexion n'a pas encore expiré.

## Règles d'accès

| Données | Collaborateur | Manager | Admin |
|---|---|---|---|
| Magasins, produits, notifications | Lecture | Lecture, écriture | Tout |
| Ses fins de journée et ventes | Lecture, saisie | — | — |
| Fins de journée et ventes d'un magasin | — | Son périmètre : lecture, correction, suppression | Tout |
| Coûts fixes et ponctuels | — | Son périmètre | Tout |
| Fiches collaborateurs | La sienne | Toutes (sans pouvoir nommer un admin) | Tout |
| PIN et données personnelles | Jamais | Jamais | Jamais (serveur uniquement) |
| Planning | Lecture | Son périmètre : écriture | Tout |
| Disponibilités | Les siennes | Toutes | Tout |
| Journal | Écrit à son nom | Lecture | Lecture, purge |

« Périmètre » = la colonne « Autorisation manager magasin » (une liste de magasins, ou « TOUS »), plus le magasin principal.

## Lancer les tests

PostgreSQL 15 ou plus doit être installé (pas besoin de serveur démarré, le script en crée un temporaire).

```bash
cd supabase
npm ci
npm test
```

## Prochaines étapes

**De ton côté :**
1. Créer un compte Supabase et un **projet de test**, en **région Europe** (RGPD).
2. Ne jamais m'envoyer de clé dans le chat. La clé `service_role` et le secret JWT donnent tous les droits : ils vont uniquement dans les variables d'environnement Vercel ou les secrets GitHub. La clé `anon` est publique par conception (elle sera dans l'application).

**Ensuite, ensemble :**
1. Appliquer les trois fichiers de `migrations/` sur le projet de test.
2. Exporter les deux Google Sheets en `.xlsx`, lancer `npm run migrer -- base.xlsx tdb.xlsx`, lire `sortie/rapport.md`, corriger les anomalies dans les Sheets si besoin, puis importer `donnees.sql` et `pins.sql`. **Supprimer `pins.sql` aussitôt** : il contient les PIN en clair.
3. Comparer les totaux du rapport avec ceux de Supabase.
4. Serveur : faire vérifier le PIN par `app.verifier_pin` et délivrer un jeton Supabase portant le matricule.
5. Application : brancher les écrans un par un sur Supabase (d'abord en lecture, en comparant avec le Sheet), puis les saisies, puis arrêter Google Sheets.

## Onglets non repris

- **« Données brutes CA »** du TdB : ancienne source du CA, remplacée par « Suivi collaborateurs » dans l'application.
- **« Feuille 8 »** et **« Report de beug »** : non utilisés par l'application.
- **« Liste »** de la base : listes de valeurs des menus déroulants du Sheet. Elles seront reprises dans les écrans de l'application.
