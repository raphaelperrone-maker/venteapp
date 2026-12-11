// Tests du script de migration : conversion des onglets, fichiers produits, puis import réel
// dans un PostgreSQL jetable et vérification des totaux. Données entièrement factices.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { transformer, nombre, dateISO, tauxTVA, cle } from '../migration/transformer.mjs';

const XLSX = createRequire(import.meta.url)('xlsx');
const ICI = path.dirname(new URL(import.meta.url).pathname);

// ── Classeurs factices, avec les en-têtes réels des deux Sheets ────────────
const collab = (nom, prenom, mat, pin, manager, principal, actif, taux, autorisation = '') =>
  [nom, prenom, mat, '', pin, '12/03/1990', '', 'Femme', 'Grasse', '06130', '3', 'Rue', 'des Fleurs', `${nom} ${prenom}`,
   manager ? 'OUI' : 'NON', principal, "A l'heure", '', actif ? 'OUI' : 'NON', taux, '', autorisation];
const base = {
  'Société (à mettre à jour)': [['Nom de la societe', 'Adresse', 'Siret', 'Code TVA'], ['FG développement', '1 rue X', '880754163 00017', 'FR00']],
  'Magasin (à mettre à jour)': [['Nom du magasin', 'Entreprise', 'Type de magasin', 'Region', 'Code magasin'],
    ['Grasse', 'FG développement', 'Confiserie', "Côte d'Azur", 'G'], ['Delame Nice', 'FG développement', 'Couteau', "Côte d'Azur", 'DN'], ['TOUS']],
  'Coût magasin (à mettre à jour)': [['Magasin', 'Code', 'Internet', 'Eau', 'Electricité', 'Loyer', 'Salaire', 'Autres', '% produit', '% TVA'],
    ['Grasse', 'G', '70', '20', '80', '1330', '', '50', '30', '20'], ['Delame  Nice', 'DN', '', '', '', '600', '', '', '30', '5,5'],
    ['Logement Vence', '', '', '', '', '1500']],
  'Coûts ponctuels': [['Date', 'Magasin', 'Libellé', 'Montant', 'Saisi par', 'Saisi le'], ['15/11/2026', 'Grasse', 'Chalet', 1200.5, 'Marie', '15/11/2026 10:00:00']],
  'Produit (à mettre à jour)': [['Produit', 'Type', 'Quotité', 'TVA', 'HT', 'TTC', 'Seuil', 'Catégorie', 'Code', 'Achat HT'],
    ['Bougie Ambre', 'Bougie', 'Unité', '20', '20,75', '24,90', '3', 'Maison', 'B1', '8'], ['Miel', 'Epicerie', 'Unité', '5,5', '9,48', '10,00', '', '', '', '']],
  'Collaborateurs (à mettre à jour)': [['Nom', 'Prénom', 'Matricule', 'N°', 'Mdp', 'Naissance', 'Age', 'Sexe', 'Ville', 'CP', 'N° rue', 'Type rue', 'Nom rue', 'Nom et Prénom', 'Manager', 'Magasin principal', 'Paiement', '% CA', 'Compte actif', 'Salaire horaire', '', 'Autorisation manager magasin'],
    collab('Martin', 'Alice', 'm1', '4321', false, 'Grasse', true, '12'),
    collab('Durand', 'Bob', 'M2', '1111', false, 'Delame Nice', true, '10,5'),
    collab('Manager', 'Marie', 'MGR', '2222', true, 'Grasse', true, '', 'Grasse, Delame Nice'),
    collab('Patron', 'Paul', 'ADM', '9999', true, 'Grasse', true, '', 'TOUS'),
    collab('Parti', 'Pierre', 'OUT', '', false, 'Grasse', false, '10'),
    collab('Doublon', 'Dédé', 'M2', '0000', false, 'Grasse', true, '10')],
  '⚙️ Notifications': [['Type', 'Jour/date', 'Heure', 'Message', 'Destinataire', 'Actif'], ['Hebdo', 'Lundi', '9h00', 'Pensez au planning', 'Tous', 'Oui']],
};
const suivi = [['Nom', 'Prénom', 'Matricule', 'Date', 'Heures', 'Heure', 'CA', 'Photo', 'CB', 'Espèce', 'Autre', 'Magasin']];
for (let j = 1; j <= 30; j++) {
  const d = `${String(j).padStart(2, '0')}/11/2026`;
  suivi.push(['Martin', 'Alice', 'M1', d, '8', '10-18', '1 200,00 €', 'https://x/a.jpg|https://x/b.jpg', '800', '400', '0', 'Grasse']);
  suivi.push(['Durand', 'Bob', '', d, 5, '', 110, 'OUI', 110, 0, 0, 'Delame  Nice']);
}
suivi.push(['Inconnu', 'Jean', '', '2026-11-03', '2', '', '10', '', '', '', '', 'Antibes']);
suivi.push(['Martin', 'Alice', 'M1', 'pas une date', '1', '', '1', '', '', '', '', 'Grasse']);
const ventes = [['📥 DONNÉES BRUTES'], ['…'], [], ['N°', 'Date', 'Vendeur', 'Magasin', 'N° Vente', 'Produit', 'Type', 'Quotité', 'Qté', 'PU HT', 'TVA', 'Total HT', 'Total TTC', 'CB', 'Esp', 'Autres', 'Promo']];
ventes.push([1, 46327, 'Alice Martin', 'Grasse', '20261101-101500', 'Bougie Ambre', 'Bougie', 'Unité', 2, '20,75', 0.2, '41,50', '49,80', '49,80', '', '', '']);
ventes.push([2, '01/11/2026', 'Alice Martin', 'Grasse', '20261101-101500', 'Miel', 'Epicerie', 'Unité', 1, '9,48', '5,5', '9,48', '10,00', '10,00', '', '', '10']);
ventes.push([3, '02/11/2026', 'Bob Durand', 'Delame Nice', '20261102-1', 'Produit disparu', '', '', 1, '', '20', '', '12,00', '', '12,00', '', '']);
const tdb = {
  'Suivi collaborateurs': suivi,
  '📥 Données brutes vente produit': ventes,
  '📦 Stock Global': [['📦 SUIVI'], ['Produit', 'Magasin', 'Type', 'Quotité', 'Initial', 'Vendu', 'Actuel', 'PU HT', 'Val HT', 'Val TTC', 'Seuil', 'Statut'],
    ['Bougie Ambre', 'Grasse', 'Bougie', 'Unité', '10', '2', '8', '20,75', '', '', '3', '✅ OK'], ['Inexistant', 'Grasse', '', '', '1', '0', '1']],
  'Commande de stock': [['Produit', 'Magasin', 'Collab', 'Type', 'Quotité', 'Actuel', 'Vendu 2 sem', 'Demandé', 'PU HT', '', '', 'Date', 'Statut', 'Magasin envoi', 'Transféré'],
    ['Miel', 'Grasse', 'Alice Martin', '', '', '1', '4', '6', '9,48', '', '', '20/11/2026', 'En cours', '', '']],
  'Planning': [['Horodateur', 'Jours', 'Qui', 'Magasin', '', '2026-S48', 'Magasin/Jour', 'Lun 23/11', 'Mar 24/11', 'Mer 25/11', 'Jeu 26/11', 'Ven 27/11', 'Sam 28/11', 'Dim 29/11'],
    ['25/11/2026 18:00:00', 'Alice Martin', 'Grasse', 'Lundi, Mercredi', '', '', 'Grasse', 'Alice Martin', 'Alice Martin|Bob Durand', '', '', '', '', ''],
    ['', '', '', '', '', '', 'Delame Nice', '', '', 'Bob Durand']],
  '📋 Logs': [['Horodatage', 'Matricule', 'Nom', 'Type', 'Action', 'Détail'], ['26/11/2026 09:15:00', 'M1', 'Alice Martin', 'vente', 'Vente', 'T1']],
};

test('lecture des valeurs du Sheet', () => {
  assert.equal(nombre('1 435,34 €'), 1435.34);
  assert.equal(nombre('1.435,34'), 1435.34);
  assert.equal(nombre(''), null);
  assert.equal(dateISO('05/04/2026'), '2026-04-05');
  assert.equal(dateISO(46327), '2026-11-01');
  assert.equal(dateISO('31/02/2026'), null);
  assert.equal(tauxTVA('5,5'), 0.055);
  assert.equal(tauxTVA(0.2), 0.2);
  assert.equal(tauxTVA('20 %'), 0.2);
  assert.equal(cle('Delame  Nice'), cle('delame nice'));
});

const { tables: t, rapport } = transformer(base, tdb);
const anomalie = txt => rapport.anomalies.some(a => a.message.includes(txt));

test('référentiels', () => {
  assert.deepEqual(t.magasins.map(m => m.nom), ['Grasse', 'Delame Nice', 'Logement Vence', 'Antibes']);
  assert.equal(t.magasins.find(m => m.nom === 'Logement Vence').actif, false, 'magasin absent de l\'onglet Magasin → inactif');
  assert.ok(anomalie('Logement Vence'), 'et signalé');
  assert.equal(t.couts_magasin.find(c => c.magasin_id === 2).tva_moyenne, 5.5, '« Delame  Nice » (2 espaces) rattaché à Delame Nice');
  assert.ok(anomalie('TVA moyenne non renseignée'));
  assert.equal(t.produits[1].tva, 0.055);
});

test('collaborateurs : matricule normalisé, doublon écarté, périmètre, PIN à part', () => {
  assert.deepEqual(t.collaborateurs.map(c => c.matricule), ['M1', 'M2', 'MGR', 'ADM', 'OUT']);
  assert.ok(anomalie('M2 en double'));
  assert.equal(t.collaborateurs.find(c => c.matricule === 'M2').salaire_horaire, 10.5);
  assert.equal(t.collaborateurs.find(c => c.matricule === 'ADM').acces_tous_magasins, true);
  assert.deepEqual(t.collaborateur_magasins.map(x => x.magasin_id), [1, 2]);
  assert.equal(t.collaborateurs.find(c => c.matricule === 'OUT').actif, false);
  assert.ok(anomalie('OUT : aucun PIN'));
  assert.equal(t.pins.length, 4);
  assert.ok(!JSON.stringify(t.collaborateurs).includes('4321'), 'le PIN n\'est pas dans la table collaborateurs');
});

test('fins de journée et ventes', () => {
  assert.equal(t.journees.length, 61, '60 journées + 1 d\'un inconnu ; la date illisible est écartée');
  assert.ok(anomalie('Date illisible'));
  assert.equal(t.journees[0].ca, 1200);
  assert.deepEqual(t.journees[0].photos, ['https://x/a.jpg', 'https://x/b.jpg']);
  assert.deepEqual(t.journees[1].photos, [], '« OUI » n\'est pas une adresse de photo');
  assert.equal(t.journees[1].matricule, 'M2', 'matricule retrouvé par le nom');
  assert.ok(anomalie('« Jean Inconnu » introuvable'));
  assert.equal(t.ventes.length, 3);
  assert.equal(t.ventes[0].date, '2026-11-01', 'date en numéro de série');
  assert.equal(t.ventes[1].tva, 0.055);
  assert.equal(t.ventes[2].produit_id, null);
  assert.equal(t.ventes[2].total_ht, 10, 'HT recalculé depuis le TTC quand il manque');
  assert.equal(rapport.totaux.ca_declare_ttc['Grasse|2026-11'], 36000);
  assert.equal(rapport.totaux.ca_declare_ttc['Delame Nice|2026-11'], 3300);
});

test('stock, planning, disponibilités', () => {
  assert.equal(t.stocks.length, 1);
  assert.ok(anomalie('« Inexistant » absent du catalogue'));
  assert.equal(t.planning_affectations.length, 3);
  assert.deepEqual(t.planning_affectations[1], { semaine: '2026-11-23', magasin_id: 1, jour: 1, personnes: ['Alice Martin', 'Bob Durand'] });
  assert.deepEqual(t.disponibilites[0].jours, [0, 2]);
  assert.equal(t.disponibilites[0].semaine, '2026-11-30', 'disponibilité saisie le 25/11 → semaine suivante');
});

test('fichiers produits, puis import réel dans PostgreSQL et totaux identiques', { timeout: 120000 }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'allinone-migr-'));
  const ecrire = (nom, onglets) => {
    const wb = XLSX.utils.book_new();
    for (const [n, aoa] of Object.entries(onglets)) XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(aoa), n.slice(0, 31));
    XLSX.writeFile(wb, path.join(dir, nom));
  };
  ecrire('base.xlsx', base); ecrire('tdb.xlsx', tdb);
  const sortie = path.join(dir, 'sortie');
  execFileSync('node', [path.join(ICI, '..', 'migration', 'migrer.mjs'), path.join(dir, 'base.xlsx'), path.join(dir, 'tdb.xlsx'), sortie]);
  for (const f of ['donnees.sql', 'pins.sql', 'rapport.md']) assert.ok(fs.existsSync(path.join(sortie, f)), f);
  assert.equal(fs.statSync(path.join(sortie, 'pins.sql')).mode & 0o777, 0o600, 'pins.sql lisible par son seul propriétaire');
  assert.ok(!fs.readFileSync(path.join(sortie, 'donnees.sql'), 'utf8').includes('4321'), 'aucun PIN dans donnees.sql');

  const verif = path.join(dir, 'verif.sql');
  fs.writeFileSync(verif, `
    do $$ declare n int; begin
      select count(*) into n from journees;              if n <> 61   then raise exception 'journees : %', n; end if;
      select count(*) into n from ventes;                if n <> 3    then raise exception 'ventes : %', n; end if;
      select count(*) into n from collaborateurs;        if n <> 5    then raise exception 'collaborateurs : %', n; end if;
      if (select sum(ca) from journees j join magasins m on m.id = j.magasin_id where m.nom = 'Grasse') <> 36000 then raise exception 'CA Grasse'; end if;
      if (select stock_actuel from stocks) <> 8 then raise exception 'stock modifié par l''import des ventes : %', (select stock_actuel from stocks); end if;
      if not app.verifier_pin('M1', '4321') or app.verifier_pin('M1', '0000') then raise exception 'PIN M1'; end if;
      if exists (select 1 from collaborateurs_prive where pin_hash = '4321') then raise exception 'PIN en clair'; end if;
      if (select ca_ht from app.rentabilite('2026-11-01','2026-11-30') where magasin = 'Grasse') <> 30000 then raise exception 'rentabilité Grasse'; end if;
      if (select count(*) from v_ca_journalier) <> 61 then raise exception 'vue CA'; end if;
      insert into produits (nom) values ('Nouveau produit après import');   -- les compteurs d'identifiants repartent après les données
      raise notice 'import vérifié';
    end $$;`);
  const sortieRun = execFileSync('bash', [path.join(ICI, 'run.sh'), path.join(sortie, 'donnees.sql'), path.join(sortie, 'pins.sql'), verif], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  void sortieRun;
  fs.rmSync(dir, { recursive: true, force: true });
});
