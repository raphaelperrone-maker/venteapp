// Tests de non-régression : Historique (modifier / supprimer une vente), Tableau de bord, Rentabilité, Logs, exports.
// Lancer : NODE_PATH=$(npm root -g) BANC_LIBS=<dossier node_modules des librairies CDN> node tests/histo.test.js
// Le contenu du faux Google Sheet (b.sheets) est contrôlé après chaque action.
const { ouvrir, MAGASINS } = require('./banc');

let ok = 0, ko = 0;
function check(nom, cond, info) {
  cond ? ok++ : ko++;
  console.log((cond ? '✅ ' : '❌ ') + nom + (cond ? '' : '  → ' + JSON.stringify(info)));
}
const V = '📥 Données brutes vente produit', S = '📦 Stock Global', L = '📋 Logs', SUIVI = 'Suivi collaborateurs', COUTS = 'Coût magasin (à mettre à jour)';
const num = v => parseFloat(String(v ?? '').replace(/[^\d,.\-]/g, '').replace(',', '.')) || 0;
const plein = t => t.filter(r => r.some(v => v !== '' && v != null));
const complet = (r, n) => Array.from({ length: n }, (_, k) => String(r[k] ?? ''));
const copie = x => JSON.parse(JSON.stringify(x));

// Ouvre l'app dans un état propre, exécute le scénario ; une exception compte comme un échec
const file = [];
const scenario = (nom, options, fn) => file.push([nom, options, fn]);
async function jouer([nom, options, fn]) {
  let b;
  try {
    b = await ouvrir(options);
    await fn(b);
    check(`${nom} : aucune erreur JavaScript`, !b.erreurs.length, b.erreurs);
  } catch (e) { check(nom, false, e.message.split('\n')[0]); }
  finally { if (b) await b.fermer(); }
}
// Remplace les ventes par une petite liste connue, toutes datées du jour, avant l'ouverture de l'onglet
const JOUR = '10/12/2026';
const vente = (n, collab, mag, ticket, produit, type, q, qte, pu, tva, ht, ttc, cb, esp, autre, promo = '') =>
  [String(n), JOUR, collab, mag, ticket, produit, type, q, String(qte), pu, tva, ht, ttc, cb, esp, autre, promo];
const VENTES = () => [
  vente(1, 'Alice Martin', MAGASINS[0], 'T-1', 'Savon lavande', 'Savon', 'Unité', 2, '5,00', '0,2', '10,00', '12,00', '12,00', '', ''),
  vente(2, 'Alice Martin', MAGASINS[0], 'T-2', 'Bougie ambre', 'Bougie', 'Unité', 1, '20,75', '0,2', '10,38', '12,45', '12,45', '', '', '50'),
  vente(3, 'Bob Durand', MAGASINS[1], 'T-3', 'Miel de Provence', 'Epicerie', 'Unité', 1, '11,85', '0,055', '11,85', '12,50', '12,50', '', ''),
  vente(4, 'Bob Durand', MAGASINS[1], 'T-4', 'Calissons 200 g', 'Confiserie', 'Unité', 3, '3,16', '0,055', '9,48', '10,00', '10,00', '', '', '10'),
];
const poser = b => { b.sheets[V].splice(4); b.sheets[V].push(...VENTES()); };
const ouvrirVentes = async b => { poser(b); await b.ecran('histo'); await b.page.evaluate(() => switchHistoTab('ventes')); await b.page.waitForTimeout(500); };
const idx = (b, ticket) => b.page.evaluate(t => _ventesHistoData.findIndex(r => r.ticket === t), ticket);
const confirmerOui = async b => { await b.page.click('.confirm-boite [data-r="1"]'); await b.page.waitForTimeout(1100); };
const supprimer = async (b, i) => { await b.page.evaluate(n => { supprimerVente(n); }, i); await confirmerOui(b); };
const modifier = async (b, ticket) => { const i = await idx(b, ticket); await b.page.evaluate(n => { ouvrirModalVente(n); }, i); await b.page.waitForTimeout(700); };
const enregistrer = async b => { await b.page.evaluate(() => { sauvegarderModifVente(); }); await b.page.waitForTimeout(900); };
const champ = (b, id, v) => b.page.evaluate(([i, x]) => { const e = document.getElementById(i); e.value = x; e.dispatchEvent(new Event(e.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true })); }, [id, v]);
const val = (b, id) => b.page.evaluate(i => document.getElementById(i).value, id);
const texte = (b, id) => b.page.evaluate(i => document.getElementById(i).textContent, id);
const ligne = (b, ticket) => b.sheets[V].slice(4).find(r => r[4] === ticket);
const stock = (b, p, m) => num(b.sheets[S].find(r => r[0] === p && r[1] === m)[6]);

(async () => {
  // ══ Suppression ══
  scenario('Suppressions', { role: 'admin' }, async b => {
    await ouvrirVentes(b);
    const s0 = stock(b, 'Savon lavande', MAGASINS[0]);
    await supprimer(b, await idx(b, 'T-1'));
    check('Suppression : la liste affichée est rechargée', await b.page.evaluate(() => _ventesHistoData.length) === 3);
    check('Suppression : les taux de promo restent sur leurs ventes', num(ligne(b, 'T-2')?.[16]) === 50 && num(ligne(b, 'T-3')?.[16]) === 0 && num(ligne(b, 'T-4')?.[16]) === 10, b.sheets[V].slice(4).map(r => [r[4], r[16]]));
    check('Suppression : aucun doublon ni reste sous la dernière vente', plein(b.sheets[V].slice(4)).length === 3, plein(b.sheets[V].slice(4)));
    check('Suppression : stock recrédité une fois', stock(b, 'Savon lavande', MAGASINS[0]) === s0 + 2, stock(b, 'Savon lavande', MAGASINS[0]));
    await supprimer(b, await idx(b, 'T-2'));
    check('Deux suppressions d\'affilée : seules les deux ventes choisies disparaissent', plein(b.sheets[V].slice(4)).map(r => r[4]).join() === 'T-3,T-4', plein(b.sheets[V].slice(4)).map(r => r[4]));
  });

  scenario('Liste périmée', { role: 'admin' }, async b => {
    await ouvrirVentes(b);
    const i3 = await idx(b, 'T-3'), i4 = await idx(b, 'T-4');
    b.sheets[V].splice(4, 1);                                          // un collègue supprime T-1 pendant ce temps
    const avant = copie([b.sheets[V], b.sheets[S]]);
    await supprimer(b, i3);
    check('Liste périmée : la suppression n\'écrit rien', JSON.stringify([b.sheets[V], b.sheets[S]]) === JSON.stringify(avant), b.sheets[V].slice(4).map(r => r[4]));
    check('Liste périmée : l\'utilisateur est prévenu', /liste a changé/.test(await texte(b, 'toast')), await texte(b, 'toast'));
    b.sheets[V].splice(4, 1);                                          // puis T-2
    const avant2 = copie([b.sheets[V], b.sheets[S]]);
    await b.page.evaluate(n => { ouvrirModalVente(n); }, await idx(b, 'T-3')); await b.page.waitForTimeout(700);
    await champ(b, 'mv-qte', '2'); await enregistrer(b);
    check('Liste périmée : la modification n\'écrit rien', JSON.stringify([b.sheets[V], b.sheets[S]]) === JSON.stringify(avant2), b.sheets[V].slice(4));
  });

  scenario('Coupure pendant une suppression', { role: 'admin' }, async b => {
    await ouvrirVentes(b);
    const v0 = JSON.stringify(plein(b.sheets[V])), s0 = JSON.stringify(plein(b.sheets[S]));
    b.etat.panne = c => c.action === 'put' && c.range.includes(V) ? 'coupure' : null;
    await supprimer(b, await idx(b, 'T-1'));
    check('Coupure à l\'écriture des ventes : aucune vente perdue', JSON.stringify(plein(b.sheets[V])) === v0, plein(b.sheets[V]).length);
    check('Coupure à l\'écriture des ventes : stock non recrédité', JSON.stringify(plein(b.sheets[S])) === s0);
    b.etat.panne = c => c.action === 'put' && c.range.includes(S) ? 'coupure' : null;
    await supprimer(b, await idx(b, 'T-1'));
    check('Coupure à l\'écriture du stock : l\'onglet Stock n\'est pas vidé', JSON.stringify(plein(b.sheets[S])) === s0, plein(b.sheets[S]).length);
    check('Coupure à l\'écriture du stock : signalée à l\'utilisateur', /stock.*non recrédité/.test(await texte(b, 'toast')), await texte(b, 'toast'));
  });

  // ══ Modification ══
  scenario('Modification', { role: 'admin' }, async b => {
    await ouvrirVentes(b);
    const avant = copie(ligne(b, 'T-4'));
    await modifier(b, 'T-4');
    check('Modifier : prix prérempli = prix vendu', await val(b, 'mv-pttc') === '3.33', await val(b, 'mv-pttc'));
    check('Modifier : le catalogue est chargé sans passer par l\'écran Vente', await b.page.evaluate(() => document.getElementById('mv-produit').options.length) > 2);
    await enregistrer(b);
    let l = ligne(b, 'T-4');
    check('Enregistrer sans rien changer : montants exacts conservés (10 € pour 3)', num(l[12]) === 10 && num(l[11]) === 9.48, l);
    check('Enregistrer sans rien changer : n°, quotité, prix HT, TVA et promo conservés',
      l[0] === avant[0] && l[7] === avant[7] && num(l[9]) === 3.16 && Math.abs(num(l[10]) - 0.055) < 1e-9 && num(l[16]) === 10, l);

    await modifier(b, 'T-2');
    await enregistrer(b);
    check('Vente en promotion : le prix plein ne revient pas', num(ligne(b, 'T-2')[12]) === 12.45, ligne(b, 'T-2'));

    // CB saisi à la place d'espèces
    await modifier(b, 'T-2');
    await champ(b, 'mv-cb', ''); await champ(b, 'mv-esp', '12.45');
    await enregistrer(b);
    l = ligne(b, 'T-2');
    check('CB corrigé en espèces : montant compté une seule fois', !l[13] && num(l[14]) === 12.45, l);

    // Quantité seule : prix vendu exact, stock ajusté de la différence
    const s0 = stock(b, 'Calissons 200 g', MAGASINS[1]);
    await modifier(b, 'T-4');
    await champ(b, 'mv-qte', '6'); await enregistrer(b);
    check('Quantité doublée : total doublé sans erreur d\'arrondi', num(ligne(b, 'T-4')[12]) === 20, ligne(b, 'T-4'));
    check('Quantité doublée : stock ajusté', stock(b, 'Calissons 200 g', MAGASINS[1]) === s0 - 3);

    // Changement de produit
    await modifier(b, 'T-2');
    const cat = await b.page.evaluate(() => catalogue.find(p => p.nom === 'Couteau pliant olivier').prixTTC);
    await champ(b, 'mv-produit', 'Couteau pliant olivier');
    check('Changer de produit : prix du nouveau produit', num(await val(b, 'mv-pttc')) === cat, await val(b, 'mv-pttc'));
    await champ(b, 'mv-produit', 'Bougie ambre');
    check('Revenir au produit d\'origine : prix réellement vendu', num(await val(b, 'mv-pttc')) === 12.45, await val(b, 'mv-pttc'));
    await champ(b, 'mv-produit', 'Couteau pliant olivier');
    await enregistrer(b);
    l = ligne(b, 'T-2');
    check('Changer de produit : montant juste et taux de promo effacé', l[5] === 'Couteau pliant olivier' && num(l[12]) === cat && !l[16], l);

    // Prix vide refusé, prix 0 accepté
    const v0 = JSON.stringify(b.sheets[V]);
    await modifier(b, 'T-3'); await champ(b, 'mv-pttc', ''); await enregistrer(b);
    check('Prix vide : enregistrement refusé', JSON.stringify(b.sheets[V]) === v0 && /Prix/.test(await texte(b, 'toast')), [ligne(b, 'T-3'), await texte(b, 'toast')]);
    await champ(b, 'mv-pttc', '0'); await enregistrer(b);
    check('Prix 0 accepté (offert)', num(ligne(b, 'T-3')[12]) === 0, ligne(b, 'T-3'));
  });

  scenario('Modale ouverte pendant une suppression', { role: 'admin' }, async b => {
    await ouvrirVentes(b);
    await b.page.evaluate(() => chargerCatalogue());
    await b.page.evaluate(() => { const lire = sheetsGet; sheetsGet = async (...a) => { await new Promise(r => setTimeout(r, 300)); return lire(...a); }; });
    const i2 = await idx(b, 'T-2'), avant = copie(['T-2', 'T-3', 'T-4'].map(t => ligne(b, t)));
    await b.page.evaluate(n => { supprimerVente(n); }, await idx(b, 'T-1'));
    await b.page.click('.confirm-boite [data-r="1"]');
    await b.page.evaluate(n => { ouvrirModalVente(n); }, i2);            // avant le rechargement de la liste
    await b.page.waitForTimeout(1800);
    await champ(b, 'mv-qte', '5'); await enregistrer(b); await b.page.waitForTimeout(900);
    check('Liste rechargée sous la modale : aucune autre vente n\'est écrasée', JSON.stringify(['T-2', 'T-3', 'T-4'].map(t => complet(ligne(b, t), 17))) === JSON.stringify(avant.map(l => complet(l, 17))) && /liste a changé/.test(await texte(b, 'toast')), [b.sheets[V].slice(4), await texte(b, 'toast')]);
  });

  scenario('Ligne vide et stock absent', { role: 'admin' }, async b => {
    poser(b);
    b.sheets[V].splice(6, 0, Array(17).fill(''));                        // trou au milieu des ventes
    b.sheets[S] = b.sheets[S].filter(r => !(r[0] === 'Bougie ambre' && r[1] === MAGASINS[0]));
    await b.ecran('histo'); await b.page.evaluate(() => switchHistoTab('ventes')); await b.page.waitForTimeout(500);
    await modifier(b, 'T-2'); await champ(b, 'mv-qte', '2'); await enregistrer(b);
    check('Modifier sans ligne de stock : signalé', num(ligne(b, 'T-2')[12]) === 24.9 && /aucune ligne de stock/.test(await texte(b, 'toast')), await texte(b, 'toast'));
    await supprimer(b, await idx(b, 'T-2'));
    check('Supprimer sans ligne de stock : signalé', /aucune ligne de stock/.test(await texte(b, 'toast')), await texte(b, 'toast'));
    check('Suppression : les ventes restantes se suivent, sans trou', b.sheets[V].slice(4, 7).map(r => r[4]).join() === 'T-1,T-3,T-4' && plein(b.sheets[V].slice(4)).length === 3, b.sheets[V].slice(4).map(r => r[4]));
    b.sheets[V].find(r => r[4] === 'T-3')[12] = '9,00';                   // prix corrigé entre-temps par un collègue
    await modifier(b, 'T-3'); await enregistrer(b);
    check('Prix changé par un collègue : pas écrasé', ligne(b, 'T-3')[12] === '9,00', ligne(b, 'T-3'));
  });

  scenario('Catalogue indisponible', { role: 'admin' }, async b => {
    await ouvrirVentes(b);
    b.etat.panne = c => /Produit \(/.test(c.range || '') ? 'catalogue illisible' : null;
    await modifier(b, 'T-1'); await enregistrer(b);
    check('Catalogue indisponible : la vente n\'est pas mise à 0 €', num(ligne(b, 'T-1')[12]) === 12, ligne(b, 'T-1'));
  });

  // ══ Tableau de bord ══
  scenario('Tableau de bord, manager à périmètre limité', { role: 'manager' }, async b => {
    await b.ecran('tdb');
    const lire = () => b.page.evaluate(() => ({ collabs: document.getElementById('tdb-liste-collabs').textContent, horaires: document.getElementById('tdb-tbody-horaires').textContent, ventes: document.getElementById('tdb-tbody-v').textContent, ca: document.getElementById('tdb-prod-ca').textContent, top: document.getElementById('tdb-prod-top').textContent, coll: document.getElementById('tdb-col-nb').textContent }));
    const attendu = (mags) => b.sheets[V].slice(4).filter(r => mags.includes(r[3])).reduce((s, r) => s + num(r[12]), 0);
    // Aucune période choisie : tout l'historique du périmètre
    await b.page.evaluate(() => { document.getElementById('tdb-filtre-du').value = ''; document.getElementById('tdb-filtre-au').value = ''; return chargerTdb(); });
    let t = await lire();
    const montant = x => num(x.replace(/[\s\u202f\u00a0]/g, ''));
    check('Collaborateurs : personne d\'un autre magasin', !/Chloé|Maximilien/.test(t.collabs + t.horaires) && /Alice/.test(t.collabs), t.collabs.slice(0, 200));
    check('Produits : ventes des magasins autorisés seulement', !/Chloé|Maximilien/.test(t.ventes) && Math.abs(montant(t.ca) - attendu(MAGASINS.slice(0, 2))) < .01, [t.ca, attendu(MAGASINS.slice(0, 2))]);
    check('Produits : « Top produit » rempli', t.top !== '—' && t.top.length > 3, t.top);
    await b.page.evaluate(m => { document.getElementById('tdb-filtre-magasin').value = m; return chargerTdb(); }, MAGASINS[1]);
    t = await lire();
    check('Filtre magasin appliqué aux collaborateurs et aux produits', !/Alice/.test(t.collabs + t.horaires + t.ventes) && Math.abs(montant(t.ca) - attendu([MAGASINS[1]])) < .01, [t.collabs.slice(0, 120), t.ca]);

    await b.page.evaluate(() => { document.getElementById('tdb-filtre-magasin').value = ''; switchTdbTab('rentabilite'); });
    await b.page.waitForTimeout(600);
    await b.page.evaluate(() => switchRentabTab('couts')); await b.page.waitForTimeout(600);
    const couts = await texte(b, 'couts-table-wrap');
    check('Coûts fixes : magasins autorisés seulement', couts.includes(MAGASINS[0]) && couts.includes(MAGASINS[1]) && !couts.includes(MAGASINS[2]) && !couts.includes(MAGASINS[3]), couts.replace(/\s+/g, ' ').slice(0, 200));
  });

  scenario('Horaires, moyennes et échappement', { role: 'admin' }, async b => {
    const suivi = (nom, prenom, mat, j, h, ca, photo, mag) => [nom, prenom, mat, `${j}/12/2026`, h, '', ca, photo, ca, '0', '0', mag];
    b.sheets[SUIVI].splice(1);
    ['07', '08', '09', '10'].forEach(j => b.sheets[SUIVI].push(suivi('Martin', 'Alice', 'T001', j, '13', '100,00', 'https://x.invalid/p.jpg', MAGASINS[0])));
    b.sheets[SUIVI].push(suivi('Durand', 'Bob', 'T002', '07', '7', '300,00', '', MAGASINS[1]));
    b.sheets[V].splice(4);
    b.sheets[V].push(vente(1, 'Alice Martin', MAGASINS[0], 'T-1', '<img src=x onerror="window.PIRATE=1">', '<b>gras</b>', 'Unité', 1, '5', '0,2', '5', '6', '6', '', ''));
    await b.ecran('tdb');
    await b.page.evaluate(() => { document.getElementById('tdb-filtre-du').value = '2026-12-07'; document.getElementById('tdb-filtre-au').value = '2026-12-13'; return chargerTdb(); });
    await b.page.waitForTimeout(300);
    const h = (await texte(b, 'tdb-tbody-horaires')).replace(/[\u202f\u00a0]/g, ' ');
    check('Détail horaires : photos à 100 % pour Alice', /Alice Martin.*100 %/.test(h), h);
    check('Détail horaires : alerte au-delà de 48 h sur une semaine', />48h/.test(h), h);
    const lundi = await b.page.evaluate(() => Chart.getChart('tdb-chart-joursem').data.datasets[0].data[0]);
    check('CA moyen du lundi : par jour (400 €), pas par saisie (200 €)', lundi === 400, lundi);
    check('Produits : les noms ne sont pas interprétés en HTML', await b.page.evaluate(() => !window.PIRATE && !document.querySelector('#tdb-tbody-produits-list img, #tdb-tbody-produits-list b, #tdb-tbody-v img')));
  });

  // ══ Rentabilité ══
  scenario('Rentabilité', { role: 'admin' }, async b => {
    await b.ecran('tdb');
    await b.page.evaluate(() => switchTdbTab('rentabilite')); await b.page.waitForTimeout(700);
    const ca = () => texte(b, 'rent-tot-ca-ttc');
    await b.page.evaluate(() => periodeRapide('mois', 'tdb')); await b.page.waitForTimeout(700);
    const mois = await ca();
    await b.page.evaluate(() => periodeRapide('moisprec', 'tdb')); await b.page.waitForTimeout(700);
    check('Raccourcis de période : la rentabilité est recalculée', mois !== await ca(), [mois, await ca()]);

    // Coût ponctuel ajouté pendant qu'on est dans un autre sous-onglet
    const ponct = () => b.page.evaluate(() => (window._rentabPonctuels || []).reduce((s, c) => s + c.montant, 0));
    await b.page.evaluate(() => periodeRapide('mois', 'tdb')); await b.page.waitForTimeout(700);
    await b.page.evaluate(() => switchRentabTab('ponctuels')); await b.page.waitForTimeout(400);
    b.sheets['Coûts ponctuels'].push(['09/12/2026', MAGASINS[0], 'Stand', '1000,00', '', '']);
    const p0 = await ponct();
    await b.page.evaluate(() => switchRentabTab('analyse')); await b.page.waitForTimeout(700);
    check('Retour sur Analyse : le nouveau coût ponctuel est compté', await ponct() === p0 + 1000, [p0, await ponct()]);

    // Export Excel sans être passé par « Coûts fixes »
    await b.page.evaluate(() => { window._classeur = null; XLSX.writeFile = wb => { window._classeur = wb; }; });
    await b.page.evaluate(() => { _coutsRawData = []; window._rentabPonctuels = []; return exporterRentabiliteExcel(); });
    const f = await b.page.evaluate(() => window._classeur?.SheetNames);
    check('Export rentabilité : feuille Coûts fixes présente, pas de feuille Graphique vide', f?.includes('Coûts fixes') && !f.includes('Graphique'), f);
    check('Export rentabilité : le message annonce le bon nombre de feuilles', f?.length === 2 && (await texte(b, 'toast')).includes('2 feuilles'), await texte(b, 'toast'));

    // Sauvegarde des coûts fixes
    await b.page.evaluate(() => switchRentabTab('couts')); await b.page.waitForTimeout(700);
    await champ(b, 'cout-1-loyer', '1234.5');
    b.sheets[COUTS][1][5] = '777';                                       // un collègue modifie un autre magasin
    await b.page.evaluate(() => { sauvegarderCoutsFixes(); }); await confirmerOui(b);
    check('Coûts fixes : les magasins non modifiés ne sont pas réécrits', b.sheets[COUTS][1][5] === '777', b.sheets[COUTS][1]);
    const c = b.sheets[COUTS][2];
    check('Coûts fixes : la sauvegarde écrit les colonnes C à J dans l\'ordre', num(c[5]) === 1234.5 && num(c[2]) === 70 && num(c[8]) === 30 && num(c[9]) === 20, c);
  });

  // ══ Changement d'onglet et données périmées des exports compta ══
  scenario('Exports compta', { role: 'admin' }, async b => {
    await b.ecran('tdb');
    await b.page.evaluate(() => { window._classeur = null; XLSX.writeFile = wb => { window._classeur = wb; }; });
    await b.page.evaluate(() => { periodeRapide('mois', 'tdb'); switchTdbTab('gestion'); }); await b.page.waitForTimeout(700);
    b.sheets[V].push(vente(999, 'Alice Martin', MAGASINS[0], 'T-NOUVEAU', 'Savon lavande', 'Savon', 'Unité', 1, '5', '0,2', '5', '6', '6', '', ''));
    await b.page.evaluate(() => exporterGestionExcel());
    const tickets = () => b.page.evaluate(() => window._classeur && XLSX.utils.sheet_to_json(window._classeur.Sheets['Ventes (brut)'], { header: 1 }).map(r => r[4]));
    check('Export compta : contient la vente enregistrée entre-temps', (await tickets())?.includes('T-NOUVEAU'), (await tickets())?.slice(0, 4));
    b.etat.panne = c => c.action === 'get' && c.range.includes(V) ? 'coupure' : null;
    await b.page.evaluate(() => { window._classeur = null; return exporterGestionExcel(); });
    check('Export compta : bloqué et signalé si la relecture échoue', await b.page.evaluate(() => window._classeur === null) && /non relues/.test(await texte(b, 'toast')), await texte(b, 'toast'));
    b.etat.panne = null;
    await b.page.evaluate(() => { periodeRapide('semaine', 'tdb'); switchTdbTab('global'); }); await b.page.waitForTimeout(900);
    const [n, attendu] = await b.page.evaluate(() => { const l = window._tdbLignes; return [l.length, l.filter(x => x.date >= new Date(2026, 11, 7)).length]; });
    check('Retour sur Global : les filtres changés ailleurs sont appliqués', n > 0 && n === attendu, [n, attendu]);
  });

  scenario('TdB : panne et filtre', { role: 'admin' }, async b => {
    b.etat.panne = c => (c.range || '').startsWith(SUIVI) ? 'coupure' : null;
    await b.ecran('tdb');
    await b.page.evaluate(() => { const J = window.jspdf.jsPDF; window._pdfs = 0; window.jspdf = { jsPDF: function (o) { const d = new J(o); d.save = () => { window._pdfs++; }; return d; } }; return exporterTdb(); });
    check('PDF TdB : pas de PDF vide si les données ne se chargent pas', await b.page.evaluate(() => window._pdfs) === 0 && /non chargées/.test(await texte(b, 'toast')), await texte(b, 'toast'));
    b.etat.panne = null;
    await b.page.evaluate(m => { const lire = sheetsGet; sheetsGet = async (...a) => { await new Promise(r => setTimeout(r, 300)); return lire(...a); }; switchTdbTab('collabs'); setTimeout(() => { document.getElementById('tdb-filtre-magasin').value = m; }, 100); }, MAGASINS[1]);
    await b.page.waitForTimeout(1800);
    check('Magasin choisi pendant le chargement d\'un onglet : conservé', await val(b, 'tdb-filtre-magasin') === MAGASINS[1], await val(b, 'tdb-filtre-magasin'));
  });

  // ══ Logs ══
  scenario('Logs', { role: 'admin' }, async b => {
    const l = b.sheets[L]; l.splice(1);
    for (let i = 0; i < 2100; i++) l.push([`${i < 2050 ? '01/12/2026' : '09/12/2026'} 09:00:00`, 'T001', 'Alice Martin', 'vente', `Action ${i}`, 'Détail']);
    l.push(['10/12/2026 09:30:00', '', '', 'edit', 'Sans matricule']);            // ligne courte
    l.push(['10/12/2026 10:00:00', 'T001', '<i>Nom</i>', 'x" onclick="1', '<img src=x onerror="window.PIRATE=1">', '<b>détail</b>']);
    l.push(['10/12/2026 10:01:00', 'T001', 'Alice', 'edit', 'CA — Chaudron d&#39;Oscar', '&lt;b&gt; &amp;amp;']);   // écrit par une ancienne version
    await b.ecran('tdb');
    await b.page.evaluate(() => switchTdbTab('logs')); await b.page.waitForTimeout(900);
    const ancien = await b.page.evaluate(() => document.querySelector('#logs-container .log-row').innerText);
    check('Logs : une ancienne entrée échappée retrouve son texte', ancien.includes("Chaudron d'Oscar") && ancien.includes('<b> &amp;'), ancien);
    const html = await b.page.evaluate(() => document.getElementById('logs-container').innerHTML);
    check('Logs : les plus récents apparaissent au-delà de 2000 entrées', html.includes('Action 2099'), html.slice(0, 200));
    check('Logs : contenu affiché comme du texte', await b.page.evaluate(() => { const c = document.getElementById('logs-container'); return !window.PIRATE && c.textContent.includes('<b>détail</b>') && !c.querySelector('b, i, .log-action img, [onclick]'); }));
    const n = await b.page.evaluate(() => { document.getElementById('tdb-filtre-du').value = '2026-12-09'; document.getElementById('tdb-filtre-au').value = '2026-12-09'; filtrerLogs(); return document.querySelectorAll('#logs-container .log-row').length; });
    check('Logs : le premier jour de la période est inclus', n === 50, n);
    // Purge interrompue, puis réussie
    const avant = plein(l).length;
    const purger = async () => { await b.page.evaluate(() => { purgerLogsAnciens(); }); await confirmerOui(b); };
    b.etat.panne = c => c.action === 'put' ? 'coupure' : null;
    await purger();
    check('Logs : purge interrompue, rien n\'est perdu', plein(l).length >= avant, [avant, plein(l).length]);
    b.etat.panne = null;
    await purger();
    const reste = plein(l.slice(1));
    check('Logs : la purge « >7j » retire les anciens et garde les récents', !reste.some(r => r[0].startsWith('01/12')) && reste.filter(r => r[0].startsWith('09/12')).length === 50, reste.length);
    const courte = reste.find(r => r[4] === 'Sans matricule');
    check('Logs : la purge ne mélange pas les colonnes', courte && !courte[5] && !courte[1], courte);
  });

  // ══ Exports PDF : on relit les textes envoyés à jsPDF ══
  scenario('Exports PDF', { role: 'admin' }, async b => {
    const espionner = () => b.page.evaluate(() => {
      window._pdf = [];
      const J = window.jspdf.jsPDF;
      if (J._espion) return;
      const Faux = function (o) { const d = new J(o), t = d.text.bind(d); d.text = (s, x, y, ...r) => { window._pdf.push({ s: String(s), x: Math.round(x), page: d.getNumberOfPages() }); return t(s, x, y, ...r); }; d.save = () => { window._pdf.fini = true; }; return d; };
      Faux._espion = true;
      window.jspdf = { ...window.jspdf, jsPDF: Faux };
    });
    const textes = () => b.page.evaluate(() => window._pdf);
    const suivi = b.sheets[SUIVI].slice(1);
    await b.ecran('histo');
    await b.page.evaluate(() => { document.getElementById('filtre-du').value = ''; document.getElementById('filtre-au').value = ''; return chargerHistorique(); });
    await espionner(); await b.page.evaluate(() => exporterHistorique());
    let t = await textes();
    const xTotal = t.find(x => x.s === 'Total')?.x, xCB = t.find(x => x.s === 'CB')?.x;
    const totaux = l => l.filter(x => x.x === xTotal && / €$/.test(x.s)).map(x => num(x.s.replace(/ /g, '')));
    const somme = suivi.reduce((s, r) => s + num(r[6]), 0), sommeCB = suivi.reduce((s, r) => s + num(r[8]), 0);
    const proche = (a, c) => Math.abs(a - c) < 1;
    check('PDF Historique : toutes les saisies, totaux sous « Total »', totaux(t).length === suivi.length && proche(totaux(t).reduce((a, c) => a + c, 0), somme), [totaux(t).length, suivi.length]);
    check('PDF Historique : la colonne CB contient les CB', proche(t.filter(x => x.x === xCB && / €$/.test(x.s) && x.s !== '').map(x => num(x.s.replace(/ /g, ''))).slice(-suivi.length).reduce((a, c) => a + c, 0), sommeCB));
    check('PDF Historique : aucune espace insécable ni cadre vide', !t.some(x => /[\u202f\u00a0]/.test(x.s) || /PAR MAGASIN|PAR VENDEUR|PAIEMENTS/.test(x.s)) && t.some(x => x.s === 'SAISIES'), t.filter(x => /[\u202f\u00a0]/.test(x.s)).slice(0, 3));

    await b.ecran('tdb');
    await b.page.evaluate(() => { document.getElementById('tdb-filtre-du').value = '2026-11-01'; document.getElementById('tdb-filtre-au').value = '2026-12-10'; return chargerTdb(); });
    await espionner(); await b.page.evaluate(() => { window._pdf = []; return exporterTdb(); });
    t = await textes();
    const lignes = await b.page.evaluate(() => window._tdbLignes.map(l => l.total));
    const xT = t.find(x => x.s === 'Total')?.x;
    const tot = t.filter(x => x.x === xT && / €$/.test(x.s)).map(x => num(x.s.replace(/ /g, '')));
    check('PDF TdB : toutes les saisies, totaux sous « Total »', tot.length >= lignes.length && proche(tot.slice(-lignes.length).reduce((a, c) => a + c, 0), lignes.reduce((a, c) => a + c, 0)), [tot.length, lignes.length]);
    check('PDF TdB : période lisible', t.some(x => x.s.includes('01/11/2026 au 10/12/2026')) && !t.some(x => /→|[\u202f\u00a0]/.test(x.s)), t.find(x => /Généré/.test(x.s)));
    const pV = t.filter(x => x.page === Math.max(...t.map(y => y.page)));
    const xProd = pV.find(x => x.s === 'Produit')?.x, noms = b.PRODUITS.map(p => p[0].slice(0, 35));
    check('PDF TdB : les produits sont sous « Produit », sans colonne Magasin', pV.some(x => x.x === xProd && noms.includes(x.s)) && !pV.some(x => x.s === 'Magasin'), pV.slice(0, 12).map(x => x.s));
  });

  // Quatre navigateurs à la fois : la série complète tient sous la minute
  await Promise.all(Array.from({ length: 4 }, async () => { while (file.length) await jouer(file.shift()); }));
  console.log(`\n${ok} réussis, ${ko} échoués`);
  process.exit(ko ? 1 : 0);
})();
