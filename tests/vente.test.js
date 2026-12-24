// Tests de non-régression : vente, paiement, fin de journée, clavier intégré, magasin par défaut, déconnexion.
// Lancer depuis la racine du dépôt :   node tests/vente.test.js   (voir tests/banc.js pour les prérequis)
const { ouvrir, MAGASINS, AUJOURDHUI } = require('./banc');

let ok = 0, ko = 0;
function check(nom, cond, info) {
  cond ? ok++ : ko++;
  console.log((cond ? '✅ ' : '❌ ') + nom + (cond ? '' : '  → ' + JSON.stringify(info)));
}
const VENTES = '📥 Données brutes vente produit', STOCK = '📦 Stock Global', SUIVI = 'Suivi collaborateurs';
const JOUR = '10/12/2026';
const pause = (b, ms = 400) => b.page.waitForTimeout(ms);
const toast = b => b.page.evaluate(() => document.getElementById('toast').textContent);
const val = (b, id) => b.page.evaluate(i => document.getElementById(i).value, id);
const mettre = (b, valeurs) => b.page.evaluate(v => Object.entries(v).forEach(([i, x]) => { document.getElementById(i).value = x; }), valeurs);
const confirmation = b => b.page.evaluate(() => document.querySelector('.confirm-texte')?.textContent || '');
const repondre = async (b, oui) => { await b.page.evaluate(o => document.querySelector(`.confirm-fond [data-r="${o ? 1 : 0}"]`)?.click(), oui); await pause(b); };
const ligneStock = (b, produit, magasin) => b.sheets[STOCK].find(r => r[0] === produit && r[1] === magasin);
const lignesVente = b => b.sheets[VENTES].slice(4).filter(r => r.some(v => v !== '' && v != null));
const suiviDuJour = (b, mat, jour = JOUR) => b.sheets[SUIVI].filter(r => r[2] === mat && r[3] === jour);
const nombre = v => parseFloat(String(v).replace(',', '.'));

// Choisit un produit dans la dernière ligne du panier
const choisir = (b, produit, qte = 1) => b.page.evaluate(([p, q]) => {
  const id = lignes[lignes.length - 1].id;
  document.getElementById('sel-' + id).value = p; produitChange(id);
  document.getElementById('qty-' + id).value = q; calculerLigne(id);
  return id;
}, [produit, qte]);
const valider = async b => { await b.page.evaluate(() => { validerVente(); }); await pause(b, 1200); };
// Appareil photo simulé : l'envoi réussit ou échoue selon window.__photoKo
const photos = (b, noms) => b.page.evaluate(async ns => {
  if (!window.__api) {
    window.__api = apiCall; window.__n = 0;
    apiCall = async (chemin, corps, r) => {
      if (chemin !== '/api/drive') return window.__api(chemin, corps, r);
      window.__n++;
      if (window.__photoKo?.(window.__n)) throw new Error('envoi impossible');
      return { success: true, url: 'https://exemple.invalid/' + window.__n + '.jpg' };
    };
  }
  const c = document.createElement('canvas'); c.width = c.height = 4;
  const blob = await new Promise(r => c.toBlob(r, 'image/png'));
  pjAjouter(ns.map(n => new File([blob], n, { type: 'image/png' })), 'ca');
}, noms);

const scenarios = {
  // [0] [1] [12] [21] Écriture de la vente
  async vente(b) {
    await b.ecran('vente');
    const nbStock = b.sheets[STOCK].length, copie = JSON.parse(JSON.stringify(b.sheets[STOCK]));
    await choisir(b, 'Miel de Provence', 2);
    b.etat.panne = c => c.action === 'put' && c.range.includes('Stock Global') ? 'Panne' : null;
    await valider(b);
    check('[0] panne sur le stock : l\'onglet Stock Global reste intact', b.sheets[STOCK].length === nbStock && b.sheets[STOCK].slice(2).every(r => r[0]), b.sheets[STOCK][2]);
    check('[0] panne sur le stock : l\'app le dit', /stock non mis à jour/.test(await toast(b)), await toast(b));
    await repondre(b, false); await b.page.evaluate(() => fermerPaiementModal());

    b.sheets[STOCK] = copie;
    const avant = lignesVente(b).length, stockAvant = ligneStock(b, 'Miel de Provence', MAGASINS[0])[6];
    b.etat.panne = c => c.action === 'append' && c.range.includes('Données brutes') ? 'Panne' : null;
    await choisir(b, 'Miel de Provence', 1);
    await valider(b);
    const etat = await b.page.evaluate(() => ({ modale: document.getElementById('paiement-modal').style.display, btn: document.getElementById('btn-valider').disabled, ttc: document.getElementById('sum-ttc').textContent }));
    check('[1] vente non écrite : message d\'échec, pas de fenêtre de paiement', /non enregistrée/.test(await toast(b)) && etat.modale !== 'flex', [await toast(b), etat]);
    check('[1] vente non écrite : panier conservé, bouton réactivé', /12,50/.test(etat.ttc) && !etat.btn, etat);
    check('[1] vente non écrite : ni ligne ni stock modifiés', lignesVente(b).length === avant && ligneStock(b, 'Miel de Provence', MAGASINS[0])[6] === stockAvant, ligneStock(b, 'Miel de Provence', MAGASINS[0]));
    await repondre(b, false); b.etat.panne = null; await b.page.evaluate(() => fermerPaiementModal());

    // Un autre vendeur écrit sa vente entre la lecture et l'ajout
    await b.page.evaluate(() => { document.getElementById('lignes-container').innerHTML = ''; lignes = []; ajouterLigne(); });
    await choisir(b, 'Couteau pliant olivier', 1);
    let intrus = false;
    b.etat.panne = c => {
      if (c.action === 'append' && c.range.includes('Données brutes') && !intrus) { intrus = true; b.sheets[VENTES].push(['999', JOUR, 'Bob Durand', MAGASINS[1], '20261210-000000', 'Savon lavande', '', '', '1', '5', '0.2', '5', '6']); }
      return null;
    };
    await valider(b); await repondre(b, false);
    await b.saisir('pm-cb', '65'); await b.page.evaluate(() => validerPaiementVente()); await pause(b);
    const l = lignesVente(b), bob = l.find(r => r[4] === '20261210-000000'), marie = l.filter(r => r[2] === 'Marie Petit' && r[5] === 'Couteau pliant olivier').pop();
    check('[12] ventes simultanées : le paiement va sur la bonne ligne', nombre(marie[13]) === 65 && !bob[13], [marie, bob]);
    check('vente normale : stock décrémenté dans le Sheet', nombre(ligneStock(b, 'Couteau pliant olivier', MAGASINS[0])[6]) === 19, ligneStock(b, 'Couteau pliant olivier', MAGASINS[0]));

    // [12] relecture en panne : la vente et son paiement aboutissent quand même
    await choisir(b, 'Couteau pliant olivier', 1); let ecrite = false;
    b.etat.panne = c => { if (c.action === 'append' && c.range.includes('Données brutes')) ecrite = true; return ecrite && c.action === 'get' && /!C5:E/.test(c.range) ? 'Panne' : null; };
    const n = lignesVente(b).length;
    await valider(b); await repondre(b, false); b.etat.panne = null;
    await b.saisir('pm-cb', '65'); await b.page.evaluate(() => validerPaiementVente()); await pause(b);
    check('[12] relecture en panne : paiement retrouvé par le N° de vente', lignesVente(b).length === n + 1 && nombre(lignesVente(b).pop()[13]) === 65, lignesVente(b).pop());

    // [21] arrondis
    const id = await choisir(b, 'Nougat tendre', 0.333);
    await b.page.evaluate(i => { document.getElementById('pht-' + i).value = '12.55'; calculerLigne(i); }, id);
    await valider(b); await repondre(b, true); await repondre(b, false);
    const total = await b.page.evaluate(() => [document.getElementById('pm-total-affiche').textContent, _paiementVenteCtx?.totalTTC]);
    check('[21] total du paiement à 2 décimales', total[0].replace(/\s/g, ' ') === '4,18 €' && total[1] === 4.18, total);
  },

  // Réponse perdue : le serveur écrit la vente mais l'app reçoit une erreur (délai dépassé)
  async reponsePerdue(b) {
    await b.ecran('vente');
    const stock = () => nombre(ligneStock(b, 'Miel de Provence', MAGASINS[0])[6]), s0 = stock(), n = lignesVente(b).length;
    const ecrire = c => { b.sheets[VENTES].push(...c.values.map(v => [...v])); return 'délai dépassé'; };
    const estAjout = c => c.action === 'append' && c.range.includes('Données brutes');
    let perdu = false;
    b.etat.panne = c => estAjout(c) && !perdu ? (perdu = true, ecrire(c)) : null;
    await choisir(b, 'Miel de Provence', 1); await valider(b);
    check('réponse perdue : la vente écrite est reconnue, stock décompté une fois', lignesVente(b).length === n + 1 && stock() === s0 - 1 && await b.page.evaluate(() => !!_paiementVenteCtx?.ligneSheet), [lignesVente(b).length - n, stock(), await toast(b)]);
    await repondre(b, false); await b.page.evaluate(() => fermerPaiementModal());

    // Ajout ET relecture en échec : l'app ne peut pas savoir ; le nouvel essai ne doit pas doubler la vente
    perdu = false;
    b.etat.panne = c => estAjout(c) && !perdu ? (perdu = true, ecrire(c)) : (perdu && /!C5:E/.test(c.range) ? 'Panne' : null);
    await choisir(b, 'Miel de Provence', 2); await valider(b);
    check('réponse perdue et relecture en panne : échec annoncé, panier gardé', /non enregistrée/.test(await toast(b)) && stock() === s0 - 1, await toast(b));
    b.etat.panne = null; await b.page.clock.fastForward(5000); await valider(b); await repondre(b, false);
    check('nouvel essai du même panier : pas de doublon, stock décompté une fois', lignesVente(b).length === n + 2 && stock() === s0 - 3, [lignesVente(b).length - n, stock()]);
    await b.saisir('pm-cb', '25'); await b.page.evaluate(() => validerPaiementVente()); await pause(b);
    check('nouvel essai : paiement sur la vente retrouvée', nombre(lignesVente(b).pop()[13]) === 25, lignesVente(b).pop());

    // Deux ventes identiques à la suite restent deux ventes
    for (let i = 0; i < 2; i++) { await b.page.clock.fastForward(2000); await choisir(b, 'Bougie ambre', 1); await valider(b); await repondre(b, true); await repondre(b, false); await b.page.evaluate(() => fermerPaiementModal()); }
    check('deux ventes identiques réussies : deux lignes', lignesVente(b).length === n + 4, lignesVente(b).length - n);
  },

  // [10] [11] Paiement
  async paiement(b) {
    await b.ecran('vente');
    await choisir(b, 'Miel de Provence', 1); await valider(b); await repondre(b, false);
    const derniere = () => lignesVente(b).pop();
    b.etat.panne = c => c.action === 'put' ? 'Panne' : null;
    await b.saisir('pm-cb', '12,5'); await b.page.evaluate(() => { validerPaiementVente(); }); await pause(b);
    const m = await b.page.evaluate(() => ({ d: document.getElementById('paiement-modal').style.display, off: document.getElementById('pm-valider').disabled, cb: document.getElementById('pm-cb').value }));
    check('[10] échec du paiement : fenêtre toujours ouverte, montant gardé, bouton actif', m.d === 'flex' && !m.off && m.cb === '12.5', m);
    b.etat.panne = null;
    await b.page.evaluate(() => { validerPaiementVente(); }); await pause(b);
    check('[10] nouvel essai : paiement écrit puis fenêtre fermée', nombre(derniere()[13]) === 12.5 && await b.page.evaluate(() => document.getElementById('paiement-modal').style.display === 'none'), derniere());
    await choisir(b, 'Couteau pliant olivier', 1); await valider(b); await repondre(b, false);
    await b.saisir('pm-cb', '100');
    await b.page.evaluate(() => { validerPaiementVente(); }); await pause(b);
    check('[11] CB supérieure au total : refusée', !derniere()[13] && /CB/.test(await toast(b)), [derniere(), await toast(b)]);
    await b.saisir('pm-cb', '5'); await b.page.evaluate(() => { validerPaiementVente(); }); await pause(b);
    check('[11] reste non couvert : confirmation demandée', /60,00/.test(await confirmation(b)) && !derniere()[13], [await confirmation(b), derniere()]);
    await repondre(b, false);
  },

  // [6] [19] [20] [5] [22] [15] [24] Saisie d'une ligne
  async saisie(b) {
    await b.ecran('vente');
    const id = await choisir(b, 'Miel de Provence', 1);
    await b.page.evaluate(i => { document.getElementById('pht-' + i).value = '10'; prixSaisi?.(i); }, id).catch(() => {});
    await b.page.evaluate(i => filtrerProduits(i, 'o'), id);
    check('[6] recherche dans une ligne remplie : produit conservé', await val(b, 'sel-' + id) === 'Miel de Provence', await val(b, 'sel-' + id));
    await b.page.evaluate(i => filtrerProduits(i, 'zzz'), id);
    check('[6] recherche sans résultat : produit conservé', await val(b, 'sel-' + id) === 'Miel de Provence', await val(b, 'sel-' + id));
    await b.page.evaluate(i => filtrerProduits(i, 'miel'), id);
    check('[6] seul résultat déjà choisi : prix saisi conservé', await val(b, 'pht-' + id) === '10', await val(b, 'pht-' + id));
    await b.page.evaluate(i => filtrerProduits(i, 'bougie'), id);
    check('[6] seul résultat différent : sélectionné', await val(b, 'sel-' + id) === 'Bougie ambre', await val(b, 'sel-' + id));
    const n = lignesVente(b).length;
    await b.page.evaluate(i => { const s = document.getElementById('sel-' + i); s.value = ''; s.onchange(); }, id);
    check('[6] ligne sans produit : hors du total', /^0,00/.test(await b.page.evaluate(() => document.getElementById('sum-ttc').textContent)), await b.page.evaluate(() => document.getElementById('sum-ttc').textContent));
    await valider(b);
    check('[6] ligne sans produit : validation refusée avec un message précis', lignesVente(b).length === n && /Choisissez le produit/.test(await toast(b)), await toast(b));

    await b.page.evaluate(i => filtrerProduits(i, ''), id); await choisir(b, 'Miel de Provence', 1);
    await b.saisir('pht-' + id, '10'); await b.saisir('promo-' + id, '10');
    check('[19] promo calculée sur le prix saisi', await val(b, 'pht-' + id) === '9.00', await val(b, 'pht-' + id));

    const option = () => b.page.evaluate(i => [...document.getElementById('sel-' + i).options].find(o => o.value === 'Miel de Provence').textContent, id);
    const av = await option();
    await b.page.selectOption('#v-magasin', MAGASINS[1]); await pause(b);
    check('[20] changement de magasin : stock de la liste mis à jour', /\D5\)$/.test(av) && /\D8\)$/.test(await option()), [av, await option()]);
    check('[20] changement de magasin : produit conservé', await val(b, 'sel-' + id) === 'Miel de Provence');

    await b.page.evaluate(i => { const q = document.getElementById('qty-' + i); q.value = '1'; kbdFermer(); kbdOuvrir(q, 'num'); kbdOuvrir(q, 'num'); kbdTaper('3'); kbdOuvrir(q, 'num'); kbdTaper('2'); }, id);
    check('[5] pavé : la première touche remplace la valeur, les suivantes s\'ajoutent', await val(b, 'qty-' + id) === '32', await val(b, 'qty-' + id));
    await b.page.evaluate(i => { const q = document.getElementById('qty-' + i); kbdFermer(); kbdOuvrir(q, 'num'); for (const t of ',5,2') kbdTaper(t); kbdFermer(); }, id);
    check('[22] pavé : une seule virgule, « ,5 » devient 0.5', await val(b, 'qty-' + id) === '0.52', await val(b, 'qty-' + id));

    // [24] double-clic avec stock insuffisant
    await b.page.evaluate(i => { document.getElementById('qty-' + i).value = '500'; validerVente(); }, id);
    await b.page.evaluate(() => document.querySelector('.confirm-fond').click()); await pause(b, 100);
    check('[24] double-clic : l\'alerte de stock reste affichée', /Stock insuffisant/.test(await confirmation(b)), await confirmation(b));
    await pause(b, 500); await b.page.evaluate(() => document.querySelector('.confirm-fond')?.click()); await pause(b, 100);
    check('[24] clic à côté plus tard : ferme l\'alerte', !await confirmation(b));

    // [15] apostrophes
    const textes = await b.page.evaluate(async () => {
      const vus = [], Vrai = window.jspdf.jsPDF, conf = confirmer;
      window.jspdf.jsPDF = function (o) { const d = new Vrai(o), t = d.text.bind(d); d.text = (x, ...r) => { vus.push(x); return t(x, ...r); }; d.save = () => {}; return d; };
      confirmer = async () => true;
      magasinSocieteMap["Chaudron d'Oscar"] = Object.keys(SOCIETES)[0];
      await genererTicketPDF('2026-12-10', 'Marie', "Chaudron d'Oscar", 'X', [{ nom: 'A', qty: 1, pttcUnit: 1, tvaRate: .2, quotite: "Boîte d'or" }]);
      confirmer = conf; top10DernierNom = "Huile d'olive 50 cl"; document.getElementById('mqt-qty').value = '1'; validerModalTop10();
      return vus.join('\n') + document.getElementById('toast').textContent;
    });
    check('[15] ticket et message : apostrophes lisibles', /d'Oscar/.test(textes) && /d'or/.test(textes) && /Huile d'olive/.test(textes) && !/&#/.test(textes), textes);
  },

  // [4] [16] Mise en page
  async ecran360(b) {
    await b.ecran('vente');
    for (const [l, h, paysage] of [[360, 740, false], [390, 844, false], [844, 390, true], [1024, 700, true]]) {
      await b.page.setViewportSize({ width: l, height: h });
      await b.page.evaluate(p => document.body.classList.toggle('landscape-mode', p), paysage);
      const id = await choisir(b, 'Miel de Provence', 1);
      const m = await b.page.evaluate(i => {
        const p = document.getElementById('pht-' + i), c = getComputedStyle(p), r = document.getElementById('promo-' + i).getBoundingClientRect();
        p.value = '129.90';
        const x = document.createElement('canvas').getContext('2d'); x.font = c.font;
        return { place: p.offsetWidth - ['paddingLeft', 'paddingRight', 'borderLeftWidth', 'borderRightWidth'].reduce((t, k) => t + parseFloat(c[k]), 0), texte: x.measureText('129.90').width, promo: r.right, vue: innerWidth };
      }, id);
      check(`[4] ${l} px : « 129.90 » tient en entier et la promo est à l'écran`, m.place >= m.texte && m.promo <= m.vue, m);
    }
    const q = await b.page.evaluate(() => { ouvrirModalTop10('Miel de Provence'); const x = document.querySelector('.modal-qty-box'); return [x.scrollWidth, x.clientWidth]; });
    check('[16] fenêtre quantité : rien ne dépasse', q[0] <= q[1], q);
  },

  // [2] [3] [7] [8] [9] [18] Fin de journée
  async cloture(b) {
    await b.ecran('ca');
    const envoyer = async () => { await b.page.evaluate(() => { envoyerCA(); }); await pause(b, 900); };
    // [7] date
    await b.page.fill('#ca-date', '2026-12-08'); await pause(b, 700);
    const attendu = lignesVente(b).filter(r => r[1] === '08/12/2026' && r[2] === 'Marie Petit').reduce((s, r) => s + nombre(r[13] || 0), 0);
    const attenduJour = lignesVente(b).filter(r => r[1] === JOUR && r[2] === 'Marie Petit').reduce((s, r) => s + nombre(r[13] || 0), 0);
    check('[7] changer la date recharge les montants', attendu !== attenduJour && Math.abs(nombre(await val(b, 'm-cb')) - attendu) < .01, [await val(b, 'm-cb'), attendu, attenduJour]);
    b.etat.panne = 'Panne'; await b.page.fill('#ca-date', '2026-12-10'); await pause(b, 700); b.etat.panne = null;
    check('[7] panne au changement de date : pas de montant d\'un autre jour', !nombre(await val(b, 'm-cb')), await val(b, 'm-cb'));

    // [18] horaires
    await mettre(b, { 'm-cb': '', 'm-esp': '', 'm-autre': '', 'h1-debut': '10:00', 'h1-fin': '09:00' }); await envoyer();
    check('[18] fin avant le début : refusé', !suiviDuJour(b, 'M001').length && /Horaires/.test(await toast(b)), [suiviDuJour(b, 'M001'), await toast(b)]);
    b.sheets[SUIVI] = b.sheets[SUIVI].filter(r => !(r[2] === 'M001' && r[3] === JOUR)); await mettre(b, { 'ca-date': '2026-12-10', 'h1-debut': '08:00', 'h1-fin': '' }); await envoyer();
    check('[18] heure de fin manquante : refusé', !suiviDuJour(b, 'M001').length, suiviDuJour(b, 'M001'));

    // [2] CA non écrit alors qu'une photo est jointe
    b.sheets[SUIVI] = b.sheets[SUIVI].filter(r => !(r[2] === 'M001' && r[3] === JOUR));
    await b.page.evaluate(() => document.getElementById('ca-confirmation').classList.remove('show'));
    await mettre(b, { 'ca-date': '2026-12-10', 'm-cb': '100', 'm-esp': '20.10', 'm-autre': '0', 'h1-debut': '08:00', 'h1-fin': '10:00' });
    await photos(b, ['a.png']);
    b.etat.panne = c => c.action === 'append' && c.range.includes('Suivi') ? 'Panne' : null; await envoyer();
    const e = await b.page.evaluate(() => ({ succes: document.getElementById('ca-confirmation').classList.contains('show'), cb: document.getElementById('m-cb').value, h: document.getElementById('h1-fin').value, off: document.getElementById('btn-envoyer-ca').disabled }));
    check('[2] CA non écrit : pas de succès affiché, saisie conservée', !e.succes && e.cb === '100' && e.h === '10:00' && !e.off, e);
    b.etat.panne = null; await envoyer();
    let r = suiviDuJour(b, 'M001')[0] || [];
    check('[2] nouvel essai : CA, heures et photo déjà envoyée sont écrits', r[6] === 120.1 && r[4] === 2 && /1\.jpg/.test(r[7]), r);
    check('[8] après l\'envoi, la date reste celle du jour', await val(b, 'ca-date') === '2026-12-10', await val(b, 'ca-date'));

    // [8] second envoi vide
    await mettre(b, { 'm-cb': '', 'm-esp': '', 'm-autre': '' });
    const nb = b.ecritures.filter(x => x.range.includes('Suivi')).length; await envoyer();
    check('[8] envoi vide : rien n\'est écrit', b.ecritures.filter(x => x.range.includes('Suivi')).length === nb, b.ecritures.slice(-2));

    // [3] envoi partiel
    await mettre(b, { 'ca-date': '2026-12-10', 'h1-debut': '08:00', 'h1-fin': '10:00' }); await envoyer();
    r = suiviDuJour(b, 'M001')[0] || [];
    check('[3] renvoi des heures seules : le CA reste', r[6] === 120.1 && r[8] === 100 && r[9] === 20.1 && r[4] === 2, r);
    await mettre(b, { 'ca-date': '2026-12-10', 'm-cb': '100', 'm-esp': '20.10', 'm-autre': '' }); await envoyer();
    r = suiviDuJour(b, 'M001')[0] || [];
    check('[3] renvoi du CA seul : les heures restent', r[4] === 2 && r[5] === '08:00-10:00' && r[6] === 120.1 && /1\.jpg/.test(r[7]), r);
    await mettre(b, { 'ca-date': '2026-12-10', 'm-cb': '50.004', 'm-esp': '', 'm-autre': '', 'ca-magasin': MAGASINS[1] }); await envoyer();
    const question = await confirmation(b);
    check('[3] valeurs différentes : confirmation avant de remplacer', /120,10/.test(question) && question.includes(MAGASINS[1]) && suiviDuJour(b, 'M001')[0]?.[6] === 120.1, [question, suiviDuJour(b, 'M001')]);
    await repondre(b, false);
    check('[3] refus : rien n\'est remplacé, bouton réactivé', suiviDuJour(b, 'M001')[0]?.[6] === 120.1 && !await b.page.evaluate(() => document.getElementById('btn-envoyer-ca').disabled), suiviDuJour(b, 'M001'));
    await envoyer(); await repondre(b, true); await pause(b);
    check('[21] fin de journée : chaque montant à 2 décimales', suiviDuJour(b, 'M001')[0]?.[8] === 50, suiviDuJour(b, 'M001'));
    check('[3] accord : remplacé', suiviDuJour(b, 'M001')[0]?.[6] === 50 && suiviDuJour(b, 'M001')[0]?.[11] === MAGASINS[1], suiviDuJour(b, 'M001'));

    // [9] une photo sur deux échoue
    await mettre(b, { 'ca-date': '2026-12-10', 'm-cb': '50', 'm-esp': '', 'm-autre': '', 'ca-magasin': MAGASINS[1] });
    await photos(b, ['b.png', 'c.png']); await b.page.evaluate(() => { const n = window.__n; window.__photoKo = x => x === n + 2; });
    await envoyer();
    const restantes = () => b.page.evaluate(() => document.querySelectorAll('#ca-pj-grid .pj-thumb').length);
    check('[9] photo en échec : signalée et toujours à l\'écran', await restantes() === 1 && /1 photo/.test(await toast(b)), [await restantes(), await toast(b)]);
    await b.page.evaluate(() => { window.__photoKo = null; }); await mettre(b, { 'ca-date': '2026-12-10' }); await envoyer(); await repondre(b, true);
    r = suiviDuJour(b, 'M001')[0] || [];
    check('[9] nouvel essai : les trois photos sont dans la colonne H, le CA est intact', String(r[7]).split(' | ').length === 3 && r[6] === 50 && await restantes() === 0, r);
  },

  // Magasin par défaut, PINs, champs techniques, déconnexion [13]
  async session(b) {
    await b.ecran('config');
    await b.page.selectOption('#cfg-magasin', MAGASINS[2]);
    await b.page.evaluate(() => sauvegarderConfig()); await pause(b);
    check('config : le nom du vendeur n\'est pas effacé', await val(b, 'v-vendeur') === 'Marie Petit' && await val(b, 'ca-employe') === 'Marie Petit', [await val(b, 'v-vendeur'), await val(b, 'ca-employe')]);
    check('config : magasin appliqué tout de suite', await val(b, 'v-magasin') === MAGASINS[2] && await val(b, 'ca-magasin') === MAGASINS[2], [await val(b, 'v-magasin'), await val(b, 'ca-magasin')]);
    check('config : le choix est mémorisé par personne', await b.page.evaluate(() => localStorage.getItem('cfg-magasin:M001')) === MAGASINS[2]);
    const log = b.sheets['📋 Logs'][b.sheets['📋 Logs'].length - 1];
    check('config : pas d\'enregistrement technique annoncé', !/ID/.test(log[5]) && /Magasin/.test(await toast(b)), [log, await toast(b)]);
    await b.ecran('ca');
    check('fin de journée : magasin choisi présélectionné', await val(b, 'ca-magasin') === MAGASINS[2], await val(b, 'ca-magasin'));
    check('champs techniques en lecture seule, sans clavier intégré', await b.page.evaluate(() => ['tdb-id', 'db-id', 'drive-folder'].every(k => { const e = document.getElementById('cfg-' + k + '-vis'); return e.readOnly && !e.dataset.kbdOn && e.value; })));

    await b.page.evaluate(() => { showScreen('gestion'); _pinsVisibles = true; showScreen('home'); });
    check('PINs masqués en quittant Gestion', await b.page.evaluate(() => _pinsVisibles === false));

    await b.ecran('vente'); await choisir(b, 'Miel de Provence', 1);
    await b.page.evaluate(() => { window.__avant = 1; });
    await b.page.addInitScript(() => { localStorage.removeItem('jwt_token'); localStorage.removeItem('session_user'); });
    await b.page.evaluate(() => { demanderDeconnexion(); }); await repondre(b, true); await pause(b, 1800);
    const e = await b.page.evaluate(() => ({ rech: !window.__avant, login: !document.getElementById('login-screen').classList.contains('hidden'), panier: lignes.length, mag: document.getElementById('v-magasin').value, u: utilisateurConnecte }));
    check('[13] déconnexion : page rechargée, ni panier ni magasin du précédent', e.rech && e.login && !e.panier && !e.mag && !e.u, e);
  },

  // [17] souris
  async souris(b) {
    await b.ecran('vente');
    await choisir(b, 'Miel de Provence', 1); await valider(b); await repondre(b, false);
    await b.page.mouse.move(0, 0); await b.page.click('#pm-cb'); await pause(b, 500);
    check('[17] souris : le pavé reste ouvert dans la fenêtre de paiement', await b.page.evaluate(() => document.getElementById('kbd').classList.contains('open')));
    await b.page.click('#pm-total-affiche'); await pause(b, 200);
    check('[17] souris : un clic à côté le ferme', !await b.page.evaluate(() => document.getElementById('kbd').classList.contains('open')));
  },
};

// [14] panne à l'ouverture
async function panneOuverture() {
  const b = await ouvrir({ role: 'employe', connecte: false });
  try {
    await b.page.addInitScript(() => localStorage.setItem('session_user', JSON.stringify({ nom: 'Martin', prenom: 'Alice', matricule: 'T001', nomComplet: 'Alice Martin', magasinPrincipal: 'Boutique Lavande', autorisationMagasins: '' })));
    b.etat.panne = (c, chemin) => chemin === '/api/sheets' && /Magasin \(/.test(c.range) ? 'Panne' : null;
    await b.page.evaluate(() => { window.__toasts = []; });
    await b.page.addInitScript(() => { window.__toasts = []; addEventListener('DOMContentLoaded', () => new MutationObserver(() => window.__toasts.push(document.getElementById('toast').textContent)).observe(document.getElementById('toast'), { childList: true })); });
    await b.page.reload(); await pause(b, 1500);
    check('[14] panne à l\'ouverture : message affiché', await b.page.evaluate(() => window.__toasts.some(t => /Magasins non chargés/.test(t))), await b.page.evaluate(() => window.__toasts));
    b.etat.panne = null; await b.ecran('vente');
    check('[14] la liste des magasins se recharge en ouvrant Vente', await val(b, 'v-magasin') === MAGASINS[0], await val(b, 'v-magasin'));
    check('panne à l\'ouverture : aucune erreur JavaScript', !b.erreurs.length, b.erreurs);
  } finally { await b.fermer(); }
}

// [23] connexion au pavé
async function connexion() {
  const b = await ouvrir({ connecte: false });
  try {
    await b.page.evaluate(() => { document.getElementById('login-matricule').value = 'M001'; validerMatricule(); }); await pause(b, 500);
    const t = await b.page.evaluate(() => [document.getElementById('login-avatar').textContent, document.getElementById('login-user-name').textContent, document.getElementById('login-user-matricule').textContent]);
    check('[23] connexion : initiales présentes, matricule affiché une seule fois', t[0] === 'M0' && t[1] === 'M001' && t[2] === '', t);
    await b.page.evaluate(() => { for (const c of '12345678') kbdTaper(c); });
    check('[23] PIN limité à 6 chiffres', (await val(b, 'login-pin')) === '123456', await val(b, 'login-pin'));
    await b.page.evaluate(() => { document.getElementById('login-pin').value = ''; for (const c of '1234') kbdTaper(c); document.querySelector('#kbd-num-side .ok').click(); }); await pause(b, 1500);
    check('[23] la touche OK valide le PIN', await b.page.evaluate(() => utilisateurConnecte?.matricule === 'M001'));
    check('connexion : aucune erreur JavaScript', !b.erreurs.length, b.erreurs);
  } finally { await b.fermer(); }
}

const essai = async (nom, fn) => { try { await fn(); } catch (e) { check(`${nom} : scénario mené à son terme`, false, e.message.split('\n')[0]); } };
(async () => {
  const taches = Object.entries(scenarios).map(([nom, fn]) => essai(nom, async () => {
    const b = await ouvrir({ role: 'manager', ...(nom === 'souris' ? { largeur: 1280, hauteur: 800 } : {}) });
    try { b.page.setDefaultTimeout(8000); await fn(b); check(`${nom} : aucune erreur JavaScript`, !b.erreurs.length, b.erreurs); } finally { await b.fermer(); }
  }));
  taches.push(essai('panne à l\'ouverture', panneOuverture), essai('connexion', connexion));
  await Promise.all(taches);
  console.log(`\n${ok} réussis, ${ko} échoués`);
  process.exit(ko ? 1 : 0);
})();
