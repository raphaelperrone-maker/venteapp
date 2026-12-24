// Tests de l'écran Gestion : suivi, collaborateurs, produits, magasins, notifications.
// Lancer :   NODE_PATH=$(npm root -g) node tests/gestion.test.js
const fs = require('fs'), path = require('path');
const { ouvrir, MAGASINS } = require('./banc');

let ok = 0, ko = 0;
function check(nom, cond, info) {
  cond ? ok++ : ko++;
  console.log((cond ? '✅ ' : '❌ ') + nom + (cond ? '' : '  → ' + JSON.stringify(info)));
}
const SUIVI = 'Suivi collaborateurs', COLLABS = 'Collaborateurs (à mettre à jour)', PRODUIT = 'Produit (à mettre à jour)',
      MAG = 'Magasin (à mettre à jour)', NOTIFS = '⚙️ Notifications';
const copie = x => JSON.parse(JSON.stringify(x));

(async () => {
  const b = await ouvrir({ role: 'admin' });
  const { page, sheets: s, etat } = b;
  // Un clic, une fenêtre absente… ne doit pas arrêter les tests suivants
  const essai = async (nom, fn) => {
    try { await fn(); } catch (e) { check(nom, false, e.message.split('\n')[0]); }
    etat.panne = null;
    await page.evaluate(() => { document.querySelectorAll('.confirm-fond').forEach(x => x.remove()); fermerGestionModal(); });
  };
  const val = id => page.evaluate(i => document.getElementById(i)?.value, id);
  const mettre = (id, v) => page.evaluate(([i, t]) => { document.getElementById(i).value = t; }, [id, v]);
  const onglet = async t => { await page.evaluate(x => switchGestionTab(x), t); await page.waitForTimeout(400); };
  // Attend que la fiche demandée soit affichée (champ témoin)
  const fiche = async (appel, temoin) => { await page.evaluate(c => { document.getElementById('gestion-modal-contenu').innerHTML = ''; return eval(c); }, appel); await page.waitForSelector('#' + temoin, { state: 'attached', timeout: 2000 }); await page.waitForTimeout(120); };
  const enregistrer = async () => { await page.evaluate(() => document.getElementById('gestion-modal-btn').click()); await page.waitForTimeout(500); };
  const toast = () => page.evaluate(() => document.getElementById('toast').textContent);
  const effacerToast = () => page.evaluate(() => { document.getElementById('toast').textContent = ''; });
  const lignes = o => s[o].filter(r => r.some(v => v !== '')).length;
  const confirmerOui = async () => { await page.waitForSelector('.confirm-fond [data-r="1"]', { timeout: 2000 }); await page.evaluate(() => document.querySelector('.confirm-fond [data-r="1"]').click()); await page.waitForTimeout(500); };
  const supprimer = async L => { const r = s[SUIVI][L - 1]; await page.evaluate(([l, n, d]) => { supprimerSuivi(l, n, d); }, [L, `${r[1]} ${r[0]}`, r[3]]); };

  await b.ecran('gestion');

  // ── Suivi : suppression ──
  const suiviInitial = copie(s[SUIVI]);
  await onglet('suivi');
  await essai('[0] suppression', async () => {
    const avant = copie(s[SUIVI]);
    etat.panne = c => (c.action === 'put' && c.range.startsWith(SUIVI) ? 'coupure' : null);
    await supprimer(20); await confirmerOui();
    check("[0] suppression qui échoue : l'historique est intact", JSON.stringify(s[SUIVI]) === JSON.stringify(avant), lignes(SUIVI));
    etat.panne = null;
    await supprimer(20); await confirmerOui();
    check('[0] suppression réussie : seule la ligne visée est vidée, les autres ne bougent pas',
      s[SUIVI].length === avant.length && s[SUIVI].every((r, i) => i === 19 ? r.every(v => v === '') : JSON.stringify(r) === JSON.stringify(avant[i])), s[SUIVI].slice(18, 21));
  });
  await essai('[19] apostrophe', async () => {
    s[SUIVI] = copie(suiviInitial); await onglet('suivi');
    const L = s[SUIVI].findIndex(r => r[0] === "O'Neil") + 1;
    await supprimer(L);
    await page.waitForSelector('.confirm-texte');
    const txt = await page.textContent('.confirm-texte');
    await confirmerOui();
    const t = await toast();
    check("[19] suppression : l'apostrophe s'affiche normalement", txt.includes("Chloé O'Neil") && t.includes("Chloé O'Neil"), [txt, t]);
  });

  // ── Suivi : numéros de ligne périmés (un autre appareil a retiré une ligne) ──
  await essai('[1] suppression périmée', async () => {
    s[SUIVI] = copie(suiviInitial);
    await onglet('suivi');
    await supprimer(40); s[SUIVI].splice(9, 1);
    const avant = copie(s[SUIVI]); await confirmerOui();
    check("[1] suppression sur une liste périmée : la journée d'un autre n'est pas touchée", JSON.stringify(s[SUIVI]) === JSON.stringify(avant), s[SUIVI].slice(37, 41));
  });
  await essai('[1] modification périmée', async () => {
    s[SUIVI] = copie(suiviInitial);
    await onglet('suivi');
    await fiche('ouvrirModifSuivi(40)', 'suivi-edit-cb');
    s[SUIVI].splice(9, 1);
    const avant = copie(s[SUIVI]);
    await mettre('suivi-edit-cb', '999'); await enregistrer();
    check('[1] modification sur une liste périmée : rien n\'est écrit, bouton réactivé', JSON.stringify(s[SUIVI]) === JSON.stringify(avant) && await page.evaluate(() => !document.getElementById('gestion-modal-btn').disabled), s[SUIVI][39]);
    s[SUIVI].splice(9, 1);                                              // la liste affichée est de nouveau périmée
    await effacerToast();
    await page.evaluate(() => ouvrirModifSuivi(40)); await page.waitForTimeout(400);
    check('[1] ouverture sur une liste périmée : fenêtre non ouverte, message', await page.evaluate(() => document.getElementById('gestion-modal').style.display) === 'none' && /liste a changé/.test(await toast()), await toast());
  });

  // ── Suivi : heures ──
  await essai('[16] heures', async () => {
    s[SUIVI] = copie(suiviInitial);
    await onglet('suivi');
    await fiche('ouvrirModifSuivi(40)', 'suivi-edit-heures');
    await mettre('suivi-edit-heures', '5h15'); await mettre('suivi-edit-cb', '100'); await mettre('suivi-edit-esp', '20.50'); await enregistrer();
    const r = s[SUIVI][39];
    check('[16] heures corrigées : écrites dans la bonne ligne', r[4] === 5.25 && r[5] === '10:00-18:00' && r[8] === 100 && r[9] === 20.5 && r[6] === 120.5, r);
    const carte = await page.evaluate(() => { afficherSuivi(_suiviRows.filter(x => x._sheetRow === 40)); return document.getElementById('liste-suivi').textContent; });
    check("[16] heures corrigées : l'écran affiche la nouvelle valeur", carte.includes('5h15'), carte.replace(/\s+/g, ' ').slice(0, 160));
    await fiche('ouvrirModifSuivi(40)', 'suivi-edit-heures');
    await mettre('suivi-edit-horaires', '09:00-12:00 / 13:00-17:30'); await enregistrer();
    check('[16] horaires modifiés seuls : heures recalculées', s[SUIVI][39][4] === 7.5, s[SUIVI][39]);
    const vide = await page.evaluate(() => { afficherSuivi([['Nom', 'Prénom', 'X', '01/12/2026', '', '10:00-14:00 / 15:00-19:00']]); return document.getElementById('liste-suivi').textContent; });
    check('[16] sans heures saisies : calcul de repli depuis les horaires (témoin)', vide.includes('8h00'), vide);
  });

  // ── Notifications : ligne vide au milieu ──
  await essai('[2] notifications', async () => {
    s[NOTIFS].splice(2, 0, [], ['Hebdo', 'Mardi', '10:00', 'Deuxième message', 'Tous', 'Oui']);
    await onglet('notifs');
    await page.evaluate(() => { document.getElementById('gestion-modal-contenu').innerHTML = ''; [...document.querySelectorAll('#liste-notifs button')].at(-1).click(); });
    await page.waitForSelector('#gf-message', { state: 'attached' });
    const lu = await val('gf-message');
    await mettre('gf-message', 'Message corrigé'); await enregistrer();
    check('[2] notification après une ligne vide : la bonne ligne est modifiée', lu === 'Deuxième message' && s[NOTIFS][3][3] === 'Message corrigé' && !(s[NOTIFS][2] || []).some(Boolean), [lu, s[NOTIFS]]);
    const n = lignes(NOTIFS);
    await fiche('ouvrirFormulaireNotif()', 'gf-message'); await enregistrer();
    check('[11] notification sans message refusée', lignes(NOTIFS) === n, s[NOTIFS].slice(-1));
  });

  // ── Collaborateurs ──
  await onglet('collabs');
  await essai('[3] collaborateur', async () => {
    Object.assign(s[COLLABS][2], { 11: 'Quai', 15: ' ' + MAGASINS[1] + '  ', 17: '5,5 %', 19: '12,5', 20: '0' });
    const avant = copie(s[COLLABS][2]);
    await fiche('ouvrirFormulaireCollab(3)', 'gf-ville'); await mettre('gf-ville', 'Nice'); await enregistrer();
    const r = s[COLLABS][2];
    check('[3] collaborateur : taux à virgule et zéro conservés, écrits en nombres', r[17] === 5.5 && r[19] === 12.5 && r[20] === 0 && r[8] === 'Nice', r);
    check('[10] magasin avec espaces en trop : magasin principal conservé', r[15] === MAGASINS[1], r[15]);
    check('[9] type de rue hors liste conservé', r[11] === 'Quai', r[11]);
    check('[3] collaborateur : le reste de la fiche est inchangé (témoin)', [0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 12, 13, 14, 16, 18, 21].every(i => (r[i] ?? '') === (avant[i] ?? '')), [avant, r]);
    s[COLLABS][2][15] = 'Ancien magasin';
    await fiche('ouvrirFormulaireCollab(3)', 'gf-ville'); await enregistrer();
    check('[10] magasin inconnu : conservé', s[COLLABS][2][15] === 'Ancien magasin', s[COLLABS][2][15]);
    s[COLLABS][2][15] = MAGASINS[1];
  });
  await essai('variantes d\'écriture', async () => {
    const sauve = copie([s[COLLABS][5], s[NOTIFS][1]]);
    Object.assign(s[COLLABS][5], { 7: 'femme', 14: 'Oui ', 16: 'Au pourcentage', 18: 'non' });
    await fiche('ouvrirFormulaireCollab(6)', 'gf-ville'); await enregistrer();
    let r = s[COLLABS][5];
    check('collaborateur « Oui », « non »… : rôle, accès, paiement et sexe conservés', [7, 14, 16, 18].map(i => r[i]).join('|') === 'Femme|OUI|au pourcentage|NON', r);
    r[16] = 'Forfait'; await fiche('ouvrirFormulaireCollab(6)', 'gf-ville'); await enregistrer(); r = s[COLLABS][5];
    check('collaborateur : mode de paiement hors liste conservé', r[16] === 'Forfait', r[16]);
    s[NOTIFS][1] = ['ponctuel', '25/12/2026', '09:00', 'Message', 'manager', 'non'];
    await fiche('ouvrirFormulaireNotif(2)', 'gf-message'); await enregistrer();
    check('notification en minuscules : type, destinataire et statut conservés', s[NOTIFS][1].join('|') === 'Ponctuel|25/12/2026|09:00|Message|Manager|Non', s[NOTIFS][1]);
    [s[COLLABS][5], s[NOTIFS][1]] = sauve;
  });
  await essai('annulation pendant un envoi', async () => {
    for (const [onglet_, a, z, temoin] of [['collabs', 'ouvrirFormulaireCollab(2)', 'ouvrirFormulaireCollab(3)', 'gf-ville'], ['suivi', 'ouvrirModifSuivi(30)', 'ouvrirModifSuivi(31)', 'suivi-edit-horaires']]) {
      await onglet(onglet_);
      await fiche(a, temoin);
      await page.evaluate(() => { const o = sheetsPut; sheetsPut = async (...x) => { sheetsPut = o; await new Promise(r => setTimeout(r, 900)); return o(...x); }; document.getElementById('gestion-modal-btn').click(); });
      await page.waitForTimeout(100);                                   // l'envoi est en cours
      await page.evaluate(() => fermerGestionModal());
      await fiche(z, temoin); await mettre(temoin, 'Saisie en cours');
      await page.waitForTimeout(1300);
      check(`fiche annulée pendant l'envoi : la fiche ouverte ensuite reste affichée (${onglet_})`, await page.evaluate(() => document.getElementById('gestion-modal').style.display) === 'block' && await val(temoin) === 'Saisie en cours');
      await page.evaluate(() => fermerGestionModal());
    }
    await onglet('collabs');
  });
  await essai('[11] création', async () => {
    const n = lignes(COLLABS);
    await fiche('ouvrirFormulaireCollab()', 'gf-matricule'); await enregistrer();
    check('[11] nouveau collaborateur vide refusé', lignes(COLLABS) === n, s[COLLABS].at(-1));
    await page.evaluate(() => fermerGestionModal());
    await fiche('ouvrirFormulaireCollab()', 'gf-matricule');
    for (const [i, v] of [['gf-nom', 'Test'], ['gf-prenom', 'Zoé'], ['gf-matricule', 't001'], ['gf-pin', '9999']]) await mettre(i, v);
    await enregistrer();
    check('[11] matricule déjà pris refusé', lignes(COLLABS) === n && /déjà utilisé/.test(await toast()), [s[COLLABS].at(-1), await toast()]);
    if (!(await val('gf-nom'))) return;
    await mettre('gf-matricule', 'T099'); await enregistrer();
    const r = s[COLLABS].at(-1);
    check('[11] matricule libre : collaborateur créé', lignes(COLLABS) === n + 1 && r[0] === 'Test' && r[2] === 'T099' && r[4] === '9999' && r[13] === 'Zoé Test', r);
  });
  await essai('[5] fenêtre PINs', async () => {
    await page.evaluate(() => { demanderPINManagerPourVoir(); fermerGestionModal(); });
    await fiche('ouvrirFormulaireCollab(2)', 'gf-ville'); await mettre('gf-ville', 'Cannes'); await enregistrer();
    check('[5] fenêtre PINs annulée : Enregistrer fonctionne encore', s[COLLABS][1][8] === 'Cannes', s[COLLABS][1][8]);
  });

  // ── Échappement HTML ──
  await essai('[7] échappement', async () => {
    const piege = '"><img src=x onerror="window.__xss=1">';
    const sauve = copie([s[COLLABS][3], s[PRODUIT][3], s[SUIVI].at(-1), s[NOTIFS][1], s['📦 Stock Global'][3]]);
    Object.assign(s[COLLABS][3], { 8: 'Le "Vieux" Port', 10: piege, 15: piege, 11: piege, 4: piege });
    Object.assign(s[PRODUIT][3], { 1: piege, 2: piege, 3: piege, 5: '14,90' + piege, 7: piege, 8: piege });
    s[SUIVI].at(-1)[0] = piege; s[NOTIFS][1][4] = piege; s['📦 Stock Global'][3][1] = piege; s['📦 Stock Global'][3][6] = piege;
    for (const o of ['collabs', 'produits', 'stocks', 'notifs', 'suivi']) await onglet(o);
    await fiche('ouvrirFormulaireProduit(4)', 'gf-quotite');
    await fiche('ouvrirFormulaireCollab(4)', 'gf-ville'); await page.waitForTimeout(300);
    check('[7] aucune donnée du Sheet n\'est exécutée ni injectée', !(await page.evaluate(() => window.__xss || document.querySelectorAll('#screen-gestion img').length)));
    check('[7] un guillemet ne tronque pas la valeur', await val('gf-ville') === 'Le "Vieux" Port', await val('gf-ville'));
    await page.evaluate(() => { delete window.__xss; });
    [s[COLLABS][3], s[PRODUIT][3], s[SUIVI][s[SUIVI].length - 1], s[NOTIFS][1], s['📦 Stock Global'][3]] = sauve;
  });

  // ── Produits ──
  await onglet('produits');
  await essai('[3] produit', async () => {
    Object.assign(s[PRODUIT][4], { 2: 'Kg', 3: '0,2', 6: '2,5' });    // Nougat tendre
    await fiche('ouvrirFormulaireProduit(5)', 'gf-quotite'); await enregistrer();
    let r = s[PRODUIT][4];
    check('[3] produit : seuil à virgule conservé', r[6] === 2.5, r);
    check('[9] produit : quotité hors liste conservée', r[2] === 'Kg', r[2]);
    check('[9] produit : TVA 0,2 reconnue comme 20 %, prix HT juste', r[3] === '20%' && r[4] === '31.67' && r[5] === '38.00', r);
    r[3] = '10'; await fiche('ouvrirFormulaireProduit(5)', 'gf-quotite'); await enregistrer(); r = s[PRODUIT][4];
    check('[9] produit : TVA 10 % conservée', r[3] === '10%' && r[4] === '34.55', r);
    r[3] = '0,021'; await fiche('ouvrirFormulaireProduit(5)', 'gf-quotite'); await enregistrer(); r = s[PRODUIT][4];
    check('[9] produit : TVA hors liste conservée, prix HT juste', r[3] === '0,021' && r[4] === '37.22', r);
    r[3] = '0'; await fiche('ouvrirFormulaireProduit(5)', 'gf-quotite');
    await page.evaluate(() => { document.getElementById('gf-pttc').value = '40'; calcPrixHT(); }); await enregistrer(); r = s[PRODUIT][4];
    check('[9] produit exonéré : TVA 0 conservée, HT = TTC', r[3] === '0' && r[4] === '40.00' && r[5] === '40', r);
    const n = lignes(PRODUIT);
    await fiche('ouvrirFormulaireProduit()', 'gf-quotite');
    check('[9] nouveau produit : 20 % et Kilogramme par défaut (témoin)', await val('gf-tva') === '20%' && await val('gf-quotite') === 'Kilogramme');
    await enregistrer();
    check('[11] produit sans nom refusé', lignes(PRODUIT) === n, s[PRODUIT].at(-1));
  });

  await essai('relecture en panne', async () => {
    const n = s[PRODUIT].length; let ecrit = false;
    await fiche('ouvrirFormulaireProduit()', 'gf-quotite'); await mettre('gf-nom', 'Produit neuf');
    etat.panne = c => { if (c.action === 'append' && c.range.startsWith(PRODUIT)) ecrit = true; return ecrit && c.action === 'get' && c.range.startsWith(PRODUIT) ? 'coupure' : null; };
    await enregistrer();
    check('produit créé puis relecture en panne : fenêtre fermée (pas de doublon au 2e essai)', s[PRODUIT].length === n + 1 && await page.evaluate(() => document.getElementById('gestion-modal').style.display) === 'none', await toast());
  });

  // ── Magasins ──
  await onglet('magasins');
  await essai('[9] magasin', async () => {
    s[MAG][2][1] = 'Société absente';
    await fiche('ouvrirFormulaireMagasin(3)', 'gf-region'); await mettre('gf-region', 'PACA'); await enregistrer();
    check('[9] magasin : type et entreprise hors liste conservés', JSON.stringify(s[MAG][2]) === JSON.stringify([MAGASINS[1], 'Société absente', 'Boutique', 'PACA', 'B2']), s[MAG][2]);
    const n = lignes(MAG);
    await fiche('ouvrirFormulaireMagasin()', 'gf-region'); await enregistrer();
    check('[11] magasin sans nom refusé', lignes(MAG) === n, s[MAG].at(-1));
  });

  // ── Panne à l'ouverture d'une fiche ──
  await essai('[17] panne', async () => {
    await onglet('suivi');
    for (const f of ['ouvrirFormulaireCollab', 'ouvrirFormulaireProduit', 'ouvrirFormulaireMagasin', 'ouvrirModifSuivi', 'ouvrirFormulaireNotif']) {
      etat.panne = 'coupure'; await effacerToast();
      const rejet = await page.evaluate(n => window[n](40).then(() => null, e => e.message), f);
      const t = await toast();
      check(`[17] ${f} : message affiché en cas de panne`, !rejet && !!t, [rejet, t]);
    }
    const nouveau = await page.evaluate(() => ouvrirFormulaireCollab().then(() => document.getElementById('gestion-modal').style.display, e => e.message));
    check('[17] nouveau collaborateur : la fiche s\'ouvre sans lecture inutile', nouveau === 'block', nouveau);
  });

  check('aucune erreur JavaScript', b.erreurs.length === 0, b.erreurs);
  await essai('TVA à 0 %', async () => {
    const r = await page.evaluate(async () => {
      const lire = sheetsGet;
      sheetsGet = async (id, plage) => plage.startsWith('Produit') ? [['Livre exonéré', 'Epicerie', 'Unité', '0%', '10', '10', '1'], ['Sans taux', 'Epicerie', 'Unité', '', '10', '12', '1']] : lire(id, plage);
      await chargerCatalogue(); sheetsGet = lire;
      return catalogue.map(p => p.tva);
    });
    check('Un produit à 0 % de TVA reste à 0 %, un taux vide vaut 20 %', JSON.stringify(r) === '[0,0.2]', r);
  });
  await b.fermer();

  // ── Thème clair, page hors ligne ──
  const c = await ouvrir({ role: 'manager', theme: 'light' });
  await c.ecran('config');
  const fond = await c.page.evaluate(() => [getComputedStyle(document.documentElement).backgroundColor, getComputedStyle(document.body).backgroundColor, document.body.getBoundingClientRect().height >= innerHeight]);
  check('[8] thème clair : fond clair sur toute la hauteur', fond[0] === 'rgb(244, 245, 247)' && fond[1] === fond[0] && fond[2], fond);
  check('aucune erreur JavaScript (thème clair)', c.erreurs.length === 0, c.erreurs);
  await c.fermer();
  check('[20] page hors ligne : aucune synchronisation promise', !/synchronis/i.test(fs.readFileSync(path.join(__dirname, '..', 'offline.html'), 'utf8')));

  console.log(`\n${ok} réussis, ${ko} échoués`);
  process.exit(ko ? 1 : 0);
})().catch(e => { console.error('❌ Arrêt du test :', e); process.exit(1); });
