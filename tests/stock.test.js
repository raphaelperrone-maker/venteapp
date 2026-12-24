// Tests de non-régression : stocks, transferts, commandes, planning et rappels.
// Lancer :  NODE_PATH=$(npm root -g) BANC_LIBS=<node_modules> node tests/stock.test.js
const { ouvrir } = require('./banc');

let ok = 0, ko = 0;
function check(nom, cond, info) {
  cond ? ok++ : ko++;
  console.log((cond ? '✅ ' : '❌ ') + nom + (cond ? '' : '  → ' + JSON.stringify(info)));
}
const STOCK = '📦 Stock Global', CMD = 'Commande de stock';
const LAVANDE = 'Boutique Lavande', OLIVIER = 'Boutique Olivier', MISTRAL = 'Boutique Mistral';
const MIEL = 'Miel de Provence', SAVON = 'Savon lavande', BOUGIE = 'Bougie ambre';
const copie = x => JSON.parse(JSON.stringify(x));
const lignesStock = b => b.sheets[STOCK].slice(2).filter(r => r[0]);
const stock = (b, p, m) => lignesStock(b).find(r => r[0] === p && r[1] === m);
const pause = (b, ms = 400) => b.page.waitForTimeout(ms);

// Chaque partie a sa propre application (feuilles neuves) ; une exception = un échec, pas un arrêt
async function partie(nom, options, fn) {
  const b = await ouvrir(options);
  try {
    await fn(b);
    check(`${nom} : aucune erreur JS`, !b.erreurs.length, b.erreurs);
  } catch (e) { check(`${nom} : exécution`, false, e.message.split('\n')[0]); }
  await b.fermer();
}
const valeur = (b, sel, v) => b.page.evaluate(([s, v]) => { const e = document.querySelector(s); e.value = v; e.dispatchEvent(new Event('change', { bubbles: true })); }, [sel, v]);
async function transfert(b, source, dest, lignes) {
  await b.page.evaluate(() => { document.getElementById('zone-transfert').style.display = 'none'; toggleTransfert(); });
  await valeur(b, '#transfert-source', source); await valeur(b, '#transfert-dest', dest);
  await b.page.evaluate(ls => { document.getElementById('transfert-lignes').innerHTML = '';
    ls.forEach(([p, q]) => { ajouterLigneTransfert(); const d = document.getElementById('transfert-lignes').lastElementChild; d.querySelector('select').value = p; d.querySelector('.stock-input').value = q; }); }, lignes);
  await b.page.evaluate(() => envoyerTransfert()); await pause(b, 700);
}
const ligneCommande = (p, m, q, statut = 'En cours') => [p, m, 'Alice Martin', 'T', 'Unité', '1', '9', String(q), '10', '10', '', '09/12/2026', statut, '', ''];

const commandes = async () => {
  await partie('Commande pré-remplie', { role: 'admin' }, async b => {
    b.sheets[CMD].push(ligneCommande(SAVON, LAVANDE, 7));
    await b.ecran('stock');
    await b.page.evaluate(() => chargerCommandesManager()); await pause(b);
    await b.page.evaluate(m => validerCommande(m), LAVANDE);
    const lire = () => b.page.evaluate(() => [...document.querySelectorAll('#transfert-lignes > div')].map(d => [d.querySelector('select').value, d.querySelector('.stock-input').value]));
    const attendu = JSON.stringify([[MIEL, '12'], [SAVON, '7']]);
    check('Valider : le transfert est pré-rempli', JSON.stringify(await lire()) === attendu, await lire());
    await valeur(b, '#transfert-source', MISTRAL);
    check('Choisir la source conserve les lignes', JSON.stringify(await lire()) === attendu, await lire());

    // Validation partielle : on retire le savon
    await b.page.evaluate(() => document.querySelectorAll('#transfert-lignes > div')[1].remove());
    await b.page.evaluate(() => envoyerTransfert()); await pause(b, 800);
    const [miel, , savon] = b.sheets[CMD].slice(1);
    check('Produit transféré : « Validée », source et quantité réelle', miel[12] === 'Validée' && miel[13] === MISTRAL && +miel[14] === 12, miel);
    check('Produit non transféré : reste « En cours »', savon[12] === 'En cours' && savon[14] === '', savon);
  });

  await partie('Commande sans magasin choisi', { role: 'admin' }, async b => {
    await b.page.evaluate(() => { utilisateurConnecte.magasinPrincipal = ''; document.getElementById('stock-magasin').value = ''; });
    await b.ecran('stock');
    await b.page.evaluate(() => chargerCommandesManager()); await pause(b);
    await b.page.evaluate(m => validerCommande(m), LAVANDE); await pause(b);
    const p = await b.page.evaluate(() => document.querySelector('#transfert-lignes select')?.value);
    check('Aucun magasin choisi : le transfert est quand même pré-rempli', p === MIEL, p);
  });

  await partie('Commande abandonnée', { role: 'admin' }, async b => {
    await b.ecran('stock');
    await b.page.evaluate(() => chargerCommandesManager()); await pause(b);
    await b.page.evaluate(m => { try { validerCommande(m); } catch (e) {} }, LAVANDE);
    await transfert(b, OLIVIER, MISTRAL, [[BOUGIE, 1]]);
    check('Transfert sans rapport : la commande reste « En cours »', b.sheets[CMD][1][12] === 'En cours', b.sheets[CMD][1]);
  });

  await partie('Commande d\'un produit renommé', { role: 'admin' }, async b => {
    b.sheets[CMD].splice(1, b.sheets[CMD].length - 1, ligneCommande('Ancien nom', LAVANDE, 4));
    const ouvrirCommande = async () => { await b.page.evaluate(() => chargerCommandesManager()); await pause(b); await b.page.evaluate(m => validerCommande(m), LAVANDE); await pause(b, 300); await valeur(b, '#transfert-source', MISTRAL); };
    await b.ecran('stock'); await ouvrirCommande();
    // Ligne pré-remplie retirée, autre produit ajouté : rien ne correspond, il faut le dire
    await b.page.evaluate(m => { document.querySelector('#transfert-lignes > div').remove(); ajouterLigneTransfert(); const d = document.querySelector('#transfert-lignes > div'); d.querySelector('select').value = m; d.querySelector('.stock-input').value = '1'; }, MIEL);
    await b.page.evaluate(() => envoyerTransfert()); await pause(b, 800);
    const t = await b.page.textContent('#toast');
    check('Aucun produit ne correspond : la commande reste « En cours » et c\'est annoncé', b.sheets[CMD][1][12] === 'En cours' && /reste « En cours »/.test(t), [t, b.sheets[CMD][1]]);
    await ouvrirCommande();
    await b.page.evaluate(m => { document.querySelector('#transfert-lignes select').value = m; }, MIEL);
    await b.page.evaluate(() => envoyerTransfert()); await pause(b, 800);
    check('Produit choisi à la main : la commande est « Validée »', b.sheets[CMD][1][12] === 'Validée' && +b.sheets[CMD][1][14] === 4, b.sheets[CMD][1]);
  });

  await partie('Échec du marquage', { role: 'admin' }, async b => {
    await b.ecran('stock');
    await b.page.evaluate(() => chargerCommandesManager()); await pause(b);
    await b.page.evaluate(m => validerCommande(m), LAVANDE);
    await valeur(b, '#transfert-source', MISTRAL);
    b.etat.panne = c => c.action === 'put' && c.range.startsWith(CMD) ? 'Coupure' : null;
    await b.page.evaluate(() => envoyerTransfert()); await pause(b, 800);
    const t = await b.page.textContent('#toast');
    check('Commande non marquée : message d\'erreur visible', /non marquée/.test(t), t);
  });

  await partie('Ligne vide', { role: 'admin' }, async b => {
    b.sheets[CMD].splice(1, 0, Array(15).fill(''));
    await b.ecran('stock');
    await b.page.evaluate(() => chargerCommandesManager()); await pause(b);
    await b.page.evaluate(m => { refuserCommande(m); }, LAVANDE);
    await b.page.click('.confirm-fond [data-r="1"]'); await pause(b);
    check('Refus écrit sur la bonne ligne malgré une ligne vide', b.sheets[CMD][2][12] === 'Refusée' && !b.sheets[CMD][1][12], b.sheets[CMD].slice(1, 3));
  });

  await partie('Demande de réappro', { role: 'admin' }, async b => {
    await b.ecran('stock');
    await valeur(b, '#stock-magasin', LAVANDE); await pause(b);
    await b.page.evaluate(() => ouvrirCommandeStock()); await pause(b, 300);
    const visible = id => b.page.evaluate(i => document.getElementById(i).style.display !== 'none', id);
    const avant = b.sheets[CMD].length;
    await b.page.evaluate(() => { commandeData.forEach(c => { document.getElementById(c.id).value = ''; }); document.getElementById(commandeData[0].id).value = '3'; });
    await valeur(b, '#stock-magasin', OLIVIER); await pause(b);
    check('Changer de magasin ferme la demande ouverte', !(await visible('zone-commande')));
    await b.page.evaluate(() => envoyerCommande()); await pause(b);
    check('… et rien ne part au nom du nouveau magasin', b.sheets[CMD].length === avant, b.sheets[CMD].slice(avant));

    await b.page.evaluate(() => ouvrirCommandeStock()); await pause(b, 300);
    await b.page.evaluate(() => { commandeData.forEach(c => { document.getElementById(c.id).value = ''; }); document.getElementById(commandeData[0].id).value = '3';
      const btn = [...document.querySelectorAll('button')].find(x => x.textContent.trim() === 'Envoyer la demande'); btn.click(); btn.click(); });
    await pause(b, 600);
    check('Double appui : une seule commande enregistrée', b.sheets[CMD].length === avant + 1, b.sheets[CMD].slice(avant));
    check('Bouton réactivé après l\'envoi', await b.page.evaluate(() => ![...document.querySelectorAll('button')].find(x => x.textContent.trim() === 'Envoyer la demande').disabled));

    for (const f of ['toggleTransfert', 'toggleEtatStocks']) {
      await b.page.evaluate(() => ouvrirCommandeStock()); await pause(b, 300);
      await b.page.evaluate(() => { document.getElementById('zone-commandes-manager').style.display = 'block'; });
      await b.page.evaluate(n => window[n](), f);
      check(`${f} ferme la demande et les commandes reçues`, !(await visible('zone-commande')) && !(await visible('zone-commandes-manager')));
    }
  });
};

const stocks = async () => {
  await partie('Changement de magasin', { role: 'admin' }, async b => {
    await b.ecran('stock');
    await valeur(b, '#stock-magasin', LAVANDE); await pause(b);
    await b.page.evaluate(() => { toggleEtatStocks(); document.getElementById('etat-0').value = '99'; });
    b.etat.panne = c => c.action === 'get' ? 'Coupure' : null;
    await valeur(b, '#stock-magasin', OLIVIER); await pause(b);
    b.etat.panne = null; b.ecritures.length = 0;
    await b.page.evaluate(() => envoyerEtatStocks()); await pause(b);
    check('Tableau non rechargé : les quantités de l\'ancien magasin ne partent pas sur le nouveau', !b.ecritures.some(e => e.range.includes(STOCK)), b.ecritures.map(e => e.range));

    // Première réponse en retard : elle ne doit pas s'afficher sous le nom du second magasin
    const avant = +stock(b, SAVON, LAVANDE)[6], apres = +stock(b, SAVON, OLIVIER)[6];
    await b.page.evaluate(() => { const vrai = sheetsGet; let n = 0; window.sheetsGet = async (...a) => { const r = await vrai(...a); if (a[1].includes('Stock Global') && !n++) await new Promise(f => setTimeout(f, 500)); return r; }; });
    await valeur(b, '#stock-magasin', LAVANDE); await pause(b, 150);
    await valeur(b, '#stock-magasin', OLIVIER); await pause(b, 900);
    const vu = await b.page.evaluate(n => +[...document.querySelectorAll('#stock-tbody tr')].find(t => t.cells[0].textContent === n).cells[3].textContent, SAVON);
    check('Réponses dans le désordre : stock du magasin choisi', avant !== apres && vu === apres, { avant, apres, vu });
  });

  await partie('État des stocks', { role: 'admin' }, async b => {
    await b.ecran('stock');
    await valeur(b, '#stock-magasin', LAVANDE); await pause(b);
    const avant = copie(lignesStock(b)), miel = copie(stock(b, MIEL, LAVANDE));
    await b.page.evaluate(() => toggleEtatStocks());
    // savon : nouvelle quantité ; bougie : champ vidé ; le reste : non modifié
    await b.page.evaluate(([s, bg]) => { const champ = n => document.getElementById('etat-' + catalogueStocks.findIndex(p => p.nom === n)); champ(s).value = '17'; champ(bg).value = ''; }, [SAVON, BOUGIE]);
    const bougie = copie(stock(b, BOUGIE, LAVANDE));
    await b.page.evaluate(() => envoyerEtatStocks()); await pause(b, 700);
    check('Quantité modifiée enregistrée', +stock(b, SAVON, LAVANDE)?.[6] === 17, stock(b, SAVON, LAVANDE));
    check('Champ vidé : la ligne du produit est conservée', JSON.stringify(stock(b, BOUGIE, LAVANDE)) === JSON.stringify(bougie), stock(b, BOUGIE, LAVANDE));
    check('Produit non modifié : stock initial et total vendu conservés', JSON.stringify(stock(b, MIEL, LAVANDE)) === JSON.stringify(miel), stock(b, MIEL, LAVANDE));
    check('Même nombre de lignes, sans doublon', lignesStock(b).length === avant.length, lignesStock(b).length);

    await b.page.evaluate(() => toggleEtatStocks()); b.ecritures.length = 0;
    await b.page.evaluate(() => envoyerEtatStocks()); await pause(b);
    check('Aucune modification : rien n\'est écrit', !b.ecritures.some(e => e.range.includes(STOCK)), b.ecritures.map(e => e.range));

    // Coupure à l'écriture
    const complet = copie(lignesStock(b));
    await b.page.evaluate(s => { document.getElementById('etat-' + catalogueStocks.findIndex(p => p.nom === s)).value = '5'; }, SAVON);
    b.etat.panne = c => c.action === 'put' ? 'Coupure' : null;
    await b.page.evaluate(() => envoyerEtatStocks()); await pause(b, 600);
    check('Coupure pendant l\'état des stocks : aucune ligne perdue', JSON.stringify(lignesStock(b)) === JSON.stringify(complet), lignesStock(b).length);
  });

  await partie('Transfert', { role: 'admin' }, async b => {
    await b.ecran('stock');
    const avant = copie(lignesStock(b));
    b.etat.panne = c => c.action === 'put' ? 'Coupure' : null;
    await transfert(b, LAVANDE, OLIVIER, [[MIEL, 2]]);
    check('Coupure pendant un transfert : aucune ligne perdue', JSON.stringify(lignesStock(b)) === JSON.stringify(avant), lignesStock(b).length);
    b.etat.panne = null;

    const s0 = +stock(b, MIEL, LAVANDE)?.[6], d0 = +stock(b, MIEL, OLIVIER)?.[6];
    await transfert(b, LAVANDE, OLIVIER, [[MIEL, 2]]);
    const s = stock(b, MIEL, LAVANDE), d = stock(b, MIEL, OLIVIER);
    check('Transfert : source débitée, destination créditée', +s?.[6] === s0 - 2 && +d?.[6] === d0 + 2, [s, d]);
    check('Transfert : valeur TTC du stock recalculée des deux côtés', +s?.[9] === (s0 - 2) * 12.5 && +d?.[9] === (d0 + 2) * 12.5, [s, d]);

    // Source sans ligne de stock
    const i = b.sheets[STOCK].findIndex(r => r[0] === SAVON && r[1] === LAVANDE);
    if (i > 0) b.sheets[STOCK].splice(i, 1);
    const total = () => lignesStock(b).filter(r => r[0] === SAVON).reduce((t, r) => t + (+r[6]), 0), t0 = total();
    await transfert(b, LAVANDE, OLIVIER, [[SAVON, 4]]);
    check('Source sans ligne : créée à -4, le total ne change pas', +stock(b, SAVON, LAVANDE)?.[6] === -4 && total() === t0, [stock(b, SAVON, LAVANDE), t0, total()]);
    check('… avec le statut Rupture', /Rupture/.test(stock(b, SAVON, LAVANDE)?.[11]), stock(b, SAVON, LAVANDE));
  });

  await partie('Mobile', { role: 'admin', largeur: 390 }, async b => {
    await b.ecran('stock'); await valeur(b, '#stock-magasin', LAVANDE); await pause(b);
    const unites = await b.page.evaluate(() => [...document.querySelectorAll('#stock-table .stock-quotite')].filter(e => e.offsetHeight).map(e => e.closest('td').innerText));
    check('Stocks sur téléphone : un produit au poids est signalé', unites.length === 1 && /Nougat[^]*par kg/.test(unites[0]), unites);
    await b.ecran('stock');
    await valeur(b, '#stock-magasin', LAVANDE); await pause(b);
    const d = await b.page.evaluate(() => { const c = document.querySelector('#stock-tbody .stock-badge').getBoundingClientRect(); return { droite: c.right, ecran: innerWidth }; });
    check('Colonne Statut visible sur téléphone', d.droite <= d.ecran, d);
    await b.ecran('planning');
    await b.page.evaluate(() => editerPlanningExistant('current')); await pause(b, 700);
    const l = await b.page.evaluate(() => { const s = document.querySelector('.planning-edit-row select'), r = s.getBoundingClientRect(); return { largeur: r.width, police: getComputedStyle(s).fontSize, deborde: document.documentElement.scrollWidth > innerWidth }; });
    check('Éditeur de planning : listes lisibles sur téléphone', l.largeur > 100 && l.police === '16px' && !l.deborde, l);
  });
};

// Grille publiée en S+1 (semaine du 14/12/2026)
const ENTETE = ['Magasin/Jour', 'Lun 14/12', 'Mar 15/12', 'Mer 16/12', 'Jeu 17/12', 'Ven 18/12', 'Sam 19/12', 'Dim 20/12'];
const poser = (b, c0, lignes) => lignes.forEach((r, i) => { const L = b.sheets['Planning'][i]; while (L.length < 32) L.push(''); r.forEach((v, k) => { L[c0 + k] = v; }); });
const lire = (b, c0, n) => b.sheets['Planning'].slice(0, n).map(L => L.slice(c0, c0 + 8));
const S1 = [ENTETE, [LAVANDE, 'Alice Martin', 'Alice Martin', '', '', '', '', ''], [OLIVIER, 'Bob Durand', '', '', '', '', '', ''], [MISTRAL, "Chloé O'Neil", '', '', '', '', '', '']];

const planning = async () => {
  await partie('Planning', { role: 'admin' }, async b => {
    poser(b, 24, S1);
    await b.ecran('planning');
    const libelle = () => b.page.textContent('#planning-semaine-label');
    check('Libellé de la semaine en cours', /07\/12.*13\/12/.test(await libelle()), await libelle());
    await b.page.click('#ptab-next'); await pause(b);
    check('Libellé de la semaine suivante', /14\/12.*20\/12/.test(await libelle()), await libelle());

    // Actualiser depuis « Cette semaine » relit aussi S+1
    await b.page.click('#ptab-current');
    poser(b, 24, [ENTETE, [LAVANDE, 'Paul Roche', '', '', '', '', '', '']]);
    await b.page.evaluate(() => chargerPlanning()); await pause(b);
    await b.page.click('#ptab-next'); await pause(b);
    check('Actualiser recharge la semaine suivante', /Paul R/.test(await b.page.textContent('#planning-container-next')));
    poser(b, 24, S1);

    // Dispos reçues : pas d'éditeur vide
    const editeur = () => b.page.evaluate(() => document.getElementById('planning-editeur').style.display !== 'none');
    await b.page.evaluate(() => chargerDisponibilites()); await pause(b);
    check('« Dispo reçues » n\'affiche pas d\'éditeur vide', !(await editeur()));

    // Modifier puis Générer : les dispos restent celles reçues, toute l'équipe est proposée
    await b.page.evaluate(() => editerPlanningExistant('next')); await pause(b, 600);
    await b.page.evaluate(() => genererProposition()); await pause(b);
    const g = await b.page.evaluate(() => ({ cases: Object.values(planningEditData).flat().filter(Boolean).length, noms: [...document.querySelector('.planning-edit-row select').options].map(o => o.value) }));
    check('« Générer » après « Modifier » : 5 cases remplies', g.cases === 5, g);
    check('Éditeur : toute l\'équipe proposée, sans doublon', g.noms.length === 7 && g.noms.includes('Paul Roche') && new Set(g.noms).size === 7, g.noms);

    // Publier, puis « Dispo reçues » : l'éditeur périmé ne revient pas
    await b.page.evaluate(() => publierPlanning()); await pause(b);
    if (await b.page.$('.confirm-fond')) await b.page.click('.confirm-fond [data-r="1"]');
    await pause(b, 600);
    const publie = JSON.stringify(lire(b, 24, 5));
    await b.page.evaluate(() => chargerDisponibilites()); await pause(b);
    const reste = await b.page.evaluate(() => document.querySelectorAll('#planning-edit-container select').length);
    check('Après publication, l\'éditeur périmé ne réapparaît pas', !(await editeur()) && reste === 0, reste);
    check('Planning S+1 publié intact', JSON.stringify(lire(b, 24, 5)) === publie && publie.includes('Alice Martin'), publie);
  });

  await partie('Éditeur', { role: 'admin' }, async b => {
    poser(b, 24, [ENTETE, [LAVANDE, 'Ancien Collègue', 'Alice Martin', '', '', '', '', ''], [OLIVIER, '', 'Martin Alice', '', '', '', '', '']]);
    await b.ecran('planning');
    await b.page.evaluate(() => editerPlanningExistant('next')); await pause(b, 600);
    const v = await b.page.evaluate(() => document.querySelector('.planning-edit-row select').value);
    check('Collaborateur retiré de la liste : toujours sélectionné dans sa case', v === 'Ancien Collègue', v);
    b.ecritures.length = 0;
    await b.page.evaluate(() => { publierPlanning(); }); await pause(b);
    const txt = await b.page.evaluate(() => document.querySelector('.confirm-texte')?.textContent || '');
    check('Même personne dans deux magasins : avertissement qui la nomme', /Mar : .*Alice.*Lavande.*Olivier/.test(txt) && !b.ecritures.length, txt);
    if (txt) { await b.page.click('.confirm-fond [data-r="1"]'); await pause(b); }
    check('« Publier quand même » publie', b.ecritures.some(e => e.range === 'Planning!Y1:AF50'), b.ecritures.map(e => e.range));
  });

  await partie('Périmètre et surlignage', { role: 'manager' }, async b => {
    poser(b, 6, [null, [LAVANDE, 'Marie Dubois', 'Alice Martin|Marie Petit', 'Marie', '', '', '', '']].map((r, i) => r || b.sheets['Planning'][0].slice(6, 14)));
    await b.ecran('planning');
    const moi = await b.page.evaluate(() => [...document.querySelectorAll('#planning-container-current .planning-row')[0].querySelectorAll('.jour-cell')].slice(0, 3).map(c => c.classList.contains('moi')));
    check('Homonyme de prénom non surligné, moi oui', JSON.stringify(moi) === '[false,true,true]', moi);
    const html = await b.page.evaluate(async () => { let h = ''; window.html2canvas = async el => { h = el.innerHTML; throw new Error('stop'); }; await exporterPlanning(); return h; });
    check('PDF : seulement les magasins du périmètre', html.includes(LAVANDE) && html.includes(OLIVIER) && !html.includes(MISTRAL), html.length);
    check('PDF : un nom par ligne, sans « | »', html.includes('Alice Martin<br>Marie Petit') && !html.includes('|'));
  });

  await partie('Dispos', { role: 'employe' }, async b => {
    await b.ecran('planning');
    await b.page.evaluate(() => toggleDispoForm()); await pause(b);
    const remplir = () => b.page.evaluate(m => { const d = document.getElementById('dispo-lignes').lastElementChild, id = d.id.replace('dispo-ligne-', ''); document.getElementById('dispo-mag-' + id).value = m; if (!document.getElementById(`dispo-${id}-2`).checked) toggleDispoJour(id, 2); }, LAVANDE);
    await remplir();
    b.etat.panne = c => c.action === 'put' ? 'Coupure' : null;
    await b.page.evaluate(() => envoyerDisponibilites()); await pause(b, 600);
    const noms = () => b.sheets['Planning'].slice(1).map(r => r[1]).filter(Boolean);
    check('Coupure pendant l\'envoi des dispos : celles des collègues restent', noms().includes('Bob Durand') && noms().includes('Alice Martin'), noms());
    b.etat.panne = null;
    b.sheets['Planning'][3][0] = '07/12/2026 12:00:00'; b.sheets['Planning'][3][1] = 'Alice Martin'; b.sheets['Planning'][3][2] = OLIVIER; b.sheets['Planning'][3][3] = 'Dimanche';
    b.etat.panne = c => c.action === 'clear' ? 'Coupure' : null;   // une seule écriture : aucun effacement séparé à rater
    await remplir(); await b.page.evaluate(() => envoyerDisponibilites()); await pause(b, 600);
    check('Dispos remplacées sans résidu de l\'ancien envoi', noms().sort().join() === 'Alice Martin,Bob Durand' && b.sheets['Planning'].slice(1).some(r => r[3] === 'Mercredi'), b.sheets['Planning'].slice(1).map(r => r.slice(0, 4)));
    check('Grille du planning non touchée', b.sheets['Planning'][1][6] === LAVANDE);
  });
};

const notifications = async () => {
  await partie('Nouveau planning', { role: 'employe' }, async b => {
    const bandeau = () => b.page.evaluate(() => { const n = document.getElementById('notif-banner'); return n.classList.contains('show') ? document.getElementById('notif-text').textContent : ''; });
    const verifier = async () => { await b.page.evaluate(() => { fermerNotif(); verifierNotifications(); }); await pause(b, 500); return bandeau(); };
    let t = await verifier();
    check('Premier passage : pas d\'alerte', !/nouveau planning/i.test(t), t);
    poser(b, 24, S1);
    t = await verifier(); check('S+1 publiée : alerte', /nouveau planning/i.test(t), t);
    t = await verifier(); check('Déjà vue : plus d\'alerte', t === '', t);
    poser(b, 24, [ENTETE, [LAVANDE, 'Alice Martin', '', '', '', '', '', '']]);
    t = await verifier(); check('S+1 modifiée : alerte', /nouveau planning/i.test(t), t);
    // Lundi suivant : rotation S+1 → semaine en cours, contenu identique
    poser(b, 6, lire(b, 24, 6)); poser(b, 24, Array(6).fill(Array(8).fill('')));
    await b.page.clock.setSystemTime(new Date('2026-12-14T08:00:00+01:00'));
    t = await b.page.evaluate(async () => { fermerNotif(); await verifierNouveauPlanning(); return document.getElementById('notif-banner').classList.contains('show'); });
    check('Rotation du lundi : pas d\'alerte', t === false, t);
    // Planning publié pendant une absence, vu seulement une fois sa semaine commencée
    await b.page.clock.setSystemTime(new Date('2026-12-21T08:00:00+01:00'));
    poser(b, 6, [['Magasin/Jour', 'Lun 21/12'], [LAVANDE, 'Bob Durand']]);
    t = await b.page.evaluate(async () => { fermerNotif(); await verifierNouveauPlanning(); return document.getElementById('notif-banner').classList.contains('show'); });
    check('Planning jamais vu, découvert au début de sa semaine : alerte', t === true, t);
  });

  await partie('Rappels', { role: 'employe' }, async b => {
    b.sheets['⚙️ Notifications'].push(
      ['Hebdo', 'Jeudi', '10h15', 'Premier message', 'Tous', 'Oui'], ['Hebdo', 'Jeudi', '10h20', 'Second message', 'Tous', 'Oui'],
      ['Hebdo', 'Jeudi', '10h45', 'Message du quart', 'Tous', 'Oui']);
    await b.page.evaluate(() => verifierNotifications()); await pause(b, 500);
    const texte = () => b.page.evaluate(() => document.getElementById('notif-text').textContent);
    let t = await texte();
    check('Deux rappels de la même heure : les deux affichés', t.includes('Premier message') && t.includes('Second message'), t);
    check('Rappel de 10h45 pas affiché à 10h30', !t.includes('quart'), t);
    await b.page.clock.fastForward('16:00'); await pause(b, 600);
    t = await texte();
    check('Rappel de 10h45 affiché à l\'heure, app restée ouverte', t.includes('Message du quart') && !t.includes('Premier'), t);
  });
};

(async () => {
  await Promise.all([commandes(), stocks(), planning(), notifications()]);
  console.log(`\n${ok} réussis, ${ko} échoués`);
  process.exit(ko ? 1 : 0);
})();
