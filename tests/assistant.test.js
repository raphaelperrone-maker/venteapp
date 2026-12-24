// Tests de la bulle « Assistant » (réponses du serveur simulées).
// Lancer :   NODE_PATH=$(npm root -g) node tests/assistant.test.js
const { ouvrir } = require('./banc');
let ok = 0, ko = 0;
const check = (nom, cond, info) => { cond ? ok++ : ko++; console.log((cond ? '✅ ' : '❌ ') + nom + (cond ? '' : '  → ' + JSON.stringify(info))); };

async function manager() {
  const b = await ouvrir({ role: 'manager' }), { page, etat } = b, recus = [];
  const bulle = page.locator('#assistant-bulle'), panneau = page.locator('#assistant'), champ = page.locator('#assistant-question');
  const messages = () => page.locator('.assistant-msg').allTextContents();
  check('manager : bulle visible à l\'accueil', await bulle.isVisible());
  for (const [e, v] of [['tdb', true], ['stock', true], ['vente', false], ['ca', false], ['home', true]]) { await b.ecran(e); check(`bulle ${v ? 'visible' : 'masquée'} sur « ${e} »`, await bulle.isVisible() === v); }

  etat.assistant = c => { recus.push(c); return [200, { reponse: '<img src=x onerror="window.pirate=1"> 1 234,50 €' }]; };
  await bulle.click();
  check('le panneau s\'ouvre, exemples proposés', await panneau.isVisible() && await page.locator('.assistant-exemple').count() === 4);
  await champ.fill('CA moyen par magasin ?'); await champ.press('Enter');
  await page.waitForSelector('.assistant-msg.ia:not(.attente)');
  check('question et réponse affichées, champ vidé', (await messages()).length === 2 && await champ.inputValue() === '', await messages());
  check('la réponse n\'est jamais interprétée comme du HTML', await page.locator('#assistant-fil img').count() === 0 && !(await page.evaluate(() => window.pirate)));
  check('identifiant du tableau de bord et question envoyés', !!recus[0].spreadsheetId && recus[0].messages.length === 1, recus[0]);
  await champ.fill('Et le mois dernier ?'); await page.click('#assistant-envoyer');
  await page.waitForFunction(() => document.querySelectorAll('.assistant-msg').length === 4);
  check('la suite de la conversation est transmise', recus[1].messages.map(m => m.role).join() === 'user,assistant,user', recus[1].messages);
  await champ.fill('   '); await page.click('#assistant-envoyer'); check('question vide ignorée', recus.length === 2);

  etat.assistant = () => [501, { error: 'Assistant non configuré : la clé manque' }];
  await champ.fill('Question ratée'); await champ.press('Enter'); await page.waitForSelector('.assistant-erreur');
  check('erreur affichée et question conservée', /non configuré/.test(await page.textContent('.assistant-erreur')) && await champ.inputValue() === 'Question ratée' && (await messages()).length === 4);
  etat.assistant = () => [404, {}]; await champ.press('Enter'); await page.waitForFunction(() => /pas encore disponible/.test(document.querySelector('.assistant-erreur')?.textContent));
  check('serveur pas à jour : message compréhensible', true);

  let liberer; etat.assistant = c => { recus.push(c); return new Promise(r => liberer = () => r([200, { reponse: 'trop tard' }])); };
  const n = recus.length; await champ.fill('Lente'); await champ.press('Enter'); await page.waitForSelector('.attente'); await champ.fill('Autre'); await champ.press('Enter');
  await page.waitForTimeout(200);
  check('une seule question à la fois', recus.length === n + 1 && await page.locator('#assistant-envoyer').isDisabled());
  await page.click('#assistant-effacer'); liberer(); await page.waitForTimeout(300);
  check('conversation effacée : la réponse tardive n\'apparaît pas', (await messages()).length === 0);
  await page.keyboard.press('Escape');
  check('Échap ferme le panneau, la bulle revient', !(await panneau.isVisible()) && await bulle.isVisible());
  check('l\'assistant n\'écrit rien dans le Sheet', !b.ecritures.some(e => !/Logs/.test(e.range)), b.ecritures);
  check('aucune erreur JavaScript', b.erreurs.length === 0, b.erreurs);
  await b.fermer();
}
async function autres() {
  const e = await ouvrir({ role: 'employe' });
  await e.page.evaluate(() => ouvrirAssistant());
  check('collaborateur : ni bulle ni panneau', !(await e.page.isVisible('#assistant-bulle')) && !(await e.page.isVisible('#assistant')));
  await e.fermer();
  const c = await ouvrir({ connecte: false }); check('écran de connexion : pas de bulle', !(await c.page.isVisible('#assistant-bulle'))); await c.fermer();
  for (const [l, h, theme] of [[360, 640, 'light'], [844, 390, 'dark'], [1280, 800, 'light']]) {
    const a = await ouvrir({ role: 'admin', largeur: l, hauteur: h, theme });
    await a.page.click('#assistant-bulle');
    const r = await a.page.evaluate(() => { const p = document.getElementById('assistant').getBoundingClientRect(), b = document.getElementById('assistant-envoyer').getBoundingClientRect(); return { dedans: p.left >= 0 && p.top >= 0 && p.right <= innerWidth && p.bottom <= innerHeight && b.bottom <= innerHeight, deborde: document.documentElement.scrollWidth > innerWidth }; });
    check(`admin ${l}×${h} : panneau entier à l'écran`, r.dedans && !r.deborde, r);
    if (process.env.CAPTURES) {
      a.etat.assistant = () => [200, { reponse: 'CA moyen par jour, décembre 2026 :\n• Boutique Lavande : 512,40 €\n• Boutique Olivier : 468,10 €\n• Boutique Mistral : 395,75 €\n\nPériode : du 01/12/2026 au 10/12/2026, tous les magasins.' }];
      await a.page.screenshot({ path: `${process.env.CAPTURES}/ia-${l}-a.png` });
      await a.page.click('.assistant-exemple'); await a.page.waitForSelector('.ia:not(.attente)'); await a.page.screenshot({ path: `${process.env.CAPTURES}/ia-${l}-b.png` });
      await a.page.keyboard.press('Escape'); await a.ecran('tdb'); await a.page.screenshot({ path: `${process.env.CAPTURES}/ia-${l}-c.png` });
    }
    await a.fermer();
  }
}
Promise.all([manager(), autres()]).then(() => { console.log(`\n${ok} réussis, ${ko} échoués`); process.exit(ko ? 1 : 0); }).catch(e => { console.error('❌ Arrêt du test :', e); process.exit(1); });
