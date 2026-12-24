// Banc d'essai : sert l'application, remplace l'API par un faux Google Sheet en mémoire
// (données entièrement fictives) et ouvre l'app connectée dans Chromium.
// Utilisation : const { ouvrir } = require('./banc'); const b = await ouvrir({ role: 'manager' });
// Playwright requis ; dans l'environnement cloud : NODE_PATH=$(npm root -g)
// Librairies CDN (Chart.js, xlsx…) : dossier node_modules indiqué par la variable BANC_LIBS, sinon bloquées.
const http = require('http'), fs = require('fs'), path = require('path');
const { chromium } = require('playwright');

const RACINE = path.resolve(__dirname, '..');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.png': 'image/png' };
const AUJOURDHUI = '2026-12-10T10:30:00+01:00';                       // un jeudi

const MAGASINS = ['Boutique Lavande', 'Boutique Olivier', 'Boutique Mistral', 'Coutelerie du Port'];
const EQUIPE = [                                                      // nom, prénom, matricule, manager, magasin, taux, périmètre
  ['Martin', 'Alice', 'T001', 'NON', MAGASINS[0], '12', ''],
  ['Durand', 'Bob', 'T002', 'NON', MAGASINS[1], '12,5', ''],
  ["O'Neil", 'Chloé', 'T003', 'NON', MAGASINS[2], '13', ''],
  ['Lefèvre-Montgomery', 'Maximilien', 'T004', 'NON', MAGASINS[3], '12', ''],
  ['Petit', 'Marie', 'M001', 'OUI', MAGASINS[0], '16', `${MAGASINS[0]}, ${MAGASINS[1]}`],
  ['Roche', 'Paul', 'A001', 'OUI', MAGASINS[0], '20', 'TOUS'],
];
const PRODUITS = [                                                    // nom, type, quotité, TVA %, TTC, catégorie
  ['Savon lavande', 'Savon', 'Unité', 20, 6, 'Bien-être'], ['Miel de Provence', 'Epicerie', 'Unité', 5.5, 12.5, 'Gourmandise'],
  ['Calissons 200 g', 'Confiserie', 'Unité', 5.5, 14.9, 'Gourmandise'], ['Nougat tendre', 'Confiserie', 'Kg', 5.5, 38, 'Gourmandise'],
  ['Couteau pliant olivier', 'Couteau', 'Unité', 20, 65, 'Artisanat'], ['Bougie ambre', 'Bougie', 'Unité', 20, 24.9, 'Maison'],
  ["Huile d'olive 50 cl", 'Epicerie', 'Unité', 5.5, 18, 'Gourmandise'], ['Coffret découverte « Terroir & Saveurs » grand format', 'Coffret', 'Unité', 20, 49.9, 'Cadeaux'],
];
const fr = d => `${String(d.getDate()).padStart(2, '0')}/${String(d.getMonth() + 1).padStart(2, '0')}/${d.getFullYear()}`;
const nb = n => n.toFixed(2).replace('.', ',');

function feuilles() {                                                  // { "id|onglet": lignes (index 0 = ligne 1) }
  const f = {}, ref = new Date(AUJOURDHUI);
  let g = 7; const alea = () => (g = (g * 16807) % 2147483647) / 2147483647;   // suite fixe → mêmes données à chaque essai
  const jour = n => new Date(ref.getFullYear(), ref.getMonth(), ref.getDate() - n);
  f['Société (à mettre à jour)'] = [['Nom', 'Adresse', 'Siret', 'TVA'], ['Société Exemple', '1 rue des Lilas, 06130 Grasse', '000 000 000 00000', 'FR00000000000']];
  f['Magasin (à mettre à jour)'] = [['Magasin', 'Entreprise', 'Type', 'Région', 'Code'], ...MAGASINS.map((m, i) => [m, 'Société Exemple', 'Boutique', 'Sud', 'B' + (i + 1)]), ['TOUS']];
  f['Collaborateurs (à mettre à jour)'] = [Array(22).fill('En-tête'), ...EQUIPE.map(([n, p, mat, mgr, mag, taux, per]) =>
    [n, p, mat, '1', '', '12/03/1990', '36', 'Femme', 'Grasse', '06130', '3', 'Rue', 'des Fleurs', `${p} ${n}`, mgr, mag, "A l'heure", '', 'OUI', taux, '', per])];
  f['Produit (à mettre à jour)'] = [Array(11).fill('En-tête'), ...PRODUITS.map(([n, t, q, tva, ttc, cat], i) => [n, t, q, String(tva).replace('.', ','), nb(ttc / (1 + tva / 100)), nb(ttc), '3', cat, 'P' + i, nb(ttc / 3), ''])];
  f['Coût magasin (à mettre à jour)'] = [Array(10).fill('En-tête'), ...MAGASINS.map((m, i) => [m, 'B' + (i + 1), '70', '20', '80', String(900 + i * 150), '', '50', '30', i % 2 ? '20' : '10'])];
  f['Coûts ponctuels'] = [['Date', 'Magasin', 'Libellé', 'Montant', 'Par', 'Le'], [fr(jour(4)), MAGASINS[0], 'Réparation vitrine', '180,00', 'Paul Roche', fr(jour(4))]];
  f['⚙️ Notifications'] = [Array(6).fill('En-tête'), ['Hebdo', 'Lundi', '09:00', 'Pensez à vos disponibilités', 'Tous', 'Oui']];
  const suivi = [Array(12).fill('En-tête')], ventes = [['Données'], [], [], Array(17).fill('En-tête')], logs = [Array(6).fill('En-tête')];
  for (let n = 75; n >= 0; n--) {
    const d = jour(n);
    EQUIPE.slice(0, 5).forEach(([nom, prenom, mat, , mag], i) => {
      if ((n + i) % 6 === 0) return;                                  // repos
      let ca = 0;
      for (let v = 0; v < 1 + Math.floor(alea() * 3); v++) {
        const [pn, pt, q, tva, ttc] = PRODUITS[Math.floor(alea() * PRODUITS.length)], qte = 1 + Math.floor(alea() * 3), tot = ttc * qte;
        const num = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}-1${v}${i}000`, cb = alea() > .35;
        ventes.push([String(ventes.length - 3), fr(d), `${prenom} ${nom}`, mag, num, pn, pt, q, String(qte), nb(ttc / (1 + tva / 100)), String(tva / 100).replace('.', ','), nb(tot / (1 + tva / 100)), nb(tot), cb ? nb(tot) : '', cb ? '' : nb(tot), '', '']);
        ca += tot;
      }
      if (n > 0) { ca += 150 + Math.floor(alea() * 400); suivi.push([nom, prenom, mat, fr(d), '7,5', '10:00-18:00', nb(ca), '', nb(ca * .7), nb(ca * .3), '0', mag]); }
    });
    if (n < 10) logs.push([`${fr(d)} 09:1${n}:00`, 'T001', 'Alice Martin', ['vente', 'auth', 'edit', 'delete'][n % 4], 'Action de test', 'Détail de test']);
  }
  f['Suivi collaborateurs'] = suivi; f['📥 Données brutes vente produit'] = ventes; f['📋 Logs'] = logs;
  f['📦 Stock Global'] = [['Stock'], Array(12).fill('En-tête'), ...MAGASINS.flatMap((m, i) => PRODUITS.map(([n, t, q, tva, ttc], k) => {
    const init = 30, act = (k * 5 + i * 3) % 24; return [n, m, t, q, String(init), String(init - act), String(act), nb(ttc / (1 + tva / 100)), nb(act * ttc / (1 + tva / 100)), nb(act * ttc), '3', act === 0 ? 'RUPTURE' : act <= 3 ? 'FAIBLE' : 'OK']; }))];
  f['Commande de stock'] = [Array(15).fill('En-tête'), ['Miel de Provence', MAGASINS[0], 'Alice Martin', 'Epicerie', 'Unité', '1', '9', '12', '11,85', '142,20', '150,00', fr(jour(2)), 'En cours', '', ''],
    ['Bougie ambre', MAGASINS[1], 'Bob Durand', 'Bougie', 'Unité', '0', '4', '6', '20,75', '124,50', '149,40', fr(jour(6)), 'Validée', MAGASINS[0], '6']];
  const lundi = jour((ref.getDay() + 6) % 7), J = ['Lun', 'Mar', 'Mer', 'Jeu', 'Ven', 'Sam', 'Dim'];
  const grille = dec => { const t = ['Magasin/Jour']; for (let k = 0; k < 7; k++) { const d = new Date(lundi); d.setDate(d.getDate() + dec + k); t.push(`${J[k]} ${fr(d).slice(0, 5)}`); }
    return [t, ...MAGASINS.map((m, i) => [m, ...J.map((_, k) => (k === 6 && i % 2) ? '' : (k === 5 ? `${EQUIPE[i][1]} ${EQUIPE[i][0]}|Marie Petit` : `${EQUIPE[i][1]} ${EQUIPE[i][0]}`))])]; };
  const S = grille(0), P = grille(-7), jeudi = new Date(lundi); jeudi.setDate(jeudi.getDate() + 3);
  const sem = Math.ceil(((Date.UTC(jeudi.getFullYear(), jeudi.getMonth(), jeudi.getDate()) - Date.UTC(jeudi.getFullYear(), 0, 1)) / 864e5 + 1) / 7);
  f['Planning'] = Array.from({ length: 6 }, (_, i) => { const l = Array(32).fill('');
    if (i === 0) { l[0] = 'Horodateur'; l[5] = `${jeudi.getFullYear()}-S${String(sem).padStart(2, '0')}`; }
    if (i === 1) { l[0] = `${fr(lundi)} 10:00:00`; l[1] = 'Alice Martin'; l[2] = MAGASINS[0]; l[3] = 'Lundi, Mardi, Vendredi'; }
    if (i === 2) { l[0] = `${fr(lundi)} 11:00:00`; l[1] = 'Bob Durand'; l[2] = MAGASINS[1]; l[3] = 'Lundi, Samedi'; }
    (S[i] || []).forEach((v, k) => l[6 + k] = v); (P[i] || []).forEach((v, k) => l[15 + k] = v); return l; });
  return f;
}

const col = s => [...s].reduce((n, c) => n * 26 + c.charCodeAt(0) - 64, 0) - 1;
function plage(range) {
  const i = range.lastIndexOf('!'), onglet = range.slice(0, i).replace(/^'|'$/g, '').replace(/''/g, "'");
  const m = range.slice(i + 1).match(/^([A-Z]+)(\d*)(?::([A-Z]+)(\d*))?$/);
  if (!m) throw new Error('Plage illisible : ' + range);
  const l1 = m[2] ? +m[2] - 1 : 0;
  return { onglet, c1: col(m[1]), l1, c2: m[3] ? col(m[3]) : col(m[1]), l2: m[3] ? (m[4] ? +m[4] - 1 : Infinity) : l1 };
}
function repondre(f, journal, { range, values, action }) {             // imite /api/sheets (cellules vides de fin supprimées)
  const p = plage(range), t = f[p.onglet];
  if (!t) return [400, { error: `Unable to parse range: '${p.onglet}'!${range.split('!').pop()}` }];
  if (action !== 'get') journal.push({ action, range, values });
  const ecrire = (l0, vals) => vals.forEach((r, i) => { while (t.length <= l0 + i) t.push([]); r.forEach((v, k) => { const L = t[l0 + i]; while (L.length < p.c1 + k) L.push(''); if (v !== null && v !== undefined) L[p.c1 + k] = v; }); });
  if (action === 'get') {
    const out = t.slice(p.l1, p.l2 === Infinity ? undefined : p.l2 + 1).map(r => { const x = Array.from(r).slice(p.c1, p.c2 + 1).map(v => v == null ? '' : String(v)); while (x.length && x[x.length - 1] === '') x.pop(); return x; });
    while (out.length && !out[out.length - 1].length) out.pop();
    return [200, out.length ? { range, values: out } : { range }];
  }
  if (action === 'put') ecrire(p.l1, values);
  else if (action === 'append') { let n = t.length; while (n && !t[n - 1].some(v => v !== '' && v != null)) n--; ecrire(n, values); }
  else if (action === 'clear') t.forEach((r, i) => { if (i >= p.l1 && i <= p.l2) for (let k = p.c1; k <= Math.min(p.c2, r.length - 1); k++) r[k] = ''; });
  else return [400, { error: 'Action inconnue' }];
  return [200, { ok: true, updates: { updatedRange: range } }];
}

const COMPTES = { employe: 0, manager: 4, admin: 5 };
async function ouvrir({ role = 'manager', theme = 'dark', largeur = 390, hauteur = 844, echelle = 1, connecte = true } = {}) {
  const srv = http.createServer((q, r) => {
    const f = path.normalize(path.join(RACINE, decodeURIComponent(q.url.split('?')[0]).replace(/^\/venteapp\/?/, '') || 'index.html'));
    if (!f.startsWith(RACINE)) { r.writeHead(403); return r.end(); }
    fs.readFile(f, (e, d) => { if (e) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': TYPES[path.extname(f)] || 'text/plain; charset=utf-8' }); r.end(d); });
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const nav = await chromium.launch();
  const ctx = await nav.newContext({ viewport: { width: largeur, height: hauteur }, deviceScaleFactor: echelle, timezoneId: 'Europe/Paris', locale: 'fr-FR', serviceWorkers: 'block', hasTouch: largeur < 800, acceptDownloads: true });
  const sheets = feuilles(), ecritures = [], erreurs = [], consoleErr = [], etat = { panne: null };   // etat.panne = message, ou fonction (corps, chemin) → message | null : l'API échoue (HTTP 500)
  const [nom, prenom, matricule, mgr, magasinPrincipal, , autorisationMagasins] = EQUIPE[COMPTES[role]];
  const user = { nom, prenom, matricule, nomComplet: `${prenom} ${nom}`, isManager: mgr === 'OUI', isAdmin: role === 'admin', magasinPrincipal, autorisationMagasins };
  const jwt = 'x.' + Buffer.from(JSON.stringify({ exp: Math.floor(Date.parse(AUJOURDHUI) / 1000) + 86400, matricule })).toString('base64') + '.x';
  const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'content-type': 'application/json' };
  await ctx.route(u => u.hostname !== '127.0.0.1', async route => {
    const u = new URL(route.request().url());
    if (u.hostname === 'allinone-server.vercel.app') {
      if (route.request().method() === 'OPTIONS') return route.fulfill({ status: 204, headers: { ...cors, 'access-control-allow-methods': '*' } });
      const corps = route.request().postDataJSON() || {};
      const panne = typeof etat.panne === 'function' ? etat.panne(corps, u.pathname) : etat.panne;
      if (panne) return route.fulfill({ status: 500, headers: cors, body: JSON.stringify({ error: panne }) });
      let rep = [200, { ok: true, valid: true, user, token: jwt }];
      if (u.pathname === '/api/login' && corps.pin !== '1234') rep = [401, { error: 'Code PIN incorrect' }];
      if (u.pathname === '/api/sheets') { try { rep = repondre(sheets, ecritures, corps); } catch (e) { rep = [400, { error: e.message }]; } }
      if (u.pathname === '/api/assistant') rep = etat.assistant ? await etat.assistant(corps) : [200, { reponse: 'Réponse de test' }];
      if (u.pathname === '/api/drive') rep = [200, { url: 'https://exemple.invalid/photo.jpg', webViewLink: 'https://exemple.invalid/photo.jpg' }];
      return route.fulfill({ status: rep[0], headers: cors, body: JSON.stringify(rep[1]) });
    }
    const lib = { chart: 'chart.js/dist/chart.umd.js', html2canvas: 'html2canvas/dist/html2canvas.min.js', jspdf: 'jspdf/dist/jspdf.umd.min.js', xlsx: 'xlsx/dist/xlsx.full.min.js' };
    const k = Object.keys(lib).find(k => u.pathname.toLowerCase().includes(k));
    if (k && process.env.BANC_LIBS) return route.fulfill({ status: 200, headers: { 'access-control-allow-origin': '*', 'content-type': 'text/javascript' }, body: fs.readFileSync(path.join(process.env.BANC_LIBS, lib[k])) });
    return route.abort();
  });
  const page = await ctx.newPage();
  await page.clock.install({ time: new Date(AUJOURDHUI) }); await page.clock.resume();
  page.on('pageerror', e => erreurs.push(e.message));
  page.on('console', m => { if (['error', 'warning'].includes(m.type()) && !/ERR_FAILED|integrity/.test(m.text())) consoleErr.push(m.text()); });
  await page.addInitScript(([t, u, j]) => { try { localStorage.setItem('theme', t); if (u) { localStorage.setItem('jwt_token', j); localStorage.setItem('session_user', u); } } catch (e) {} }, [theme, connecte ? JSON.stringify(user) : null, jwt]);
  await page.goto(`http://127.0.0.1:${srv.address().port}/venteapp/`, { waitUntil: 'load' });
  await page.waitForTimeout(1500);
  return { page, ctx, sheets, ecritures, erreurs, consoleErr, etat, user, MAGASINS, PRODUITS, EQUIPE,
    ecran: async n => { await page.evaluate(x => showScreen(x), n); await page.waitForTimeout(900); },
    saisir: (id, txt) => page.evaluate(([i, t]) => { const el = document.getElementById(i); kbdOuvrir(el, 'num'); el.value = ''; for (const c of t) kbdTaper(c); kbdFermer(); }, [id, txt]),
    fermer: async () => { await nav.close(); srv.close(); } };
}
module.exports = { ouvrir, feuilles, MAGASINS, PRODUITS, EQUIPE, AUJOURDHUI };
