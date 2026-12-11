// ═══════════════════════════════════════════════════════════════════════════
// Conversion des onglets Google Sheets (lignes brutes) en lignes de tables Supabase.
// Fonctions pures : aucune lecture de fichier, aucun accès réseau → testables.
// Chaque anomalie (magasin inconnu, date illisible, doublon…) est notée dans `rapport`
// au lieu d'être corrigée en silence.
// ═══════════════════════════════════════════════════════════════════════════

// ── Lecture des valeurs telles que le Sheet les stocke ─────────────────────

const sansAccents = s => String(s ?? '').normalize('NFD').replace(/[̀-ͯ]/g, '');
// Clé de rapprochement des noms (magasins, produits, personnes) : casse, accents, espaces multiples
export const cle = s => sansAccents(s).toLowerCase().replace(/\s+/g, ' ').trim();
export const texte = v => String(v ?? '').replace(/\s+/g, ' ').trim();

// « 1 435,34 € », « 1435.34 », 1435.34, « 30 % » → nombre ; vide → null
export function nombre(v) {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  let s = String(v).replace(/[\s  €%]/g, '');
  if (!s) return null;
  if (s.includes(',') && s.includes('.')) s = s.replace(/\./g, '').replace(',', '.');  // 1.435,34
  else s = s.replace(',', '.');
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}
export const nombreOu0 = v => nombre(v) ?? 0;

const iso = (a, m, j) => {
  const d = new Date(Date.UTC(a, m - 1, j));
  return d.getUTCFullYear() === a && d.getUTCMonth() === m - 1 && d.getUTCDate() === j
    ? d.toISOString().slice(0, 10) : null;
};
// « 05/04/2026 », « 05/04/2026 14:32:10 », « 2026-04-05 », numéro de série Sheets → « 2026-04-05 »
export function dateISO(v) {
  if (v === null || v === undefined || v === '') return null;
  if (v instanceof Date && !isNaN(v)) return iso(v.getFullYear(), v.getMonth() + 1, v.getDate());
  if (typeof v === 'number') {                                   // jours depuis le 30/12/1899
    if (v < 30000 || v > 80000) return null;
    const d = new Date(Date.UTC(1899, 11, 30) + Math.floor(v) * 86400000);
    return d.toISOString().slice(0, 10);
  }
  const s = String(v).trim();
  let m = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})/);
  if (m) return iso(+m[3], +m[2], +m[1]);
  m = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (m) return iso(+m[1], +m[2], +m[3]);
  return null;
}
// « 05/04/2026 14:32:10 » → horodatage ISO (heure de Paris non convertie : on garde l'heure lue)
export function horodatage(v) {
  const j = dateISO(v);
  if (!j) return null;
  const m = String(v).match(/(\d{1,2}):(\d{2})(?::(\d{2}))?/);
  return m ? `${j} ${m[1].padStart(2, '0')}:${m[2]}:${m[3] || '00'}` : `${j} 00:00:00`;
}
// Taux de TVA : 0.2, 20, « 20 % », « 5,5 » → fraction (0.2, 0.055)
export function tauxTVA(v) {
  const n = nombre(v);
  if (n === null) return null;
  return n > 1 ? Math.round(n * 10) / 1000 : n;
}
export const oui = v => /^(oui|yes|true|vrai|1)$/i.test(texte(v));

const JOURS = ['lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi', 'dimanche'];
export const lundiDe = jourISO => {                               // lundi de la semaine d'une date ISO
  const d = new Date(jourISO + 'T00:00:00Z');
  d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7));
  return d.toISOString().slice(0, 10);
};
const plusJours = (jourISO, n) => {
  const d = new Date(jourISO + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10);
};

// ── Construction ───────────────────────────────────────────────────────────

export function nouveauRapport() {
  return { anomalies: [], compte: {}, totaux: {} };
}
const signaler = (rapport, onglet, ligne, message) => rapport.anomalies.push({ onglet, ligne, message });

/**
 * @param {object} base  onglets du Sheet « Base de données » : { [nom d'onglet]: lignes (tableaux) avec en-tête }
 * @param {object} tdb   onglets du Sheet « TdB »
 * @returns {{ tables: object, rapport: object }}
 */
export function transformer(base, tdb) {
  const rapport = nouveauRapport();
  const t = {
    societes: [], magasins: [], couts_magasin: [], couts_ponctuels: [], produits: [],
    collaborateurs: [], collaborateur_magasins: [], pins: [], collaborateurs_prive: [],
    journees: [], ventes: [], stocks: [], commandes_stock: [],
    planning_affectations: [], disponibilites: [], notifications: [], logs: [],
  };
  const onglet = (src, ...noms) => {
    for (const n of noms) {
      const k = Object.keys(src).find(x => cle(x).replace(/[^a-z ]/g, '').trim() === cle(n).replace(/[^a-z ]/g, '').trim());
      if (k) return src[k];
    }
    return null;
  };
  const lignes = (src, nom, debut = 1) => {
    const o = onglet(src, nom);
    if (!o) { signaler(rapport, nom, null, 'Onglet introuvable dans le fichier'); return []; }
    return o.slice(debut).map((r, i) => ({ r: r || [], n: i + debut + 1 }));   // n = numéro de ligne dans le Sheet
  };
  const vide = r => r.every(c => texte(c) === '');

  // Sociétés
  const societeId = new Map();
  for (const { r, n } of lignes(base, 'Société (à mettre à jour)')) {
    const nom = texte(r[0]); if (!nom) continue;
    if (societeId.has(cle(nom))) { signaler(rapport, 'Société', n, `Doublon « ${nom} » ignoré`); continue; }
    const id = t.societes.length + 1;
    societeId.set(cle(nom), id);
    t.societes.push({ id, nom, adresse: texte(r[1]) || null, siret: texte(r[2]) || null, code_tva: texte(r[3]) || null });
  }
  const societePour = nom => {
    if (!texte(nom)) return null;
    if (!societeId.has(cle(nom))) {
      const id = t.societes.length + 1;
      societeId.set(cle(nom), id);
      t.societes.push({ id, nom: texte(nom), adresse: null, siret: null, code_tva: null });
    }
    return societeId.get(cle(nom));
  };

  // Magasins (+ magasins rencontrés ailleurs mais absents de l'onglet : créés inactifs et signalés)
  const magasinId = new Map();
  for (const { r, n } of lignes(base, 'Magasin (à mettre à jour)')) {
    const nom = texte(r[0]);
    if (!nom || cle(nom) === 'tous') continue;
    if (magasinId.has(cle(nom))) { signaler(rapport, 'Magasin', n, `Doublon « ${nom} » ignoré`); continue; }
    const id = t.magasins.length + 1;
    magasinId.set(cle(nom), id);
    t.magasins.push({ id, nom, code: texte(r[4]) || null, societe_id: societePour(r[1]), type: texte(r[2]) || null,
                      region: texte(r[3]) || null, actif: true });
  }
  const magasinPour = (nom, ong, n) => {
    if (!texte(nom)) return null;
    if (!magasinId.has(cle(nom))) {
      const id = t.magasins.length + 1;
      magasinId.set(cle(nom), id);
      t.magasins.push({ id, nom: texte(nom), code: null, societe_id: null, type: null, region: null, actif: false });
      signaler(rapport, ong, n, `Magasin « ${texte(nom)} » absent de l'onglet Magasin : créé comme inactif`);
    }
    return magasinId.get(cle(nom));
  };

  // Coûts magasin
  for (const { r, n } of lignes(base, 'Coût magasin (à mettre à jour)')) {
    if (!texte(r[0])) continue;
    const mid = magasinPour(r[0], 'Coût magasin', n);
    const tva = nombre(r[9]);
    if (tva === null) signaler(rapport, 'Coût magasin', n, `« ${texte(r[0])} » : TVA moyenne non renseignée`);
    t.couts_magasin.push({ magasin_id: mid, internet: nombreOu0(r[2]), eau: nombreOu0(r[3]), electricite: nombreOu0(r[4]),
      loyer: nombreOu0(r[5]), salaire_indicatif: nombreOu0(r[6]), autres: nombreOu0(r[7]),
      pct_produit: nombreOu0(r[8]), tva_moyenne: tva });
  }
  for (const { r, n } of lignes(base, 'Coûts ponctuels')) {
    if (vide(r)) continue;
    const date = dateISO(r[0]), montant = nombre(r[3]);
    if (!date || !(montant > 0) || !texte(r[1])) { signaler(rapport, 'Coûts ponctuels', n, 'Ligne incomplète ignorée'); continue; }
    t.couts_ponctuels.push({ date, magasin_id: magasinPour(r[1], 'Coûts ponctuels', n), libelle: texte(r[2]) || '—',
      montant, saisi_par: texte(r[4]) || null });
  }

  // Produits
  const produitId = new Map();
  for (const { r, n } of lignes(base, 'Produit (à mettre à jour)')) {
    const nom = texte(r[0]); if (!nom) continue;
    if (produitId.has(cle(nom))) { signaler(rapport, 'Produit', n, `Doublon « ${nom} » ignoré`); continue; }
    const id = t.produits.length + 1;
    produitId.set(cle(nom), id);
    const tva = tauxTVA(r[3]);
    if (tva === null) signaler(rapport, 'Produit', n, `« ${nom} » : TVA absente, 20 % retenus`);
    t.produits.push({ id, nom, type: texte(r[1]) || null, quotite: texte(r[2]) || 'Unité', tva: tva ?? 0.2,
      prix_ht: nombre(r[4]), prix_ttc: nombre(r[5]), seuil: nombre(r[6]), categorie: texte(r[7]) || null,
      code: texte(r[8]) || null, prix_achat_ht: nombre(r[9]) });
  }

  // Collaborateurs (PIN mis à part : il ne figure que dans le fichier pins.sql, haché à l'import)
  const matriculeDe = new Map();   // « prénom nom » et « nom prénom » → matricule
  const vus = new Set();
  for (const { r, n } of lignes(base, 'Collaborateurs (à mettre à jour)')) {
    const matricule = texte(r[2]).toUpperCase();
    if (!matricule) { if (!vide(r)) signaler(rapport, 'Collaborateurs', n, 'Ligne sans matricule ignorée'); continue; }
    if (vus.has(matricule)) { signaler(rapport, 'Collaborateurs', n, `Matricule ${matricule} en double : seconde ligne ignorée`); continue; }
    vus.add(matricule);
    const nom = texte(r[0]), prenom = texte(r[1]);
    const autorisation = texte(r[21]);
    const tous = cle(autorisation) === 'tous';
    const manager = oui(r[14]);
    t.collaborateurs.push({ matricule, nom, prenom, magasin_principal_id: texte(r[15]) ? magasinPour(r[15], 'Collaborateurs', n) : null,
      est_manager: manager, est_admin: false, acces_tous_magasins: tous, actif: texte(r[18]) === '' ? true : oui(r[18]),
      mode_paiement: texte(r[16]) || null, salaire_horaire: nombre(r[19]), pct_ca: nombre(r[17]) });
    if (manager && autorisation && !tous) {
      for (const m of autorisation.split(',').map(texte).filter(Boolean)) {
        t.collaborateur_magasins.push({ matricule, magasin_id: magasinPour(m, 'Collaborateurs', n) });
      }
    }
    if (texte(r[4])) t.pins.push({ matricule, pin: texte(r[4]) });
    else signaler(rapport, 'Collaborateurs', n, `${matricule} : aucun PIN, il ne pourra pas se connecter`);
    t.collaborateurs_prive.push({ matricule, date_naissance: dateISO(r[5]), sexe: texte(r[7]) || null,
      ville: texte(r[8]) || null, code_postal: texte(r[9]) || null, numero_rue: texte(r[10]) || null,
      type_rue: texte(r[11]) || null, nom_rue: texte(r[12]) || null });
    for (const k of [`${prenom} ${nom}`, `${nom} ${prenom}`, texte(r[13])]) if (texte(k)) matriculeDe.set(cle(k), matricule);
  }
  const matriculePour = (nom, matricule) => {
    const m = texte(matricule).toUpperCase();
    if (m && vus.has(m)) return m;
    return matriculeDe.get(cle(nom)) ?? null;
  };

  // Fins de journée (« Suivi collaborateurs »)
  for (const { r, n } of lignes(tdb, 'Suivi collaborateurs')) {
    if (vide(r)) continue;
    const date = dateISO(r[3]);
    const nomAffiche = texte(`${texte(r[1])} ${texte(r[0])}`);
    if (!date) { signaler(rapport, 'Suivi collaborateurs', n, `Date illisible « ${texte(r[3])} » : ligne ignorée`); continue; }
    if (!texte(r[11])) { signaler(rapport, 'Suivi collaborateurs', n, 'Magasin absent : ligne ignorée'); continue; }
    const matricule = matriculePour(nomAffiche, r[2]);
    if (!matricule) signaler(rapport, 'Suivi collaborateurs', n, `Collaborateur « ${nomAffiche} » introuvable : importé sans matricule`);
    t.journees.push({ matricule, nom_affiche: nomAffiche || '—', date, magasin_id: magasinPour(r[11], 'Suivi collaborateurs', n),
      heures: nombreOu0(r[4]), horaires: texte(r[5]) || null, ca: nombreOu0(r[6]),
      cb: nombreOu0(r[8]), especes: nombreOu0(r[9]), autres: nombreOu0(r[10]),
      photos: String(r[7] ?? '').split('|').map(texte).filter(u => /^https?:\/\//i.test(u)) });
  }

  // Lignes de vente (en-têtes sur 4 lignes, données à partir de la ligne 5)
  for (const { r, n } of lignes(tdb, '📥 Données brutes vente produit', 4)) {
    if (!texte(r[1]) && !texte(r[2])) continue;
    const date = dateISO(r[1]);
    if (!date) { signaler(rapport, 'Ventes', n, `Date illisible « ${texte(r[1])} » : ligne ignorée`); continue; }
    const tva = tauxTVA(r[10]);
    const totalTTC = nombre(r[12]), totalHT = nombre(r[11]);
    if (totalTTC === null) { signaler(rapport, 'Ventes', n, 'Total TTC absent : ligne ignorée'); continue; }
    const produit = texte(r[5]);
    const pid = produitId.get(cle(produit)) ?? null;
    if (!pid) signaler(rapport, 'Ventes', n, `Produit « ${produit} » absent du catalogue : vente gardée, stock non relié`);
    t.ventes.push({ numero_ticket: texte(r[4]) || `SANS-NUMERO-L${n}`, date, matricule: matriculePour(r[2]), vendeur: texte(r[2]) || '—',
      magasin_id: magasinPour(r[3], 'Ventes', n), produit_id: pid, produit: produit || '—', type: texte(r[6]) || null,
      quotite: texte(r[7]) || null, quantite: nombreOu0(r[8]), prix_unit_ht: nombre(r[9]), tva: tva ?? 0.2,
      total_ht: totalHT ?? Math.round(totalTTC / (1 + (tva ?? 0.2)) * 100) / 100, total_ttc: totalTTC,
      cb: nombreOu0(r[13]), especes: nombreOu0(r[14]), autres: nombreOu0(r[15]), taux_promo: nombre(r[16]) });
  }

  // Stocks (en-têtes sur 2 lignes)
  for (const { r, n } of lignes(tdb, '📦 Stock Global', 2)) {
    if (!texte(r[0]) || !texte(r[1])) continue;
    const pid = produitId.get(cle(r[0]));
    if (!pid) { signaler(rapport, 'Stock', n, `Produit « ${texte(r[0])} » absent du catalogue : ligne de stock ignorée`); continue; }
    t.stocks.push({ produit_id: pid, magasin_id: magasinPour(r[1], 'Stock', n), stock_initial: nombreOu0(r[4]),
      total_vendu: nombreOu0(r[5]), stock_actuel: nombreOu0(r[6]), seuil: nombre(r[10]) });
  }
  // Une même paire produit + magasin en double : on garde la dernière ligne
  t.stocks = [...new Map(t.stocks.map(s => [`${s.produit_id}|${s.magasin_id}`, s])).values()];

  for (const { r, n } of lignes(tdb, 'Commande de stock')) {
    if (!texte(r[0])) continue;
    t.commandes_stock.push({ date: dateISO(r[11]) ?? dateISO(new Date()), produit_id: produitId.get(cle(r[0])) ?? null,
      produit: texte(r[0]), magasin_id: magasinPour(r[1], 'Commande de stock', n), demande_par: texte(r[2]) || null,
      stock_actuel: nombre(r[5]), vendu_2_semaines: nombre(r[6]), quantite_demandee: nombreOu0(r[7]),
      prix_unit_ht: nombre(r[8]), statut: texte(r[12]) || 'En cours',
      magasin_envoi_id: texte(r[13]) ? magasinPour(r[13], 'Commande de stock', n) : null, quantite_transferee: nombre(r[14]) });
  }

  // Planning : 3 grilles dans l'onglet (G1:N = S, P1:W = S-1, Y1:AF = S+1), en-tête « Lun 26/10 »
  const planning = onglet(tdb, 'Planning') || [];
  const anneeDe = (jour, mois, ref) => {   // l'en-tête n'a pas d'année : celle qui place la date au plus près de ref
    let best = null;
    for (const a of [ref - 1, ref, ref + 1]) {
      const d = iso(a, mois, jour);
      if (d && (!best || Math.abs(Date.parse(d) - Date.now()) < Math.abs(Date.parse(best) - Date.now()))) best = d;
    }
    return best;
  };
  for (const [col, nom] of [[15, 'S-1'], [6, 'S'], [24, 'S+1']]) {
    const entete = planning[0] || [];
    const m = String(entete[col + 1] ?? '').match(/(\d{1,2})\/(\d{1,2})/);
    if (!m) { if (planning.length > 1 && texte(entete[col])) signaler(rapport, 'Planning', 1, `Grille ${nom} sans date dans l'en-tête : ignorée`); continue; }
    const semaine = lundiDe(anneeDe(+m[1], +m[2], new Date().getFullYear()));
    for (let i = 1; i < planning.length; i++) {
      const r = planning[i] || [], mag = texte(r[col]);
      if (!mag || cle(mag) === 'magasin/jour') continue;
      for (let j = 0; j < 7; j++) {
        const personnes = String(r[col + 1 + j] ?? '').split('|').map(texte).filter(Boolean);
        if (personnes.length) t.planning_affectations.push({ semaine, magasin_id: magasinPour(mag, 'Planning', i + 1), jour: j, personnes });
      }
    }
  }
  for (let i = 1; i < planning.length; i++) {             // disponibilités : A horodatage, B nom, C magasin, D jours
    const r = planning[i] || [];
    if (!texte(r[1])) continue;
    const j = dateISO(r[0]);
    if (!j) { signaler(rapport, 'Planning (dispos)', i + 1, 'Horodatage illisible : disponibilité ignorée'); continue; }
    t.disponibilites.push({ semaine: plusJours(lundiDe(j), 7), matricule: matriculePour(r[1]), nom: texte(r[1]),
      magasin_id: texte(r[2]) ? magasinPour(r[2], 'Planning (dispos)', i + 1) : null,
      jours: String(r[3] ?? '').split(',').map(x => JOURS.indexOf(cle(x))).filter(x => x >= 0),
      saisi_le: horodatage(r[0]) });
  }

  for (const { r, n } of lignes(base, '⚙️ Notifications')) {
    if (!texte(r[3])) continue;
    const type = cle(r[0]).startsWith('ponct') ? 'Ponctuel' : 'Hebdo';
    const h = String(r[2] ?? '').match(/(\d{1,2})[:h](\d{2})?/);
    t.notifications.push({ type, jour_ou_date: texte(r[1]) || '—', heure: h ? `${h[1].padStart(2, '0')}:${h[2] || '00'}` : null,
      message: texte(r[3]), destinataire: cle(r[4]).startsWith('manager') ? 'Manager' : 'Tous', actif: texte(r[5]) === '' ? true : oui(r[5]) });
    void n;
  }
  for (const { r } of lignes(tdb, '📋 Logs')) {
    const h = horodatage(r[0]); if (!h) continue;
    t.logs.push({ horodatage: h, matricule: texte(r[1]) || null, nom: texte(r[2]) || null, type: texte(r[3]) || null,
      action: texte(r[4]) || null, detail: texte(r[5]) || null });
  }

  // ── Comptes et totaux de contrôle (à comparer avec Supabase après import) ──
  for (const [k, v] of Object.entries(t)) rapport.compte[k] = v.length;
  const nomMagasin = new Map(t.magasins.map(m => [m.id, m.nom]));
  const ajouter = (cleTotal, mag, mois, valeur) => {
    const k = `${nomMagasin.get(mag)}|${mois}`;
    (rapport.totaux[cleTotal] ??= {})[k] = Math.round(((rapport.totaux[cleTotal][k] ?? 0) + valeur) * 100) / 100;
  };
  for (const j of t.journees) ajouter('ca_declare_ttc', j.magasin_id, j.date.slice(0, 7), j.ca);
  for (const v of t.ventes) ajouter('ventes_ttc', v.magasin_id, v.date.slice(0, 7), v.total_ttc);
  return { tables: t, rapport };
}
