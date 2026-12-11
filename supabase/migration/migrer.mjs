#!/usr/bin/env node
// ═══════════════════════════════════════════════════════════════════════════
// Migration Google Sheets → Supabase, à partir des deux fichiers exportés en .xlsx
// (Google Sheets → Fichier → Télécharger → Microsoft Excel).
//
//   node migration/migrer.mjs <Base de données.xlsx> <TdB.xlsx> [dossier de sortie]
//
// Produit, dans le dossier de sortie (par défaut ./sortie, ignoré par git) :
//   • donnees.sql  — toutes les données, à exécuter APRÈS les fichiers de migrations/ ;
//   • pins.sql     — les PIN, hachés à l'exécution ; à exécuter puis SUPPRIMER (ils y sont en clair) ;
//   • rapport.md   — nombre de lignes par table, anomalies, totaux de CA par magasin et par mois
//                    (à comparer avec les mêmes totaux dans Supabase après l'import).
// Ne lit ni n'écrit rien en ligne : aucun risque pour l'application en service.
// ═══════════════════════════════════════════════════════════════════════════
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { transformer } from './transformer.mjs';

const XLSX = createRequire(import.meta.url)('xlsx');

export function lireClasseur(fichier) {
  const wb = XLSX.read(fs.readFileSync(fichier), { cellDates: false });
  return Object.fromEntries(wb.SheetNames.map(n => [n, XLSX.utils.sheet_to_json(wb.Sheets[n], { header: 1, raw: true, defval: '' })]));
}

// ── Écriture SQL ───────────────────────────────────────────────────────────
const litteral = v => {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') return Number.isFinite(v) ? String(v) : 'null';
  if (Array.isArray(v)) return v.length ? `array[${v.map(litteral).join(',')}]` : `'{}'`;
  return `'${String(v).replace(/'/g, "''")}'`;
};
const AVEC_ID = new Set(['societes', 'magasins', 'produits']);   // identifiants fixés par le script (références croisées)
const ORDRE = ['societes', 'magasins', 'couts_magasin', 'couts_ponctuels', 'produits', 'collaborateurs', 'collaborateur_magasins',
  'collaborateurs_prive', 'stocks', 'journees', 'ventes', 'commandes_stock', 'planning_affectations', 'disponibilites',
  'notifications', 'logs'];

export function versSQL(tables) {
  const out = ['-- Données AllinOne importées depuis Google Sheets — généré par migration/migrer.mjs',
    '-- À exécuter sur une base où migrations/*.sql ont déjà été appliqués.', 'begin;',
    // Les ventes historiques ont déjà été décomptées du stock dans le Sheet : on coupe le déclencheur le temps de l'import
    'alter table ventes disable trigger stock_apres_vente;'];
  for (const table of ORDRE) {
    const lignes = tables[table] || [];
    if (!lignes.length) continue;
    const cols = Object.keys(lignes[0]);
    for (let i = 0; i < lignes.length; i += 500) {
      const lot = lignes.slice(i, i + 500);
      out.push(`insert into ${table} (${cols.join(', ')})${AVEC_ID.has(table) ? ' overriding system value' : ''} values\n` +
        lot.map(l => `(${cols.map(c => litteral(l[c])).join(', ')})`).join(',\n') +
        (table === 'planning_affectations' ? '\non conflict (semaine, magasin_id, jour) do update set personnes = excluded.personnes' : '') + ';');
    }
  }
  for (const table of AVEC_ID) out.push(`select setval(pg_get_serial_sequence('${table}', 'id'), coalesce((select max(id) from ${table}), 0) + 1, false);`);
  out.push('alter table ventes enable trigger stock_apres_vente;', 'commit;');
  return out.join('\n') + '\n';
}

export function versSQLPins(pins) {
  return ['-- ⚠️ CONTIENT LES PIN EN CLAIR : exécuter une fois, puis SUPPRIMER ce fichier.',
    '-- Chaque PIN est haché (bcrypt) au moment de l\'insertion ; la base ne garde jamais le PIN lisible.',
    'begin;', ...pins.map(p => `select app.definir_pin(${litteral(p.matricule)}, ${litteral(p.pin)});`), 'commit;'].join('\n') + '\n';
}

export function versRapport({ compte, anomalies, totaux }) {
  const l = ['# Rapport de migration AllinOne', '', `Généré le ${new Date().toLocaleString('fr-FR')}.`, '',
    '## Lignes par table', '', '| Table | Lignes |', '|---|---:|',
    ...Object.entries(compte).filter(([k]) => k !== 'pins').map(([k, v]) => `| ${k} | ${v} |`), '',
    `## Anomalies (${anomalies.length})`, '',
    anomalies.length ? '| Onglet | Ligne | Constat |\n|---|---:|---|\n' + anomalies.map(a => `| ${a.onglet} | ${a.ligne ?? ''} | ${a.message.replace(/\|/g, '/')} |`).join('\n') : 'Aucune.',
    '', '## Totaux de contrôle', '',
    'Après l\'import, les mêmes totaux calculés dans Supabase doivent être identiques au centime.', ''];
  for (const [nom, t] of Object.entries(totaux)) {
    l.push(`### ${nom === 'ca_declare_ttc' ? 'CA déclaré TTC (fins de journée)' : 'Ventes TTC (tickets)'}`, '', '| Magasin | Mois | Total (€) |', '|---|---|---:|');
    for (const k of Object.keys(t).sort()) { const [m, mois] = k.split('|'); l.push(`| ${m} | ${mois} | ${t[k].toFixed(2)} |`); }
    l.push('');
  }
  return l.join('\n');
}

// ── Ligne de commande ──────────────────────────────────────────────────────
if (import.meta.url === `file://${process.argv[1]}`) {
  const [fBase, fTdb, sortie = 'sortie'] = process.argv.slice(2);
  if (!fBase || !fTdb) {
    console.error('Usage : node migration/migrer.mjs <Base de données.xlsx> <TdB.xlsx> [dossier de sortie]');
    process.exit(1);
  }
  const { tables, rapport } = transformer(lireClasseur(fBase), lireClasseur(fTdb));
  fs.mkdirSync(sortie, { recursive: true });
  fs.writeFileSync(path.join(sortie, 'donnees.sql'), versSQL(tables));
  fs.writeFileSync(path.join(sortie, 'pins.sql'), versSQLPins(tables.pins), { mode: 0o600 });
  fs.writeFileSync(path.join(sortie, 'rapport.md'), versRapport(rapport));
  console.log(Object.entries(rapport.compte).map(([k, v]) => `${k}: ${v}`).join('  ·  '));
  console.log(`${rapport.anomalies.length} anomalie(s) — détail dans ${path.join(sortie, 'rapport.md')}`);
  console.log(`⚠️  ${path.join(sortie, 'pins.sql')} contient les PIN en clair : à supprimer après import.`);
}
