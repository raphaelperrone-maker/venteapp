// ══════════════════════════════════════════════════════════════
// 🛡️ SHIM DE STOCKAGE — indispensable pour le protocole file://
//    En file:// (ouverture directe du fichier), en navigation privée ou avec
//    les cookies tiers bloqués, l'accès à localStorage lève une SecurityError.
//    Non capturée, cette exception interrompt TOUT le script : l'application
//    ne démarre pas (écran figé, clavier intégré jamais initialisé…).
//    On remplace donc localStorage/sessionStorage par une façade sûre qui
//    bascule sur un stockage en mémoire quand l'API native est inaccessible.
//    Les données ne survivent alors pas au rechargement, mais l'app fonctionne.
// ══════════════════════════════════════════════════════════════
(function () {
  function creerFacade(nomNatif) {
    var memoire = {};
    var natif = null;
    try {
      natif = window[nomNatif];
      var t = '__probe__';
      natif.setItem(t, '1');
      natif.removeItem(t);
    } catch (e) {
      natif = null;
      console.warn('[AllinOne] ' + nomNatif + ' inaccessible → stockage en mémoire. ' +
                   'Les préférences ne seront pas conservées après fermeture.');
    }
    return {
      getItem: function (k) {
        if (natif) { try { return natif.getItem(k); } catch (e) {} }
        return Object.prototype.hasOwnProperty.call(memoire, k) ? memoire[k] : null;
      },
      setItem: function (k, v) {
        memoire[k] = String(v);
        if (natif) { try { natif.setItem(k, v); } catch (e) {} }
      },
      removeItem: function (k) {
        delete memoire[k];
        if (natif) { try { natif.removeItem(k); } catch (e) {} }
      },
      clear: function () {
        memoire = {};
        if (natif) { try { natif.clear(); } catch (e) {} }
      },
      key: function (i) {
        if (natif) { try { return natif.key(i); } catch (e) {} }
        return Object.keys(memoire)[i] ?? null;
      },
      get length() {
        if (natif) { try { return natif.length; } catch (e) {} }
        return Object.keys(memoire).length;
      }
    };
  }

  var lsSafe = creerFacade('localStorage');
  var ssSafe = creerFacade('sessionStorage');

  // Redéfinir les globales pour que tout le code existant en bénéficie
  // sans avoir à modifier ses 33 points d'appel.
  try { Object.defineProperty(window, 'localStorage',   { value: lsSafe, configurable: true }); } catch (e) { window.localStorage = lsSafe; }
  try { Object.defineProperty(window, 'sessionStorage', { value: ssSafe, configurable: true }); } catch (e) { window.sessionStorage = ssSafe; }
})();

// ══════════════════════════════════════════════════════════════
// CONFIGURATION PAR DÉFAUT (préremplie)
// ══════════════════════════════════════════════════════════════
// NOTE SÉCURITÉ : la clé API est restreinte au domaine GitHub Pages dans Google Cloud.
// Elle sert uniquement à lire le catalogue et les collaborateurs AVANT la connexion OAuth.
// ══════════════════════════════════════════════════════════════
// 🔐 CHIFFREMENT — AES-GCM 256-bit + PBKDF2
//    La clé est dérivée du PIN+matricule et n'est JAMAIS stockée.
//    Les données sensibles en localStorage sont chiffrées (préfixe "enc:").
//    Rétrocompatibilité : si pas de préfixe "enc:", on lit en clair.
// ══════════════════════════════════════════════════════════════
const _CRYPTO = {
  SALT_KEY:    'app_crypto_salt',   // sel aléatoire par appareil (localStorage, public)
  SESSION_KEY: 'app_session_key',   // clé de session (sessionStorage, effacée à la fermeture)
  SENSITIVE:   ['jwt_token', 'session_user'],

  // Récupère ou génère le sel de l'appareil
  async getSalt() {
    let b64 = localStorage.getItem(this.SALT_KEY);
    if (!b64) {
      const bytes = crypto.getRandomValues(new Uint8Array(16));
      b64 = btoa(String.fromCharCode(...bytes));
      localStorage.setItem(this.SALT_KEY, b64);
    }
    return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  },

  // Dérive une CryptoKey depuis PIN + matricule (PBKDF2 → AES-GCM 256)
  async deriverCle(pin, matricule) {
    const enc = new TextEncoder();
    const salt = await this.getSalt();
    const km = await crypto.subtle.importKey(
      'raw', enc.encode(pin + '|' + matricule), 'PBKDF2', false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      km,
      { name: 'AES-GCM', length: 256 },
      true, ['encrypt', 'decrypt']
    );
  },

  // Sauvegarde la clé de session dans sessionStorage (effacée à la fermeture du navigateur/PWA)
  async cacherCle(key) {
    const raw = await crypto.subtle.exportKey('raw', key);
    sessionStorage.setItem(this.SESSION_KEY, btoa(String.fromCharCode(...new Uint8Array(raw))));
  },

  // Récupère la clé de session depuis sessionStorage
  async getCleSession() {
    const b64 = sessionStorage.getItem(this.SESSION_KEY);
    if (!b64) return null;
    try {
      const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
      return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    } catch(e) { return null; }
  },

  // Chiffre une chaîne → "enc:<base64(IV+ciphertext)>"
  async chiffrer(texte, key) {
    const enc = new TextEncoder();
    const iv  = crypto.getRandomValues(new Uint8Array(12));
    const buf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(texte));
    const out = new Uint8Array(12 + buf.byteLength);
    out.set(iv);
    out.set(new Uint8Array(buf), 12);
    return 'enc:' + btoa(String.fromCharCode(...out));
  },

  // Déchiffre une valeur "enc:<base64>" → texte clair
  async dechiffrer(valeur, key) {
    if (!valeur || !valeur.startsWith('enc:')) return valeur; // rétrocompat
    const combined = Uint8Array.from(atob(valeur.slice(4)), c => c.charCodeAt(0));
    const iv     = combined.slice(0, 12);
    const cipher = combined.slice(12);
    const plain  = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    return new TextDecoder().decode(plain);
  },

  // ── API publique ──
  async setSecure(cle, valeur) {
    const key = await this.getCleSession();
    if (!key) { localStorage.setItem(cle, valeur); return; }
    localStorage.setItem(cle, await this.chiffrer(valeur, key));
  },

  async getSecure(cle) {
    const raw = localStorage.getItem(cle);
    if (!raw) return null;
    if (!raw.startsWith('enc:')) return raw; // rétrocompat : valeur déjà en clair
    const key = await this.getCleSession();
    if (!key) return null; // clé de session absente → forcer reconnexion
    try { return await this.dechiffrer(raw, key); }
    catch(e) { return null; } // valeur corrompue ou mauvaise clé
  },

  // Efface la clé de session (à la déconnexion)
  effacerSession() {
    sessionStorage.removeItem(this.SESSION_KEY);
  }
};
// ─────────────────────────────────────────────────────────────

// Toutes les écritures passent par OAuth (token utilisateur) — jamais par la clé API.
const VERCEL_URL = 'https://allinone-server.vercel.app';
let jwtToken = ''; // chargé de façon async au démarrage (chiffré en localStorage)
let _refreshTimer = null;

function parseJWT(token) {
  try {
    const payload = token.split('.')[1];
    return JSON.parse(atob(payload.replace(/-/g,'+').replace(/_/g,'/')));
  } catch(e) { return null; }
}

function planifierRefreshJWT(token) {
  if (_refreshTimer) clearTimeout(_refreshTimer);
  const payload = parseJWT(token);
  if (!payload || !payload.exp) return;
  const expMs = payload.exp * 1000;
  const now = Date.now();
  // Refresh 30 minutes avant expiration
  const delai = Math.max(0, expMs - now - 30 * 60 * 1000);
  console.log('JWT refresh planifié dans', Math.round(delai/60000), 'min');
  _refreshTimer = setTimeout(async () => {
    await refreshJWT();
  }, delai);
}

async function refreshJWT() {
  if (!jwtToken || !utilisateurConnecte) return;
  try {
    const controller = new AbortController();
    const tId = setTimeout(() => controller.abort(), 5000);
    const res = await fetch(VERCEL_URL + '/api/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + jwtToken },
      signal: controller.signal
    });
    clearTimeout(tId);
    if (!res.ok) throw new Error('Refresh échoué');
    const data = await res.json();
    if (data.token) {
      jwtToken = data.token;
      await _CRYPTO.setSecure('jwt_token', jwtToken);
      planifierRefreshJWT(jwtToken);
      console.log('✅ JWT renouvelé silencieusement');
    }
  } catch(e) {
    console.warn('Refresh JWT:', e.message);
    _refreshTimer = setTimeout(refreshJWT, 5 * 60 * 1000);
  }
}

// Délai maximum d'un appel API : au-delà, on abandonne au lieu de laisser l'app figée
// (réseau mobile dégradé, Vercel qui ne répond pas…). `var` → modifiable en test.
var API_TIMEOUT_MS = 15000;

async function apiCall(endpoint, body, _retry = false, delaiMs = API_TIMEOUT_MS) {
  const controller = new AbortController();
  const tId = setTimeout(() => controller.abort(), delaiMs);
  let res;
  try {
    res = await fetch(VERCEL_URL + endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + jwtToken },
      body: JSON.stringify(body),
      signal: controller.signal
    });
  } catch(e) {
    if (e.name === 'AbortError') throw new Error('Le serveur ne répond pas — réessayez dans un instant');
    throw new Error('Pas de connexion — vérifiez votre réseau');
  } finally {
    clearTimeout(tId);
  }
  // Hors ligne : le Service Worker répond 503 {error:'OFFLINE'} → message clair
  if (res.status === 503) {
    const err = await res.json().catch(()=>({}));
    if (err.error === 'OFFLINE') throw new Error('Pas de connexion — vérifiez votre réseau');
  }
  // 401 = token expiré ou absent → tenter un refresh silencieux une seule fois
  if (res.status === 401 && !_retry && utilisateurConnecte) {
    try {
      await refreshJWT();
      if (jwtToken) return apiCall(endpoint, body, true, delaiMs); // retry avec le nouveau token
    } catch(e) { /* refresh échoué */ }
    // Si toujours pas de token valide, afficher le login
    const err = await res.json().catch(()=>({error:'Session expirée'}));
    throw new Error(err.error || 'Session expirée — reconnexion nécessaire');
  }
  if (!res.ok) {
    const err = await res.json().catch(()=>({error:'Erreur réseau'}));
    throw new Error(err.error || 'HTTP ' + res.status);
  }
  return res.json();
}
async function sheetsGet(id, range) {
  const d = await apiCall('/api/sheets', {spreadsheetId:id, range, action:'get'});
  return d.values || [];
}
async function sheetsPut(id, range, values) {
  return apiCall('/api/sheets', {spreadsheetId:id, range, values, action:'put'});
}
async function sheetsAppend(id, range, values) {
  return apiCall('/api/sheets', {spreadsheetId:id, range, values, action:'append'});
}
async function sheetsClear(id, range) {
  return apiCall('/api/sheets', {spreadsheetId:id, range, action:'clear'});
}


// ══════════════════════════════════════════════════════════════
// DONNÉES SOCIÉTÉS (ticket de caisse)
// Alimenté dynamiquement depuis le sheet "Société (à mettre à jour)" au démarrage.
// Les entrées ci-dessous servent uniquement de fallback si le sheet est vide.
// ══════════════════════════════════════════════════════════════
let SOCIETES = {
  'Maison PERRERT': {
    nom: 'Maison PERRERT',
    adresse: '488 Route de la grave',
    codePostal: '84210',
    ville: 'Althen des paluds',
    tel: '',
    siret: '832426753 00030',
    tva: 'FR42832426753'
  },
  'FG développement': {
    nom: 'FG développement',
    adresse: '15 rue Jean Ossola',
    codePostal: '06130',
    ville: 'Grasse',
    tel: '',
    siret: '880754163 00017',
    tva: 'FR58880754169'
  },
  'Saveur Trepir': {
    nom: 'Saveur Trepir',
    adresse: '853 chemin des traversiers',
    codePostal: '84210',
    ville: 'Pernes les fontaines',
    tel: '',
    siret: '85030116900015',
    tva: 'FR41850301169'
  }
};

// Lien magasin → société
let magasinSocieteMap = {};
const MAGASIN_SOCIETE = {
  "Le chaudron d'Oscar Grasse": 'FG développement',
  "Le chaudron d'Oscar St Paul de Vence": 'FG développement',
  "Petit Grasse": 'FG développement',
  "Le Chaudron D'Oscar Collioure": 'Saveur Trepir',
  "Le Chaudron D'Oscar Gordes": 'Saveur Trepir',
  "Le Chaudron D'Oscar Sault": 'Saveur Trepir',
  "Bell'Annesse Grasse": 'Maison PERRERT',
  "Coutelerie de Nice": 'Maison PERRERT',
  "Coutelerie de Menton": 'Maison PERRERT',
  "Maison Perrert Grasse": 'Maison PERRERT',
  "Maison Perrert Nice": 'Maison PERRERT',
  "Delame St Paul De Vence": 'Maison PERRERT',
  "Dépôt Vedenne": 'Maison PERRERT',
  "Evenement": 'Maison PERRERT'
};

function getSociete(magasin) {
  // 1. Map dynamique chargé depuis le sheet Magasin (colonne B = nom société)
  let nomSociete = magasinSocieteMap[magasin];
  if (!nomSociete) {
    const key = Object.keys(magasinSocieteMap).find(k => normNom(k) === normNom(magasin));
    nomSociete = magasinSocieteMap[key];
  }
  // 2. Fallback sur le map statique
  if (!nomSociete) nomSociete = MAGASIN_SOCIETE[magasin];
  if (!nomSociete) {
    const key = Object.keys(MAGASIN_SOCIETE).find(k => normNom(k) === normNom(magasin));
    nomSociete = MAGASIN_SOCIETE[key];
  }
  if (!nomSociete) return null;

  // Recherche dans SOCIETES — exact d'abord, puis insensible à la casse
  if (SOCIETES[nomSociete]) return SOCIETES[nomSociete];
  const keyS = Object.keys(SOCIETES).find(k => normNom(k) === normNom(nomSociete));
  return keyS ? SOCIETES[keyS] : null;
}

const DEFAULTS = {
  'cfg-vendeur-id':   '1VCGp77-RkeEksMpE4CAm1qHrSoKUm5Ajj0vDU5rxIVs',
  'cfg-tdb-id':       '1xRwPp8_Wz94pz7_lliOAVQ3z2ZdlZ4VtqNPFu7Uvd40',
  'cfg-db-id':        '1eWr396aHWcDx9nS-8n9fhVyM41dgEcZRMzwZb_DEWww',
  'cfg-drive-folder': '10P4E4MYibPbPBvwDZAeewlWG18ajOIYj',
  'cfg-magasin':      '',
  'cfg-employe':      '',
};
const CFG_KEYS = Object.keys(DEFAULTS);

// ══════════════════════════════════════════════════════════════
// STATE
// ══════════════════════════════════════════════════════════════
let catalogue = [], lignes = [], ligneId = 0;
let pjFiles = { ca: [] }; // section → [{file, objectUrl, status, thumbEl}]

// ══════════════════════════════════════════════════════════════
// INIT
// ══════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════
// LOGIN — variables globales
// ══════════════════════════════════════════════════════════════
let collaborateurs = []; // [{nom, prenom, matricule, pin, nomComplet}]
let utilisateurConnecte = null;

window.addEventListener('load', async () => {
  // Remplir les champs config : DEFAULTS en priorité, localStorage en surcharge
  CFG_KEYS.forEach(k => {
    const el = document.getElementById(k);
    if (!el) return;
    // Toujours partir du DEFAULT, puis écraser si localStorage a une valeur personnalisée
    const def = DEFAULTS[k] || '';
    const stored = localStorage.getItem(k);
    const val = (stored !== null && stored !== '') ? stored : def;
    el.value = val;
    // Forcer aussi via setAttribute pour les navigateurs récalcitrants
    if (val) el.setAttribute('value', val);
  });
  setTimeout(() => document.getElementById('loader').classList.add('hidden'), 600);

  // ── Lecture async du JWT (potentiellement chiffré) ──
  jwtToken = (await _CRYPTO.getSecure('jwt_token')) || '';

  // ── Vérifier si JWT valide → auto-login ──
  if (jwtToken) {
    let jwtOk = false;
    let reseauOk = false;
    try {
      const controller = new AbortController();
      const tId = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(VERCEL_URL + '/api/verify', {
        headers: {'Authorization': 'Bearer ' + jwtToken},
        signal: controller.signal
      });
      clearTimeout(tId);
      reseauOk = true;
      const data = await res.json();
      if (data.valid && data.user) {
        utilisateurConnecte = data.user;
        await _CRYPTO.setSecure('session_user', JSON.stringify(data.user));
        planifierRefreshJWT(jwtToken);
        ouvrirApp();
        return;
      }
      jwtOk = false;
    } catch(e) {
      reseauOk = false;
      console.warn('Verify JWT (réseau):', e.message);
    }

    if (reseauOk && !jwtOk) {
      // Serveur a explicitement rejeté le token → nettoyage
      localStorage.removeItem('jwt_token');
      jwtToken = '';
    }
  }

  // Fallback : session locale en cache (fonctionne hors ligne et en PWA dégradée)
  const sessionStr = await _CRYPTO.getSecure('session_user');
  if (sessionStr) {
    try {
      utilisateurConnecte = JSON.parse(sessionStr);
      ouvrirApp();
      if (jwtToken) setTimeout(refreshJWT, 2000);
    } catch(e) { afficherLogin(); }
  } else {
    afficherLogin();
  }
});

function afficherLogin() {
  document.getElementById('login-screen').classList.remove('hidden');
  // ⚠️ BUG CORRIGÉ (v1.87) : cette ligne référençait une variable `u` inexistante
  //    dans cette fonction (copier-coller depuis une fonction où l'utilisateur est
  //    connu). L'exception levée interrompait toute l'initialisation de l'app —
  //    notamment le clavier intégré, défini plus bas dans le fichier.
  //    Sur l'écran de login personne n'est connecté : l'onglet TdB doit être masqué.
  const navTdb = document.getElementById('nav-tdb');
  if (navTdb) navTdb.style.display = 'none';
  // Initialiser les dates du TdB (J-30 à aujourd'hui)
  const todayTdb = new Date();
  const j30tdb = new Date(todayTdb); j30tdb.setDate(todayTdb.getDate()-30);
  const fmtD = d => localDateStr(d);
  const tdbDu = document.getElementById('tdb-filtre-du');
  const tdbAu = document.getElementById('tdb-filtre-au');
  if (tdbDu && !tdbDu.value) tdbDu.value = fmtD(j30tdb);
  if (tdbAu && !tdbAu.value) tdbAu.value = fmtD(todayTdb);
  // Toujours démarrer sur l'accueil
  showScreen('home');
  // Mettre à jour les icônes thème
  updateThemeIcons(document.body.classList.contains('light-mode'));
}

function ouvrirApp() {
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('main-header').style.display = 'flex';
  document.getElementById('bottom-nav').style.display = 'flex';
  // Mettre à jour chip utilisateur
  const u = utilisateurConnecte;
  const initiales = ((u.prenom[0]||'')+(u.nom[0]||'')).toUpperCase();
  document.getElementById('header-avatar').textContent = initiales;
  document.getElementById('header-name').textContent = u.isAdmin ? 'Admin' : u.prenom;
  // Remplir la page config
  const cfgAvatar = document.getElementById('cfg-avatar');
  const cfgNom = document.getElementById('cfg-nom');
  const cfgMat = document.getElementById('cfg-matricule');
  const cfgRole = document.getElementById('cfg-role');
  if (cfgAvatar) cfgAvatar.textContent = initiales;
  if (cfgNom) cfgNom.textContent = u.nomComplet || (u.prenom+' '+u.nom);
  if (cfgMat) cfgMat.textContent = u.matricule;
  if (cfgRole) { cfgRole.textContent = u.isAdmin ? 'Administrateur' : u.isManager ? 'Manager' : 'Collaborateur'; cfgRole.style.color = u.isAdmin ? 'var(--accent2)' : u.isManager ? 'var(--accent3)' : 'var(--accent)'; }
  majBulleAssistant();
  // Afficher la zone admin/manager
  const adminZone = document.getElementById('cfg-admin-zone');
  if (adminZone) adminZone.style.display = (u.isAdmin || u.isManager) ? 'block' : 'none';
  const btnCmdMgr = document.getElementById('btn-commandes-manager');
  if (btnCmdMgr) btnCmdMgr.style.display = (u.isAdmin || u.isManager) ? 'flex' : 'none';
  // Filtres manager dans l'historique
  const histoFiltresMgr = document.getElementById('histo-filtres-manager');
  if (histoFiltresMgr) histoFiltresMgr.style.display = (u.isAdmin || u.isManager) ? '' : 'none';   // '' = mise en page de la feuille de style
  const navGestion = document.getElementById('nav-gestion');
  if (navGestion) navGestion.style.display = (u.isAdmin || u.isManager) ? 'flex' : 'none';
  // Remplir les champs visibles admin
  if (u.isAdmin || u.isManager) {
    ['apikey','clientid','tdb-id','db-id','drive-folder'].forEach(k => {
      const el = document.getElementById('cfg-'+k+'-vis');
      if (el) el.value = getConfig('cfg-'+k);
    });
  }
  // Pré-remplir les champs
  CFG_KEYS.forEach(k => {
    const el = document.getElementById(k);
    if (!el) return;
    const def = DEFAULTS[k] || '';
    const stored = localStorage.getItem(k);
    const val = (stored !== null && stored !== '') ? stored : def;
    el.value = val;
    if (val) el.setAttribute('value', val);
  });
  const today = todayLocal();
  const j30 = new Date(); j30.setDate(j30.getDate()-30);
  const j30str = localDateStr(j30);
  document.getElementById('v-date').value = today;
  document.getElementById('ca-date').value = today;
  document.getElementById('filtre-du').value = j30str;
  document.getElementById('filtre-au').value = today;
  document.getElementById('v-vendeur').value = u.nomComplet;
  // ca-magasin est un select — on synchronise après chargement magasins
  document.getElementById('ca-employe').value = u.nomComplet;
  ajouterLigne();
  majDestBadges();
  // Vérifier les notifications après un court délai
  setTimeout(() => verifierNotifications(), 1500);

  // Charger les magasins et sociétés — double appel pour couvrir tous les selects
  chargerMagasins(); // remplit ca-magasin, v-magasin
  chargerSocietes(); // remplit SOCIETES depuis le sheet "Société (à mettre à jour)"
  // ⚠️ Le second chargement des magasins a été supprimé (v1.75) :
  //    il écrasait la liste filtrée par périmètre construite dans chargerMagasins(),
  //    provoquant un affichage incohérent selon l'ordre d'arrivée des requêtes.
  // Afficher les onglets selon le rôle
  const navTdb = document.getElementById('nav-tdb');
  if (navTdb) navTdb.style.display = (u.isAdmin || u.isManager) ? 'flex' : 'none';
  // Onglet Logs visible uniquement pour les admins
  const logsTabEl = document.getElementById('tdbtab-logs');
  if (logsTabEl) logsTabEl.style.display = u.isAdmin ? 'block' : 'none';
  // Initialiser les dates du TdB (J-30 à aujourd'hui)
  const todayTdb = new Date();
  const j30tdb = new Date(todayTdb); j30tdb.setDate(todayTdb.getDate()-30);
  const fmtD = d => localDateStr(d);
  const tdbDu = document.getElementById('tdb-filtre-du');
  const tdbAu = document.getElementById('tdb-filtre-au');
  if (tdbDu && !tdbDu.value) tdbDu.value = fmtD(j30tdb);
  if (tdbAu && !tdbAu.value) tdbAu.value = fmtD(todayTdb);
  // Toujours démarrer sur l'accueil
  showScreen('home');
}

async function chargerMagasinsPromise() {
  if (magasinsList.length) return magasinsList;
  await chargerMagasins();
  return magasinsList;
}

// ── Charge les sociétés depuis le sheet "Société (à mettre à jour)" ──
// Structure réelle : A=Nom société, B=Adresse complète (rue+CP+ville), C=SIRET, D=Code TVA
async function chargerSocietes() {
  const sheetId = DEFAULTS['cfg-db-id'];
  try {
    const rows = await sheetsGet(sheetId, 'Société (à mettre à jour)!A2:D20');
    const loaded = rows.filter(r => r[0] && r[0].trim());
    if (!loaded.length) {
      console.warn('Sociétés : onglet vide ou introuvable — fallback sur données locales');
      // Repli jamais silencieux : les managers doivent savoir que les tickets
      // utilisent les sociétés par défaut du code, pas celles du Sheet
      if (isManager()) showToast('⚠️ Onglet Sociétés vide dans le Sheet — données par défaut utilisées', 'error');
      return;
    }
    SOCIETES = {};
    loaded.forEach(r => {
      const nom = (r[0] || '').trim();
      if (!nom) return;

      // L'adresse est un champ unique "488 Route de la grave, 84210 Althen des paluds"
      // On tente de séparer la rue du CP+ville sur la virgule ou le code postal (5 chiffres)
      const adresseBrute = (r[1] || '').trim();
      let adresse = adresseBrute, codePostal = '', ville = '';
      const cpMatch = adresseBrute.match(/,?\s*(\d{5})\s+(.+)$/);
      if (cpMatch) {
        adresse    = adresseBrute.slice(0, cpMatch.index).trim();
        codePostal = cpMatch[1];
        ville      = cpMatch[2].trim();
      }

      SOCIETES[nom] = {
        nom,
        adresse,
        codePostal,
        ville,
        tel:   '',                     // pas de colonne tél dans le sheet
        siret: (r[2] || '').trim(),
        tva:   (r[3] || '').trim(),
      };
    });
    console.log(`✅ ${Object.keys(SOCIETES).length} société(s) chargée(s) :`, Object.keys(SOCIETES));
  } catch(e) {
    console.warn('Chargement sociétés:', e.message, '— fallback sur données locales');
    if (isManager()) showToast('⚠️ Onglet Sociétés introuvable dans le Sheet — données par défaut utilisées', 'error');
  }
}

// Magasin par défaut : choix enregistré par la personne dans Paramètres, sinon son magasin d'affectation.
// Clé par matricule : l'appareil peut être partagé entre plusieurs collaborateurs.
function magasinParDefaut() {
  const u = utilisateurConnecte;
  const principal = u?.magasinPrincipal || '';
  const choisi = u?.matricule ? localStorage.getItem('cfg-magasin:' + u.matricule) : '';
  if (!choisi) return principal;
  // Magasin fermé ou renommé depuis → retour au magasin d'affectation
  if (magasinsList.length && !magasinsList.some(m => normNom(m) === normNom(choisi))) return principal;
  return choisi;
}

async function chargerMagasins() {
  const sheetId = DEFAULTS['cfg-db-id'];
  // 🔐 S'assurer que le périmètre (colonne V) est connu avant de filtrer
  await chargerPerimetreUtilisateur();
  try {
    const rowsMag = await sheetsGet(sheetId, 'Magasin (à mettre à jour)!A2:B50');
    // Exclure le mot-clé "TOUS" (présent dans l'onglet pour la validation de données)
    const magasinsBruts = rowsMag.map(r => r[0]).filter(Boolean)
      .filter(m => normNom(m) !== normNom('TOUS'));
    // Dédoublonner (ex : "Logement Vence" apparaît 2 fois dans le sheet)
    const magasinsUniques = [...new Map(magasinsBruts.map(m => [normNom(m), m])).values()];
    rowsMag.forEach(r => { if (r[0] && r[1]) magasinSocieteMap[r[0]] = r[1]; });
    magasinsList = magasinsUniques;

    // 🔐 Restreindre au périmètre autorisé de l'utilisateur connecté
    const magasins = magasinsAutorises();
    if (isManager() && magasins.length === 0) {
      showToast('⚠️ Aucun magasin autorisé — vérifiez la colonne "Autorisation manager magasin"', 'error');
    }

    const magCible = magasinParDefaut();
    const magVenteAvant = document.getElementById('v-magasin')?.value || '';

    remplirSelectsStock();

    // 🏪 Selects de SAISIE : tous les magasins sont proposés à chacun.
    //    Le magasin d'affectation est présélectionné, mais reste modifiable
    //    (remplacement, renfort, événement…).
    const magasinsSaisie = magasinsPourSaisie();
    ['cfg-magasin', 'ca-magasin', 'v-magasin'].forEach(id => {
      const sel = document.getElementById(id);
      if (!sel) return;
      // Si l'utilisateur a déjà choisi un magasin, on respecte SON choix ;
      // sinon on présélectionne son magasin d'affectation (magCible).
      const valAvant = sel.value;
      const cible = valAvant || magCible;
      sel.innerHTML = '<option value="">— Choisir un magasin —</option>' +
        magasinsSaisie.map(m => {
          const selected = normNom(m) === normNom(cible);
          return `<option value="${esc(m)}"${selected?' selected':''}>${esc(m)}</option>`;
        }).join('');
    });

    // Aussi remplir les autres selects (filtres, stock, transferts)
    ['filtre-magasin','tdb-filtre-magasin','stock-magasin',
     'transfert-source','transfert-dest'].forEach(id => {
      const sel = document.getElementById(id);
      if (!sel) return;
      // ⚠️ Mémoriser la sélection AVANT de reconstruire, sinon le filtre
      //    choisi par l'utilisateur est perdu et retombe sur "Tous les magasins".
      const valAvant = sel.value;
      const firstOpt = sel.options[0]?.outerHTML || '';
      sel.innerHTML = firstOpt +
        magasins.map(m => `<option value="${esc(m)}">${esc(m)}</option>`).join('');
      // Restaurer la sélection si elle est toujours disponible
      if (valAvant && magasins.some(m => normNom(m) === normNom(valAvant))) {
        sel.value = valAvant;
      }
    });

    // Magasin présélectionné après coup (rechargement suite à une panne) → stocks à réafficher
    if (document.getElementById('screen-vente')?.classList.contains('active')
        && (document.getElementById('v-magasin')?.value || '') !== magVenteAvant) onMagasinChange();
  } catch(e) {
    console.warn('Impossible de charger les magasins:', e);
    showToast('Magasins non chargés : ' + e.message, 'error');
  }
}

async function chargerCollaborateurs() {
  const sheetId = DEFAULTS['cfg-db-id'];
  try {
    // A2:V pour inclure la colonne V = Autorisation manager magasin (index 21)
    const rows = await sheetsGet(sheetId, 'Collaborateurs (à mettre à jour)!A2:V500');
    collaborateurs = rows
      .filter(r => r[2]) // PIN (r[4]) volontairement exclu — vérification côté serveur uniquement
      .map(r => ({
        nom: (r[0]||'').trim(),
        prenom: (r[1]||'').trim(),
        matricule: (r[2]||'').trim().toUpperCase(),
        // ⚠️  PAS de champ 'pin' ici — ne jamais l'envoyer au client
        nomComplet: (r[13]||'').trim() || ((r[1]||'').trim()+' '+(r[0]||'').trim()).trim(),
        isManager: (r[14]||'').trim().toLowerCase() === 'oui',
        magasinPrincipal: (r[15]||'').trim(),
        // Col V : "TOUS" = accès total, ou liste "Mag1, Mag2", ou vide = magasin principal
        autorisationMagasins: (r[21]||'').trim()
      }));
  } catch(e) { console.warn('Collaborateurs:', e.message); }
}

// ── LOGIN STEP 1 : vérifier le matricule ──
function validerMatricule() {
  const matricule = document.getElementById('login-matricule').value.trim().toUpperCase();
  if (!matricule) { afficherErreurLogin('Saisissez votre matricule'); return; }

  // _loginCollab ne contient JAMAIS le PIN — uniquement des données d'affichage
  window._loginCollab = { matricule, nom:'', prenom:'', nomComplet:matricule };
  passerEtape2(window._loginCollab);
}

function passerEtape2(collab) {
  document.getElementById('login-error').classList.remove('show');
  document.getElementById('login-step1').classList.remove('active');
  document.getElementById('login-step2').classList.add('active');
  const initiales = ((collab.prenom[0]||'')+(collab.nom[0]||'')).toUpperCase() || collab.matricule.slice(0,2);
  document.getElementById('login-avatar').textContent = initiales;
  document.getElementById('login-user-name').textContent = collab.isAdmin ? 'Administrateur' : (collab.nomComplet || collab.prenom+' '+collab.nom);
  document.getElementById('login-user-matricule').textContent = collab.nomComplet === collab.matricule ? '' : collab.matricule;
  document.getElementById('login-pin').value = '';
  // ⚠️ Ne PAS appeler .focus() : sur mobile, un focus programmatique ouvre le
  //    clavier natif (preventDefault ne bloque que le toucher, pas le focus JS).
  //    On ouvre directement notre clavier intégré à la place.
  setTimeout(() => {
    const pin = document.getElementById('login-pin');
    if (!pin) return;
    if (typeof kbdAttacher === 'function') kbdAttacher(pin, { num: true });
    if (typeof kbdOuvrir === 'function') kbdOuvrir(pin, 'num');
  }, 200);
}

// ── LOGIN STEP 2 : vérifier le PIN via Vercel ──
async function validerPin() {
  const pin = document.getElementById('login-pin').value.trim();
  const collab = window._loginCollab;
  if (!collab) { retourStep1(); return; }
  if (!pin) { afficherErreurLogin('Saisissez votre code PIN'); return; }

  const btn = document.getElementById('login-pin').nextElementSibling?.nextElementSibling
    || document.querySelector('#login-step2 .btn-primary');
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>'; }

  // 🔐 Dériver la clé de chiffrement depuis le PIN + matricule
  let cleDerivee = null;
  try {
    cleDerivee = await _CRYPTO.deriverCle(pin, collab.matricule);
    await _CRYPTO.cacherCle(cleDerivee); // stocke dans sessionStorage pour la session
  } catch(e) { console.warn('Crypto init:', e.message); }

  try {
    const res = await fetch(VERCEL_URL + '/api/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({matricule: collab.matricule, pin})
    });
    const data = await res.json();

    if (btn) { btn.disabled = false; btn.textContent = 'Se connecter'; }

    if (!res.ok) {
      afficherErreurLogin(data.error || 'Code PIN incorrect');
      document.getElementById('login-pin').value = '';
      _CRYPTO.effacerSession();
      return;
    }
    // Succès — stocker JWT et session chiffrés
    jwtToken = data.token;
    await _CRYPTO.setSecure('jwt_token', jwtToken);
    planifierRefreshJWT(jwtToken);
    utilisateurConnecte = data.user;
    await _CRYPTO.setSecure('session_user', JSON.stringify(data.user));
    window._loginCollab = null;
    ouvrirApp();
    setTimeout(() => logAction('auth', 'Connexion', `Matricule: ${collab.matricule}`), 1500);

  } catch(e) {
    if (btn) { btn.disabled = false; btn.textContent = 'Se connecter'; }
    // ⚠️  Pas de fallback local — si le serveur est injoignable, on bloque.
    // Cela évite toute vérification de PIN côté client.
    afficherErreurLogin('Serveur inaccessible — vérifiez votre connexion internet');
    _CRYPTO.effacerSession();
  }
}

function retourStep1() {
  document.getElementById('login-error').classList.remove('show');
  document.getElementById('login-step2').classList.remove('active');
  document.getElementById('login-step1').classList.add('active');
  document.getElementById('login-pin').value = '';
  window._loginCollab = null;
}

function afficherErreurLogin(msg) {
  const el = document.getElementById('login-error');
  el.textContent = msg;
  el.classList.add('show');
}

async function demanderDeconnexion() {
  if (await confirmer('Se déconnecter ?', { ok:'Se déconnecter' })) {
    logAction('auth', 'Déconnexion', `Matricule: ${utilisateurConnecte?.matricule||'—'}`).finally(() => {
      localStorage.removeItem('session_user');
      localStorage.removeItem('jwt_token');
      localStorage.removeItem('google_hint');
      localStorage.removeItem('drive_folder_id');
      _CRYPTO.effacerSession();
      // Rechargement complet : panier, magasin, filtres, photos et caches ne passent pas à la personne suivante
      location.reload();
    });
  }
}

function getConfig(k) {
  const stored = localStorage.getItem(k);
  if (stored !== null && stored !== '') return stored;
  return DEFAULTS[k] ?? '';
}

function sauvegarderConfig() {
  const u = utilisateurConnecte;
  if (!u) return;
  if (!magasinsList.length) { showToast('⚠️ Magasins non chargés — réessayez dans un instant', 'error'); chargerMagasins(); return; }
  const choisi = document.getElementById('cfg-magasin').value;
  const cle = 'cfg-magasin:' + u.matricule;
  if (choisi) localStorage.setItem(cle, choisi); else localStorage.removeItem(cle);
  const magasin = magasinParDefaut();
  ['ca-magasin', 'v-magasin'].forEach(id => {
    const sel = document.getElementById(id);
    const opt = [...sel.options].find(o => o.value && normNom(o.value) === normNom(magasin));
    if (opt) sel.value = opt.value;
  });
  onMagasinChange();
  majDestBadges();
  showToast('✅ Magasin par défaut enregistré', 'success');
  logAction('system', `Configuration enregistrée`, `Magasin par défaut : ${magasin || '—'}`);
}

function majDestBadges() {
  const magasin = getConfig('cfg-magasin');
  const vendeurId = getConfig('cfg-vendeur-id'), tdbId = getConfig('cfg-tdb-id'), driveId = getConfig('cfg-drive-folder');
  // Badge vente
  // Plus de badges "Envoi → TdB" — on ne garde que les alertes si la config est incomplète
  const bv = document.getElementById('dest-vente');
  if (bv) { bv.style.display = (!vendeurId || !tdbId) ? 'flex' : 'none'; if (!vendeurId || !tdbId) bv.innerHTML = 'Configuration incomplète'; }
  const bc = document.getElementById('dest-ca');
  if (bc) { bc.style.display = !tdbId ? 'flex' : 'none'; if (!tdbId) bc.innerHTML = 'ID TdB Manager manquant'; }
}


// ══ THÈME LIGHT / DARK ══
function toggleTheme() {
  const isLight = document.body.classList.toggle('light-mode');
  localStorage.setItem('theme', isLight ? 'light' : 'dark');
  updateThemeIcons(isLight);
  rethemerCharts();
}

function updateThemeIcons(isLight) {
  const moon = document.getElementById('theme-icon-moon');
  const sun  = document.getElementById('theme-icon-sun');
  if (!moon || !sun) return;
  moon.style.display = isLight ? 'none'  : 'block';
  sun.style.display  = isLight ? 'block' : 'none';
  const btn = document.getElementById('theme-toggle-btn');
  if (btn) btn.style.color = isLight ? '#d97706' : 'var(--muted)';
}

// Appliquer le thème sauvegardé
(function initTheme() {
  const saved = localStorage.getItem('theme');
  if (saved === 'light') {
    document.body.classList.add('light-mode');
    document.addEventListener('DOMContentLoaded', () => updateThemeIcons(true));
  }
})();

// ── Détection PWA standalone + fixe la hauteur réelle ──
(function fixPwaViewport() {
  const isPWA = (typeof window.matchMedia === 'function' && window.matchMedia('(display-mode: standalone)').matches)
             || window.navigator.standalone === true; // iOS
  if (isPWA) document.documentElement.classList.add('pwa-standalone');

  // Débloquer la rotation physique en PWA (le manifest peut verrouiller en portrait)
  if (screen.orientation && screen.orientation.unlock) {
    try { screen.orientation.unlock(); } catch(e) {}
  }

  function setVh() {
    const vh = window.innerHeight * 0.01;
    document.documentElement.style.setProperty('--real-vh', vh + 'px');
  }
  setVh();
  window.addEventListener('resize', setVh);
  window.addEventListener('orientationchange', () => setTimeout(setVh, 120));
})();

// ── MODE PAYSAGE ──
function toggleLandscape() {
  const isLandscape = document.body.classList.toggle('landscape-mode');
  localStorage.setItem('landscape_mode', isLandscape ? '1' : '0');
  const btn = document.getElementById('landscape-toggle-btn');
  if (btn) {
    btn.style.color = isLandscape ? 'var(--accent)' : 'var(--muted)';
    btn.classList.toggle('paysage-actif', isLandscape);
  }
  // Si on bascule sur l'écran vente, déclencher le top 10
  if (isLandscape && document.getElementById('screen-vente')?.classList.contains('active')) {
    buildTop10Produits();
    buildFiltresPaysage();
  }
}

// Appliquer le mode paysage sauvegardé
(function initLandscape() {
  if (localStorage.getItem('landscape_mode') === '1') {
    document.body.classList.add('landscape-mode');
    document.addEventListener('DOMContentLoaded', () => {
      const btn = document.getElementById('landscape-toggle-btn');
      if (btn) { btn.style.color = 'var(--accent)'; btn.classList.add('paysage-actif'); }
    });
  }
})();

function toggleMenu() {
  document.getElementById('hamburger-btn').classList.toggle('open');
  document.getElementById('nav-dropdown').classList.toggle('open');
}

function showScreen(name) {
  if (name !== 'gestion') _pinsVisibles = false;   // PINs de nouveau masqués dès qu'on quitte Gestion
  if (name === 'gestion') setTimeout(() => switchGestionTab(gestionTabActif), 50);
  document.querySelectorAll('.screen').forEach(s=>s.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.bnav-item').forEach(p=>p.classList.remove('active'));
  document.getElementById('screen-'+name)?.classList.add('active');
  document.body.dataset.ecran = name;   // la bulle de l'assistant s'efface sur les écrans de saisie
  const navEl = document.getElementById('nav-'+name);
  if (navEl) navEl.classList.add('active');
  const bnavEl = document.getElementById('bnav-'+name);
  if (bnavEl) bnavEl.classList.add('active');
  document.getElementById('hamburger-btn').classList.remove('open');
  document.getElementById('nav-dropdown').classList.remove('open');
  if (name==='home') initHome();
  if (name==='histo') {
    // Auto-filtrer collaborateur sur lui-même
    const u = utilisateurConnecte;
    const filtEmp = document.getElementById('filtre-employe');
    if (filtEmp && !(u?.isAdmin || u?.isManager) && u?.nomComplet) {
      filtEmp.innerHTML = `<option value="${esc(u.nomComplet)}">${esc(u.nomComplet)}</option>`;
    }
    chargerHistorique();
  }
  if (name==='tdb') chargerTdb();
  if (name==='ca') chargerCADuJour();
  if (name==='stock') chargerStocks();
  if (name==='vente') { chargerStocksVente(); if (catalogue.length===0) chargerCatalogue(); }
  if (name==='planning') chargerPlanning();
  // Nouvel essai si la liste n'a pas pu être chargée à l'ouverture (panne passagère)
  if ((name==='vente' || name==='config') && !magasinsList.length) chargerMagasins();
}

function initHome() {
  const u = utilisateurConnecte;
  if (!u) return;

  // Avatar + couleur selon rôle
  const initiales = u.isAdmin ? 'A' : ((u.prenom?.[0]||'')+(u.nom?.[0]||'')).toUpperCase();
  // Rôle : le libellé seul ; les couleurs viennent du CSS ([data-role])
  const roleCle = u.isAdmin ? 'admin' : u.isManager ? 'manager' : 'employe';
  const roleLabel = u.isAdmin ? 'Administrateur' : u.isManager ? 'Manager' : 'Collaborateur';

  const av = document.getElementById('home-avatar');
  const nom = document.getElementById('home-nom');
  const role = document.getElementById('home-role-badge');
  const date = document.getElementById('home-date');
  const mat = document.getElementById('home-matricule');

  if (av) { av.textContent = initiales; av.dataset.role = roleCle; }
  if (nom) nom.textContent = u.nomComplet || (u.prenom+' '+u.nom);
  if (role) { role.textContent = roleLabel; role.dataset.role = roleCle; }
  if (mat) mat.textContent = 'Matricule : ' + u.matricule;

  // Date du jour
  if (date) {
    const now = new Date();
    const jours = ['Dimanche','Lundi','Mardi','Mercredi','Jeudi','Vendredi','Samedi'];
    const mois = ['janvier','février','mars','avril','mai','juin','juillet','août','septembre','octobre','novembre','décembre'];
    date.textContent = jours[now.getDay()] + ' ' + now.getDate() + ' ' + mois[now.getMonth()] + ' ' + now.getFullYear();
  }

  // Grille de navigation selon le rôle
  const grid = document.getElementById('home-grid');
  if (!grid) return;

  const cartes = [
    { screen:'ca', icon:'cloture', label:'Fin de journée', sub:'Déclarer ma journée', always:true },
    { screen:'planning', icon:'planning', label:'Planning', sub:'Voir mes horaires', always:true },
    { screen:'stock', icon:'stock', label:'Stocks', sub:'Consulter les stocks', always:true },
    { screen:'histo', icon:'historique', label:'Historique', sub:'Consulter les données', always:true },
    { screen:'vente', icon:'vente', label:'Vente', sub:'Saisir une vente', always:true },
    { screen:'tdb', icon:'tdb', label:'Tableau de bord', sub:'Analyses et KPIs', managerOnly:true },
    { screen:'gestion', icon:'gestion', label:'Gestion', sub:'Collaborateurs, produits, magasins', managerOnly:true },
    { screen:'config', icon:'reglages', label:'Paramètres', sub:'Mon compte', always:true },
  ];

  grid.innerHTML = cartes
    .filter(c => c.always || (c.managerOnly && (u.isAdmin || u.isManager)))
    .map(c => `
      <div class="home-card ${c.managerOnly?'amber':''}" onclick="showScreen('${c.screen}')">
        <div class="home-card-icon">${icone(c.icon)}</div>
        <div>
          <div class="home-card-label">${c.label}</div>
          <div class="home-card-sub">${c.sub}</div>
        </div>
      </div>`).join('');
}

// ── Icônes au trait (SVG 24×24, couleur = currentColor) ──
// Remplacent les emojis : rendu identique sur tous les appareils, couleur pilotée par le CSS.
const ICONES = {
  vente:      '<circle cx="9" cy="20" r="1.4"/><circle cx="18" cy="20" r="1.4"/><path d="M2.5 3h2.6l2.4 11.2a1.5 1.5 0 0 0 1.5 1.2h8.6a1.5 1.5 0 0 0 1.5-1.2L20.5 7H6"/>',
  cloture:    '<rect x="5" y="4.5" width="14" height="16.5" rx="2.5"/><path d="M9 4.5v-.7a.8.8 0 0 1 .8-.8h4.4a.8.8 0 0 1 .8.8v.7M9 13.5l2.2 2.2 4-4.4"/>',
  planning:   '<rect x="3.5" y="5" width="17" height="15.5" rx="2.5"/><path d="M8 3v4M16 3v4M3.5 10h17"/>',
  stock:      '<path d="M12 3 4 7v10l8 4 8-4V7z"/><path d="m4 7 8 4 8-4M12 11v10"/>',
  historique: '<path d="M3.5 12a8.5 8.5 0 1 0 2.6-6.1L3.5 8.5"/><path d="M3.5 4v4.5H8M12 7.5V12l3 2"/>',
  tdb:        '<path d="M4 4v16h16"/><path d="M8.5 16v-5M13 16V8M17.5 16v-7"/>',
  gestion:    '<circle cx="9" cy="8" r="3.2"/><path d="M3 20a6 6 0 0 1 12 0M16 5.2a3.2 3.2 0 0 1 0 5.6M17.5 14.3A6 6 0 0 1 21 20"/>',
  reglages:   '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>',
  modifier:   '<path d="M4 20h4L19.5 8.5a2.1 2.1 0 0 0-3-3L5 17z"/><path d="m14.5 7.5 3 3"/>',
  supprimer:  '<path d="M4 7h16M9.5 7V4.5h5V7M6.5 7l.9 12.2a1.5 1.5 0 0 0 1.5 1.3h6.2a1.5 1.5 0 0 0 1.5-1.3L17.500 7M10 11v6M14 11v6"/>',
  oeil:       '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  cadenas:    '<rect x="5" y="10.5" width="14" height="10" rx="2.2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
  magasin:    '<path d="M4 10.5v9h16v-9"/><path d="M3 10 5 4.5h14L21 10a3 3 0 0 1-6 0 3 3 0 0 1-6 0 3 3 0 0 1-6 0z"/><path d="M10 19.5v-5h4v5"/>',
};
function icone(nom) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONES[nom] || ''}</svg>`;
}
// Icône « en ligne », à la taille du texte qui l'entoure (boutons, libellés)
function ic(nom) { return `<span class="ic">${icone(nom)}</span>`; }
// N'accepte que les liens http(s) : une valeur du Sheet ne doit jamais devenir un lien « javascript: »
function urlSure(u) { const v = String(u ?? '').trim(); return /^https?:\/\//i.test(v) ? v : '#'; }
// Retire les emojis d'un texte (les anciens messages et certaines valeurs du Sheet en contiennent)
const RE_EMOJI = /(?![✓✕])[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{2B00}-\u{2BFF}\u{23E9}-\u{23FF}]\uFE0F?/gu;
function sansEmoji(s) { return String(s ?? '').replace(RE_EMOJI, '').replace(/ {2,}/g, ' ').trim(); }

const TOOLTIPS = {
  vente: {
    titre: "Vente — Logiciel de caisse",
    texte: "Mode paysage : 3 colonnes POS. À GAUCHE (50%) le catalogue scrollable avec bouton Actualiser en haut — clic sur un produit pour l'ajouter au panier. AU MILIEU (25%) les filtres type et catégorie. À DROITE (25%) le panier : magasin, collaborateur, lignes produit, récap HT/TVA/TTC. Valider fixé en bas."
  },
  ca: {
    titre: "Fin de journée",
    texte: "Déclarez votre CA de fin de journée : saisissez les horaires de travail et les montants encaissés (CB, espèces, autres). Le récapitulatif des ventes du jour s'affiche automatiquement."
  },
  histo: {
    titre: "Historique",
    texte: "Consultez vos saisies de CA (onglet CA) et le détail de vos ventes par produit (onglet Ventes). Filtrez par période, magasin ou employé. Les managers peuvent modifier ou supprimer des ventes — le stock est ajusté automatiquement."
  },
  tdb: {
    titre: "Tableau de bord",
    texte: "Vue réservée aux managers. Vous ne voyez que les magasins de votre périmètre (colonne 'Autorisation manager magasin' de la base). Analysez les performances par magasin, collaborateur et produit. L'onglet Gestion permet d'exporter les données en Excel. L'onglet Rentabilité calcule la marge par magasin en tenant compte du CA déclaré, des coûts fixes et des salaires réels."
  },
  planning: {
    titre: "Planning",
    texte: "Consultez le planning de la semaine en cours. Déclarez vos disponibilités pour la semaine suivante. Les managers créent et publient le planning, puis peuvent effectuer une rotation pour passer au planning suivant."
  },
  config: {
    titre: "Paramètres",
    texte: "Configurez votre magasin et votre nom par défaut. Les IDs Google Sheets permettent à l'application de se connecter aux bonnes bases de données. Ces paramètres sont sauvegardés sur cet appareil."
  },
  stock: {
    titre: "Stocks",
    texte: "Consultez les stocks de votre magasin. 'État des stocks' permet de saisir les quantités actuelles — les produits déjà en stock apparaissent pré-remplis en haut. 'Transfert' déplace des produits entre magasins. 'Commande' envoie une demande de réapprovisionnement aux managers."
  }
};

function showTooltip(key) {
  const t = TOOLTIPS[key] || TOOLTIPS['ca'];
  document.getElementById('tooltip-titre').textContent = t.titre;
  document.getElementById('tooltip-texte').textContent = t.texte;
  document.getElementById('tooltip-overlay').classList.add('show');
}
function hideTooltip() { document.getElementById('tooltip-overlay').classList.remove('show'); }

// ══════════════════════════════════════════════════════════════
// PLANNING — utilitaires dates
// ══════════════════════════════════════════════════════════════
function getLundiSemaine(offset=0) {
  const now = new Date();
  const day = now.getDay(); // 0=dim,1=lun...6=sam
  const diffToLundi = (day === 0) ? -6 : 1 - day;
  const lundi = new Date(now);
  lundi.setDate(now.getDate() + diffToLundi + offset * 7);
  lundi.setHours(0,0,0,0);
  return lundi;
}

function formatDateCourt(d) {
  return d.toLocaleDateString('fr-FR',{day:'2-digit',month:'2-digit'});
}

function getDatesSeamaine(lundiDate) {
  return Array.from({length:7},(_,i)=>{
    const d = new Date(lundiDate);
    d.setDate(lundiDate.getDate()+i);
    return d;
  });
}

const JOURS_COURT = ['Lun','Mar','Mer','Jeu','Ven','Sam','Dim'];

// ── État planning ──
let planningCurrentData = null;
let planningNextData = null;
let planningEditData = {}; // {magasin: [j0..j6 nom]}
let planningEditTab = 'next'; // 'current' ou 'next'
let currentPlanningTab = 'current';
let magasinsList = [];

function isManager() {
  return utilisateurConnecte?.isAdmin || utilisateurConnecte?.isManager || false;
}

// ══════════════════════════════════════════════════════════════
// 🔐 PÉRIMÈTRE MAGASINS — colonne V "Autorisation manager magasin"
//   "TOUS"                  → tous les magasins (présents et futurs)
//   "Mag A, Mag B"          → uniquement ces magasins
//   vide + manager          → magasin principal seulement
//   non-manager             → magasin principal seulement
// ══════════════════════════════════════════════════════════════
const MOT_CLE_TOUS = 'TOUS';

// Liste des magasins réels (exclut le mot-clé TOUS présent dans l'onglet Magasin)
function tousMagasinsReels() {
  return (magasinsList || []).filter(m => m && normNom(m) !== normNom(MOT_CLE_TOUS));
}

function magasinsAutorises(user = utilisateurConnecte) {
  const tous = tousMagasinsReels();
  if (!user) return [];

  const principal = (user.magasinPrincipal || '').trim();
  const autorisation = (user.autorisationMagasins || '').trim();

  // Non-manager → périmètre de CONSULTATION limité à son magasin principal.
  // ⚠️ Ceci ne concerne QUE la lecture des données (historique, filtres).
  //    Pour la SAISIE (vente, fin de journée), tous les magasins sont
  //    proposés à chacun — voir magasinsPourSaisie().
  if (!user.isManager && !user.isAdmin) {
    return principal ? [principal] : [];
  }

  // Manager avec "TOUS" → accès total
  if (autorisation.toUpperCase() === MOT_CLE_TOUS) return tous;

  // Manager avec une liste explicite → filtrer (matching normalisé)
  if (autorisation) {
    const noms = autorisation.split(',').map(s => s.trim()).filter(Boolean);
    const demandes = noms.map(s => normNom(s));
    // ⚠️ Si magasinsList n'est pas encore chargée (race condition au démarrage),
    //    on retourne les noms bruts de la colonne V plutôt qu'un tableau vide.
    const filtres = tous.length
      ? tous.filter(m => demandes.includes(normNom(m)))
      : noms;
    // Toujours inclure son magasin principal s'il n'y est pas déjà
    if (principal && !filtres.some(m => normNom(m) === normNom(principal))) {
      filtres.push(principal);
    }
    return filtres;
  }

  // Manager sans autorisation définie → magasin principal seulement (prudent)
  if (principal) return [principal];
  // Manager sans magasin principal NI autorisation → aucun accès (config à corriger)
  console.warn('⚠️ Manager sans périmètre défini (colonne V vide et pas de magasin principal) :', user.matricule || user.nomComplet);
  return [];
}

// ══════════════════════════════════════════════════════════════
// 🔐 Enrichit utilisateurConnecte avec la colonne V du sheet.
//    Nécessaire tant que api/login.js ne renvoie pas ce champ dans le JWT
//    (il lit A2:P500 et s'arrête donc avant la colonne V).
// ══════════════════════════════════════════════════════════════
let _perimetreCharge = false;

async function chargerPerimetreUtilisateur(force = false) {
  if (!utilisateurConnecte) return;
  if (_perimetreCharge && !force) return;
  // Si le serveur a déjà fourni le champ, rien à faire
  if (utilisateurConnecte.autorisationMagasins !== undefined
      && utilisateurConnecte.autorisationMagasins !== '') {
    _perimetreCharge = true;
    return;
  }
  // L'admin voit tout par définition
  if (utilisateurConnecte.isAdmin) {
    utilisateurConnecte.autorisationMagasins = 'TOUS';
    _perimetreCharge = true;
    return;
  }
  try {
    const dbId = getConfig('cfg-db-id');
    const rows = await sheetsGet(dbId, 'Collaborateurs (à mettre à jour)!A2:V500');
    const matU = normNom(utilisateurConnecte.matricule || '');
    const ligne = rows.find(r => normNom(r[2] || '') === matU);
    if (ligne) {
      utilisateurConnecte.autorisationMagasins = (ligne[21] || '').trim();
      // Rafraîchir aussi le magasin principal (col P) au cas où il aurait changé
      if (!utilisateurConnecte.magasinPrincipal) {
        utilisateurConnecte.magasinPrincipal = (ligne[15] || '').trim();
      }
      // Mettre à jour la session chiffrée
      try { await _CRYPTO.setSecure('session_user', JSON.stringify(utilisateurConnecte)); } catch(e) {}
      console.log('Périmètre chargé :', utilisateurConnecte.autorisationMagasins || '(vide)');
    }
    _perimetreCharge = true;
  } catch(e) {
    console.warn('chargerPerimetreUtilisateur:', e.message);
  }
}

// Remplit un <select> de magasins à partir du périmètre autorisé.
// ⚠️ Ne jamais construire ces listes depuis les données : si aucune vente
//    n'existe encore sur un magasin, il disparaîtrait du menu.
async function remplirSelectMagasinsPerimetre(selectId, valeurCourante = '', labelTous = 'Tous les magasins') {
  const sel = document.getElementById(selectId);
  if (!sel) return;
  // ⚠️ S'assurer que le périmètre et la liste des magasins sont chargés
  await chargerPerimetreUtilisateur();
  if (!magasinsList.length) {
    try { await chargerMagasinsPromise(); } catch(e) { console.warn('chargerMagasins:', e); }
  }
  const mags = magasinsAutorises();
  sel.innerHTML = `<option value="">${labelTous}</option>` +
    mags.map(m => `<option value="${esc(m)}"${normNom(m)===normNom(valeurCourante)?' selected':''}>${esc(m)}</option>`).join('');
}

// ══════════════════════════════════════════════════════════════
// 🏪 MAGASINS POUR LA SAISIE — vente et fin de journée
//    Tout collaborateur peut enregistrer dans N'IMPORTE QUEL magasin :
//    remplacement, renfort ponctuel, événement… Aucune configuration n'est
//    nécessaire dans le sheet.
//    À ne pas confondre avec magasinsAutorises(), qui régit la CONSULTATION
//    des données (historique, tableau de bord, gestion) et reste restreinte.
// ══════════════════════════════════════════════════════════════
function magasinsPourSaisie() {
  return tousMagasinsReels();
}

// Le user a-t-il accès à tous les magasins ?
function aAccesTousMagasins(user = utilisateurConnecte) {
  return (user?.autorisationMagasins || '').trim().toUpperCase() === MOT_CLE_TOUS;
}

// Vérifie l'accès à un magasin donné
function peutVoirMagasin(magasin, user = utilisateurConnecte) {
  if (!magasin) return true; // "tous" / vide = pas de restriction sur la ligne
  if (aAccesTousMagasins(user)) return true;
  return magasinsAutorises(user).some(m => normNom(m) === normNom(magasin));
}

// ── Tab switch ──
function switchPlanningTab(tab) {
  currentPlanningTab = tab;
  document.getElementById('ptab-current').classList.toggle('active', tab==='current');
  document.getElementById('ptab-next').classList.toggle('active', tab==='next');
  document.getElementById('planning-current').style.display = tab==='current' ? 'block' : 'none';
  document.getElementById('planning-next').style.display = tab==='next' ? 'block' : 'none';
  // Zone manager visible sur les 2 onglets pour les managers
  const mz = document.getElementById('manager-zone');
  const btnsCurrent = document.getElementById('manager-btns-current');
  const btnsNext = document.getElementById('manager-btns-next');
  const rotZ = document.getElementById('rotation-zone');
  if (mz) mz.style.display = isManager() ? 'block' : 'none';
  if (btnsCurrent) btnsCurrent.style.display = (tab==='current' && isManager()) ? 'block' : 'none';
  if (btnsNext) btnsNext.style.display = (tab==='next' && isManager()) ? 'block' : 'none';
  if (rotZ) rotZ.style.display = (tab==='current' && isManager()) ? 'block' : 'none';
  // Fermer l'éditeur si on change d'onglet
  const editeur = document.getElementById('planning-editeur');
  if (editeur) editeur.style.display = 'none';
  const dates = getDatesSeamaine(getLundiSemaine(tab === 'next' ? 1 : 0));
  document.getElementById('planning-semaine-label').textContent =
    `Semaine du ${formatDateCourt(dates[0])} au ${formatDateCourt(dates[6])}`;
  if (tab==='next' && !planningNextData) chargerPlanningTab('next');
}

// NOTE : l'ancienne version de toggleDispoForm (select unique #dispo-magasin, qui
// n'existe plus) a été supprimée (V2.0.3) ; la version multi-lignes est plus bas.

// ── Chargement principal ──
async function chargerPlanning() {
  // Purge des dispos si on a changé de semaine (tous les jours, tous les utilisateurs)
  await purgerDisposSiNouvelleSemaine();
  // Rotation du planning si la semaine a changé (n'importe quel jour, écriture par un manager)
  await verifierRotation();
  await chargerPlanningTab('current');
  planningNextData = null;   // « Actualiser » doit aussi relire la semaine suivante
  // Initialiser les boutons manager via switchPlanningTab
  switchPlanningTab(currentPlanningTab || 'current');
}

// Ce nom du planning est-il l'utilisateur connecté ? Nom complet (ordre indifférent)
// ou prénom seul — jamais un collègue qui a simplement le même prénom.
function estMoiPlanning(nom) {
  const monNom = utilisateurConnecte?.nomComplet || '';
  if (!monNom || !normNom(nom)) return false;
  return normNomComplet(nom) === normNomComplet(monNom) ||
         normNom(nom) === normNom(utilisateurConnecte.prenom || monNom.split(' ')[0]);
}

async function chargerPlanningTab(tab) {
  const tdbId = getConfig('cfg-tdb-id');
  const containerId = `planning-container-${tab}`;
  const container = document.getElementById(containerId);
  container.innerHTML = '<div style="text-align:center;color:var(--muted);padding:30px"><div class="spinner" style="color:var(--accent)"></div></div>';

  try {
    // G1:N50 = semaine en cours, Y1:AF50 = semaine suivante — seulement si l'en-tête
    // de la grille correspond bien à la semaine affichée (sinon : semaine vide)
    const allRows = await lireGrilleSemaine(tdbId, tab);

    // Calcul dates de la semaine affichée
    const offset = tab==='current' ? 0 : 1;
    const lundi = getLundiSemaine(offset);
    const dates = getDatesSeamaine(lundi);

    if (allRows.length < 2) {
      container.innerHTML = '<div style="text-align:center;color:var(--muted);padding:30px">Aucun planning publié pour cette semaine</div>';
      if (tab==='current') planningCurrentData = null;
      else planningNextData = null;
      return;
    }

    const dataRows = allRows.slice(1);
    const norm = s => (s||'').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g,'').trim();

    let planning = dataRows
      .filter(r => (r[0]||'').trim())
      .map(r => ({
        magasin: (r[0]||'').trim(),
        jours: Array.from({length:7},(_,i) => (r[i+1]||'').trim())
      }))
      // Magasin sans personne sur toute la semaine : masqué en consultation (et dans
      // l'export PDF) pour tout le monde. Il reste dans le Sheet et réapparaît dans
      // l'éditeur (« Modifier le planning ») pour que le manager puisse l'affecter.
      .filter(p => p.jours.some(j => j));

    // 🔐 Restreindre au périmètre autorisé (les managers restreints ne voient
    //    que leurs magasins ; les non-managers gardent la vue complète pour
    //    connaître les plannings de leurs collègues). Avant la mise en mémoire : l'export PDF s'en sert.
    if (isManager() && !aAccesTousMagasins()) {
      planning = planning.filter(p => peutVoirMagasin(p.magasin));
    }

    if (tab==='current') planningCurrentData = planning;
    else planningNextData = planning;

    if (!planning.length) {
      container.innerHTML = '<div style="text-align:center;color:var(--muted);padding:30px">Aucun collaborateur planifié cette semaine</div>';
      return;
    }

    // Construire l'affichage avec dates
    container.innerHTML = planning.map(p => {
      const estMonMagasin = p.jours.some(j =>
        (j||'').split('|').some(n => estMoiPlanning(n))
      );
      return `<div class="planning-row ${estMonMagasin?'moi':''}">
        <div class="planning-magasin">${icone('magasin')}<span>${esc(p.magasin)}</span></div>
        <div class="planning-jours-grid">
          ${p.jours.map((employe, i) => {
            // Vérifier si le collaborateur connecté est dans cette case
            // La case peut contenir "Prénom Nom" ou "Prénom1|Prénom2" (séparés par pipe dans le sheet)
            // Splitter par | pour récupérer les 2 collaborateurs
            const nomsCellule = employe ? employe.split('|').map(n=>n.trim()).filter(Boolean) : [];
            const estMoi = nomsCellule.some(estMoiPlanning);
            // "Pierre Dupont" → "Pierre D."
            const fmtNom = n => {
              const parts = n.trim().split(' ');
              return parts.length === 1 ? parts[0] : parts[0] + ' ' + parts[parts.length-1][0] + '.';
            };
            return `<div class="jour-cell ${employe?'has-staff':''} ${estMoi?'moi':''} ${nomsCellule.length>1?'two-staff':''}">
              <div class="jour-label">${JOURS_COURT[i]}</div>
              <div class="jour-date">${formatDateCourt(dates[i])}</div>
              ${nomsCellule.length > 0 ? `<div class="jour-staff ${estMoi?'moi-style':''}">
                ${nomsCellule.map((n,idx) => `<span class="${idx===0?'staff-1':'staff-2'}">${esc(fmtNom(n))}</span>`).join('')}
              </div>` : ''}
            </div>`;
          }).join('')}
        </div>
      </div>`;
    }).join('');

  } catch(e) {
    container.innerHTML = `<div class="card"><p style="color:var(--danger)">${esc(e.message)}</p></div>`;
    showToast('❌ Planning: '+e.message,'error');
  }
}

// ── Disponibilités ──
// ── Manager : charger les disponibilités reçues ──
async function chargerDisponibilites() {
  const tdbId = getConfig('cfg-tdb-id');
  const container = document.getElementById('dispo-recues');
  container.innerHTML = '<div class="spinner" style="color:var(--accent)"></div>';
  try {
    // Nouvelle semaine ? On remet à zéro avant de lire (appareil resté ouvert depuis dimanche…)
    await purgerDisposSiNouvelleSemaine();
    // Et on ne prend en compte que les dispos déclarées cette semaine
    const rows = filtrerDisposSemaineCourante(await sheetsGet(tdbId, 'Planning!A2:D500')).filter(r=>r[1]);

    // Garder TOUTES les lignes (une personne peut avoir plusieurs magasins)
    // Mais on déduplique par personne+magasin (garder la plus récente)
    const vus = {};
    rows.forEach(r => { vus[`${r[1]}|${r[2]}`] = r; });
    const dispos = Object.values(vus);

    if (!dispos.length) { container.innerHTML='<p style="color:var(--muted);font-size:.82rem">Aucune disponibilité reçue.</p>'; return; }

    container.innerHTML = `<div style="font-size:.78rem;color:var(--muted);margin-bottom:8px">${dispos.length} réponse(s) reçue(s) :</div>` +
      dispos.map(r=>`<div style="background:var(--surface);border-radius:8px;padding:8px 10px;margin-bottom:6px;font-size:.78rem">
        <strong>${esc(r[1]||'—')}</strong> — ${esc(r[2]||'—')}<br>
        <span style="color:var(--accent)">${esc(r[3]||'—')}</span>
      </div>`).join('');

    // Stocker pour la génération
    window._dispos = dispos;
  } catch(e) { container.innerHTML=`<p style="color:var(--danger)">${esc(e.message)}</p>`; }
}

// ── Manager : générer proposition automatique ──
async function genererProposition() {
  const dispos = window._dispos || [];
  if (!dispos.length) { showToast('⚠️ Charge les disponibilités d\'abord','error'); return; }

  const joursMap = {lundi:0,mardi:1,mercredi:2,jeudi:3,vendredi:4,samedi:5,dimanche:6};
  const norm = s => (s||'').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g,'').trim();

  // Construire disponibilités {nom, magasin, jours:[0..6]}
  // Si un collaborateur a mis plusieurs magasins (ex: "Grasse, Nice"),
  // on crée une entrée par magasin
  const parsed = [];
  dispos.forEach(r => {
    const nom = r[1]||'';
    const jours = (r[3]||'').split(',').map(j=>joursMap[normNom(j.trim())]).filter(j=>j!==undefined);
    const magasins = (r[2]||'').split(',').map(m=>m.trim()).filter(Boolean);
    magasins.forEach(magasin => {
      parsed.push({ nom, magasin, jours });
    });
  });

  // Récupérer liste magasins
  const magasins = [...new Set(parsed.map(p=>p.magasin))];

  // Récupérer la liste complète des magasins (depuis magasinsList chargé au démarrage)
  const tousMagasins = magasinsList.length ? magasinsList : [...new Set(parsed.map(p=>p.magasin))];

  // Initialiser grille vide : {magasin: ['',...x7]}
  const grille = {};
  tousMagasins.forEach(m => { grille[m] = Array(7).fill(''); });

  // Règles : max 2 par magasin par jour, 1 vendeur = 1 seul magasin par jour
  const vendeurJour = {}; // {normNom(nom)_jour: true}

  // Mélanger pour équité
  const shuffled = [...parsed].sort(()=>Math.random()-0.5);

  shuffled.forEach(({nom, magasin, jours}) => {
    // Vérif que ce magasin existe dans notre grille
    if (!grille[magasin]) grille[magasin] = Array(7).fill('');
    jours.forEach(j => {
      const vendeurKey = `${normNom(nom)}_${j}`;
      // Collaborateur déjà affecté ce jour quelque part ?
      if (vendeurJour[vendeurKey]) return;
      // Max 2 par magasin ce jour ?
      const staffCeJour = grille[magasin][j].split('|').filter(Boolean);
      if (staffCeJour.length >= 2) return;
      // Affecter
      grille[magasin][j] = staffCeJour.length ? grille[magasin][j]+'|'+nom : nom;
      vendeurJour[vendeurKey] = true;
    });
  });

  planningEditTab = 'next';
  planningEditData = grille;
  const labelEl = document.getElementById('editeur-label');
  if (labelEl) labelEl.textContent = 'Proposition générée — modifiez puis publiez (S+1)';
  const btnP = document.getElementById('btn-publier');
  if (btnP) btnP.textContent = 'Publier S+1';
  await afficherEditeur(grille, tousMagasins, 'next');
  showToast('⚡ Proposition générée','success');
}

async function editerPlanningExistant(tab) {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) { showToast('⚠️ ID TdB manquant','error'); return; }
  planningEditTab = tab;
  demanderToken(() => _editerPlanningExistant(tab));
}

async function _editerPlanningExistant(tab) {
  const tdbId = getConfig('cfg-tdb-id');

  try {
    showToast('⏳ Chargement…','info');

    // 1. Lire le planning depuis le sheet
    // Grille d'une autre semaine (périmée) → ignorée : l'éditeur part d'une grille vierge
    const vals = await lireGrilleSemaine(tdbId, tab);

    // 2. Reconstruire la grille
    const grille = {};
    const magasins = [];
    const dataRows = vals.length > 1 ? vals.slice(1) : vals; // skip header si présent
    dataRows.forEach(row => {
      const mag = (row[0]||'').trim();
      if (!mag || mag === 'Magasin/Jour') return;
      grille[mag] = Array.from({length:7}, (_,i) => (row[i+1]||'').trim());
      magasins.push(mag);
    });

    // Planning vide → grille vierge (message), puis dans tous les cas : ajouter les
    // magasins connus absents de la grille, pour que le manager voie TOUS les magasins
    // (y compris ceux masqués en consultation faute de personne affectée).
    if (!magasins.length) showToast('ℹ️ Planning vide — grille vierge créée','info');
    if (!magasinsList.length) await chargerMagasins();
    magasinsList.forEach(m => {
      if (grille[m]) return;
      grille[m] = Array(7).fill('');
      magasins.push(m);
    });

    planningEditData = grille;

    // 3. Label et bouton
    const label = document.getElementById('editeur-label');
    if (label) label.textContent = tab === 'current'
      ? 'Planning en cours — modifiez puis sauvegardez'
      : 'Planning S+1 — modifiez puis publiez';
    const btnPublier = document.getElementById('btn-publier');
    if (btnPublier) btnPublier.textContent = tab === 'current' ? 'Sauvegarder' : 'Publier S+1';

    // 4. Afficher l'éditeur avec les bonnes dates
    await afficherEditeur(grille, magasins, tab);
    masquerAttente();

  } catch(e) { showToast('❌ '+e.message,'error'); console.error(e); }
}

function annulerEdition() {
  document.getElementById('planning-editeur').style.display = 'none';
  document.getElementById('planning-edit-container').innerHTML = '';
  planningEditData = {};
}

async function afficherEditeur(grille, magasins, tab='next') {
  // Dates selon l'onglet édité
  const lundi = getLundiSemaine(tab === 'current' ? 0 : 1);
  const dates = getDatesSeamaine(lundi);
  const editContainer = document.getElementById('planning-edit-container');
  // Toute l'équipe, plus les noms des dispos reçues, sans doublon
  if (!collaborateurs.length) await chargerCollaborateurs();
  const allNoms = [];
  [...collaborateurs.map(c=>c.nomComplet), ...(window._dispos||[]).map(r=>r[1])].filter(Boolean).forEach(n => {
    if (!allNoms.some(x => normNomComplet(x) === normNomComplet(n))) allNoms.push(n);
  });
  const alerteEquipe = collaborateurs.length ? '' :
    `<p style="color:var(--danger);font-size:.78rem;margin-bottom:8px">Liste des collaborateurs indisponible — seuls les noms des disponibilités reçues sont proposés.</p>`;

  // magasins = liste des magasins (clés de grille)
  editContainer.innerHTML = alerteEquipe + magasins.map(mag => {
    const joursGrille = grille[mag] || Array(7).fill('');
    return `<div style="margin-bottom:14px;background:var(--surface);border-radius:10px;padding:10px">
      <div class="planning-edit-magasin">${icone('magasin')}<span>${esc(mag)}</span></div>
      <div class="planning-edit-row">
        ${Array.from({length:7},(_,i)=>{
          const vals = joursGrille[i] ? joursGrille[i].split('|') : [];
          const val1 = (vals[0]||'').trim();
          const val2 = (vals[1]||'').trim();
          // Trouver le nom exact dans allNoms (tolérant aux différences d'ordre)
          const findNom = v => {
            if (!v) return '';
            const vn = normNom(v);
            return allNoms.find(n => normNom(n)===vn) ||
                   allNoms.find(n => vn.split(' ').every(p=>normNom(n).includes(p))) ||
                   v;
          };
          const match1 = findNom(val1);
          const match2 = findNom(val2);
          const mkOpt = (n,match) => {
            const p=n.split(' ');
            const label=p[0]+(p.length>1?' '+p[p.length-1][0]+'.':'');
            return `<option value="${esc(n)}" ${normNom(n)===normNom(match)?'selected':''}>${esc(label)}</option>`;
          };
          // Personne publiée mais retirée de la liste : proposée quand même, sinon la case semblait vide
          const nomsPour = match => match && !allNoms.some(n => normNom(n)===normNom(match)) ? [...allNoms, match] : allNoms;
          return `<div>
            <div style="font-size:.72rem;color:var(--muted);text-align:center;margin-bottom:3px">${JOURS_COURT[i]}<br><span style="font-family:var(--font-num)">${formatDateCourt(dates[i])}</span></div>
            <select onchange="updatePlanningEdit(${JSON.stringify(mag).replace(/"/g,'&quot;')},${i},this.value,0)" style="width:100%;background:var(--card);border:1px solid var(--border);color:var(--text);border-radius:5px;padding:2px;font-size:.72rem;margin-bottom:2px;outline:none">
              <option value="">—</option>
              ${nomsPour(match1).map(n=>mkOpt(n,match1)).join('')}
            </select>
            <select onchange="updatePlanningEdit(${JSON.stringify(mag).replace(/"/g,'&quot;')},${i},this.value,1)" style="width:100%;background:var(--card);border:1px solid var(--border);color:var(--accent2);border-radius:5px;padding:2px;font-size:.72rem;outline:none">
              <option value="">—</option>
              ${nomsPour(match2).map(n=>mkOpt(n,match2)).join('')}
            </select>
          </div>`;
        }).join('')}
      </div>
    </div>`;
  }).join('');

  document.getElementById('planning-editeur').style.display='block';
}

function updatePlanningEdit(magasin, jourIndex, nom, slot) {
  if (!planningEditData[magasin]) planningEditData[magasin] = Array(7).fill('');
  const vals = (planningEditData[magasin][jourIndex]||'').split('|');
  vals[slot] = nom;
  // Reconstruire : filtrer les vides sauf si les deux sont vides
  planningEditData[magasin][jourIndex] = vals.filter((v,i)=>v||i===0).join('|').replace(/\|$/, '');
}

// ── Manager : publier le planning ──
async function publierPlanning() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId || !Object.keys(planningEditData).length) { showToast('⚠️ Rien à publier','error'); return; }

  // Même personne dans plusieurs magasins le même jour : prévenir, sans bloquer
  const doublons = [];
  JOURS_COURT.forEach((jour, i) => {
    const affectations = {};
    Object.entries(planningEditData).forEach(([mag, jours]) => (jours[i]||'').split('|').forEach(n => {
      const cle = normNomComplet(n);
      if (!cle) return;
      if (!affectations[cle]) affectations[cle] = { nom: n.trim(), mags: new Set() };
      affectations[cle].mags.add(mag);
    }));
    Object.values(affectations).filter(a => a.mags.size > 1)
      .forEach(a => doublons.push(`${jour} : ${a.nom} (${[...a.mags].join(', ')})`));
  });
  if (doublons.length && !await confirmer('Même personne dans plusieurs magasins le même jour :\n' + doublons.join('\n'), { ok:'Publier quand même' })) return;

  demanderToken(async () => {
    try {
      showToast('⏳ Publication…','info');
      const magasins = Object.keys(planningEditData);
      const isCurrentTab = planningEditTab === 'current';

      // Dates selon l'onglet édité
      const lundi = getLundiSemaine(isCurrentTab ? 0 : 1);
      const dates = getDatesSeamaine(lundi);

      // Header + données
      const headerRow = ['Magasin/Jour', ...JOURS_COURT.map((j,i)=>`${j} ${formatDateCourt(dates[i])}`)];
      const dataRows = magasins.map(mag => [mag, ...Array.from({length:7},(_,i)=>planningEditData[mag][i]||'')]);
      const values = [headerRow, ...dataRows];

      // Plage cible selon l'onglet : current=G1:N13, next=Y1:AF13
      // Toute la plage (50 lignes) est réécrite : les lignes d'un magasin retiré sont effacées
      const plage = isCurrentTab ? 'Planning!G1:N50' : 'Planning!Y1:AF50';

      await sheetsPut(tdbId, plage, grillePleine(values));

      const msg = isCurrentTab ? 'Planning en cours mis à jour !' : 'Planning S+1 publié !';
      showToast(msg,'success');

      // Ne pas annoncer à l'auteur son propre planning
      localStorage.removeItem(clePlanningVu());

      // Fermer l'éditeur et recharger
      annulerEdition();
      if (isCurrentTab) {
        planningCurrentData = null;
        chargerPlanningTab('current');
      } else {
        planningNextData = null;
        chargerPlanningTab('next');
      }
    } catch(e) { showToast('❌ '+e.message,'error'); }
  });
}

// ── Clé de semaine ISO : "2026-S23" ──
function cleSemaineCourante(d = new Date()) {
  const date = new Date(d.getFullYear(), d.getMonth(), d.getDate());
  // Jeudi de la semaine courante détermine l'année ISO
  const jour = (date.getDay() + 6) % 7;           // lundi=0 … dimanche=6
  date.setDate(date.getDate() - jour + 3);        // jeudi de cette semaine
  const anneeISO = date.getFullYear();
  const premierJeudi = new Date(anneeISO, 0, 4);
  const jourPJ = (premierJeudi.getDay() + 6) % 7;
  premierJeudi.setDate(premierJeudi.getDate() - jourPJ + 3);
  const numSemaine = 1 + Math.round((date - premierJeudi) / (7 * 24 * 3600 * 1000));
  return anneeISO + '-S' + String(numSemaine).padStart(2, '0');
}

// ── Purge automatique des disponibilités à chaque nouvelle semaine ──
// Indépendante de la rotation du planning : fonctionne pour TOUS les utilisateurs,
// n'importe quel jour, et le marqueur est stocké dans le Sheet (partagé entre appareils).
// ⚠️ L'onglet Planning n'a que 32 colonnes (A→AF) : l'ancien marqueur AJ1 était hors
//    grille, Google refusait la lecture et la purge n'a jamais eu lieu (dispos de la
//    semaine passée reprises). F1 est une colonne libre entre les dispos (A:D) et le
//    planning en cours (G:N).
const CELLULE_MARQUEUR_SEMAINE = 'Planning!F1';

// Semaine ISO d'une ligne de dispo, d'après son horodatage en colonne A
// ("17/10/2026 10:15:30", format fr-FR). null si illisible.
function semaineDeLaDispo(row) {
  const m = String(row?.[0] || '').match(/(\d{2})\/(\d{2})\/(\d{4})/);
  if (!m) return null;
  return cleSemaineCourante(new Date(+m[3], +m[2] - 1, +m[1]));
}

// Ne garde que les dispos déclarées cette semaine : même si la purge n'a pas encore
// tourné (appareil resté ouvert, erreur Sheet…), une semaine passée n'est jamais
// affichée ni prise en compte. Les lignes sans date lisible sont conservées.
function filtrerDisposSemaineCourante(rows) {
  const semaine = cleSemaineCourante();
  return (rows || []).filter(r => { const s = semaineDeLaDispo(r); return !s || s === semaine; });
}

let _purgeDisposEnCours = null;
async function purgerDisposSiNouvelleSemaine() {
  // Un seul passage à la fois (chargerPlanning et envoyerDisponibilites peuvent se croiser)
  if (_purgeDisposEnCours) return _purgeDisposEnCours;
  _purgeDisposEnCours = _purgerDisposSiNouvelleSemaine().finally(() => { _purgeDisposEnCours = null; });
  return _purgeDisposEnCours;
}

async function _purgerDisposSiNouvelleSemaine() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) return;

  const semaineActuelle = cleSemaineCourante();

  try {
    // 1. Lire le marqueur de la dernière purge
    const marq = await sheetsGet(tdbId, CELLULE_MARQUEUR_SEMAINE);
    const derniereSemaine = (marq?.[0]?.[0] || '').toString().trim();

    // 2. Même semaine → rien à faire
    if (derniereSemaine === semaineActuelle) return;

    // 3. Nouvelle semaine → purger les disponibilités
    await sheetsClear(tdbId, 'Planning!A2:D500');
    await sheetsPut(tdbId, CELLULE_MARQUEUR_SEMAINE, [[semaineActuelle]]);

    // 4. Rafraîchir l'affichage si la zone est visible
    window._dispos = [];
    const container = document.getElementById('dispo-recues');
    if (container) {
      container.innerHTML = '<div style="text-align:center;color:var(--muted);padding:20px;font-size:.8rem">Aucune disponibilité pour cette semaine</div>';
    }

    console.log('Disponibilités purgées — nouvelle semaine :', semaineActuelle);
    if (isManager()) {
      logAction('system', 'Disponibilités purgées', 'Nouvelle semaine : ' + semaineActuelle);
    }
  } catch(e) {
    console.warn('purgerDisposSiNouvelleSemaine:', e);
    // Jamais en silence : un manager doit savoir que les dispos n'ont pas été remises à zéro
    if (isManager()) showToast('⚠️ Remise à zéro des disponibilités impossible : ' + e.message, 'error');
  }
}

// ── Semaine d'une grille de planning ──
// Les grilles G1:N50 (en cours), P1:W50 (S-1) et Y1:AF50 (S+1) ne stockent pas leur semaine,
// mais publierPlanning écrit un en-tête daté : ['Magasin/Jour', 'Lun 26/10', 'Mar 27/10', …].
// On en déduit la semaine ISO (année = celle qui place la date au plus près d'aujourd'hui).
// null si l'en-tête n'est pas daté (grille ancienne ou saisie à la main).
function semaineDeLaGrille(rows, ref = new Date()) {
  const m = String(rows?.[0]?.[1] || '').match(/(\d{1,2})\/(\d{1,2})/);
  if (!m) return null;
  const jour = +m[1], mois = +m[2] - 1;
  let meilleure = null;
  for (const annee of [ref.getFullYear() - 1, ref.getFullYear(), ref.getFullYear() + 1]) {
    const d = new Date(annee, mois, jour);
    if (!meilleure || Math.abs(d - ref) < Math.abs(meilleure - ref)) meilleure = d;
  }
  return cleSemaineCourante(meilleure);
}

// Lit la grille de la semaine affichée par l'onglet ('current' = S, 'next' = S+1).
// Une grille dont l'en-tête désigne une AUTRE semaine est ignorée → une nouvelle semaine
// démarre toujours vide, même si la rotation n'a pas encore eu lieu (bug du 25/10/2026 :
// l'ancienne S+1 s'affichait sous les dates de la nouvelle semaine).
// Grille sans en-tête daté : renvoyée telle quelle (comportement historique).
async function lireGrilleSemaine(tdbId, tab) {
  const attendue = cleSemaineCourante(getLundiSemaine(tab === 'current' ? 0 : 1));
  const rows = await sheetsGet(tdbId, tab === 'current' ? 'Planning!G1:N50' : 'Planning!Y1:AF50');
  const semaine = semaineDeLaGrille(rows);
  if (!semaine || semaine === attendue) return rows;
  if (tab === 'current') {
    // Rotation pas encore faite : la grille de la semaine en cours est encore en S+1
    const next = await sheetsGet(tdbId, 'Planning!Y1:AF50');
    if (semaineDeLaGrille(next) === attendue) return next;
  }
  return [];
}

// ── Rotation automatique dès que la semaine a changé ──
// Avant (≤ V2.0.2) : seulement le lundi, par un manager, une fois par appareil (localStorage)
// → si aucun manager n'ouvrait le planning ce lundi-là, la rotation était ratée pour la semaine.
// Maintenant : n'importe quel jour, dès qu'un manager ouvre le planning, si la grille S+1
// est celle de la semaine en cours (et que G n'a pas déjà été republiée pour cette semaine).
// Idempotent : après rotation, Y1:AF50 est vide, la condition ne se reproduit pas.
async function verifierRotation() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId || !isManager()) return;
  try {
    const semaine = cleSemaineCourante();
    const next = await sheetsGet(tdbId, 'Planning!Y1:AF50');
    if (semaineDeLaGrille(next) !== semaine) return;          // rien à faire glisser
    const current = await sheetsGet(tdbId, 'Planning!G1:N50');
    if (semaineDeLaGrille(current) === semaine) return;       // semaine en cours déjà en place
    await _rotatePlanning(true);
  } catch(e) {
    console.warn('Rotation auto échouée:', e);
    showToast('⚠️ Passage à la nouvelle semaine impossible : ' + e.message, 'error');
  }
}

// Complète une grille à 50 lignes × 8 colonnes avec des cellules vides.
// Indispensable avant un sheetsPut : l'API n'écrase QUE les cellules envoyées, et sheetsGet
// supprime les cellules vides en fin de ligne. Sans ça, un magasin fermé (ligne vide ou plus
// courte) gardait dans le Sheet les noms de la semaine précédente.
function grillePleine(vals, lignes = 50, colonnes = 8) {
  return Array.from({length: lignes}, (_, i) =>
    Array.from({length: colonnes}, (_, j) => (vals[i] && vals[i][j] != null) ? vals[i][j] : ''));
}

function rotatePlanning(silencieux=false) {
  demanderToken(() => _rotatePlanning(silencieux));
}

async function _rotatePlanning(silencieux=false) {
  const tdbId = getConfig('cfg-tdb-id');
  try {
    if (!silencieux) showToast('⏳ Rotation des plannings…','info');
    const currentVals = await sheetsGet(tdbId, 'Planning!G1:N50');
    const nextVals = await sheetsGet(tdbId, 'Planning!Y1:AF50');

    if (!nextVals.length) { if (!silencieux) showToast('ℹ️ Aucun planning S+1 à faire glisser','info'); return; }

    // S-1 (P1:W50) ← ce qui était en cours (G1:N50)
    if (currentVals.length) await sheetsPut(tdbId, 'Planning!P1:W50', grillePleine(currentVals));
    await sheetsPut(tdbId, 'Planning!G1:N50', grillePleine(nextVals));
    await sheetsClear(tdbId, 'Planning!Y1:AF50');

    // Dispos : purge UNIQUEMENT si la semaine a changé (marqueur F1). Avant, la rotation
    // vidait toujours A2:D500 : faite un mercredi, elle aurait effacé les dispos déjà
    // saisies cette semaine pour la semaine suivante.
    await purgerDisposSiNouvelleSemaine();

    if (!silencieux) showToast('✅ Rotation effectuée !','success');
    if (!silencieux) logAction('edit', `Rotation planning effectuée`, `Semaine suivante → semaine courante`);
    planningCurrentData=null; planningNextData=null;
    chargerPlanningTab('current');
  } catch(e) {
    if (!silencieux) showToast('❌ '+e.message,'error');
    else throw e;
  }
}

// ══════════════════════════════════════════════════════════════
// GOOGLE AUTH — scope Sheets + Drive
// ══════════════════════════════════════════════════════════════


function demanderToken(cb) { cb(); }



// ══════════════════════════════════════════════════════════════
// CATALOGUE
// ══════════════════════════════════════════════════════════════
async function chargerCatalogue() {
  const sheetId=getConfig('cfg-db-id');
  if (!sheetId) { showToast('⚠️ ID catalogue requis','error'); return; }
  try {
    const rows = await sheetsGet(sheetId, 'Produit (à mettre à jour)!A2:K2000');
    catalogue = rows.filter(r=>r[0]).map(r=>{
      // TVA : peut être "5,5%" → 0.055 ou "20%" → 0.2 ou 0.055 (décimal direct)
      let tvaRaw = String(r[3]||'20').replace(/,/g,'.').replace(/%/g,'').trim();
      let tva = parseFloat(tvaRaw);
      if (!(tva >= 0)) tva = 20;   // 0 % est un vrai taux (produit exonéré) ; seul un taux illisible devient 20 %
      // Si > 1, c'est un pourcentage (ex: 5.5 → 0.055, 20 → 0.2)
      if (tva > 1) tva = tva / 100;
      return {
        nom: r[0]||'',
        type: r[1]||'',
        quotite: r[2]||'Unite',
        tva: tva,
        prixHT: parseFR(r[4]),
        prixTTC: parseFR(r[5]),
        seuil: parseFR(r[6]) || 0,
        categorie:     (r[7]||'').trim(),   // H
        codeProduit:   (r[8]||'').trim(),   // I
        prixAchatHT:   parseFR(r[9])||0,   // J
        rentabiliteHT: parseFR(r[10])||0,  // K — marge brute HT auto-calculée
      };
    });
    mettreAJourSelects();
    buildChipsRapides();
    buildTop10Produits();
    buildFiltresPaysage();
  } catch(e) { showToast('❌ Catalogue: '+e.message,'error'); }
}

function mettreAJourSelects() {
  document.querySelectorAll('.select-produit').forEach(sel => {
    const cur=sel.value;
    sel.innerHTML=buildProduitOptions();
    if (cur) sel.value=cur;
  });
}

// Appelé quand le magasin change — met à jour chips, top 10, filtres et stock affiché dans les lignes
function onMagasinChange() {
  appliquerFiltresVente();
  buildChipsRapides();
  buildTop10Produits();
}

// ══════════════════════════════════════════════════════════════
// 💹 RENTABILITÉ PAR MAGASIN
// ══════════════════════════════════════════════════════════════

async function chargerRentabilite() {
  const tdbId = getConfig('cfg-tdb-id');
  const dbId  = getConfig('cfg-db-id');
  if (!tdbId || !dbId) { showToast('⚠️ IDs non configurés','error'); return; }

  const filtDu  = document.getElementById('tdb-filtre-du')?.value  || '';
  const filtAu  = document.getElementById('tdb-filtre-au')?.value  || '';
  const filtMag = document.getElementById('tdb-filtre-magasin')?.value || '';

  const dMin = filtDu ? (() => { const p=filtDu.split('-'); return new Date(+p[0],+p[1]-1,+p[2]); })() : null;
  const dMax = filtAu ? (() => { const p=filtAu.split('-'); return new Date(+p[0],+p[1]-1,+p[2],23,59,59); })() : null;

  const tbody = document.getElementById('rent-tbody');
  tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent);margin:0 auto"></div></td></tr>';

  try {
    // ── 1. CA par magasin depuis "Suivi collaborateurs" (CA déclaré chaque soir) ──
    // Colonnes : A=Nom B=Prénom C=Matricule D=Date E=Heures F=Horaires G=CA L=Magasin
    const rawSuivi = await sheetsGet(tdbId, 'Suivi collaborateurs!A2:L');
    const caParMag = {};      // clé = cleMagasin(magasin)
    const nomsMag = {};       // clé → nom affiché
    const heuresParMag = {}; // heures × taux → coût salarial réel

    // ── 2. Taux horaires depuis "Collaborateurs (à mettre à jour)" col T ──
    // Colonnes : A=Nom B=Prénom C=Matricule … T=Salaire horaire (€)
    const rawCollabs = await sheetsGet(dbId, 'Collaborateurs (à mettre à jour)!A2:T500');
    // Map matricule → taux (et aussi nomComplet → taux comme fallback)
    const tauxParMat = {};   // matricule normalisé → taux horaire
    const tauxParNom = {};   // nomComplet normalisé → taux horaire
    rawCollabs.filter(r => r[2]).forEach(r => {
      const mat   = normNom((r[2]||'').trim());
      const nom   = normNom(((r[1]||'')+' '+(r[0]||'')).trim());
      const taux  = parseFR(r[19]); // col T (index 19)
      if (taux > 0) {
        if (mat) tauxParMat[mat] = taux;
        if (nom) tauxParNom[nom] = taux;
      }
    });

    rawSuivi.filter(r => r[3] && r[11]).forEach(r => {
      const dateFR  = (r[3]||'').trim();
      const magasin = (r[11]||'').trim();
      const ca      = parseFR(r[6]);
      const heures  = parseFR(r[4]);
      const mat     = normNom((r[2]||'').trim());
      const nomR    = normNom(((r[1]||'')+' '+(r[0]||'')).trim());
      if (!magasin || !dateFR) return;
      const date = parseDateFR(dateFR);
      if (!date) return;
      if (dMin && date < dMin) return;
      if (dMax && date > dMax) return;
      if (filtMag && normNom(magasin) !== normNom(filtMag)) return;
      if (!aAccesTousMagasins() && !peutVoirMagasin(magasin)) return; // périmètre

      // CA
      const cle = cleMagasin(magasin);
      if (!nomsMag[cle]) nomsMag[cle] = magasin;
      if (ca > 0) caParMag[cle] = (caParMag[cle]||0) + ca;

      // Coût salarial : heures × taux horaire du collaborateur
      if (heures > 0) {
        const taux = tauxParMat[mat] || tauxParNom[nomR] || 0;
        const coutSal = heures * taux;
        if (!heuresParMag[cle]) heuresParMag[cle] = { heures: 0, coutSal: 0 };
        heuresParMag[cle].heures  += heures;
        heuresParMag[cle].coutSal += coutSal;
      }
    });

    // ── 3. Coûts fixes depuis l'onglet "Coût magaison" ──
    // Utilise _getOngletCouts (mémorise le nom après 1ère réussite)
    const { rows: rawC } = await _getOngletCouts(dbId);
    const coutsFixesParMag = {};
    rawC.filter(r => r[0]).forEach(r => {
      const mag = (r[0]||'').trim();
      if (!mag) return;
      if (filtMag && normNom(mag) !== normNom(filtMag)) return;
      if (!aAccesTousMagasins() && !peutVoirMagasin(mag)) return; // périmètre
      const internet = parseFR(r[2]);
      const eau      = parseFR(r[3]);
      const elec     = parseFR(r[4]);
      const loyer    = parseFR(r[5]);
      const autres   = parseFR(r[7]); // col H
      const pctProd  = parseFR(r[8]) || 0; // col I « Pourcentage de produit » : coût des marchandises, en % du CA HT
      const tvaMoy   = parseFR(r[9]) || 0; // col J : TVA moyenne %
      coutsFixesParMag[cleMagasin(mag)] = {
        nom: mag,
        mensuel: internet + eau + elec + loyer + autres,
        // Coûts mensuels ramenés à la période, au jour près (avant : 1 mois entier par mois civil touché,
        // donc ×2 sur « les 30 derniers jours » à cheval sur deux mois)
        total: (internet + eau + elec + loyer + autres) * prorataMois(dMin, dMax),
        pctProd,
        tvaMoy,
      };
    });

    // ── 3 bis. Coûts ponctuels (dépense datée : achat d'un chalet, d'un stand…) ──
    // Comptés en entier si leur date tombe dans la période, contrairement aux coûts fixes (mensuels).
    const ponctuelsParMag = {};
    window._rentabPonctuels = [];
    const avert = document.getElementById('rent-avert-ponctuels');
    try {
      (await lireCoutsPonctuels(dbId)).forEach(c => {
        if (filtMag && normNom(c.magasin) !== normNom(filtMag)) return;
        if (!aAccesTousMagasins() && !peutVoirMagasin(c.magasin)) return;
        if ((dMin && c.date < dMin) || (dMax && c.date > dMax)) return;
        ponctuelsParMag[cleMagasin(c.magasin)] = (ponctuelsParMag[cleMagasin(c.magasin)] || 0) + c.montant;
        window._rentabPonctuels.push(c);
      });
      if (avert) avert.style.display = 'none';
    } catch(e) {
      // Pas de repli silencieux : la marge affichée ne tient alors pas compte de ces coûts
      console.warn('Coûts ponctuels:', e);
      if (avert && isManager()) { avert.style.display = ''; avert.textContent = `Coûts ponctuels non comptés : onglet « ${ONGLET_COUTS_PONCTUELS} » illisible (${e.message}).`; }
    }

    // ── 4. Fusionner CA + coût des produits + coûts fixes + coûts ponctuels + salaires ──
    // Toutes les sommes sont indexées par cleMagasin(magasin) : le même magasin écrit différemment
    // dans deux onglets n'est plus compté comme deux magasins.
    window._rentabPonctuels.forEach(c => { const k = cleMagasin(c.magasin); if (!nomsMag[k]) nomsMag[k] = c.magasin; });
    Object.entries(coutsFixesParMag).forEach(([k, c]) => { if (!nomsMag[k]) nomsMag[k] = c.nom; });
    const cles = [...new Set([...Object.keys(caParMag), ...Object.keys(coutsFixesParMag), ...Object.keys(heuresParMag), ...Object.keys(ponctuelsParMag)])]
      .sort((a, b) => nomsMag[a].localeCompare(nomsMag[b], 'fr'));

    // CA HT = CA déclaré TTC ÷ (1 + TVA). Le « Pourcentage de produit » est un COÛT (marchandises),
    // calculé sur le CA HT ; il n'est plus retiré du CA (avant : le « CA » affiché était déjà amputé de 30 %,
    // et la rentabilité était calculée sur ce CA réduit, donc surestimée).
    const data = cles.map(k => {
      const cf          = coutsFixesParMag[k];
      const ca          = caParMag[k] || 0;
      const tvaMoy      = cf?.tvaMoy || 0;
      const pctProd     = cf?.pctProd || 0;
      const caHT        = tvaMoy > 0 ? ca / (1 + tvaMoy / 100) : ca;
      const coutProduits = caHT * pctProd / 100;
      const coutsFixe   = cf?.total || 0;
      const coutsPonct  = ponctuelsParMag[k] || 0;
      const salaires    = heuresParMag[k]?.coutSal || 0;
      const heuresMag   = heuresParMag[k]?.heures  || 0;
      const couts       = coutProduits + coutsFixe + coutsPonct + salaires;
      const marge       = caHT - couts;
      const pct         = caHT > 0 ? (marge / caHT * 100) : 0;
      return { mag: nomsMag[k], ca, caHT, tvaMoy, pctProd, coutProduits, coutsFixe, coutsPonct, salaires, heuresMag, couts, marge, pct,
               coutsConnus: !!cf, tvaManquante: !!cf && !(tvaMoy > 0) };
    });

    const fmtE = v => v.toLocaleString('fr-FR',FR2) + ' €';
    const fmtP = v => (v>=0?'+':'') + v.toLocaleString('fr-FR',FR1) + ' %';
    const couleur = v => v >= 0 ? 'var(--success)' : 'var(--danger)';

    // Totaux
    const totCA       = data.reduce((s,d)=>s+d.ca,    0);
    const totCaHT     = data.reduce((s,d)=>s+d.caHT,  0);
    const totCouts    = data.reduce((s,d)=>s+d.couts, 0);
    const totMarge    = totCaHT - totCouts;
    const totPct      = totCaHT > 0 ? (totMarge/totCaHT*100) : 0;
    const coutsConnus = data.some(d => d.coutsConnus);

    document.getElementById('rent-tot-ca').textContent    = fmtE(totCaHT);
    document.getElementById('rent-tot-ca').title          = '';
    const sousCA = document.getElementById('rent-tot-ca-ttc');
    if (sousCA) sousCA.textContent = 'soit ' + fmtE(totCA) + ' TTC déclarés';
    document.getElementById('rent-tot-couts').textContent = fmtE(totCouts);
    document.getElementById('rent-tot-marge').style.color = couleur(totMarge);
    document.getElementById('rent-tot-marge').textContent = fmtE(totMarge);
    document.getElementById('rent-tot-pct').style.color   = couleur(totPct);
    document.getElementById('rent-tot-pct').textContent   = coutsConnus ? fmtP(totPct) : '—';
    document.getElementById('rent-tot-pct').title         = coutsConnus ? 'Marge nette ÷ CA HT' : 'Aucun coût renseigné : la rentabilité ne peut pas être calculée';
    const avertTVA = data.filter(d => d.tvaManquante && d.ca > 0).map(d => d.mag);
    if (avertTVA.length && isManager()) showToast(`⚠️ TVA non renseignée pour ${avertTVA.join(', ')} : CA HT = CA TTC (onglet Coût magasin, colonne J)`, 'error');

    // ── Tableau — 6 colonnes avec détail salaires ──
    // Mettre à jour l'en-tête
    const thead = tbody.previousElementSibling;
    if (thead) thead.innerHTML = `<tr>
      <th>Magasin</th>
      <th class="text-right">CA TTC</th>
      <th class="text-right">CA HT</th>
      <th class="text-right">Coût produits</th>
      <th class="text-right">Coûts fixes</th>
      <th class="text-right">Ponctuels</th>
      <th class="text-right">Salaires</th>
      <th class="text-right">Total coûts</th>
      <th class="text-right">Marge</th>
      <th class="text-right">Rentabilité</th>
    </tr>`;

    const pctTxt = v => v.toLocaleString('fr-FR', FRMAX1) + ' %';
    window._rentabData = data; // exposé pour l'export Excel
    tbody.innerHTML = data.length ? data.map(d => `
      <tr>
        <td style="font-weight:600;font-size:.78rem">${esc(d.mag)}${d.coutsConnus ? `<br><span style="font-size:.72rem;color:var(--muted);font-weight:400">TVA ${d.tvaMoy > 0 ? pctTxt(d.tvaMoy) : 'non renseignée'} · produits ${pctTxt(d.pctProd)}</span>` : ''}</td>
        <td class="mono text-right" style="color:var(--muted)">${fmtE(d.ca)}</td>
        <td class="mono text-right" style="font-weight:700">${fmtE(d.caHT)}</td>
        <td class="mono text-right" style="color:var(--muted)">${d.coutProduits > 0 ? fmtE(d.coutProduits) : '—'}</td>
        <td class="mono text-right" style="color:var(--muted)">${fmtE(d.coutsFixe)}</td>
        <td class="mono text-right" style="color:var(--muted)">${d.coutsPonct>0?fmtE(d.coutsPonct):'—'}</td>
        <td class="mono text-right" title="${d.heuresMag.toLocaleString('fr-FR',FR1)} h travaillées">${fmtE(d.salaires)}<br><span style="font-size:.72rem;color:var(--muted)">${d.heuresMag.toLocaleString('fr-FR',FR1)} h</span></td>
        <td class="mono text-right" style="font-weight:700">${fmtE(d.couts)}</td>
        <td class="mono text-right" style="color:${couleur(d.marge)};font-weight:700">${fmtE(d.marge)}</td>
        <td class="mono text-right" style="color:${d.coutsConnus?couleur(d.pct):'var(--muted)'};font-weight:${d.coutsConnus?700:400}">${d.coutsConnus?fmtP(d.pct):'Coûts non renseignés'}</td>
      </tr>`).join('') :
      '<tr><td colspan="10" style="text-align:center;color:var(--muted);padding:20px">Aucune donnée sur cette période</td></tr>';

    // ── Graphique ──
    if (data.length) {
      const marge = '#2fb872', perte = '#f43f5e';
      creerChart('chart-rentabilite', 'bar',
        data.map(d => d.mag.length > 16 ? d.mag.slice(0,16)+'…' : d.mag),
        [
          { label:'CA HT',          data:data.map(d => d.caHT),      backgroundColor:CHART_COLORS[0] },
          { label:'Coût produits',  data:data.map(d => d.coutProduits), backgroundColor:CHART_COLORS[1] },
          { label:'Coûts fixes et ponctuels', data:data.map(d => d.coutsFixe + d.coutsPonct), backgroundColor:CHART_COLORS[2] },
          { label:'Salaires réels', data:data.map(d => d.salaires),  backgroundColor:CHART_COLORS[4] },
          { label:'Marge',          data:data.map(d => d.marge),     backgroundColor:data.map(d => d.marge >= 0 ? marge : perte) }
        ],
        { legend:true, extra:{ plugins:{ legend:{ position:'top', align:'end' } } } }
      );
    }

    const nbSansTaux = cles.filter(k => heuresParMag[k]?.heures > 0 && !(heuresParMag[k]?.coutSal > 0)).length;
    if (nbSansTaux > 0) showToast(`⚠️ ${nbSansTaux} magasin(s) ont des heures sans taux horaire défini`, 'info');
    else masquerAttente();
  } catch(e) {
    tbody.innerHTML = `<tr><td colspan="7" style="color:var(--danger);text-align:center;padding:20px">${esc(e.message)}</td></tr>`;
    console.error('chargerRentabilite:', e);
  }
}

// Calcule le nombre de mois entre deux dates (min 1)
// Nombre de mois (décimal) couverts par la période, au jour près : un mois complet = 1,
// du 27/10 au 26/11 = 5/31 + 26/30 ≈ 1,03. Sans période : 1 mois.
// Clé de rapprochement d'un nom de magasin entre onglets : sans accents ni casse, espaces multiples réduits
// (« Delame  Nice » dans Coût magasin = « Delame Nice » dans le suivi)
function cleMagasin(m) { return normNom(String(m ?? '').replace(/\s+/g, ' ').trim()); }

function prorataMois(dMin, dMax) {
  if (!dMin || !dMax || dMax < dMin) return 1;
  const jour = d => new Date(d.getFullYear(), d.getMonth(), d.getDate());
  let total = 0, m = new Date(dMin.getFullYear(), dMin.getMonth(), 1);
  while (m <= dMax) {
    const fin = new Date(m.getFullYear(), m.getMonth() + 1, 0);
    const debut = jour(dMin > m ? dMin : m), arret = jour(dMax < fin ? dMax : fin);
    total += (Math.round((arret - debut) / 86400000) + 1) / fin.getDate();
    m = new Date(m.getFullYear(), m.getMonth() + 1, 1);
  }
  return total;
}

function calculerNbMois(dMin, dMax) {
  if (!dMin || !dMax) return 1;
  const diff = (dMax.getFullYear() - dMin.getFullYear()) * 12 + (dMax.getMonth() - dMin.getMonth()) + 1;
  return Math.max(1, diff);
}

// ─── Sous-onglets Rentabilité ───
function switchRentabTab(tab) {
  ['analyse', 'couts', 'ponctuels'].forEach(t => {
    document.getElementById(`rentab-section-${t}`)?.style.setProperty('display', t === tab ? '' : 'none');
    const btn = document.getElementById(`rentab-tab-${t}`);
    if (btn) {
      btn.classList.toggle('active', t === tab);
    }
  });
  if (tab === 'analyse') chargerRentabilite();   // les coûts ont pu changer dans les autres sous-onglets
  if (tab === 'couts') chargerCoutsFixes();
  if (tab === 'ponctuels') chargerCoutsPonctuels();
}

// ══════════════════════════════════════════════════════════════
// COÛTS PONCTUELS — dépenses datées rattachées à un magasin
// Onglet « Coûts ponctuels » de la base : A=Date B=Magasin C=Libellé D=Montant (€) E=Saisi par F=Saisi le
// ══════════════════════════════════════════════════════════════
const ONGLET_COUTS_PONCTUELS = 'Coûts ponctuels';

async function lireCoutsPonctuels(dbId) {
  const rows = await sheetsGet(dbId, `${ONGLET_COUTS_PONCTUELS}!A2:F1000`);
  return rows.map((r, i) => ({
    ligne: i + 2,                              // n° de ligne dans le Sheet (pour la suppression)
    date: serialToDate(r[0]), magasin: (r[1]||'').trim(), libelle: (r[2]||'').trim(),
    montant: parseFR(r[3]) || 0, par: (r[4]||'').trim(),
  })).filter(c => c.date && c.magasin && c.montant > 0);
}

async function chargerCoutsPonctuels() {
  const dbId = getConfig('cfg-db-id'), liste = document.getElementById('ponct-liste');
  if (!dbId || !liste) return;
  if (!magasinsList.length) { try { await chargerMagasinsPromise(); } catch(e) { console.warn(e); } }
  const sel = document.getElementById('ponct-magasin');
  if (sel && sel.options.length <= 1) {
    sel.innerHTML = '<option value="">— Magasin —</option>' + magasinsAutorises().map(m => `<option value="${esc(m)}">${esc(m)}</option>`).join('');
  }
  const champDate = document.getElementById('ponct-date');
  if (champDate && !champDate.value) champDate.value = todayLocal();
  liste.innerHTML = '<div style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent);margin:0 auto"></div></div>';
  try {
    const couts = (await lireCoutsPonctuels(dbId))
      .filter(c => aAccesTousMagasins() || peutVoirMagasin(c.magasin))
      .sort((a,b) => b.date - a.date);
    const fmt = v => v.toLocaleString('fr-FR',{minimumFractionDigits:2,maximumFractionDigits:2}) + ' €';
    liste.innerHTML = couts.length ? `<table>
      <thead><tr><th>Date</th><th>Magasin</th><th>Libellé</th><th class="text-right">Montant</th><th></th></tr></thead>
      <tbody>${couts.map(c => `<tr>
        <td class="mono">${c.date.toLocaleDateString('fr-FR')}</td>
        <td>${esc(c.magasin)}</td>
        <td>${esc(c.libelle) || '—'}</td>
        <td class="mono text-right" style="font-weight:600">${fmt(c.montant)}</td>
        <td class="text-right"><button onclick="supprimerCoutPonctuel(${c.ligne})" title="Supprimer" aria-label="Supprimer" style="background:none;border:none;color:var(--danger);cursor:pointer;padding:6px">${ic('supprimer')}</button></td>
      </tr>`).join('')}</tbody></table>`
      : '<div style="text-align:center;color:var(--muted);padding:24px;font-size:.8rem">Aucun coût ponctuel enregistré</div>';
  } catch(e) {
    liste.innerHTML = `<div style="color:var(--danger);padding:16px;font-size:.8rem">Impossible de lire l'onglet « ${ONGLET_COUTS_PONCTUELS} » de la base : ${esc(e.message)}<br><span style="color:var(--muted)">Il doit exister avec les colonnes Date, Magasin, Libellé, Montant, Saisi par, Saisi le.</span></div>`;
  }
}

async function ajouterCoutPonctuel() {
  const dbId = getConfig('cfg-db-id');
  const v = id => (document.getElementById(id)?.value || '').trim();
  const date = v('ponct-date'), magasin = v('ponct-magasin'), libelle = v('ponct-libelle'), montant = parseFR(v('ponct-montant'));
  if (!date || !magasin || !libelle || !(montant > 0)) { showToast('⚠️ Date, magasin, libellé et montant sont obligatoires','error'); return; }
  const btn = document.getElementById('ponct-btn');
  try {
    if (btn) btn.disabled = true;
    const [a, m, j] = date.split('-');
    await sheetsAppend(dbId, `${ONGLET_COUTS_PONCTUELS}!A2:F2`, [[`${j}/${m}/${a}`, magasin, libelle, arrondi2(montant),
      utilisateurConnecte?.nomComplet || '', new Date().toLocaleString('fr-FR')]]);
    logAction('edit', 'Coût ponctuel ajouté', `${magasin} | ${libelle} | ${arrondi2(montant)} € | ${j}/${m}/${a}`);
    showToast('✅ Coût ponctuel enregistré','success');
    document.getElementById('ponct-libelle').value = ''; document.getElementById('ponct-montant').value = '';
    await chargerCoutsPonctuels();
  } catch(e) { showToast('❌ Enregistrement impossible : ' + e.message, 'error'); }
  finally { if (btn) btn.disabled = false; }
}

async function supprimerCoutPonctuel(ligne) {
  if (!await confirmer('Supprimer ce coût ponctuel ?', { ok:'Supprimer', danger:true })) return;
  try {
    // La ligne est vidée (pas décalée) : les numéros des autres lignes ne bougent pas
    await sheetsClear(getConfig('cfg-db-id'), `${ONGLET_COUTS_PONCTUELS}!A${ligne}:F${ligne}`);
    logAction('delete', 'Coût ponctuel supprimé', `Ligne ${ligne}`);
    showToast('✅ Coût ponctuel supprimé','success');
    await chargerCoutsPonctuels();
  } catch(e) { showToast('❌ Suppression impossible : ' + e.message, 'error'); }
}

// ─── Noms possibles de l'onglet Coût magasin ───
const NOMS_COUTS_MAGASIN = [
  'Coût magasin (à mettre à jour)',
  'Cout magasin (à mettre à jour)',
  'Coût magaison (à mettre à jour)',
  'Cout magaison (à mettre à jour)',
  'Coûts magasin (à mettre à jour)',
  'Coût magasin (à mettre à  jour)',
  'Coût magasin',
  'Cout magasin',
  'Coût magaison',
];
let _nomOngletCouts = null; // mémorisé après la 1ère lecture réussie

async function _getOngletCouts(dbId) {
  if (_nomOngletCouts) {
    try { const r = await sheetsGet(dbId, `${_nomOngletCouts}!A2:J`); return { nom: _nomOngletCouts, rows: r }; }
    catch(e) { _nomOngletCouts = null; }
  }
  for (const nom of NOMS_COUTS_MAGASIN) {
    try {
      const rows = await sheetsGet(dbId, `${esc(nom)}!A2:J`);
      _nomOngletCouts = nom;
      return { nom, rows };
    } catch(e) { /* essayer le suivant */ }
  }
  throw new Error(`Onglet "Coût magasin" introuvable dans la base de données.`);
}

// ─── Charger les coûts depuis le sheet ───
let _coutsRawData = []; // [{sheetRow, mag, code, internet, eau, elec, loyer, salaire, autres}]
async function chargerCoutsFixes() {
  const dbId = getConfig('cfg-db-id');
  if (!dbId) { showToast('⚠️ ID Base de données non configuré', 'error'); return; }

  const wrap = document.getElementById('couts-table-wrap');
  wrap.innerHTML = '<div style="text-align:center;padding:24px"><div class="spinner" style="color:var(--accent);margin:0 auto"></div></div>';
  document.getElementById('btn-save-couts').style.display = 'none';

  try {
    const { rows } = await _getOngletCouts(dbId);
    _coutsRawData = rows
      .map((r, i) => ({
        sheetRow: i + 2,            // +2 car on lit depuis A2
        mag:      (r[0]||'').trim(),
        code:     (r[1]||'').trim(),
        internet: parseFR(r[2]) || 0,
        eau:      parseFR(r[3]) || 0,
        elec:     parseFR(r[4]) || 0,
        loyer:    parseFR(r[5]) || 0,
        salaire:  parseFR(r[6]) || 0,
        autres:   parseFR(r[7]) || 0,
        pctDed:   parseFR(r[8]) || 0,  // col I : « Pourcentage de produit » (coût des marchandises, % du CA HT)
        tvaMoy:   parseFR(r[9]) || 0,  // col J : TVA moy % → TTC→HT
      }))
      .filter(r => r.mag && (aAccesTousMagasins() || peutVoirMagasin(r.mag))); // périmètre

    renderTableCoutsFixes();
    document.getElementById('btn-save-couts').style.display = 'flex';
    showToast('✅ Coûts chargés', 'success');
  } catch(e) {
    wrap.innerHTML = `<div style="color:var(--danger);text-align:center;padding:24px;font-size:.8rem">${esc(e.message)}</div>`;
    console.error('chargerCoutsFixes:', e);
  }
}

function renderTableCoutsFixes() {
  const wrap = document.getElementById('couts-table-wrap');
  const CHAMPS = [
    { key: 'internet', label: 'Internet',     col: 'C', unit: '€' },
    { key: 'eau',      label: 'Eau',           col: 'D', unit: '€' },
    { key: 'elec',     label: 'Électricité',   col: 'E', unit: '€' },
    { key: 'loyer',    label: 'Loyer',         col: 'F', unit: '€' },
    { key: 'salaire',  label: 'Salaire fixe',  col: 'G', unit: '€' },
    { key: 'autres',   label: 'Autres',        col: 'H', unit: '€' },
    { key: 'pctDed',   label: 'Coût produits (% CA HT)', col: 'I', unit: '%', step: '0.1', placeholder: 'ex: 30' },
    { key: 'tvaMoy',   label: 'TVA moy. (%)',  col: 'J', unit: '%', step: '0.1', placeholder: 'ex: 20' },
  ];

  const fmtInput = v => v > 0 ? v.toString().replace('.', ',') : '';
  const totalRow = r => r.internet + r.eau + r.elec + r.loyer + r.salaire + r.autres;

  wrap.innerHTML = `
  <div style="overflow-x:auto;-webkit-overflow-scrolling:touch">
  <table>
    <thead><tr>
      <th style="min-width:130px">Magasin</th>
      ${CHAMPS.map(c => `<th class="text-right" style="min-width:80px">${c.label}</th>`).join('')}
      <th class="text-right" style="min-width:90px">Total/mois</th>
    </tr></thead>
    <tbody>
      ${_coutsRawData.map((r, i) => {
        const tot = totalRow(r);
        return `<tr>
          <td style="font-weight:700;font-size:.78rem;padding:10px 8px">${esc(r.mag)}</td>
          ${CHAMPS.map(c => `
          <td style="padding:4px 4px">
            <input type="number"
              id="cout-${i}-${c.key}"
              value="${r[c.key] > 0 ? r[c.key] : ''}"
              placeholder="0"
              min="0" step="0.01"
              oninput="majTotalLigneCouts(${i})"
              style="width:100%;background:var(--surface);border:1.5px solid var(--border);
                     color:var(--text);border-radius:var(--radius-sm);
                     padding:6px 8px;font-size:.78rem;font-family:var(--font-num);
                     text-align:right;outline:none;box-sizing:border-box;
                     transition:border-color .15s"
              onfocus="this.style.borderColor='var(--accent)'"
              onblur="this.style.borderColor='var(--border)'"
            />
          </td>`).join('')}
          <td id="cout-total-${i}" class="mono text-right amber" style="font-weight:700;font-size:.8rem;padding:10px 8px">
            ${tot > 0 ? tot.toLocaleString('fr-FR',{minimumFractionDigits:2}) + ' €' : '—'}
          </td>
        </tr>`;
      }).join('')}
    </tbody>
  </table>
  </div>`;
}

function majTotalLigneCouts(i) {
  const CHAMPS_EUR = ['internet','eau','elec','loyer','salaire','autres'];
  const tot = CHAMPS_EUR.reduce((s, k) => {
    const v = parseFloat(document.getElementById(`cout-${i}-${k}`)?.value?.replace(',','.')) || 0;
    return s + v;
  }, 0);
  const el = document.getElementById(`cout-total-${i}`);
  if (el) el.textContent = tot > 0 ? tot.toLocaleString('fr-FR',{minimumFractionDigits:2}) + ' €' : '—';
}

async function sauvegarderCoutsFixes() {
  const dbId = getConfig('cfg-db-id');
  if (!dbId || !_nomOngletCouts) { showToast('⚠️ Données non chargées', 'error'); return; }
  if (!await confirmer('Sauvegarder les modifications des coûts fixes ?', { ok:'Sauvegarder' })) return;

  const btn = document.getElementById('btn-save-couts');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Sauvegarde…';

  const CHAMPS = ['internet','eau','elec','loyer','salaire','autres','pctDed','tvaMoy']; // colonnes C à J, dans l'ordre

  try {
    // N'écrire que les lignes modifiées : les autres gardent leur contenu (formules, saisie d'un collègue)
    const lire = (r, i, k) => { const el = document.getElementById(`cout-${i}-${k}`); return el ? parseFloat(el.value.replace(',','.')) || 0 : r[k]; };
    const modifiees = _coutsRawData
      .map((r, i) => ({ r, vals: CHAMPS.map(k => lire(r, i, k)) }))
      .filter(({ r, vals }) => CHAMPS.some((k, n) => vals[n] !== r[k]));
    if (!modifiees.length) { showToast('Aucune modification à sauvegarder', 'info'); return; }
    await Promise.all(modifiees.map(({ r, vals }) => sheetsPut(dbId,
      `${_nomOngletCouts}!C${r.sheetRow}:J${r.sheetRow}`,
      [vals.map(v => v > 0 ? v : '')]
    )));

    // Mettre à jour _coutsRawData avec les nouvelles valeurs
    modifiees.forEach(({ r, vals }) => CHAMPS.forEach((k, n) => { r[k] = vals[n]; }));

    logAction('edit', 'Coûts magasin mis à jour', `${modifiees.length} magasin(s) modifié(s)`);
    showToast('✅ Coûts sauvegardés dans le sheet', 'success');
  } catch(e) {
    showToast('❌ Erreur : ' + e.message, 'error');
    console.error('sauvegarderCoutsFixes:', e);
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg> Sauvegarder`;
  }
}
// ══════════════════════════════════════════════════════════════
let gestionVentesData = [];
let gestionHeuresData = [];
let gestabActif = 'ventes';

function switchGestabTab(tab) {
  gestabActif = tab;
  ['ventes','heures'].forEach(t => {
    document.getElementById('gestab-'+t)?.classList.toggle('active', t===tab);
    const s = document.getElementById('gest-section-'+t);
    if (s) s.style.display = t===tab ? 'block' : 'none';
  });
  // Basculer totaux
  document.getElementById('gest-tot-heures-wrap').style.display = tab==='heures' ? 'flex' : 'none';
  mettreAJourTotauxGestion();
}

async function chargerGestion() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) { showToast('ID TdB non configuré','error'); return; }

  const du   = document.getElementById('tdb-filtre-du')?.value || '';
  const au   = document.getElementById('tdb-filtre-au')?.value || '';
  const mag  = document.getElementById('tdb-filtre-magasin')?.value || '';
  const emp  = document.getElementById('tdb-filtre-employe')?.value || '';

  showToast('⏳ Chargement données comptables…','info');

  try {
    // ── Ventes ──
    const rawV = await sheetsGet(tdbId, '📥 Données brutes vente produit!A5:P');
    gestionVentesData = rawV.filter(r => r[1] || r[2]).map(r => ({
      num:    r[0]||'',
      date:   r[1]||'',
      collab: r[2]||'',
      magasin:r[3]||'',
      ticket: r[4]||'',
      produit:r[5]||'',
      type:   r[6]||'',
      qte:    r[8]||'',
      ht:     parseFR(r[11])||0,
      tva:    r[10]||'',
      ttc:    parseFR(r[12])||0,
      cb:     parseFR(r[13])||0,   // col N
      esp:    parseFR(r[14])||0,   // col O
      autre:  parseFR(r[15])||0,   // col P
    }));

    // ── Heures / Suivi ──
    const rawH = await sheetsGet(tdbId, 'Suivi collaborateurs!A2:L');
    gestionHeuresData = rawH.filter(r => r[2] || r[0]).map(r => ({
      nom:      r[0]||'',
      prenom:   r[1]||'',
      matricule:r[2]||'',
      date:     r[3]||'',
      heures:   parseFR(r[4])||0,
      horaires: r[5]||'',
      ca:       parseFR(r[6])||0,
      cb:       parseFR(r[8])||0,
      esp:      parseFR(r[9])||0,
      autre:    parseFR(r[10])||0,
      magasin:  r[11]||'',
    }));

    // 🔐 Restreindre au périmètre autorisé (sauf accès TOUS)
    if (!aAccesTousMagasins()) {
      gestionVentesData = gestionVentesData.filter(v => peutVoirMagasin(v.magasin));
      gestionHeuresData = gestionHeuresData.filter(h => peutVoirMagasin(h.magasin));
    }

    masquerAttente();
    renderGestion(du, au, mag, emp);
    await logAction('system', 'Export comptable consulté', `Période: ${du}→${au} | Magasin: ${mag||'Tous'}`);
    return true;
  } catch(e) {
    showToast('❌ '+e.message,'error');
    return false;
  }
}

function parseDateFR(s) {
  // DD/MM/YYYY → Date
  if (!s) return null;
  const p = s.split('/');
  if (p.length === 3) return new Date(+p[2], +p[1]-1, +p[0]);
  return new Date(s);
}

function renderGestion(du, au, mag, emp) {
  // Heure LOCALE : new Date('2026-11-01') serait minuit UTC, soit 1 h en France,
  // et le premier jour de la période était exclu.
  const dateDu = du ? new Date(du + 'T00:00:00') : null;
  const dateAu = au ? new Date(au + 'T23:59:59.999') : null;

  // Filtrer ventes
  const ventes = gestionVentesData.filter(r => {
    const d = parseDateFR(r.date);
    if (dateDu && d && d < dateDu) return false;
    if (dateAu && d && d > dateAu) return false;
    if (mag && normNom(r.magasin) !== normNom(mag)) return false;
    if (emp && !normNom(r.collab).includes(normNom(emp))) return false;
    return true;
  });

  // Filtrer heures
  const heures = gestionHeuresData.filter(r => {
    const d = parseDateFR(r.date);
    if (dateDu && d && d < dateDu) return false;
    if (dateAu && d && d > dateAu) return false;
    if (mag && normNom(r.magasin) !== normNom(mag)) return false;
    // Comparer en format "Prénom Nom" (cohérent avec l.employe du select)
    const nomCompletR = normNom((r.prenom+' '+r.nom).trim());
    if (emp && !nomCompletR.includes(normNom(emp)) &&
               !normNom(r.matricule).includes(normNom(emp))) return false;
    return true;
  });

  // Trier du plus récent au plus ancien
  const toISO = s => { const p=(s||'').split('/'); return p.length===3?p[2]+'-'+p[1]+'-'+p[0]:''; };
  ventes.sort((a,b) => toISO(b.date) > toISO(a.date) ? 1 : toISO(b.date) < toISO(a.date) ? -1 : 0);
  heures.sort((a,b) => toISO(b.date) > toISO(a.date) ? 1 : toISO(b.date) < toISO(a.date) ? -1 : 0);

  // Tableau ventes
  const tbodyV = document.getElementById('gest-tbody-ventes');
  if (tbodyV) {
    if (!ventes.length) {
      tbodyV.innerHTML = '<tr><td colspan="10" style="text-align:center;color:var(--muted);padding:24px">Aucune vente sur cette période</td></tr>';
    } else {
      tbodyV.innerHTML = ventes.map(r => `
        <tr>
          <td class="mono" style="font-size:.72rem;color:var(--muted)">${esc(r.ticket)}</td>
          <td>${esc(r.date)}</td>
          <td>${esc(r.collab)}</td>
          <td style="max-width:120px;overflow:hidden;text-overflow:ellipsis">${esc(r.magasin)}</td>
          <td style="font-weight:600">${esc(r.produit)}</td>
          <td style="color:var(--muted)">${esc(r.type)}</td>
          <td class="mono text-right">${esc(r.qte)}</td>
          <td class="mono text-right">${r.ht.toLocaleString('fr-FR',FR2)} €</td>
          <td class="mono text-right" style="color:var(--muted)">${esc(r.tva)}</td>
          <td class="mono text-right green" style="font-weight:700">${r.ttc.toLocaleString('fr-FR',FR2)} €</td>
        </tr>`).join('');
    }
  }

  // Tableau heures
  const tbodyH = document.getElementById('gest-tbody-heures');
  if (tbodyH) {
    if (!heures.length) {
      tbodyH.innerHTML = '<tr><td colspan="9" style="text-align:center;color:var(--muted);padding:24px">Aucune entrée sur cette période</td></tr>';
    } else {
      tbodyH.innerHTML = heures.map(r => `
        <tr>
          <td style="font-weight:600">${esc(r.prenom)} ${esc(r.nom)}</td>
          <td class="mono" style="color:var(--muted)">${esc(r.matricule)}</td>
          <td>${esc(r.date)}</td>
          <td style="max-width:110px;overflow:hidden;text-overflow:ellipsis">${esc(r.magasin)}</td>
          <td style="color:var(--muted)">${esc(r.horaires)}</td>
          <td class="mono text-right amber" style="font-weight:700">${r.heures>0?minutesEnHeures(r.heures*60):''}</td>
          <td class="mono text-right green">${r.ca>0?r.ca.toLocaleString('fr-FR',FR2)+' €':''}</td>
          <td class="mono text-right">${r.cb>0?r.cb.toLocaleString('fr-FR',FR2)+' €':''}</td>
          <td class="mono text-right">${r.esp>0?r.esp.toLocaleString('fr-FR',FR2)+' €':''}</td>
        </tr>`).join('');
    }
  }

  // Stocker données filtrées pour l'export
  window._gestionVentesFiltrees = ventes;
  window._gestionHeuresFiltrees = heures;
  mettreAJourTotauxGestion(ventes, heures);
}

function mettreAJourTotauxGestion(ventes, heures) {
  ventes = ventes || window._gestionVentesFiltrees || [];
  heures = heures || window._gestionHeuresFiltrees || [];
  const isVentes = gestabActif === 'ventes';
  const data = isVentes ? ventes : heures;

  document.getElementById('gest-tot-lignes').textContent = data.length;

  if (isVentes) {
    const ttc = ventes.reduce((s,r) => s + r.ttc, 0);
    const ht  = ventes.reduce((s,r) => s + r.ht, 0);
    document.getElementById('gest-tot-ttc').textContent = ttc.toLocaleString('fr-FR',FR2) + ' €';
    document.getElementById('gest-tot-ht').textContent  = ht.toLocaleString('fr-FR',FR2) + ' €';
  } else {
    const totalH = heures.reduce((s,r) => s + r.heures, 0);
    document.getElementById('gest-tot-heures').textContent = minutesEnHeures(totalH * 60);
    const ttc = heures.reduce((s,r) => s + r.ca, 0);
    document.getElementById('gest-tot-ttc').textContent = ttc.toLocaleString('fr-FR',FR2) + ' €';
    document.getElementById('gest-tot-ht').textContent = '—';
  }
}

// ══════════════════════════════════════════════════════════════
// REPORTING COMPTABLE — synthèse + export Excel (brut) et PDF
// Deux sources : les tickets de vente (HT / TVA / TTC) et les fins de journée
// (CA déclaré, CB, espèces, autres, heures). L'écart entre les deux est affiché.
// ══════════════════════════════════════════════════════════════
// Formats d'affichage français : virgule décimale, espace des milliers
const FR0 = { minimumFractionDigits:0, maximumFractionDigits:0 }, FR1 = { minimumFractionDigits:1, maximumFractionDigits:1 },
      FR2 = { minimumFractionDigits:2, maximumFractionDigits:2 }, FRMAX1 = { maximumFractionDigits:1 };
const arrondi2 = n => Math.round((Number(n) || 0) * 100) / 100;
// Taux de TVA : le Sheet contient 0.2, 20 ou « 20 % » selon les lignes → toujours une fraction
function tauxTVA(v) { let n = parseFR(String(v).replace('%','')) || 0; if (n > 1) n /= 100; return n; }
// Date locale en AAAA-MM-JJ (toISOString passerait en UTC et reculerait d'un jour en France)
const isoLocal = d => d.getFullYear() + '-' + String(d.getMonth()+1).padStart(2,'0') + '-' + String(d.getDate()).padStart(2,'0');
function dateTri(s) { const d = parseDateFR(s); return d && !isNaN(d) ? d : null; }

// Relit toujours le Sheet (jamais d'export sur des données périmées) et applique les filtres du tableau de bord
async function preparerCompta() {
  if (!await chargerGestion()) throw new Error('données non relues, réessayez');
  const v = id => document.getElementById(id)?.value || '';
  renderGestion(v('tdb-filtre-du'), v('tdb-filtre-au'), v('tdb-filtre-magasin'), v('tdb-filtre-employe'));
  return { ventes: window._gestionVentesFiltrees || [], heures: window._gestionHeuresFiltrees || [],
           du: v('tdb-filtre-du'), au: v('tdb-filtre-au'), mag: v('tdb-filtre-magasin') };
}

function syntheseCompta(ventes, heures) {
  const vide = () => ({ ht:0, tva:0, ttc:0, tickets:new Set(), declare:0, cb:0, esp:0, autre:0, heures:0 });
  const tot = vide(), parTVA = {}, parMag = {}, parJour = {};
  const cle = (o, k) => (o[k] = o[k] || vide());
  ventes.forEach(r => {
    const tva = r.ttc - r.ht, t = tauxTVA(r.tva), d = dateTri(r.date);
    const jour = d ? isoLocal(d) + '|' + r.magasin : '?|' + r.magasin;
    const kT = (parTVA[t] = parTVA[t] || { taux:t, ht:0, tva:0, ttc:0 });
    kT.ht += r.ht; kT.tva += tva; kT.ttc += r.ttc;
    [tot, cle(parMag, r.magasin), cle(parJour, jour)].forEach(o => { o.ht += r.ht; o.tva += tva; o.ttc += r.ttc; if (r.ticket) o.tickets.add(r.ticket); });
  });
  heures.forEach(r => {
    const d = dateTri(r.date);
    const jour = d ? isoLocal(d) + '|' + r.magasin : '?|' + r.magasin;
    [tot, cle(parMag, r.magasin), cle(parJour, jour)].forEach(o => {
      o.declare += r.ca; o.cb += r.cb; o.esp += r.esp; o.autre += r.autre || 0; o.heures += r.heures;
    });
  });
  return {
    tot,
    tva: Object.values(parTVA).sort((x,y) => x.taux - y.taux),
    magasins: Object.keys(parMag).sort((x,y) => x.localeCompare(y,'fr')).map(m => ({ magasin:m, ...parMag[m] })),
    jours: Object.keys(parJour).sort().map(k => { const [iso, magasin] = k.split('|'); return { iso, magasin, ...parJour[k] }; })
  };
}

async function exporterGestionExcel() {
  if (typeof XLSX === 'undefined') { showToast('Librairie Excel non chargée — recharger la page','error'); return; }
  try {
    const { ventes, heures, du, au, mag } = await preparerCompta();
    if (!ventes.length && !heures.length) { showToast('Aucune donnée sur cette période','error'); return; }
    const S = syntheseCompta(ventes, heures), T = S.tot, r2 = arrondi2;
    const wb = XLSX.utils.book_new();
    // Les dates partent comme de vraies dates Excel et les montants comme des nombres :
    // le comptable peut trier, filtrer et faire ses formules sans retraitement.
    const feuille = (nom, lignes, largeurs) => {
      const ws = XLSX.utils.aoa_to_sheet(lignes, { cellDates:true, dateNF:'dd/mm/yyyy' });
      ws['!cols'] = largeurs.map(w => ({ wch:w }));
      XLSX.utils.book_append_sheet(wb, ws, nom);
    };
    const jourFR = iso => iso === '?' ? '' : new Date(iso + 'T12:00:00');

    feuille('Synthèse', [
      ['Reporting comptable AllinOne'],
      ['Période', (du || 'début') + ' → ' + (au || 'fin')],
      ['Magasin', mag || 'Tous'],
      ['Généré le', new Date()],
      [],
      ['Ventes (tickets)', 'Montant (€)'],
      ['Total HT', r2(T.ht)], ['Total TVA', r2(T.tva)], ['Total TTC', r2(T.ttc)], ['Nombre de tickets', T.tickets.size],
      [],
      ['Fins de journée (déclaré)', 'Montant (€)'],
      ['CA déclaré', r2(T.declare)], ['dont CB', r2(T.cb)], ['dont espèces', r2(T.esp)], ['dont autres', r2(T.autre)],
      ['Écart déclaré − tickets TTC', r2(T.declare - T.ttc)],
      ['Heures travaillées', r2(T.heures)],
    ], [32, 18]);

    feuille('TVA', [['Taux de TVA', 'Base HT (€)', 'TVA (€)', 'TTC (€)'],
      ...S.tva.map(t => [(t.taux*100).toLocaleString('fr-FR') + ' %', r2(t.ht), r2(t.tva), r2(t.ttc)]),
      ['TOTAL', r2(T.ht), r2(T.tva), r2(T.ttc)]], [14, 14, 14, 14]);

    const enteteAgg = ['Tickets', 'HT (€)', 'TVA (€)', 'TTC (€)', 'CA déclaré (€)', 'CB (€)', 'Espèces (€)', 'Autres (€)', 'Écart (€)', 'Heures'];
    const ligneAgg = o => [o.tickets.size, r2(o.ht), r2(o.tva), r2(o.ttc), r2(o.declare), r2(o.cb), r2(o.esp), r2(o.autre), r2(o.declare - o.ttc), r2(o.heures)];
    feuille('Par magasin', [['Magasin', ...enteteAgg], ...S.magasins.map(m => [m.magasin, ...ligneAgg(m)]), ['TOTAL', ...ligneAgg(T)]],
      [24, 9, 12, 12, 12, 14, 12, 12, 12, 12, 9]);
    feuille('Journal', [['Date', 'Magasin', ...enteteAgg], ...S.jours.map(j => [jourFR(j.iso), j.magasin, ...ligneAgg(j)])],
      [12, 24, 9, 12, 12, 12, 14, 12, 12, 12, 12, 9]);

    feuille('Ventes (brut)', [
      ['N°','Date','Collaborateur','Magasin','N° Ticket','Produit','Type','Quantité','Taux TVA','HT (€)','TVA (€)','TTC (€)','CB (€)','Espèces (€)','Autres (€)'],
      ...ventes.map(r => [r.num, dateTri(r.date) || r.date, r.collab, r.magasin, r.ticket, r.produit, r.type,
        parseFR(r.qte) || r.qte, tauxTVA(r.tva), r2(r.ht), r2(r.ttc - r.ht), r2(r.ttc), r.cb || '', r.esp || '', r.autre || ''])
    ], [6, 12, 20, 22, 18, 26, 12, 9, 9, 10, 10, 10, 10, 10, 10]);

    feuille('Heures (brut)', [
      ['Nom','Prénom','Matricule','Date','Magasin','Horaires','Heures','CA déclaré (€)','CB (€)','Espèces (€)','Autres (€)'],
      ...heures.map(r => [r.nom, r.prenom, r.matricule, dateTri(r.date) || r.date, r.magasin, r.horaires,
        r.heures > 0 ? +r.heures.toFixed(4) : '', r.ca || '', r.cb || '', r.esp || '', r.autre || ''])
    ], [14, 14, 10, 12, 22, 14, 8, 14, 10, 12, 10]);

    const nomMag = mag ? '_' + mag.replace(/[^a-z0-9]/gi,'').slice(0,12) : '';
    XLSX.writeFile(wb, `AllinOne_Compta_${du || 'tout'}_${au || 'tout'}${nomMag}_${todayLocal()}.xlsx`);
    showToast('✅ Export Excel généré','success');
    logAction('system', 'Export Excel téléchargé', `Ventes: ${ventes.length} lignes | Heures: ${heures.length} lignes`);
  } catch(e) { showToast('❌ Export Excel : ' + e.message, 'error'); console.error(e); }
}

// Rapport comptable PDF (A4 portrait, fond blanc : fait pour être imprimé ou transmis)
async function exporterGestionPDF() {
  if (!window.jspdf) { showToast('Librairie PDF non chargée — recharger la page','error'); return; }
  try {
    const { ventes, heures, du, au, mag } = await preparerCompta();
    if (!ventes.length && !heures.length) { showToast('Aucune donnée sur cette période','error'); return; }
    const S = syntheseCompta(ventes, heures), T = S.tot;
    const { jsPDF } = window.jspdf;
    const pdf = new jsPDF({ orientation:'portrait', unit:'mm', format:'a4' });
    const L = 210, H = 297, M = 12, VERT = [30,79,216], GRIS = [100,116,139], NOIR = [17,24,39];
    // Les polices standard du PDF ne connaissent pas l'espace fine insécable de toLocaleString('fr-FR')
    const eur = n => arrondi2(n).toLocaleString('fr-FR',{minimumFractionDigits:2,maximumFractionDigits:2}).replace(/[  ]/g,' ') + ' €';
    const nb  = n => arrondi2(n).toLocaleString('fr-FR').replace(/[  ]/g,' ');
    const jourFR = iso => iso === '?' ? '—' : iso.split('-').reverse().join('/');
    let y = 0, page = 0;

    const nouvellePage = () => {
      if (page) pdf.addPage();
      page++;
      pdf.setFillColor(...VERT); pdf.rect(0, 0, L, 18, 'F');
      pdf.setTextColor(255,255,255); pdf.setFont('helvetica','bold'); pdf.setFontSize(13);
      pdf.text('Reporting comptable', M, 11.5);
      pdf.setFont('helvetica','normal'); pdf.setFontSize(8.5);
      const fr = d => d ? d.split('-').reverse().join('/') : '';
      pdf.text(`Période : ${fr(du) || 'début'} au ${fr(au) || 'fin'}   |   Magasin : ${mag || 'Tous'}`, L - M, 8, { align:'right' });
      pdf.text(`AllinOne — généré le ${new Date().toLocaleDateString('fr-FR')}`, L - M, 13.5, { align:'right' });
      y = 26;
    };
    const titre = t => {
      if (y > H - 40) nouvellePage();
      pdf.setTextColor(...NOIR); pdf.setFont('helvetica','bold'); pdf.setFontSize(10.5);
      pdf.text(t, M, y); y += 5;
    };
    // colonnes : [{t:'Titre', w:largeur mm, d:true si aligné à droite}] ; la dernière ligne peut être un total
    const tableau = (cols, lignes, avecTotal) => {
      const entete = () => {
        pdf.setFillColor(241,245,249); pdf.rect(M, y, L - 2*M, 6.5, 'F');
        pdf.setTextColor(...GRIS); pdf.setFont('helvetica','bold'); pdf.setFontSize(7.5);
        let x = M; cols.forEach(c => { pdf.text(c.t, c.d ? x + c.w - 1.5 : x + 1.5, y + 4.4, { align: c.d ? 'right' : 'left' }); x += c.w; });
        y += 6.5;
      };
      entete();
      lignes.forEach((l, i) => {
        if (y > H - 16) { nouvellePage(); entete(); }
        const total = avecTotal && i === lignes.length - 1;
        pdf.setTextColor(...NOIR); pdf.setFont('helvetica', total ? 'bold' : 'normal'); pdf.setFontSize(8);
        let x = M;
        cols.forEach((c, k) => {
          let txt = String(l[k] ?? '');
          while (txt.length > 3 && pdf.getTextWidth(txt) > c.w - 3) txt = txt.slice(0, -2) + '…';
          pdf.text(txt, c.d ? x + c.w - 1.5 : x + 1.5, y + 4.2, { align: c.d ? 'right' : 'left' }); x += c.w;
        });
        pdf.setDrawColor(226,232,240); pdf.setLineWidth(total ? .4 : .15);
        pdf.line(M, total ? y : y + 6, L - M, total ? y : y + 6);
        y += 6;
      });
      y += 7;
    };

    nouvellePage();
    // Indicateurs
    const kpis = [['CA TTC (tickets)', eur(T.ttc)], ['CA HT', eur(T.ht)], ['TVA collectée', eur(T.tva)], ['CA déclaré', eur(T.declare)]];
    const wK = (L - 2*M - 9) / 4;
    kpis.forEach(([lbl, val], i) => {
      const x = M + i * (wK + 3);
      pdf.setDrawColor(226,232,240); pdf.setLineWidth(.3); pdf.roundedRect(x, y, wK, 17, 2, 2, 'S');
      pdf.setTextColor(...GRIS); pdf.setFont('helvetica','normal'); pdf.setFontSize(7.5); pdf.text(lbl, x + 3, y + 6);
      pdf.setTextColor(...NOIR); pdf.setFont('helvetica','bold'); pdf.setFontSize(11); pdf.text(val, x + 3, y + 13);
    });
    y += 25;

    titre('TVA par taux');
    tableau([{t:'Taux',w:40},{t:'Base HT',w:48.67,d:true},{t:'TVA',w:48.67,d:true},{t:'TTC',w:48.66,d:true}],
      [...S.tva.map(t => [(t.taux*100).toLocaleString('fr-FR') + ' %', eur(t.ht), eur(t.tva), eur(t.ttc)]), ['Total', eur(T.ht), eur(T.tva), eur(T.ttc)]], true);

    titre('Encaissements déclarés en fin de journée');
    tableau([{t:'Mode',w:62},{t:'Montant',w:62,d:true},{t:'Part',w:62,d:true}],
      [['Carte bancaire', T.cb], ['Espèces', T.esp], ['Autres', T.autre]].map(([m, v]) => [m, eur(v), T.declare ? (v / T.declare * 100).toFixed(1).replace('.', ',') + ' %' : '—'])
        .concat([['Total déclaré', eur(T.declare), 'Écart avec les tickets : ' + eur(T.declare - T.ttc)]]), true);

    const colsAgg = [{t:'Tickets',w:14,d:true},{t:'HT',w:23,d:true},{t:'TVA',w:20,d:true},{t:'TTC',w:23,d:true},{t:'Déclaré',w:23,d:true},{t:'Écart',w:20,d:true},{t:'Heures',w:15,d:true}];
    const ligneAgg = o => [nb(o.tickets.size), eur(o.ht), eur(o.tva), eur(o.ttc), eur(o.declare), eur(o.declare - o.ttc), nb(o.heures)];
    titre('Par magasin');
    tableau([{t:'Magasin',w:48}, ...colsAgg], [...S.magasins.map(m => [m.magasin, ...ligneAgg(m)]), ['Total', ...ligneAgg(T)]], true);

    titre('Journal quotidien');
    tableau([{t:'Date',w:19},{t:'Magasin',w:29}, ...colsAgg], S.jours.map(j => [jourFR(j.iso), j.magasin, ...ligneAgg(j)]), false);

    const n = pdf.getNumberOfPages();
    for (let i = 1; i <= n; i++) {
      pdf.setPage(i); pdf.setTextColor(...GRIS); pdf.setFont('helvetica','normal'); pdf.setFontSize(7.5);
      pdf.text('HT, TVA et TTC : tickets de vente. CA déclaré, modes de paiement et heures : saisies de fin de journée.', M, H - 7);
      pdf.text(`${i} / ${n}`, L - M, H - 7, { align:'right' });
    }
    const nomMag = mag ? '_' + mag.replace(/[^a-z0-9]/gi,'').slice(0,12) : '';
    pdf.save(`AllinOne_Compta_${du || 'tout'}_${au || 'tout'}${nomMag}_${todayLocal()}.pdf`);
    showToast('✅ Rapport PDF généré','success');
    logAction('system', 'Rapport comptable PDF téléchargé', `Période: ${du}→${au} | Magasin: ${mag || 'Tous'}`);
  } catch(e) { showToast('❌ Rapport PDF : ' + e.message, 'error'); console.error(e); }
}

// ══════════════════════════════════════════════════════════════
// 📊 EXPORT EXCEL — RENTABILITÉ
// ══════════════════════════════════════════════════════════════
async function exporterRentabiliteExcel() {
  if (typeof XLSX === 'undefined') {
    showToast('Librairie Excel non chargée — recharger la page', 'error');
    return;
  }
  const data = window._rentabData;
  if (!data || !data.length) {
    showToast("Aucune donnée — cliquer sur Actualiser d'abord", 'error');
    return;
  }
  const btn = document.getElementById('btn-export-rentab');
  if (btn) { btn.disabled = true; btn.textContent = 'Export…'; }
  try {
    const du  = document.getElementById('tdb-filtre-du')?.value  || '';
    const au  = document.getElementById('tdb-filtre-au')?.value  || '';
    const mag = document.getElementById('tdb-filtre-magasin')?.value || 'tous';
    const dateExport = todayLocal();
    const wb = XLSX.utils.book_new();

    // ── Feuille 1 : Synthèse ──
    const totCA     = data.reduce((s,d) => s + d.ca,        0);
    const totBrutHT = data.reduce((s,d) => s + d.caHT,  0);
    const totProd   = data.reduce((s,d) => s + d.coutProduits, 0);
    const totCF     = data.reduce((s,d) => s + d.coutsFixe, 0);
    const totCP     = data.reduce((s,d) => s + (d.coutsPonct||0), 0);
    const totSal    = data.reduce((s,d) => s + d.salaires,  0);
    const totCouts  = data.reduce((s,d) => s + d.couts,     0);
    const totMarge  = data.reduce((s,d) => s + d.marge,     0);
    const totPct    = totBrutHT > 0 ? (totMarge / totBrutHT * 100) : 0;
    const periode   = (du && au) ? du + ' → ' + au : du || au || 'Toute période';
    const magLabel  = mag !== 'tous' ? 'Magasin : ' + mag : 'Tous magasins';

    const wsData = [
      ['Export Rentabilité — AllinOne'],
      ['Période : ' + periode, magLabel, '', 'Exporté le ' + dateExport],
      [],
      ['Magasin','CA déclaré TTC (€)','TVA moy (%)','CA HT (€)','Coût produits (% CA HT)','Coût produits (€)','Coûts fixes (€)','Coûts ponctuels (€)','Salaires (€)','Total coûts (€)','Marge (€)','Rentabilité (%)'],
      ...data.map(d => [
        d.mag,
        +d.ca.toFixed(2),
        d.tvaMoy > 0 ? d.tvaMoy : '',
        +d.caHT.toFixed(2),
        d.pctProd > 0 ? d.pctProd : '',
        +d.coutProduits.toFixed(2),
        +d.coutsFixe.toFixed(2),
        +(d.coutsPonct||0).toFixed(2),
        +d.salaires.toFixed(2),
        +d.couts.toFixed(2),
        +d.marge.toFixed(2),
        +d.pct.toFixed(1),
      ]),
      [],
      ['TOTAL', +totCA.toFixed(2), '', +totBrutHT.toFixed(2), '', +totProd.toFixed(2),
        +totCF.toFixed(2), +totCP.toFixed(2), +totSal.toFixed(2), +totCouts.toFixed(2),
        +totMarge.toFixed(2), +totPct.toFixed(1)],
    ];
    const ws1 = XLSX.utils.aoa_to_sheet(wsData);
    ws1['!cols'] = [24,18,12,14,16,16,14,18,14,14,14,14].map(w => ({wch:w}));
    XLSX.utils.book_append_sheet(wb, ws1, 'Synthèse');

    // ── Feuille : Coûts ponctuels de la période ──
    if ((window._rentabPonctuels || []).length) {
      const wsP = XLSX.utils.aoa_to_sheet([['Date','Magasin','Libellé','Montant (€)','Saisi par'],
        ...window._rentabPonctuels.map(c => [c.date, c.magasin, c.libelle, arrondi2(c.montant), c.par])], { cellDates:true, dateNF:'dd/mm/yyyy' });
      wsP['!cols'] = [12,24,36,14,20].map(w => ({wch:w}));
      XLSX.utils.book_append_sheet(wb, wsP, 'Coûts ponctuels');
    }

    // ── Feuille 2 : Coûts fixes ──
    if (!_coutsRawData.length) await chargerCoutsFixes();
    if (_coutsRawData.length) {
      const wsC = XLSX.utils.aoa_to_sheet([
        ['Magasin','Internet (€)','Eau (€)','Électricité (€)','Loyer (€)','Salaire fixe (€)','Autres (€)','Total mensuel (€)','% déduit CA','TVA moy (%)'],
        ..._coutsRawData.map(r => [
          r.mag,
          r.internet||'', r.eau||'', r.elec||'', r.loyer||'', r.salaire||'', r.autres||'',
          +(r.internet+r.eau+r.elec+r.loyer+r.salaire+r.autres).toFixed(2),
          r.pctDed||'', r.tvaMoy||'',
        ]),
      ]);
      wsC['!cols'] = [22,14,10,16,12,16,12,16,14,12].map(w => ({wch:w}));
      XLSX.utils.book_append_sheet(wb, wsC, 'Coûts fixes');
    }

    // ── Téléchargement ──
    const nomMag = mag !== 'tous' ? '_' + mag.replace(/[^a-z0-9]/gi,'').slice(0,12) : '';
    XLSX.writeFile(wb, 'Rentabilite_' + (du||'tout') + '_' + (au||'tout') + nomMag + '_' + dateExport + '.xlsx');
    if (_coutsRawData.length) showToast(`✅ Export Excel généré (${wb.SheetNames.length} feuilles)`, 'success');
    else showToast(`⚠️ Export Excel généré (${wb.SheetNames.length} feuilles), sans les coûts fixes : onglet vide ou illisible`, 'error');
    logAction('system', 'Export Rentabilité Excel', data.length + ' magasins · période : ' + periode);
  } catch(e) {
    showToast('❌ Erreur export : ' + e.message, 'error');
    console.error('exporterRentabiliteExcel:', e);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg> Export Excel';
    }
  }
}

// ══════════════════════════════════════════════════════════════
// 📋 LOGS D'ACTIVITÉ
// ══════════════════════════════════════════════════════════════
let logsCache = [];
let logsFiltreType = '';

// Enregistre une action dans le sheet 📋 Logs
async function logAction(type, action, detail = '') {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId || !utilisateurConnecte) return;
  const now = new Date();
  const ts  = now.toLocaleDateString('fr-FR') + ' ' + now.toLocaleTimeString('fr-FR', {hour:'2-digit',minute:'2-digit',second:'2-digit'});
  const u   = utilisateurConnecte;
  try {
    await sheetsAppend(tdbId, '📋 Logs!A:F', [[
      ts,
      u.matricule || '',
      (u.prenom||'') + ' ' + (u.nom||''),
      type,
      action,
      detail
    ]]);
  } catch(e) {
    // Silencieux — les logs ne doivent jamais bloquer l'app
  }
}

// Avant la V2.8, les logs étaient enregistrés déjà échappés (« d&#39;Oscar ») : on retrouve le texte d'origine.
// &amp; en dernier, sinon « &amp;lt; » serait décodé deux fois. L'affichage repasse ensuite par esc().
function decoderEntites(v) {
  return String(v ?? '').replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}
async function chargerLogs() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) { showToast('ID TdB non configuré','error'); return; }
  const container = document.getElementById('logs-container');
  if (container) container.innerHTML = '<div style="text-align:center;padding:20px"><span class="spinner"></span></div>';
  try {
    const rows = await sheetsGet(tdbId, '📋 Logs!A2:F');
    // Inverser pour avoir les plus récents en premier
    logsCache = rows.filter(r => r[0]).map(r => r.map(decoderEntites)).reverse();
    renderLogs();
    showToast(`✅ ${logsCache.length} entrées`,'success');
  } catch(e) {
    if (container) container.innerHTML = `<div style="text-align:center;padding:20px;color:var(--danger)">${esc(e.message)}<br><small style="color:var(--muted)">Vérifier que l'onglet "📋 Logs" existe dans le TdB</small></div>`;
  }
}

function filtrerLogs() {
  logsFiltreType = document.getElementById('logs-filtre-type')?.value || '';
  const du  = document.getElementById('tdb-filtre-du')?.value || '';
  const au  = document.getElementById('tdb-filtre-au')?.value || '';
  const mag = document.getElementById('tdb-filtre-magasin')?.value || '';
  const emp = document.getElementById('tdb-filtre-employe')?.value || '';

  const dateDu = du ? new Date(du + 'T00:00:00') : null;   // heure locale, sinon le premier jour est exclu
  const dateAu = au ? new Date(au + 'T23:59:59') : null;

  const ICONS = { vente:'vente', auth:'cadenas', edit:'modifier', delete:'supprimer', system:'reglages' };
  const container = document.getElementById('logs-container');
  if (!container) return;

  let data = logsCache;

  // Filtre type
  if (logsFiltreType) data = data.filter(r => (r[3]||'').toLowerCase() === logsFiltreType);

  // Filtre date (colonne A = "DD/MM/YYYY HH:MM:SS")
  if (dateDu || dateAu) {
    data = data.filter(r => {
      const ts = r[0]||'';
      // Parse "DD/MM/YYYY HH:MM:SS"
      const p = ts.match(/(\d{2})\/(\d{2})\/(\d{4})/);
      if (!p) return true;
      const d = new Date(+p[3], +p[2]-1, +p[1]);
      if (dateDu && d < dateDu) return false;
      if (dateAu && d > dateAu) return false;
      return true;
    });
  }

  // Filtre magasin / employé (cherche dans le détail colonne F)
  if (mag) data = data.filter(r => (r[5]||'').toLowerCase().includes(mag.toLowerCase()) || (r[4]||'').toLowerCase().includes(mag.toLowerCase()));
  if (emp) data = data.filter(r => (r[2]||'').toLowerCase().includes(emp.toLowerCase()) || (r[1]||'').toLowerCase().includes(emp.toLowerCase()));

  if (!data.length) {
    container.innerHTML = '<div style="text-align:center;padding:24px;color:var(--muted)">Aucun log pour ces filtres</div>';
    return;
  }

  container.innerHTML = data.slice(0, 500).map(r => {
    const type   = (r[3]||'system').toLowerCase();
    const ico    = ic(ICONS[type] || 'reglages');
    const action = r[4] || '';
    const detail = r[5] || '';
    const who    = r[2] ? `${r[2]} (${r[1]})` : r[1] || '—';
    return `<div class="log-row">
      <div class="log-ico ${esc(type)}">${ico}</div>
      <div class="log-meta">
        <div class="log-action">${esc(action)}</div>
        <div class="log-detail">${esc(who)}${detail ? ' · ' + esc(detail) : ''}</div>
      </div>
      <div class="log-ts">${esc(r[0]||'')}</div>
    </div>`;
  }).join('');
}

function renderLogs() {
  filtrerLogs();
}

async function purgerLogsAnciens() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) { showToast('⚠️ ID TdB non configuré','error'); return; }

  const limiteMs = 7 * 24 * 60 * 60 * 1000; // 7 jours en ms
  const maintenant = Date.now();

  if (!await confirmer('Supprimer définitivement les logs de plus de 7 jours ?', { ok:'Supprimer', danger:true })) return;

  const container = document.getElementById('logs-container');
  if (container) container.innerHTML = '<div style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent);margin:0 auto"></div></div>';

  try {
    const rows = await sheetsGet(tdbId, '📋 Logs!A2:F');
    const aGarder = rows.filter(r => {
      if (!r[0]) return false; // ligne vide → on l'enlève aussi
      // Parser "DD/MM/YYYY HH:MM:SS"
      const ts = (r[0]||'').trim();
      const m = ts.match(/(\d{2})\/(\d{2})\/(\d{4})\s+(\d{2}):(\d{2})/);
      if (!m) return true; // format inconnu → on garde
      const d = new Date(+m[3], +m[2]-1, +m[1], +m[4], +m[5]);
      return (maintenant - d.getTime()) <= limiteMs;
    });

    const nbSupprimes = rows.length - aGarder.length;
    if (nbSupprimes === 0) {
      showToast('✅ Aucun log de plus de 7 jours', 'success');
      chargerLogs();
      return;
    }

    // Une seule écriture, sans effacer avant : une coupure réseau ne peut pas vider l'onglet.
    // Les lignes vides ajoutées à la fin recouvrent les anciennes lignes en trop.
    await sheetsPut(tdbId, '📋 Logs!A2', rows.map((_, i) => Array.from({ length: 6 }, (_, k) => aGarder[i]?.[k] ?? '')));

    logsCache = aGarder.reverse(); // mettre à jour le cache local (les plus récents d'abord)
    renderLogs();
    showToast(`🗑️ ${nbSupprimes} log(s) supprimé(s)`, 'success');
    logAction('system', `Purge logs`, `${nbSupprimes} entrée(s) > 7 jours supprimée(s)`);
  } catch(e) {
    showToast('❌ ' + e.message, 'error');
    if (container) container.innerHTML = `<div style="color:var(--danger);padding:20px;text-align:center">${esc(e.message)}</div>`;
  }
}

// Appels logAction sur les actions clés
// (injectés dans les fonctions existantes via des wrappers)
// ══════════════════════════════════════════════════════════════
let top10FiltreType = '';
let top10FiltreCategorie = '';
let _typesReplies = false; // true = ligne des types repliée en badge
let top10DernierNom = '';

// Liste complète des produits avec leur score de ventes — mise à jour par buildProduitsPaysage
let _produitsScores = []; // [{nom, score, stock}] triés alphabétiquement

async function buildTop10Produits() {
  if (!document.body.classList.contains('landscape-mode')) return;
  const magasin = document.getElementById('v-magasin')?.value || '';
  const loading = document.getElementById('top10-loading');
  const grid    = document.getElementById('top10-grid');
  const srcLbl  = document.getElementById('top10-source-label');
  if (!grid || !loading) return;

  if (!magasin) {
    loading.textContent = 'Choisir un magasin…';
    loading.style.display = 'block';
    grid.style.display = 'none';
    return;
  }

  loading.innerHTML = '<div class="spinner" style="color:var(--accent);margin:0 auto"></div>';
  loading.style.display = 'flex';
  loading.style.justifyContent = 'center';
  loading.style.padding = '24px';
  grid.style.display = 'none';

  // ── Scores de ventes depuis l'historique ──
  const scores = {}; // nom → qty vendue
  try {
    const tdbId = getConfig('cfg-tdb-id');
    if (tdbId) {
      const rows = await sheetsGet(tdbId, '📥 Données brutes vente produit!A5:P');
      rows.filter(r => normNom(r[3]||'') === normNom(magasin)).forEach(r => {
        const nom = (r[5]||'').trim();
        const qty = parseFR(r[8]) || 1;
        if (nom) scores[nom] = (scores[nom]||0) + qty;
      });
    }
  } catch(e) { /* silencieux */ }

  // ── Construire la liste complète triée : score desc, puis stock desc, puis alpha ──
  _produitsScores = catalogue.map(p => {
    const ls = stocksData.find(r => normNom(r[0]||'')===normNom(p.nom) && normNom(r[1]||'')===normNom(magasin));
    const stock = ls ? parseFR(ls[6]) : 0;
    const sc = scores[p.nom] || 0;
    // Cherche aussi par normalisation si le nom exact n'est pas dans scores
    const scFallback = sc || Object.entries(scores).find(([k]) => normNom(k)===normNom(p.nom))?.[1] || 0;
    return { nom: p.nom, score: scFallback, stock };
  }).sort((a, b) => {
    // Tri uniquement alphabétique (par nom de produit)
    return a.nom.localeCompare(b.nom, 'fr');
  });

  if (srcLbl) srcLbl.textContent = 'A → Z';

  loading.style.display = 'none';
  renderProduitsPaysage(magasin);
  buildFiltresPaysage();
}

function renderProduitsPaysage(magasin) {
  magasin = magasin || document.getElementById('v-magasin')?.value || '';
  const grid = document.getElementById('top10-grid');
  const srcLbl = document.getElementById('top10-source-label');
  if (!grid) return;

  // Appliquer les filtres actifs sur la liste complète
  const filtres = _produitsScores.filter(p => {
    const prod = catalogue.find(c => normNom(c.nom)===normNom(p.nom)) || {};
    if (top10FiltreType && normNom(prod.type||'') !== normNom(top10FiltreType)) return false;
    if (top10FiltreCategorie && normNom(prod.categorie||'') !== normNom(top10FiltreCategorie)) return false;
    return true;
  });

  if (srcLbl) {
    const total = filtres.length;
    const avecVentes = filtres.filter(p => p.score > 0).length;
    srcLbl.textContent = avecVentes > 0
      ? `${avecVentes}↑ sur ${total}`
      : `${total} produit${total>1?'s':''}`;
  }

  if (!filtres.length) {
    grid.style.display = 'none';
    document.getElementById('top10-loading').style.display = 'block';
    document.getElementById('top10-loading').textContent = 'Aucun produit pour ce filtre';
    return;
  }

  document.getElementById('top10-loading').style.display = 'none';
  grid.style.display = 'grid';

  grid.innerHTML = filtres.map((p, i) => {
    const prod = catalogue.find(c => normNom(c.nom)===normNom(p.nom)) || {};
    const ls = stocksData.find(r => normNom(r[0]||'')===normNom(p.nom) && normNom(r[1]||'')===normNom(magasin));
    const stock = ls ? parseFR(ls[6]) : null;
    const prixStr = prod.prixTTC ? prod.prixTTC.toLocaleString('fr-FR',FR2)+' €' : '';
    // Plus d'échappement JS manuel : la valeur passe par un data-attribute (voir délégation)

    // Badge de rang retiré (tri alphabétique — le numéro de position n'a plus de sens)
    const rangHTML = '';

    // Badge stock
    let stockHTML = '';
    if (stock !== null) {
      const cls = stock <= 0 ? 'empty' : (prod.seuil && stock <= prod.seuil ? 'low' : 'ok');
      const lbl = stock <= 0 ? 'Rupture' : stock+' en stock';
      stockHTML = `<span class="top10-stock ${cls}">${lbl}</span>`;
    }

    // Badge ventes
    const ventesHTML = p.score > 0
      ? `<span class="top10-ventes">×${p.score%1===0?p.score:p.score.toLocaleString('fr-FR',FR1)} vendu${p.score>1?'s':''}</span>`
      : '';

    return `<div class="top10-card"
      data-kbd-action="ouvrirQtyTop10" data-valeur="${esc(p.nom)}"
      title="${esc(p.nom)}${prixStr?' — '+prixStr:''}">
      ${rangHTML}
      <span class="top10-nom">${esc(p.nom)}</span>
      ${prixStr ? `<span class="top10-prix">${prixStr} TTC</span>` : ''}
      ${stockHTML}
      ${ventesHTML}
    </div>`;
  }).join('');
}

// ── Filtres panel ──
// ── Catalogue filtré selon les filtres actifs ──
function catalogueFiltreActif() {
  return catalogue.filter(p => {
    if (top10FiltreType && normNom(p.type||'') !== normNom(top10FiltreType)) return false;
    if (top10FiltreCategorie && normNom(p.categorie||'') !== normNom(top10FiltreCategorie)) return false;
    return true;
  });
}

function buildFiltresPaysage() {
  const types = [...new Set(catalogue.map(p=>p.type).filter(Boolean))].sort((a,b)=>a.localeCompare(b,'fr'));
  const barTypes  = document.getElementById('filtres-bar-types');
  const badgeZone = document.getElementById('filtres-type-badge');
  const badgeLbl  = document.getElementById('type-badge-label');
  const barCats   = document.getElementById('filtres-bar-cats');
  const btnsType  = document.getElementById('filtres-type-btns');

  // Ligne des Types
  if (btnsType) {
    if (!types.length) {
      btnsType.innerHTML = '<div style="font-size:.72rem;color:var(--muted);padding:6px">Aucun type defini</div>';
    } else {
      btnsType.innerHTML = `<button class="filtre-btn ${!top10FiltreType?'actif':''}" onclick="appliquerFiltreType('')">
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M3 6h18M7 12h10M11 18h2"/></svg>
          Tous<span class="fcnt">${catalogue.length}</span>
        </button>` +
        types.map(t => {
          const cnt = catalogue.filter(p=>p.type===t).length;
          return `<button class="filtre-btn ${top10FiltreType===t?'actif':''}" data-kbd-action="filtreType" data-valeur="${esc(t)}">
            <span style="width:7px;height:7px;border-radius:50%;background:var(--accent);flex-shrink:0;display:inline-block"></span>
            ${t}<span class="fcnt">${cnt}</span>
          </button>`;
        }).join('');
    }
  }

  // Repli / depli selon qu'un type est selectionne
  if (top10FiltreType) {
    if (barTypes)  barTypes.style.display  = _typesReplies ? 'none' : 'block';
    if (badgeZone) badgeZone.style.display = _typesReplies ? 'block' : 'none';
    if (badgeLbl)  badgeLbl.textContent    = top10FiltreType;
    if (barCats)   barCats.style.display   = 'block';
  } else {
    if (barTypes)  barTypes.style.display  = 'block';
    if (badgeZone) badgeZone.style.display = 'none';
    if (barCats)   barCats.style.display   = 'none';
    _typesReplies = false;
  }

  // Ligne des Categories du type actif
  const produitsDuType = top10FiltreType
    ? catalogue.filter(p => normNom(p.type||'') === normNom(top10FiltreType))
    : catalogue;
  const cats = [...new Set(produitsDuType.map(p=>p.categorie).filter(Boolean))].sort((a,b)=>a.localeCompare(b,'fr'));

  if (top10FiltreCategorie && !cats.find(c => normNom(c) === normNom(top10FiltreCategorie))) {
    top10FiltreCategorie = '';
  }

  const btnsCat = document.getElementById('filtres-cat-btns');
  if (btnsCat) {
    if (!cats.length) {
      btnsCat.innerHTML = `<div style="font-size:.7rem;color:var(--muted);padding:6px">Aucune categorie pour ce type</div>`;
    } else {
      const totalCat = produitsDuType.length;
      btnsCat.innerHTML = `<button class="filtre-btn ${!top10FiltreCategorie?'actif':''}" onclick="appliquerFiltreCategorie('')">
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M3 6h18M7 12h10M11 18h2"/></svg>
          Toutes<span class="fcnt">${totalCat}</span>
        </button>` +
        cats.map(cat => {
          const cnt = produitsDuType.filter(p=>p.categorie===cat).length;
          return `<button class="filtre-btn ${top10FiltreCategorie===cat?'actif':''}" data-kbd-action="filtreCat" data-valeur="${esc(cat)}">
            <span style="width:7px;height:7px;border-radius:50%;background:var(--accent3);flex-shrink:0;display:inline-block"></span>
            ${cat}<span class="fcnt">${cnt}</span>
          </button>`;
        }).join('');
    }
  }
}

// Rouvre la ligne des types (depuis le badge replie)
function rouvrirFiltresType() {
  _typesReplies = false;
  buildFiltresPaysage();
}

// Applique tous les filtres actifs sur : produits paysage, chips rapides, selects des lignes
function appliquerFiltresVente() {
  const magasin = document.getElementById('v-magasin')?.value || '';

  // 1. Colonne gauche — re-rendre la grille filtrée (sans recharger le sheet)
  if (_produitsScores.length) renderProduitsPaysage(magasin);

  // 2. Chips rapides du panier — toujours tous les produits en stock (pas de filtre)
  buildChipsRapides();

  // 3. Selects des lignes en cours — conserver la valeur, ne PAS filtrer
  // Les filtres n'affectent que la colonne catalogue, jamais les lignes déjà ajoutées au panier
  lignes.forEach(l => {
    const sel = document.getElementById(`sel-${l.id}`);
    if (!sel) return;
    const valActuelle = sel.value; // garder le produit sélectionné
    sel.innerHTML = buildProduitOptions(); // buildProduitOptions utilise tout le catalogue
    if (valActuelle) sel.value = valActuelle; // restaurer la sélection
  });
}

function appliquerFiltreType(type) {
  top10FiltreType = type;
  top10FiltreCategorie = ''; // reset catégorie quand on change de type
  // Replier automatiquement la ligne des types dès qu'un type précis est choisi
  _typesReplies = !!type;
  buildFiltresPaysage();
  appliquerFiltresVente();
}

function appliquerFiltreCategorie(cat) {
  top10FiltreCategorie = cat;
  buildFiltresPaysage();
  appliquerFiltresVente();
}

// ── Modal quantité ──
function ouvrirModalTop10(nom) {
  top10DernierNom = nom;
  const modal = document.getElementById('modal-qty-top10');
  // ⌨️ Garantir que le champ quantité utilise le clavier intégré
  if (typeof kbdInit === 'function') kbdInit(modal || document);
  const qtyEl = document.getElementById('mqt-qty');
  const nomEl = document.getElementById('mqt-nom');
  const infoEl= document.getElementById('mqt-info');
  if (!modal) return;

  const prod = catalogue.find(c=>normNom(c.nom)===normNom(nom)) || {};
  const magasin = document.getElementById('v-magasin')?.value || '';
  const ls = stocksData.find(r => normNom(r[0]||'')===normNom(nom) && normNom(r[1]||'')===normNom(magasin));
  const stock = ls ? parseFR(ls[6]) : null;

  if (nomEl) nomEl.textContent = nom;
  const isKg = prod.quotite && normNom(prod.quotite).includes('kilo');
  if (qtyEl) { qtyEl.value = isKg ? '0.1' : '1'; }
  if (infoEl) {
    const infoItems = [];
    if (prod.prixTTC) infoItems.push(`<span style="color:var(--accent)">${prod.prixTTC.toLocaleString('fr-FR',FR2)} € TTC</span>`);
    if (prod.type)    infoItems.push(`<span>${esc(prod.type)}</span>`);
    if (prod.quotite) infoItems.push(`<span style="color:var(--accent3)">par ${esc(prod.quotite)}</span>`);
    if (stock !== null) {
      const col = stock <= 0 ? 'var(--danger)' : stock <= (prod.seuil||0) ? 'var(--accent2)' : 'var(--accent)';
      infoItems.push(`<span style="color:${col}">Stock : ${stock}</span>`);
    }
    infoEl.innerHTML = infoItems.join('');
  }

  modal.classList.add('open');
  // ⚠️ .select() donne le focus au champ → ouvre le clavier natif.
  //    On attache et on ouvre notre clavier intégré à la place.
  setTimeout(() => {
    if (!qtyEl) return;
    if (typeof kbdAttacher === 'function') kbdAttacher(qtyEl, { num: true });
    if (typeof kbdOuvrir === 'function') kbdOuvrir(qtyEl, 'num');
  }, 80);
}

function fermerModalTop10() {
  document.getElementById('modal-qty-top10')?.classList.remove('open');
  top10DernierNom = '';
  if (typeof kbdFermer === 'function') kbdFermer();
}

function changerQtyModal(delta) {
  const el = document.getElementById('mqt-qty');
  if (!el) return;
  const v = parseFloat(el.value) || 0;
  // Détecter si le produit est au kg (quotité) pour adapter l'incrément
  const prod = top10DernierNom ? catalogue.find(c => normNom(c.nom) === normNom(top10DernierNom)) : null;
  const isKg = prod && normNom(prod.quotite||'').includes('kilo');
  const step = isKg ? 0.1 : 1;
  const newVal = Math.max(0.001, parseFloat((v + delta * step).toFixed(3)));
  el.value = isKg ? newVal : Math.round(newVal);
}

function validerModalTop10() {
  const nom = top10DernierNom;
  const qty = parseFloat(document.getElementById('mqt-qty')?.value) || 1;
  fermerModalTop10();
  if (!nom || qty <= 0) return;

  // Si déjà dans une ligne → mettre à jour la quantité
  for (const l of lignes) {
    const sel = document.getElementById(`sel-${l.id}`);
    if (sel && normNom(sel.value) === normNom(nom)) {
      const qtyEl = document.getElementById(`qty-${l.id}`);
      if (qtyEl) {
        qtyEl.value = (parseFloat(qtyEl.value)||0) + qty;
        calculerLigne(l.id);
      }
      const el = document.getElementById(`ligne-${l.id}`);
      if (el) {
        el.style.transition='border-color .15s';
        el.style.borderColor='var(--accent)';
        setTimeout(()=>{el.style.borderColor=''}, 600);
        el.scrollIntoView({behavior:'smooth',block:'nearest'});
      }
      showToast(`+${qty} ${nom}`,'success');
      return;
    }
  }

  // Sinon nouvelle ligne
  ajouterLigne(nom);
  setTimeout(() => {
    const qtyEl = document.getElementById(`qty-${ligneId}`);
    if (qtyEl && qty !== 1) { qtyEl.value = qty; calculerLigne(ligneId); }
    document.getElementById(`ligne-${ligneId}`)?.scrollIntoView({behavior:'smooth',block:'nearest'});
  }, 80);
  showToast(`+${qty} ${nom}`,'success');
}

// ══════════════════════════════════════════════════════════════
// LIGNES PRODUIT
// ══════════════════════════════════════════════════════════════
async function chargerStocksVente() {
  // Recharger les stocks depuis le sheet pour avoir les données à jour
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) return;
  try {
    stocksData = (await sheetsGet(tdbId, "📦 Stock Global!A3:L")).filter(r=>r[0]&&r[1]);
  } catch(e) { console.warn('Stocks vente:', e.message); }
  // Reconstruire les selects si des lignes existent
  if (lignes.length > 0) {
    lignes.forEach(l => {
      const sel = document.getElementById(`sel-${l.id}`);
      if (!sel) return;
      const cur = sel.value;
      sel.innerHTML = buildProduitOptions();
      if (cur) sel.value = cur;
    });
  }
  buildChipsRapides();
  buildTop10Produits();
}

function buildProduitOptions() {
  const magasin = document.getElementById('v-magasin')?.value || '';
  // Le select du panier affiche TOUS les produits — les filtres n'affectent que le catalogue gauche
  const source = catalogue;
  const enStock = [], horsStock = [];
  source.forEach(p => {
    const ligneStock = stocksData.find(r =>
      normNom(r[0]||'') === normNom(p.nom) &&
      normNom(r[1]||'') === normNom(magasin)
    );
    const qte = ligneStock ? parseFR(ligneStock[6]) : null;
    const hasStock = qte !== null && qte > 0;
    const label = esc(p.nom) + (p.categorie ? ` [${esc(p.categorie)}]` : '') + ` — ${p.prixTTC?p.prixTTC.toLocaleString('fr-FR',FR2)+' € TTC':'—'}` + (qte!==null?` (stock: ${qte})`:'');
    const opt = `<option value="${esc(p.nom)}" ${hasStock?'':'style="color:var(--muted)"'}>${label}</option>`;
    if (hasStock) enStock.push(opt);
    else horsStock.push(opt);
  });
  let html = '<option value="">— Choisir un produit —</option>';
  if (enStock.length) html += '<optgroup label="En stock">' + enStock.join('') + '</optgroup>';
  if (horsStock.length) html += '<optgroup label="Hors stock / Non saisi">' + horsStock.join('') + '</optgroup>';
  return html;
}

function ajouterLigne(nomProduitPre) {
  const id=++ligneId;
  const div=document.createElement('div');
  div.className='ligne-produit'; div.id=`ligne-${id}`;
  const opts = buildProduitOptions();
  div.innerHTML=`
    <button class="remove-btn" onclick="supprimerLigne(${id})">✕</button>

    <!-- F : Recherche texte + select produit -->
    <div class="field" style="margin-bottom:8px">
      <label>Produit</label>
      <input type="search" id="search-${id}" placeholder="Rechercher…"
        oninput="filtrerProduits(${id},this.value)"
        style="width:100%;background:var(--surface);border:1.5px solid var(--border);color:var(--text);border-radius:var(--radius-sm);padding:9px 12px;font-size:.85rem;font-family:var(--font);outline:none;margin-bottom:6px;transition:border-color .15s"
        onfocus="this.style.borderColor='var(--accent)'" onblur="this.style.borderColor='var(--border)'">
      <select class="select-produit" id="sel-${id}" onchange="produitChange(${id});document.getElementById('search-${id}').value=''">
        ${opts}
      </select>
    </div>

    <!-- E : Stepper +/− + Prix TTC + Promo -->
    <div class="row2 ligne-saisie">
      <div class="field" style="margin-bottom:0">
        <label>Quantité</label>
        <div style="display:flex;align-items:stretch;border:1.5px solid var(--border);border-radius:var(--radius-sm);overflow:hidden;background:var(--surface)">
          <button onclick="stepQty(${id},-1)"
            style="padding:0 16px;background:none;border:none;border-right:1px solid var(--border);color:var(--text);font-size:1.3rem;font-weight:300;cursor:pointer;transition:background .1s;line-height:1;flex-shrink:0;font-family:monospace"
            onmousedown="this.style.background='var(--border)'" onmouseup="this.style.background='none'" onmouseleave="this.style.background='none'">−</button>
          <input type="number" id="qty-${id}" value="1" min="0.001" step="0.001" oninput="calculerLigne(${id})"
            style="width:54px;text-align:center;background:transparent;border:none;color:var(--text);padding:11px 4px;font-size:.95rem;font-family:var(--font-num);font-weight:500;outline:none;-moz-appearance:textfield">
          <button onclick="stepQty(${id},1)"
            style="padding:0 16px;background:none;border:none;border-left:1px solid var(--border);color:var(--accent);font-size:1.3rem;font-weight:300;cursor:pointer;transition:background .1s;line-height:1;flex-shrink:0;font-family:monospace"
            onmousedown="this.style.background='var(--accent-dim)'" onmouseup="this.style.background='none'" onmouseleave="this.style.background='none'">+</button>
        </div>
      </div>
      <div class="field" style="margin-bottom:0">
        <label>Prix TTC</label>
        <input type="number" id="pht-${id}" step="0.01" oninput="prixSaisi(${id})">
      </div>
      <div class="field" style="margin-bottom:0">
        <label style="display:flex;align-items:center;gap:4px;color:var(--accent2)">
          <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="9" cy="9" r="2"/><circle cx="15" cy="15" r="2"/><line x1="6" y1="18" x2="18" y2="6"/></svg>
          Promo %
        </label>
        <input type="number" id="promo-${id}" value="" min="0" max="100" step="1"
          placeholder="0"
          style="background:var(--surface);border:1.5px solid rgba(245,158,11,.35);border-radius:var(--radius-sm);color:var(--accent2);font-family:var(--font-num);font-weight:700;text-align:center;padding:9px 6px;font-size:.88rem;outline:none;width:100%;transition:border-color .15s"
          oninput="appliquerPromo(${id})"
          onfocus="this.style.borderColor='var(--accent2)'" onblur="this.style.borderColor='rgba(245,158,11,.35)'">
      </div>
    </div>

    <!-- TVA : masquée visuellement, fonctionnelle -->
    <div style="display:none">
      <select id="tva-${id}" onchange="calculerLigne(${id})">
        <option value="0.055">5,5%</option><option value="0.1">10%</option><option value="0.2" selected>20%</option>
      </select>
    </div>

    <div class="totals" style="margin-top:8px">
      <span style="font-size:.7rem;color:var(--muted);font-style:italic" id="tva-label-${id}">TVA 20%</span>
      <span>HT : <strong id="tht-${id}">0,00 €</strong></span>
      <span>TTC : <strong id="tttc-${id}">0,00 €</strong></span>
    </div>`;
  document.getElementById('lignes-container').appendChild(div);
  // ⌨️ Rattacher le clavier intégré aux champs de cette nouvelle ligne
  if (typeof kbdInit === 'function') kbdInit(div);
  lignes.push({id});
  if (nomProduitPre) {
    const sel = document.getElementById(`sel-${id}`);
    if (sel) { sel.value = nomProduitPre; produitChange(id); }
  }
}

function supprimerLigne(id) { document.getElementById(`ligne-${id}`)?.remove(); lignes=lignes.filter(l=>l.id!==id); recalcVente(); }

// ══════════════════════════════════════════════════════════════
// E — STEPPER QUANTITÉ +/−
// ══════════════════════════════════════════════════════════════
// Prix modifié à la main sans promo : il devient le prix de base de la promo
function prixSaisi(id) {
  const prixEl = document.getElementById(`pht-${id}`);
  if (!(parseFloat(document.getElementById(`promo-${id}`)?.value) > 0)) prixEl.dataset.original = prixEl.value;
  calculerLigne(id);
}

function appliquerPromo(id) {
  const prixEl  = document.getElementById(`pht-${id}`);
  const promoEl = document.getElementById(`promo-${id}`);
  if (!prixEl || !promoEl) return;
  const promo = Math.max(0, Math.min(100, parseFloat(promoEl.value) || 0));
  // Récupérer le prix catalogue original (stocké dans data-original)
  const original = parseFloat(prixEl.dataset.original) || parseFloat(prixEl.value) || 0;
  if (!prixEl.dataset.original) prixEl.dataset.original = original; // mémoriser à la 1ère saisie
  const prixPromo = original * (1 - promo / 100);
  prixEl.value = prixPromo.toFixed(2);
  // Highlight visuel si promo active
  if (promo > 0) {
    promoEl.style.background = 'rgba(245,158,11,.12)';
    prixEl.style.borderColor = 'var(--accent2)';
  } else {
    promoEl.style.background = 'var(--surface)';
    prixEl.style.borderColor = '';
  }
  calculerLigne(id);
}

function stepQty(id, delta) {
  const el = document.getElementById(`qty-${id}`);
  if (!el) return;
  const sel = document.getElementById(`sel-${id}`);
  const nom = sel?.value || '';
  const prod = catalogue.find(c => normNom(c.nom) === normNom(nom));
  const isKg = prod && normNom(prod.quotite||'').includes('kilo');
  const step = isKg ? 0.1 : 1;
  const cur = parseFloat(el.value) || 0;
  const newVal = Math.max(0.001, parseFloat((cur + delta * step).toFixed(3)));
  el.value = isKg ? newVal : Math.round(newVal);
  calculerLigne(id);
}

// ══════════════════════════════════════════════════════════════
// F — FILTRAGE PRODUITS PAR TEXTE
// ══════════════════════════════════════════════════════════════
function filtrerProduits(id, query) {
  const sel = document.getElementById(`sel-${id}`);
  if (!sel) return;
  const avant = sel.value;
  const q = query.trim().toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'');
  const magasin = document.getElementById('v-magasin')?.value || '';
  const enStock = [], horsStock = [];
  catalogue.forEach(p => {
    const nomNorm = p.nom.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'');
    if (q && !nomNorm.includes(q)) return;
    const ls = stocksData.find(r => normNom(r[0]||'')===normNom(p.nom) && normNom(r[1]||'')===normNom(magasin));
    const qte = ls ? parseFR(ls[6]) : null;
    const hasStock = qte !== null && qte > 0;
    const opt = `<option value="${esc(p.nom)}" ${hasStock?'':'style="color:var(--muted)"'}>${esc(p.nom)} — ${p.prixTTC?p.prixTTC.toLocaleString('fr-FR',FR2)+' €':'—'}${qte!==null?' ('+qte+')':''}</option>`;
    if (hasStock) enStock.push(opt);
    else horsStock.push(opt);
  });
  let html = '<option value="">— Choisir —</option>';
  if (enStock.length) html += '<optgroup label="En stock">' + enStock.join('') + '</optgroup>';
  if (horsStock.length) html += '<optgroup label="Hors stock">' + horsStock.join('') + '</optgroup>';
  sel.innerHTML = html;
  // Auto-sélection si un seul résultat
  if (enStock.length + horsStock.length === 1 && sel.options[1].value !== avant) { sel.selectedIndex = 1; produitChange(id); return; }
  // Sinon le produit déjà choisi reste dans la ligne, même si la recherche ne le contient pas
  // (sans rappeler produitChange, qui effacerait le prix et la promo saisis)
  if (!avant) return;
  sel.value = avant;
  if (sel.value !== avant) sel.add(new Option(avant, avant, false, true));
}

// ══════════════════════════════════════════════════════════════
// G — CHIPS PRODUITS EN STOCK (accès rapide)
// ══════════════════════════════════════════════════════════════
// buildChipsRapides — fonctionnalité supprimée (v1.57)
function buildChipsRapides() { /* no-op : accès rapide supprimé */ }

// Actualiser catalogue + stocks depuis le bouton header colonne Produits
async function actualiserCatalogueEtStocks(btn) {
  const ico = document.getElementById('ico-refresh-catalogue');
  if (btn) {
    btn.disabled = true;
    btn.style.opacity = '.5';
    btn.style.cursor = 'not-allowed';
  }
  if (ico) {
    ico.style.transition = 'transform .6s linear';
    let angle = 0;
    const spin = setInterval(() => { angle += 45; ico.style.transform = `rotate(${angle}deg)`; }, 80);
    try {
      await Promise.all([chargerCatalogue(), chargerStocksVente()]);
      showToast('Produits et stocks actualisés', 'success');
    } catch(e) {
      showToast("Erreur lors de l'actualisation", 'error');
    }
    clearInterval(spin);
    ico.style.transition = '';
    ico.style.transform = '';
  } else {
    try {
      await Promise.all([chargerCatalogue(), chargerStocksVente()]);
      showToast('Produits et stocks actualisés', 'success');
    } catch(e) {
      showToast("Erreur lors de l'actualisation", 'error');
    }
  }
  if (btn) {
    btn.disabled = false;
    btn.style.opacity = '';
    btn.style.cursor = 'pointer';
  }
}

function ajouterProduitRapide(nom) {
  // Si le produit est déjà dans une ligne → incrémenter
  for (const l of lignes) {
    const sel = document.getElementById(`sel-${l.id}`);
    if (sel && sel.value === nom) {
      stepQty(l.id, 1);
      const el = document.getElementById(`ligne-${l.id}`);
      if (el) {
        el.style.transition = 'border-color .15s';
        el.style.borderColor = 'var(--accent)';
        setTimeout(() => { el.style.borderColor = ''; }, 500);
        el.scrollIntoView({ behavior:'smooth', block:'nearest' });
      }
      return;
    }
  }
  // Sinon créer une nouvelle ligne pré-remplie
  ajouterLigne(nom);
  setTimeout(() => {
    document.getElementById(`ligne-${ligneId}`)?.scrollIntoView({ behavior:'smooth', block:'nearest' });
  }, 80);
}

function produitChange(id) {
  const nom = document.getElementById(`sel-${id}`)?.value || document.querySelector(`#ligne-${id} .select-produit`)?.value;
  const p = catalogue.find(c=>c.nom===nom); if (!p) { recalcVente(); return; }
  const prixEl = document.getElementById(`pht-${id}`);
  if (prixEl) {
    const pttc = p.prixTTC ? p.prixTTC.toFixed(2) : '';
    prixEl.value = pttc;
    prixEl.dataset.original = pttc; // prix catalogue pour la promo
    prixEl.style.borderColor = '';
  }
  // Réinitialiser la promo si on change de produit
  const promoEl = document.getElementById(`promo-${id}`);
  if (promoEl) { promoEl.value = ''; promoEl.style.background = 'var(--surface)'; }

  // Sélectionner la TVA correspondante dans le select
  const tvaEl = document.getElementById(`tva-${id}`);
  if (tvaEl) {
    // Chercher l'option la plus proche
    let bestOpt = null, bestDiff = Infinity;
    [...tvaEl.options].forEach(o => {
      const diff = Math.abs(parseFloat(o.value) - p.tva);
      if (diff < bestDiff) { bestDiff = diff; bestOpt = o; }
    });
    if (bestOpt) bestOpt.selected = true;

    // Si la TVA exacte n'est pas dans la liste, ajouter une option dynamique
    if (bestDiff > 0.001) {
      const opt = document.createElement('option');
      opt.value = p.tva;
      opt.textContent = (p.tva * 100).toLocaleString('fr-FR',FRMAX1) + '%';
      opt.selected = true;
      tvaEl.appendChild(opt);
    }
  }
  calculerLigne(id);
  // Afficher le taux TVA en lecture seule dans le label
  const lbl = document.getElementById(`tva-label-${id}`);
  if (lbl && p) lbl.textContent = `TVA ${(p.tva*100).toLocaleString('fr-FR',FRMAX1)} %`;
}

function calculerLigne(id) {
  const qty  = parseFloat(document.getElementById(`qty-${id}`)?.value)||0;
  const pttc = parseFloat(document.getElementById(`pht-${id}`)?.value)||0; // prix TTC après promo
  const tva  = parseFloat(document.getElementById(`tva-${id}`)?.value ?? 0.2);
  const promoEl = document.getElementById(`promo-${id}`);
  const promo = Math.max(0, Math.min(100, parseFloat(promoEl?.value)||0));
  // Prix TTC original (avant promo) — stocké dans data-original ou déduit si promo=0
  const pttcOriginal = promo > 0
    ? (parseFloat(document.getElementById(`pht-${id}`)?.dataset?.original) || (promo < 100 ? pttc / (1 - promo/100) : pttc))
    : pttc;
  const pht  = pttc / (1 + tva); // HT après promo
  const phtOriginal = pttcOriginal / (1 + tva);
  const thtEl  = document.getElementById(`tht-${id}`);
  const tttcEl = document.getElementById(`tttc-${id}`);
  if (thtEl)  thtEl.textContent  = (qty * pht).toLocaleString('fr-FR',FR2) + ' €';
  if (tttcEl) tttcEl.textContent = (qty * pttc).toLocaleString('fr-FR',FR2) + ' €';
  // Afficher le prix barré si promo active
  if (promo > 0 && pttcOriginal > 0) {
    if (tttcEl) tttcEl.innerHTML =
      `<span style="text-decoration:line-through;opacity:.45;font-size:.72em">${(qty*pttcOriginal).toLocaleString('fr-FR',FR2)} €</span> `
      + (promo < 100 ? `${(qty*pttc).toLocaleString('fr-FR',FR2)} €` : '<span style="color:var(--accent)">0,00 € (offert)</span>');
  }
  recalcVente();
}

function recalcVente() {
  let ht=0,tva=0,ttc=0;
  lignes.forEach(l=>{
    if (!document.getElementById(`sel-${l.id}`)?.value) return;   // sans produit, la ligne ne sera pas vendue
    const qty  = parseFloat(document.getElementById(`qty-${l.id}`)?.value)||0;
    const pttc = parseFloat(document.getElementById(`pht-${l.id}`)?.value)||0; // TTC
    const t    = parseFloat(document.getElementById(`tva-${l.id}`)?.value ?? 0.2);
    const pht  = pttc / (1 + t); // HT = TTC / (1+TVA)
    ht  += qty*pht;
    tva += qty*pht*t;
    ttc += arrondi2(qty*pttc);
  });
  document.getElementById('sum-ht').textContent=ht.toLocaleString('fr-FR',FR2)+' €';
  document.getElementById('sum-tva').textContent=tva.toLocaleString('fr-FR',FR2)+' €';
  document.getElementById('sum-ttc').textContent=ttc.toLocaleString('fr-FR',FR2)+' €';
}

// ══════════════════════════════════════════════════════════════
// VALIDER VENTE
// ══════════════════════════════════════════════════════════════
async function validerVente() {
  const date = document.getElementById('v-date').value;
  const vendeur = document.getElementById('v-vendeur').value.trim();
  const magasin = document.getElementById('v-magasin')?.value || '';
  const tdbId = getConfig('cfg-tdb-id');
  if (!date||!vendeur) { showToast('⚠️ Date et vendeur requis','error'); return; }
  if (!magasin) { showToast('⚠️ Magasin requis','error'); return; }
  if (!tdbId) { showToast('⚠️ ID TdB Manager manquant','error'); return; }

  const produitLignes = [];
  for (const l of lignes) {
    const nom = document.getElementById(`sel-${l.id}`)?.value || document.querySelector(`#ligne-${l.id} .select-produit`)?.value;
    const qty = parseFloat(document.getElementById(`qty-${l.id}`)?.value)||0;
    const pttc = parseFloat(document.getElementById(`pht-${l.id}`)?.value)||0; // champ TTC
    const tvaRate = parseFloat(document.getElementById(`tva-${l.id}`)?.value ?? 0.2);
    const pht = pttc / (1 + tvaRate); // HT calculé
    if (!nom && pttc > 0) { showToast('⚠️ Choisissez le produit de la ligne','error'); return; }
    if (!nom||qty<=0) continue;
    const p = catalogue.find(c=>c.nom===nom)||{};

    // Vérifier si hors stock → prévenir mais pas bloquer
    const ligneStock = stocksData.find(r=>normNom(r[0]||'')===normNom(nom)&&normNom(r[1]||'')===normNom(magasin));
    const stockActuel = ligneStock ? parseFR(ligneStock[6]) : null;
    if (stockActuel !== null && qty > stockActuel) {
      if (!await confirmer(`Stock insuffisant pour « ${nom} » (en stock : ${stockActuel}, demandé : ${qty}). Continuer quand même ?`, { ok:'Continuer' })) return;
    }

    // Promo et prix original
    const promoElV = document.getElementById(`promo-${l.id}`);
    const promoRate = Math.max(0, Math.min(100, parseFloat(promoElV?.value)||0));
    const prixOrigEl = document.getElementById(`pht-${l.id}`);
    const pttcOriginal = promoRate > 0
      ? (parseFloat(prixOrigEl?.dataset?.original) || (promoRate < 100 ? pttc / (1 - promoRate/100) : pttc))
      : pttc;
    const phtOriginal = pttcOriginal / (1 + tvaRate);

    produitLignes.push({
      nom, type:p.type||'', quotite:p.quotite||'Unité',
      qty, pht, pttcUnit: pttc,   // pttcUnit = prix TTC après promo (pour le ticket PDF)
      phtOriginal, pttcOriginal,  // prix avant promo (pour le sheet et le ticket)
      promoRate,                  // taux de promo (0-100)
      tvaRate,
      totalHT: qty*pht,
      totalTTC: arrondi2(qty*pttc)
    });
  }
  if (!produitLignes.length) { showToast('⚠️ Aucun produit valide','error'); return; }
  demanderToken(()=>_doVente(date,vendeur,magasin,tdbId,produitLignes));
}

// Dernière vente en échec : { cle, numVente }. Le serveur a pu l'écrire sans que la réponse nous parvienne ;
// un nouvel essai du même panier garde donc le même N°, pour la reconnaître au lieu de l'ajouter deux fois.
let _venteEchouee = null;

async function _doVente(date,vendeur,magasin,tdbId,produitLignes) {
  const btn = document.getElementById('btn-valider');
  btn.disabled=true; btn.innerHTML='<span class="spinner"></span> Envoi…';
  const now = new Date();
  // Numéro de ticket unique pour toute la vente (même N° pour tous les produits)
  const cle = JSON.stringify([date, vendeur, magasin, produitLignes]);
  const reprise = _venteEchouee?.cle === cle;
  const numVente = reprise ? _venteEchouee.numVente : date.replace(/-/g,'') + '-' + now.getHours().toString().padStart(2,'0') + now.getMinutes().toString().padStart(2,'0') + now.getSeconds().toString().padStart(2,'0');
  const [yyyy,mm,dd] = date.split('-');
  const dateFR = dd+'/'+mm+'/'+yyyy;
  let venteEcrite=false, erreurs=[];

  // ── Lignes pour 📥 Données brutes (TdB) ──
  // Structure : N° | Date | Collaborateur | Magasin | N° Vente | Produit | Type | Quotité | Qté | Prix HT | TVA | Total HT | Total TTC
  const lignesTdb = produitLignes.map(p => [
    '', dateFR, vendeur, magasin, numVente,
    p.nom, p.type, p.quotite, p.qty,
    // Col J: Prix HT original | Col K: TVA | Col L: Total HT (après promo) | Col M: Total TTC (après promo)
    // Col N:CB | Col O:Esp | Col P:Autre (remplis par validerPaiementVente) | Col Q: Taux promo
    p.phtOriginal.toFixed(2), p.tvaRate, p.totalHT.toFixed(2), p.totalTTC.toFixed(2),
    '', '', '',                          // N/O/P : CB/Esp/Autre (remplis après paiement)
    p.promoRate > 0 ? p.promoRate : ''   // Q : taux promo
  ]);

  async function appendRows(sheetId, tab, startRow, rows) {
    const estLaNotre = (vend, num) => String(num||'').trim() === numVente && normNom(vend||'') === normNom(vendeur);
    const existing = await sheetsGet(sheetId, `${tab}!A${startRow}:M`);
    if (reprise) {
      const deja = existing.findIndex(r => estLaNotre(r[2], r[4]));
      if (deja >= 0) { venteEcrite = true; return startRow + deja; }
    }
    let num = existing.filter(r=>r[0]||r[1]).length + 1;
    const numbered = rows.map(r => [num++, ...r.slice(1)]);
    let echec = null;
    try { await sheetsAppend(sheetId, `${tab}!A${startRow}:M`, numbered); venteEcrite = true; }
    catch(e) { echec = e; }
    // On relit pour retrouver NOS lignes : un autre vendeur a pu écrire entre la lecture et l'ajout,
    // et un ajout signalé en échec (délai dépassé) a pu être écrit quand même
    try {
      const relues = await sheetsGet(sheetId, `${tab}!C${startRow}:E`);
      const idx = relues.findIndex(r => estLaNotre(r[0], r[2]));
      if (idx >= 0) { venteEcrite = true; return startRow + idx; }
    } catch(e) { console.warn('Relecture de la vente:', e.message); }
    if (echec) throw echec;
    // Vente écrite mais ligne inconnue : ne pas la deviner, le paiement la cherchera par le N° de vente
    return null;
  }

  // TdB Manager — 📥 Données brutes (ligne 6+)
  let premiereLineTicket = null; // Numéro de ligne sheet de la 1ère ligne du ticket (pour écriture paiement directe)
  if (tdbId) {
    try {
      showToast('⏳ TdB Manager…','info');
      premiereLineTicket = await appendRows(tdbId,'📥 Données brutes vente produit',5,lignesTdb);

      // Écriture du taux promo en col Q pour chaque ligne qui en a une
      const lignesAvecPromo = produitLignes
        .map((p, i) => ({ promoRate: p.promoRate, rowNum: premiereLineTicket + i }))
        .filter(x => x.promoRate > 0);
      if (lignesAvecPromo.length && !premiereLineTicket) throw new Error('ligne de la vente non relue');
      if (lignesAvecPromo.length) {
        await Promise.all(lignesAvecPromo.map(x =>
          sheetsPut(tdbId,
            `📥 Données brutes vente produit!Q${x.rowNum}`,
            [[x.promoRate]]
          )
        ));
      }
    } catch(e) {
      // Rien n'est écrit : on s'arrête là, le panier reste à l'écran pour réessayer
      if (!venteEcrite) {
        _venteEchouee = { cle, numVente };
        btn.disabled=false; btn.innerHTML='Valider la commande';
        showToast('❌ Vente non enregistrée : '+e.message,'error');
        return;
      }
      erreurs.push('taux de promo non enregistré'); console.warn('Promo:', e);
    }
  }

  _venteEchouee = null;

  // 3. Mise à jour stocks dans 📦 Stock Global
  if (tdbId) {
    try {
      showToast('⏳ Mise à jour stocks…','info');
      let lignesStock = await sheetsGet(tdbId, "📦 Stock Global!A3:L");

      // Pour chaque produit vendu, mettre à jour le stock
      produitLignes.forEach(p => {
        const idx = lignesStock.findIndex(r=>normNom(r[0]||'')===normNom(p.nom)&&normNom(r[1]||'')===normNom(magasin));
        if (idx >= 0) {
          // Stock actuel (col G = index 6) — décrémenter
          const stockActuel = parseFR(lignesStock[idx][6]);
          const totalVendu = parseFR(lignesStock[idx][5]) + p.qty;
          const nouveauStock = stockActuel - p.qty; // Peut être négatif
          lignesStock[idx][5] = totalVendu.toFixed(2); // Total vendu
          lignesStock[idx][6] = nouveauStock.toFixed(2); // Stock actuel
          // Recalc valeur stock
          const prixHT = parseFR(lignesStock[idx][7]);
          lignesStock[idx][8] = (nouveauStock * prixHT).toFixed(2);
          // Statut
          const seuil = parseFR(lignesStock[idx][10]);
          lignesStock[idx][11] = nouveauStock <= 0 ? '❌ Rupture' : (seuil && nouveauStock <= seuil ? '⚠️ Bas' : '✅ OK');
        } else {
          // Créer une ligne avec stock = -qty (produit vendu sans état des stocks)
          const prod = catalogue.find(c=>c.nom===p.nom)||{};
          lignesStock.push([
            p.nom, magasin, p.type, p.quotite||'Unité',
            0, p.qty.toFixed(2), (-p.qty).toFixed(2),
            p.pht.toFixed(2), '0', '0',
            prod.seuil||'', '❌ Rupture'
          ]);
        }
      });

      // Réécrire le stock — jamais d'effacement avant : une panne entre les deux viderait l'onglet
      // (il y a toujours au moins autant de lignes qu'à la lecture, rien à effacer)
      if (lignesStock.length) await sheetsPut(tdbId, "📦 Stock Global!A3", lignesStock);
    } catch(e) { erreurs.push('stock non mis à jour'); console.warn('Stocks:', e); }
  }

  btn.disabled=false; btn.innerHTML='Valider la commande';
  if (erreurs.length) showToast(`⚠️ Vente enregistrée, ${erreurs.join(', ')}`,'error');
  else showToast(`✅ Vente #${numVente} enregistrée !`,'success');

  // Ouvrir la modale paiement pour enregistrer le CA
  ouvrirPaiementModal(date, vendeur, magasin, produitLignes, numVente, premiereLineTicket);

  // Reset
  document.getElementById('lignes-container').innerHTML='';
  lignes=[]; ligneId=0;
  document.getElementById('v-date').value = todayLocal();
  recalcVente();
  ajouterLigne();
}




// ── Utilitaires date pour Données brutes CA ──
function dateToSerial(date) {
  // Convertit une date JS ou string YYYY-MM-DD en serial Excel
  // ⚠️ Tout en LOCAL pour éviter le décalage UTC+1/+2 qui décale d'un jour
  if (!date) return 0;
  let d;
  if (typeof date === 'string') {
    // "YYYY-MM-DD" → parser en local (pas UTC)
    const m = date.match(/^(\d{4})-(\d{2})-(\d{2})/);
    if (m) d = new Date(+m[1], +m[2]-1, +m[3]);
    else d = new Date(date);
  } else {
    d = date;
  }
  // Epoch locale Excel = 30 déc 1899 en local
  const epoch = new Date(1899, 11, 30);
  return Math.floor((d - epoch) / 86400000);
}

function parseDateCA(val) {
  // Normalise une valeur de date du sheet → serial Excel
  if (!val) return 0;
  const s = String(val).trim();
  // Déjà un serial numérique
  if (/^\d{4,6}$/.test(s)) return parseInt(s);
  // Format DD/MM/YYYY → local
  if (/^\d{2}\/\d{2}\/\d{4}$/.test(s)) {
    const [dd,mm,yyyy] = s.split('/');
    return dateToSerial(new Date(+yyyy, +mm-1, +dd));
  }
  // Format YYYY-MM-DD → local (via dateToSerial corrigé)
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return dateToSerial(s);
  return 0;
}

function memeJourCA(valSheet, dateSerial) {
  // Compare une valeur de date du sheet avec un serial
  return parseDateCA(valSheet) === dateSerial;
}

// ══════════════════════════════════════════════════════════════
// MODALE PAIEMENT VENTE → CA automatique
// ══════════════════════════════════════════════════════════════
let _paiementVenteCtx = null;

function switchPaiementMode() {
  const cbEl  = document.getElementById('pm-cb');
  const espEl = document.getElementById('pm-esp-recues');
  if (!cbEl || !espEl || !_paiementVenteCtx) return;
  const total = _paiementVenteCtx.totalTTC;
  const cbVal  = parseFloat(cbEl.value)  || 0;
  const espVal = parseFloat(espEl.value) || 0;
  // Aucun mode choisi (plus de présélection à l'ouverture) → premier clic = tout en CB
  if (cbVal < 0.01 && espVal < 0.01) {
    cbEl.value = total.toFixed(2);
  } else if (cbVal >= total && espVal < 0.01) {
    // Si le total est en CB → tout passer en espèces
    cbEl.value  = '0';
    espEl.value = total.toFixed(2);
  } else if (espVal >= total && cbVal < 0.01) {
    // Si tout est en espèces → tout passer en CB
    espEl.value = '0';
    cbEl.value  = total.toFixed(2);
  } else {
    // Cas mixte : inverser les deux valeurs
    const tmp   = cbEl.value;
    cbEl.value  = espEl.value;
    espEl.value = tmp;
  }
  calcPMEspeces();
  // Animation flash sur les deux champs
  [cbEl, espEl].forEach(el => {
    el.style.transition = 'border-color .1s';
    el.style.borderColor = 'var(--accent)';
    setTimeout(() => { el.style.borderColor = ''; }, 350);
  });
}

function ouvrirPaiementModal(date, vendeur, magasin, produitLignes, numVente, ligneSheet) {
  // ⌨️ S'assurer que les champs de la modale utilisent le clavier intégré
  if (typeof kbdInit === 'function') kbdInit(document.getElementById('paiement-modal') || document);
  // Calculer le total TTC de la vente
  const totalTTC = arrondi2(produitLignes.reduce((s, p) => s + p.totalTTC, 0));
  // ligneSheet = numéro de ligne exact dans le sheet (capturé lors de l'écriture, évite toute relecture)
  _paiementVenteCtx = { date, vendeur, magasin, totalTTC, numVente, ligneSheet };

  document.getElementById('pm-total-affiche').textContent = totalTTC.toLocaleString('fr-FR', FR2) + ' €';
  // Aucun mode présélectionné : les trois montants démarrent vides,
  // le bouton « Enregistrer le CA » reste désactivé tant que rien n'est saisi.
  document.getElementById('pm-cb').value = '';
  document.getElementById('pm-esp-recues').value = '';
  document.getElementById('pm-autre').value = '';
  document.getElementById('pm-monnaie-zone').style.display = 'none';
  document.getElementById('pm-reste-zone').style.display = 'none';
  majBoutonPaiement();
  document.getElementById('paiement-modal').style.display = 'flex';

  // Proposer le ticket PDF en même temps (avant la modale)
  setTimeout(() => genererTicketPDF(date, vendeur, magasin, numVente, produitLignes), 200);
  logAction('vente', `Ticket PDF généré`, `N°${numVente} · ${magasin} · ${produitLignes.length} produit(s)`);
}

function fermerPaiementModal() {
  document.getElementById('paiement-modal').style.display = 'none';
  _paiementVenteCtx = null;
}

// Un mode de paiement est « choisi » dès qu'un montant > 0 est saisi (CB, espèces ou autre)
function modePaiementChoisi() {
  const cb    = parseFloat(document.getElementById('pm-cb')?.value) || 0;
  const esp   = parseFloat(document.getElementById('pm-esp-recues')?.value) || 0;
  const autre = parseFloat(document.getElementById('pm-autre')?.value) || 0;
  return cb + esp + autre > 0.005;
}

// Active « Enregistrer le CA » et masque l'indication seulement quand un mode est choisi
function majBoutonPaiement() {
  const choisi = modePaiementChoisi();
  const btn  = document.getElementById('pm-valider');
  const hint = document.getElementById('pm-mode-hint');
  if (btn)  btn.disabled = !choisi;
  if (hint) hint.style.display = choisi ? 'none' : 'block';
}

function calcPMEspeces() {
  if (!_paiementVenteCtx) return;
  majBoutonPaiement();
  const total = _paiementVenteCtx.totalTTC;
  const cb    = parseFloat(document.getElementById('pm-cb').value) || 0;
  const esp   = parseFloat(document.getElementById('pm-esp-recues').value) || 0;
  const autre = parseFloat(document.getElementById('pm-autre').value) || 0;

  const totalRecu = cb + esp + autre;
  const espNet    = Math.max(0, esp - Math.max(0, totalRecu - total)); // espèces nettes (sans le surplus)
  const monnaie   = Math.max(0, totalRecu - total);
  const reste     = Math.max(0, total - totalRecu);

  // Monnaie à rendre
  const monnaieZone = document.getElementById('pm-monnaie-zone');
  if (monnaie > 0.005) {
    document.getElementById('pm-monnaie').textContent = monnaie.toLocaleString('fr-FR', FR2) + ' €';
    monnaieZone.style.display = 'block';
  } else {
    monnaieZone.style.display = 'none';
  }

  // Reste à payer
  const resteZone = document.getElementById('pm-reste-zone');
  if (reste > 0.005) {
    document.getElementById('pm-reste').textContent = reste.toLocaleString('fr-FR', FR2) + ' €';
    resteZone.style.display = 'block';
  } else {
    resteZone.style.display = 'none';
  }
}

async function validerPaiementVente() {
  const ctx = _paiementVenteCtx;
  if (!ctx) return;
  const { date, vendeur, magasin, totalTTC, numVente, ligneSheet } = ctx;

  const cb        = arrondi2(parseFloat(document.getElementById('pm-cb').value));
  const espRecues = arrondi2(parseFloat(document.getElementById('pm-esp-recues').value));
  const autre     = arrondi2(parseFloat(document.getElementById('pm-autre').value));
  const totalRecu = cb + espRecues + autre;
  const monnaie   = Math.max(0, totalRecu - totalTTC);
  const espNet    = arrondi2(Math.max(0, espRecues - monnaie));

  // Garde-fou logique : même si le bouton était réactivé à la main (console, DOM),
  // un paiement sans aucun mode n'est jamais enregistré.
  if (totalRecu <= 0.005) {
    majBoutonPaiement();
    showToast('Choisissez un mode de paiement', 'error');
    return;
  }

  const eur = v => v.toLocaleString('fr-FR', FR2) + ' €';
  if (cb > totalTTC + 0.005) {
    showToast(`Le montant CB (${eur(cb)}) dépasse le total de la vente (${eur(totalTTC)})`, 'error');
    return;
  }
  // « Autre » couvre aussi les bons, dont la valeur peut dépasser le total → on demande sans bloquer
  if (cb + autre > totalTTC + 0.005
      && !await confirmer(`CB + Autre (${eur(cb + autre)}) dépassent le total de la vente (${eur(totalTTC)}). Enregistrer quand même ?`, { ok:'Enregistrer' })) return;
  if (totalRecu < totalTTC - 0.005
      && !await confirmer(`Il reste ${eur(totalTTC - totalRecu)} non couvert. Enregistrer quand même ?`, { ok:'Enregistrer' })) return;

  // La fenêtre ne se ferme qu'une fois le paiement écrit, pour pouvoir réessayer.
  // Si une autre vente l'a rouverte entre-temps, on n'y touche pas.
  const fermer = () => { if (_paiementVenteCtx === ctx) fermerPaiementModal(); };
  document.getElementById('pm-valider').disabled = true;

  try {
    const tdbId = getConfig('cfg-tdb-id');

    if (ligneSheet) {
      // ✅ Écriture directe sur la ligne connue — pas de relecture du sheet
      // Colonnes N=14, O=15, P=16 (1-based) → range N:P sur la ligne exacte
      // CB/Esp/Autre en N:P — Taux promo en Q (écrit séparément après)
      await sheetsPut(tdbId,
        `📥 Données brutes vente produit!N${ligneSheet}:P${ligneSheet}`,
        [[cb > 0 ? cb : '', espNet > 0 ? espNet : '', autre > 0 ? autre : '']]
      );
      fermer();
      showToast('✅ Paiement enregistré !', 'success');
      logAction('vente', `Paiement enregistré`, `${vendeur} · ${magasin} · CB:${cb} Esp:${espNet} Autre:${autre} · ${totalTTC.toFixed(2)} € TTC`);
    } else {
      // Fallback : recherche par numVente si ligneSheet n'est pas disponible
      console.warn('validerPaiementVente: ligneSheet manquant, fallback par recherche');
      const allRows = await sheetsGet(tdbId, '📥 Données brutes vente produit!A5:P');
      const idxTicket = allRows.findIndex(r =>
        (r[4]||'').trim() === numVente &&
        normNom(r[2]||'') === normNom(vendeur)
      );
      if (idxTicket >= 0) {
        const rowNum = idxTicket + 5;
        // CB/Esp/Autre en N:P — Taux promo en Q
        await sheetsPut(tdbId,
          `📥 Données brutes vente produit!N${rowNum}:P${rowNum}`,
          [[cb > 0 ? cb : '', espNet > 0 ? espNet : '', autre > 0 ? autre : '']]
        );
        fermer();
        showToast('✅ Paiement enregistré !', 'success');
        logAction('vente', `Paiement enregistré (fallback)`, `${vendeur} · ${magasin} · ${totalTTC.toFixed(2)} € TTC`);
      } else {
        majBoutonPaiement();
        showToast('⚠️ Paiement non enregistré : ligne introuvable. Notez : CB=' + cb + ' Esp=' + espNet + ' Autre=' + autre, 'error');
      }
    }
  } catch(e) {
    majBoutonPaiement();
    showToast('⚠️ Paiement non enregistré : ' + e.message, 'error');
    console.error('validerPaiementVente:', e);
  }
}

// ══════════════════════════════════════════════════════════════
// TICKET DE CAISSE PDF (conforme législation française)
// ══════════════════════════════════════════════════════════════
async function genererTicketPDF(date, vendeur, magasin, numTicket, produits) {
  const societe = getSociete(magasin);
  if (!societe) { console.warn('Société non trouvée pour:', magasin); return; }

  // Demander si l'utilisateur veut le ticket
  if (!await confirmer('Générer le ticket de caisse PDF ?', { ok:'Générer', annuler:'Non merci' })) return;

  if (!window.jspdf) { showToast('⏳ Chargement PDF…','info'); setTimeout(()=>genererTicketPDF(date,vendeur,magasin,numTicket,produits), 1500); return; }

  const { jsPDF } = window.jspdf;
  // Calculer la hauteur approximative : en-tête (~50mm) + produits (~7mm/ligne) + totaux (~30mm) + pied (~20mm)
  const hauteurEstimee = 50 + (produits.length * 10) + 60;
  const pdf = new jsPDF({ orientation:'portrait', unit:'mm', format:[80, Math.max(hauteurEstimee, 120)] });

  const W = 80;
  let y = 8;
  const lm = 5; // left margin
  const rm = 75; // right margin

  const line = (txt, x, yy, size=8, align='left', bold=false) => {
    pdf.setFontSize(size);
    pdf.setFont('helvetica', bold ? 'bold' : 'normal');
    pdf.text(txt, x, yy, { align });
  };
  const hr = (yy) => { pdf.setDrawColor(180); pdf.line(lm, yy, rm, yy); };

  // ── En-tête société ──
  line(societe.nom, W/2, y, 10, 'center', true); y+=6;
  line(societe.adresse, W/2, y, 7, 'center'); y+=4;
  // Afficher CP+ville seulement s'ils sont renseignés (sinon déjà dans societe.adresse)
  if (societe.codePostal || societe.ville) {
    line(`${societe.codePostal} ${societe.ville}`.trim(), W/2, y, 7, 'center'); y+=4;
  }
  if (societe.tel) { line(`Tél: ${societe.tel}`, W/2, y, 7, 'center'); y+=4; }
  line(`SIRET: ${societe.siret}`, W/2, y, 7, 'center'); y+=4;
  line(`TVA: ${societe.tva}`, W/2, y, 7, 'center'); y+=6;

  hr(y); y+=4;

  // ── Infos ticket ──
  const dateObj = new Date(date);
  const dateStr = dateObj.toLocaleDateString('fr-FR');
  const heureStr = new Date().toLocaleTimeString('fr-FR', {hour:'2-digit',minute:'2-digit'});
  line(`Date : ${dateStr} ${heureStr}`, lm, y, 7); y+=4;
  line(`Ticket N° : ${numTicket}`, lm, y, 7); y+=4;
  line(`Vendeur : ${vendeur}`, lm, y, 7); y+=4;
  line(`Magasin : ${magasin}`, lm, y, 7); y+=6;

  hr(y); y+=4;

  // ── En-tête produits ──
  pdf.setFontSize(7);
  pdf.setFont('helvetica','bold');
  pdf.text('Article', lm, y);
  pdf.text('Qté', 45, y, {align:'right'});
  pdf.text('PU TTC', 58, y, {align:'right'});
  pdf.text('Total', rm, y, {align:'right'});
  y+=2; hr(y); y+=3;

  // ── Lignes produits ──
  let totalHT = 0, totalTTC = 0;
  const tvaGroups = {}; // {taux: {ht, tva}}

  produits.forEach(p => {
    // pttcUnit = prix TTC unitaire stocké explicitement dans produitLignes
    // Fallback : si ancienne structure sans pttcUnit, recalculer depuis totalTTC/qty
    const pttc = p.pttcUnit !== undefined ? p.pttcUnit : (p.qty > 0 ? p.totalTTC / p.qty : p.pht * (1 + p.tvaRate));
    const taux = p.tvaRate;
    const pht = pttc / (1 + taux);
    const totalLigneHT = p.qty * pht;
    const totalLigneTTC = arrondi2(p.qty * pttc);

    totalHT += totalLigneHT;
    totalTTC += totalLigneTTC;

    if (!tvaGroups[taux]) tvaGroups[taux] = {ht:0, tva:0};
    tvaGroups[taux].ht += totalLigneHT;
    tvaGroups[taux].tva += totalLigneTTC - totalLigneHT;

    // Nom produit (tronquer si trop long)
    const nom = p.nom.length > 22 ? p.nom.substring(0,20)+'…' : p.nom;
    pdf.setFont('helvetica','normal');
    pdf.setFontSize(7);
    pdf.text(nom, lm, y);
    pdf.text(String(p.qty), 45, y, {align:'right'});
    pdf.text(pttc.toFixed(2)+'€', 58, y, {align:'right'});
    pdf.text(totalLigneTTC.toFixed(2)+'€', rm, y, {align:'right'});
    y += 4;

    // Quotité si pas "Unité"
    if (p.quotite && p.quotite !== 'Unité' && p.quotite !== 'Unite') {
      pdf.setFontSize(6);
      pdf.setTextColor(120);
      pdf.text(`  (${p.quotite} — TVA ${(taux*100).toFixed(1).replace('.0','')}%)`, lm, y);
      pdf.setTextColor(0);
      y += 3;
    }
  });

  y+=1; hr(y); y+=4;

  // ── Totaux ──
  pdf.setFont('helvetica','bold');
  pdf.setFontSize(9);
  line('TOTAL TTC', lm, y, 9, 'left', true);
  line(totalTTC.toFixed(2)+' €', rm, y, 9, 'right', true);
  y += 6;

  // ── Détail TVA ──
  pdf.setFontSize(6.5);
  pdf.setFont('helvetica','normal');
  line('Détail TVA :', lm, y, 6.5); y += 4;
  Object.entries(tvaGroups).forEach(([taux, val]) => {
    const tauxPct = (parseFloat(taux)*100).toFixed(1).replace('.0','')+'%';
    line(`TVA ${tauxPct} — Base HT: ${val.ht.toFixed(2)}€  TVA: ${val.tva.toFixed(2)}€`, lm, y, 6.5);
    y += 4;
  });
  line(`Total HT : ${totalHT.toFixed(2)} €`, lm, y, 6.5); y+=4;
  line(`Total TVA : ${(totalTTC-totalHT).toFixed(2)} €`, lm, y, 6.5); y+=6;

  hr(y); y+=4;

  // ── Pied de page ──
  pdf.setFontSize(7);
  pdf.setFont('helvetica','normal');
  line('Merci de votre visite !', W/2, y, 7, 'center'); y+=4;
  line('Conservez ce ticket pour tout échange.', W/2, y, 6, 'center'); y+=4;
  line('Article non repris, non échangé sans ticket.', W/2, y, 6, 'center'); y+=4;

  // Télécharger
  const nomFichier = `Ticket_${numTicket}_${dateStr.replace(/\//g,'-')}.pdf`;
  pdf.save(nomFichier);
  showToast('🧾 Ticket téléchargé !','success');
}


// ══════════════════════════════════════════════════════════════
// COMMANDE DE STOCK
// ══════════════════════════════════════════════════════════════
let commandeData = []; // lignes de commande en cours
let toutesCommandes = []; // toutes les commandes chargées
let filtreCommandeActif = 'En cours';

function fermerCommande() {
  document.getElementById('zone-commande').style.display = 'none';
  commandeData = [];
}

function toggleCommandesManager() {
  const zone = document.getElementById('zone-commandes-manager');
  const visible = zone.style.display !== 'none';
  zone.style.display = visible ? 'none' : 'block';
  if (!visible) chargerCommandesManager();
}

async function ouvrirCommandeStock() {
  const magasin = document.getElementById('stock-magasin').value;
  if (!magasin) { showToast('⚠️ Choisissez d\'abord un magasin', 'error'); return; }

  document.getElementById('zone-commande').style.display = 'block';
  document.getElementById('zone-etat-stocks').style.display = 'none';
  document.getElementById('zone-transfert').style.display = 'none';
  document.getElementById('zone-commandes-manager').style.display = 'none';

  const lignesDiv = document.getElementById('commande-lignes');
  lignesDiv.innerHTML = '<div style="text-align:center;color:var(--muted);padding:20px"><div class="spinner"></div></div>';

  try {
    const tdbId = getConfig('cfg-tdb-id');
    const dbId = getConfig('cfg-db-id');

    // Charger ventes des 2 dernières semaines depuis 📥 Données brutes vente produit
    const maintenant = new Date();
    const deuxSemainesAvant = new Date(maintenant.getTime() - 14 * 24 * 3600 * 1000);

    const ventesRaw = await sheetsGet(tdbId, '📥 Données brutes vente produit!A5:P');
    // Colonnes: A=N° B=Date C=Vendeur D=Magasin E=N°Vente F=Produit G=Type H=Quotité I=Qté J=PrixHT K=TVA L=TotalHT M=TotalTTC

    // Agréger les ventes par produit pour ce magasin sur 2 semaines
    const ventesParProduit = {};
    ventesRaw.filter(r => r[3] && r[5] && normNom(r[3]) === normNom(magasin)).forEach(r => {
      const dateV = parseDateFR(r[1]);
      if (!dateV || dateV < deuxSemainesAvant) return;
      const prod = (r[5]||'').trim();
      const qty = parseFloat(String(r[8]).replace(',','.')) || 0;
      ventesParProduit[prod] = (ventesParProduit[prod] || 0) + qty;
    });

    // Charger les stocks actuels de ce magasin
    const stocksRaw = await sheetsGet(tdbId, '📦 Stock Global!A3:L');
    const stocksMag = stocksRaw.filter(r => r[0] && r[1] && normNom(r[1]) === normNom(magasin));

    // Charger le catalogue pour avoir Prix HT
    const catalogueRaw = await sheetsGet(dbId, 'Produit (à mettre à jour)!A2:K2000');

    // Magasin changé pendant le chargement : ne pas proposer les lignes de l'ancien
    if (document.getElementById('stock-magasin').value !== magasin) return;

    commandeData = [];

    stocksMag.forEach(s => {
      const nomProd = (s[0]||'').trim();
      const stockActuel = parseFloat(String(s[6]||s[5]||0).replace(',','.')) || 0;
      const vendu2sem = ventesParProduit[nomProd] || 0;
      // Quantité proposée = vendu sur 2 semaines - stock actuel (ce qu'il faut commander)
      const qteProposee = Math.max(0, vendu2sem - stockActuel);

      const catProd = catalogueRaw.find(c => normNom(c[0]) === normNom(nomProd));
      const prixHT = catProd ? parseFR(catProd[4]) : 0;
      const type = catProd ? (catProd[1]||'') : (s[2]||'');
      const quotite = catProd ? (catProd[2]||'Unité') : (s[3]||'Unité');

      commandeData.push({
        produit: nomProd, type, quotite, stockActuel,
        vendu2sem: Math.round(vendu2sem * 100) / 100,
        qteProposee: Math.round(qteProposee * 100) / 100,
        prixHT,
        id: 'cmd_' + nomProd.replace(/[^a-zA-Z0-9]/g,'_')
      });
    });

    // Afficher
    if (!commandeData.length) {
      lignesDiv.innerHTML = '<p style="color:var(--muted);text-align:center;padding:20px">Aucun stock trouvé pour ce magasin.</p>';
      return;
    }

    lignesDiv.innerHTML = commandeData.map(c => `
      <div style="background:var(--surface);border-radius:8px;padding:10px;margin-bottom:8px">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
          <div>
            <div style="font-weight:600;font-size:.85rem">${esc(c.produit)}</div>
            <div style="font-size:.72rem;color:var(--muted)">${esc(c.type)} — ${esc(c.quotite)}</div>
          </div>
          <div style="text-align:right;font-size:.72rem;color:var(--muted)">
            Stock: <b style="color:var(--text)">${c.stockActuel}</b><br>
            Vendu 2sem: <b style="color:var(--accent)">${c.vendu2sem}</b>
          </div>
        </div>
        <div style="display:flex;align-items:center;gap:8px">
          <label style="font-size:.75rem;color:var(--muted);flex:1">Qté à commander</label>
          <input type="number" id="${c.id}" value="${c.qteProposee}" min="0" step="0.1"
            style="width:90px;background:var(--card);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:6px;text-align:right;font-size:.9rem">
          <span style="font-size:.72rem;color:var(--muted)">${c.quotite === 'Kilogramme' ? 'kg' : 'u'}</span>
        </div>
      </div>
    `).join('');

  } catch(e) {
    lignesDiv.innerHTML = `<p style="color:var(--danger)">${esc(e.message)}</p>`;
  }
}

async function envoyerCommande() {
  const magasin = document.getElementById('stock-magasin').value;
  const u = utilisateurConnecte;
  if (!magasin || !u) return;

  const tdbId = getConfig('cfg-tdb-id');
  const lignesCommande = commandeData
    .map(c => {
      const qte = parseFloat(document.getElementById(c.id)?.value) || 0;
      return { ...c, qteCommande: qte };
    })
    .filter(c => c.qteCommande > 0);

  if (!lignesCommande.length) { showToast('⚠️ Aucune quantité saisie', 'error'); return; }

  const btn = document.getElementById('btn-envoyer-commande');
  btn.disabled = true;   // un double appui enregistrait la demande deux fois
  try {
    showToast('⏳ Envoi de la commande…', 'info');
    const now = new Date().toLocaleDateString('fr-FR');
    const rows = lignesCommande.map(c => [
      c.produit,                            // A Produit
      magasin,                              // B Magasin
      u.nomComplet,                         // C Collaborateur
      c.type,                               // D Type
      c.quotite,                            // E Quotité
      c.stockActuel,                        // F Stock Actuel
      c.vendu2sem,                          // G Vendu moyenné 2 sem
      c.qteCommande,                        // H Stock demandé
      c.prixHT,                             // I Prix HT
      (c.stockActuel * c.prixHT).toFixed(2),// J Valeur Stock HT
      '',                                   // K Valeur TTC
      now,                                  // L Date commande
      'En cours',                           // M Statut
      '',                                   // N Magasin d'envoi
      ''                                    // O Stock transféré
    ]);

    await sheetsAppend(tdbId, 'Commande de stock!A2', rows);
    showToast(`✅ Commande envoyée — ${lignesCommande.length} produit(s)`, 'success');
    logAction('edit', `Commande de stock envoyée`, `${magasin} · ${lignesCommande.length} produit(s) : ${lignesCommande.map(c=>c.produit+' ×'+c.qteCommande).join(', ')}`);
    fermerCommande();
  } catch(e) { showToast('❌ ' + e.message, 'error'); }
  finally { btn.disabled = false; }
}

// ── Manager : charger et afficher les commandes ──
async function chargerCommandesManager() {
  const tdbId = getConfig('cfg-tdb-id');
  const div = document.getElementById('commandes-manager-liste');
  div.innerHTML = '<div style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent)"></div></div>';

  try {
    const rows = await sheetsGet(tdbId, 'Commande de stock!A2:O');
    // Vrai n° de ligne mémorisé AVANT filtrage (sinon une ligne vide décale tout)
    toutesCommandes = rows.map((r, idx) => ({ r, rowIdx: idx + 2 })).filter(({ r }) => r[0]).map(({ r, rowIdx }) => ({
      rowIdx, // ligne dans le sheet (1-indexed, +1 header)
      produit:    (r[0]||'').trim(),
      magasin:    (r[1]||'').trim(),
      collab:     (r[2]||'').trim(),
      type:       (r[3]||'').trim(),
      quotite:    (r[4]||'').trim(),
      stockActuel: parseFloat(String(r[5]||0).replace(',','.')) || 0,
      vendu2sem:  parseFloat(String(r[6]||0).replace(',','.')) || 0,
      stockDemande: parseFloat(String(r[7]||0).replace(',','.')) || 0,
      prixHT:     parseFloat(String(r[8]||0).replace(',','.')) || 0,
      date:       (r[11]||'').trim(),
      statut:     (r[12]||'En cours').trim(),
      magasinEnvoi: (r[13]||'').trim(),
      stockTransfere: parseFloat(String(r[14]||0).replace(',','.')) || 0,
    }));
    afficherCommandesFiltrees();
  } catch(e) {
    div.innerHTML = `<p style="color:var(--danger)">${esc(e.message)}</p>`;
  }
}

function filtrerCommandes(statut) {
  filtreCommandeActif = statut;
  ['encours','validee','refusee'].forEach(k => {
    document.getElementById('cmd-filtre-'+k)?.classList.remove('active');
  });
  const map = {'En cours':'encours','Validée':'validee','Refusée':'refusee'};
  document.getElementById('cmd-filtre-'+map[statut])?.classList.add('active');
  afficherCommandesFiltrees();
}

function afficherCommandesFiltrees() {
  const div = document.getElementById('commandes-manager-liste');
  const filtrees = toutesCommandes.filter(c => c.statut === filtreCommandeActif);

  if (!filtrees.length) {
    div.innerHTML = `<p style="color:var(--muted);text-align:center;padding:20px">Aucune commande "${filtreCommandeActif}"</p>`;
    return;
  }

  // Grouper par magasin
  const parMagasin = {};
  filtrees.forEach(c => { if (!parMagasin[c.magasin]) parMagasin[c.magasin] = []; parMagasin[c.magasin].push(c); });

  div.innerHTML = Object.entries(parMagasin).map(([mag, cmds]) => `
    <div style="background:var(--surface);border-radius:10px;padding:10px;margin-bottom:10px">
      <div style="font-weight:600;font-size:.82rem;margin-bottom:6px;color:var(--accent)">${esc(mag)}</div>
      <div style="font-size:.72rem;color:var(--muted);margin-bottom:8px">Par ${esc(cmds[0].collab)} — ${esc(cmds[0].date)}</div>
      ${cmds.map(c => `
        <div style="display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid var(--border);font-size:.78rem">
          <span>${esc(c.produit)}</span>
          <span style="color:var(--muted)">Stock: ${c.stockActuel} | Demandé: <b style="color:var(--accent)">${c.stockDemande} ${c.quotite==='Kilogramme'?'kg':'u'}</b></span>
        </div>
      `).join('')}
      ${filtreCommandeActif === 'En cours' ? `
        <div style="display:flex;gap:6px;margin-top:10px">
          <button class="btn btn-secondary" style="flex:1;justify-content:center;font-size:.75rem" data-kbd-action="cmdModifier" data-valeur="${esc(mag)}">Modifier</button>
          <button class="btn" style="flex:1;justify-content:center;font-size:.75rem;background:var(--danger-dim);border:1px solid var(--danger);color:var(--danger)" data-kbd-action="cmdRefuser" data-valeur="${esc(mag)}">Refuser</button>
          <button class="btn btn-primary" style="flex:1;justify-content:center;font-size:.75rem" data-kbd-action="cmdValider" data-valeur="${esc(mag)}">Valider</button>
        </div>
      ` : ''}
    </div>
  `).join('');
}

async function refuserCommande(magasin) {
  if (!await confirmer('Refuser toutes les commandes de ' + magasin + ' ?', { ok:'Refuser', danger:true })) return;
  const tdbId = getConfig('cfg-tdb-id');
  const cmds = toutesCommandes.filter(c => c.magasin === magasin && c.statut === 'En cours');
  try {
    for (const c of cmds) {
      await sheetsPut(tdbId, `Commande de stock!M${c.rowIdx}`, [['Refusée']]);
    }
    showToast('❌ Commande(s) refusée(s)', 'success');
    logAction('delete', `Commande refusée`, `Magasin: ${magasin} · ${cmds.length} ligne(s)`);
    chargerCommandesManager();
  } catch(e) { showToast('❌ ' + e.message, 'error'); }
}

function validerCommande(magasin) {
  const cmds = toutesCommandes.filter(c => c.magasin === magasin && c.statut === 'En cours');
  _ouvrirTransfertDepuisCommande(magasin, cmds, 'valider');
}

function modifierCommande(magasin) {
  const cmds = toutesCommandes.filter(c => c.magasin === magasin && c.statut === 'En cours');
  _ouvrirTransfertDepuisCommande(magasin, cmds, 'modifier');
}

async function _ouvrirTransfertDepuisCommande(magasin, cmds, mode) {
  // Aucun magasin choisi sur l'écran : le catalogue n'a pas encore été chargé
  if (!catalogueStocks.length) {
    try { await chargerCatalogueStocks(); }
    catch(e) { showToast('❌ Catalogue indisponible : ' + e.message, 'error'); return; }
  }

  // Fermer la zone commandes et ouvrir le transfert pré-rempli
  document.getElementById('zone-transfert').style.display = 'block';
  document.getElementById('zone-commandes-manager').style.display = 'none';
  document.getElementById('zone-etat-stocks').style.display = 'none';
  fermerCommande();

  // Pré-remplir destination
  const dest = document.getElementById('transfert-dest');
  if (dest) { dest.value = magasin; }

  // Vider les lignes existantes
  document.getElementById('transfert-lignes').innerHTML = '';
  window._commandeEnCours = { cmds, magasin, mode };

  // Ajouter une ligne par produit commandé
  const absents = [];
  cmds.forEach(c => {
    ajouterLigneTransfert();
    const lignesTransfert = document.querySelectorAll('#transfert-lignes > div');
    const derniere = lignesTransfert[lignesTransfert.length - 1];
    if (!derniere) return;
    derniere.dataset.commande = c.rowIdx;   // retrouve la commande même si le produit est choisi à la main
    const selProd = derniere.querySelector('select');
    const inputQte = derniere.querySelector('.stock-input');
    if (selProd) {
      selProd.value = catalogueStocks.find(p => normNom(p.nom) === normNom(c.produit))?.nom || '';
      if (!selProd.value) absents.push(c.produit);
    }
    if (inputQte) { inputQte.value = c.stockDemande; }
  });

  if (absents.length) showToast('⚠️ À choisir à la main (absent du catalogue chargé) : ' + absents.join(', '), 'error', 5000);
  else showToast('🔄 Transfert pré-rempli — choisissez le magasin source et validez', 'info', 5000);
  document.getElementById('zone-transfert').scrollIntoView({behavior:'smooth'});
}

// Mise à jour commande intégrée dans envoyerTransfert


// ══════════════════════════════════════════════════════════════
// ÉCRAN GESTION
// ══════════════════════════════════════════════════════════════
let gestionTabActif = 'collabs';
let gestionModeEdit = null; // {type, rowIdx, data}
let tousStocksGestion = [];
let filtreStocksGestion = '';

function switchGestionTab(tab) {
  gestionTabActif = tab;
  ['collabs','produits','magasins','stocks','notifs','suivi'].forEach(t => {
    document.getElementById('gestion-'+t).style.display = t===tab ? 'block' : 'none';
    document.getElementById('gtab-'+t)?.classList.toggle('active', t===tab);
  });
  // Réinitialiser la visibilité des PINs quand on change d'onglet
  if (tab !== 'collabs') _pinsVisibles = false;
  if (tab==='collabs') chargerCollabsGestion();
  if (tab==='produits') chargerProduitsGestion();
  if (tab==='magasins') chargerMagasinsGestion();
  if (tab==='stocks') chargerStocksGestion();
  if (tab==='notifs') chargerNotifsGestion();
  if (tab==='suivi') chargerSuiviGestion();
}

// ── Au chargement de l'écran ──
document.addEventListener('DOMContentLoaded', () => {
  const orig = window.showScreen;
  window.showScreen = function(name) {
    orig && orig(name);
    if (name === 'gestion') switchGestionTab(gestionTabActif);
  };
});

// ══ COLLABORATEURS ══
async function chargerCollabsGestion() {
  const dbId = getConfig('cfg-db-id');
  const div = document.getElementById('liste-collabs');
  div.innerHTML = '<div style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent)"></div></div>';
  try {
    const rows = await sheetsGet(dbId, 'Collaborateurs (à mettre à jour)!A2:S200');
    // Mémoriser le vrai n° de ligne AVANT filtrage (sinon le bouton ✏️ vise la mauvaise ligne)
    rows.forEach((r, i) => { r._sheetRow = i + 2; });
    // 🔐 Périmètre : ne montrer que les collaborateurs rattachés à un magasin autorisé
    const rowsFiltrees = rows.filter(r => {
      if (!(r[0]||r[1])) return false;
      if (aAccesTousMagasins()) return true;
      const magCollab = (r[15]||'').trim();
      if (!magCollab) return false;   // sans magasin → invisible pour un manager restreint
      return peutVoirMagasin(magCollab);
    });
    div.innerHTML = rowsFiltrees.map((r, i) => `
      <div style="background:var(--surface);border-radius:8px;padding:10px 12px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center">
        <div style="flex:1;min-width:0">
          <div style="font-weight:600;font-size:.85rem">${esc((r[1]||'').trim())} ${esc((r[0]||'').trim())}</div>
          <div style="font-size:.72rem;color:var(--muted)">${esc((r[2]||'').trim())} — ${normNom(r[14])==='oui'?'Manager':'Vendeur'} — ${esc((r[15]||'').trim())||'Aucun magasin'}</div>
          ${_pinsVisibles ? `<div style="font-size:.72rem;color:var(--accent3);font-family:var(--font-num);display:flex;align-items:center;gap:6px;margin-top:2px">
            PIN <span id="pin-val-${i}" style="display:none">${esc((r[4]||'—').trim())}</span>
            <span id="pin-mask-${i}">••••••</span>
            <button onclick="togglePinVisu(${i})" style="background:none;border:none;color:var(--muted);cursor:pointer;font-size:.8rem;padding:0">${ic('oeil')}</button>
          </div>` : ''}
          <div style="font-size:.7rem;color:${normNom(r[18]||'OUI')==='oui'?'var(--success)':'var(--danger)'}">Compte ${normNom(r[18]||'OUI')==='oui'?'actif':'désactivé'}</div>
        </div>
        <button class="btn-icone" aria-label="Modifier" title="Modifier" onclick="ouvrirFormulaireCollab(${r._sheetRow})">${ic('modifier')}</button>
      </div>
    `).join('') || '<p style="color:var(--muted);text-align:center;padding:20px">Aucun collaborateur</p>';
  } catch(e) { div.innerHTML = `<p style="color:var(--danger)">${esc(e.message)}</p>`; }
}

// Prépare une valeur du Sheet pour un <input type="number">, qui REFUSE les virgules françaises
// ("12,50" → champ vide, donc valeur effacée à l'enregistrement).
// garderZero : pour les champs où 0 est une vraie valeur (taux, seuil).
function numPourInput(v, garderZero = false) {
  if (v === undefined || v === null || !/\d/.test(String(v))) return '';
  const n = parseFR(v); // parseFR gère "1 234,56", "1234.56", "12 €", "5 %"…
  return (isNaN(n) || (n === 0 && !garderZero)) ? '' : String(n);
}

// Options d'une liste. Une valeur du Sheet absente de la liste y est ajoutée :
// sinon le navigateur choisit la première option et l'enregistrement la remplace sans prévenir.
function optionsAvecValeur(liste, valeur) {
  const v = (valeur||'').trim();
  const trouve = v ? (liste.find(x => x === v) ?? liste.find(x => normNom(x) === normNom(v))) : undefined;
  const choix = trouve ?? v;
  return (v && trouve === undefined ? [...liste, v] : liste)
    .map(x => `<option value="${esc(x)}" ${v && x===choix?'selected':''}>${esc(x)}</option>`).join('');
}

async function ouvrirFormulaireCollab(rowIdx=null) {
  const dbId = getConfig('cfg-db-id');
  let d = {};
  if (rowIdx) {
    let rows;
    try { rows = await sheetsGet(dbId, `Collaborateurs (à mettre à jour)!A${rowIdx}:U${rowIdx}`); }
    catch(e) { showToast('❌ ' + e.message, 'error'); return; }
    const r = rows[0] || [];
    d = {
      nom:r[0]||'', prenom:r[1]||'', matricule:r[2]||'', numMat:r[3]||'',
      pin:r[4]||'', dateNaissance:r[5]||'', age:r[6]||'', sexe:r[7]||'Homme',
      ville:r[8]||'', cp:r[9]||'', numRue:r[10]||'', typeRue:r[11]||'', nomRue:r[12]||'',
      // « Oui », « non  »… : même lecture qu'à la connexion, sinon la fiche changerait le rôle ou l'accès
      nomComplet:r[13]||'', manager:(r[14]||'NON').trim().toUpperCase(), magasin:r[15]||'',
      paiement:r[16]||"A l'heure", pctCA:r[17]||'', actif:(r[18]||'OUI').trim().toUpperCase(),
      salaireHoraire:r[19]||'',   // T — Salaire horaire (€)
      salaireCA:r[20]||'',        // U — Salaire % du CA
      _rawRow: r
    };
  }
  gestionModeEdit = { type:'collab', rowIdx, d };
  const paiement = normNom(d.paiement);
  document.getElementById('gestion-modal-titre').textContent = rowIdx ? 'Modifier le collaborateur' : 'Nouveau collaborateur';
  document.getElementById('gestion-modal-contenu').innerHTML = `
    <div style="font-size:.84rem;font-weight:600;color:var(--text);margin-bottom:8px">Identité</div>
    <div class="row2f">
      <div class="field"><label>Nom</label><input id="gf-nom" value="${esc(d.nom||'')}"></div>
      <div class="field"><label>Prénom</label><input id="gf-prenom" value="${esc(d.prenom||'')}"></div>
    </div>
    <div class="row2f">
      <div class="field"><label>Sexe</label>
        <select id="gf-sexe">
          ${optionsAvecValeur(['Homme','Femme'], d.sexe)}
        </select>
      </div>
      <div class="field"><label>Date de naissance</label>
        <input id="gf-datenaissance" type="date" value="${d.dateNaissance ? esc((() => { try { const p=d.dateNaissance.split('/'); return p.length===3?p[2]+'-'+p[1]+'-'+p[0]:d.dateNaissance; } catch(e){return '';} })()) : ''}">
      </div>
    </div>

    <div style="font-size:.84rem;font-weight:600;color:var(--text);margin-bottom:8px;margin-top:4px">Adresse</div>
    <div class="row2f">
      <div class="field"><label>Ville</label><input id="gf-ville" value="${esc(d.ville||'')}"></div>
      <div class="field"><label>Code postal</label><input id="gf-cp" value="${esc(d.cp||'')}"></div>
    </div>
    <div class="row2f">
      <div class="field" style="flex:0 0 80px"><label>N° rue</label><input id="gf-numrue" value="${esc(d.numRue||'')}"></div>
      <div class="field" style="flex:0 0 100px"><label>Type rue</label>
        <select id="gf-typerue">
          ${optionsAvecValeur(['Rue','Avenue','Boulevard','Impasse','Allée','Chemin','Place','Route'], d.typeRue||'Rue')}
        </select>
      </div>
      <div class="field"><label>Nom de rue</label><input id="gf-nomrue" value="${esc(d.nomRue||'')}"></div>
    </div>

    <div style="font-size:.84rem;font-weight:600;color:var(--text);margin-bottom:8px;margin-top:4px">Accès & Rôle</div>
    <div class="row2f">
      <div class="field"><label>Matricule ${rowIdx?'':'<span style="color:var(--muted);font-size:.7rem">(obligatoire)</span>'}</label>
        <input id="gf-matricule" value="${esc(d.matricule||'')}" ${d.matricule?'readonly style="opacity:.6"':''} oninput="this.value=this.value.toUpperCase()" placeholder="${d.matricule?'':'ex: PF020'}">
      </div>
      <div class="field"><label>PIN</label>
        <input id="gf-pin" type="password" value="${esc(d.pin||'')}" placeholder="${rowIdx?'Laisser vide = inchangé':'Nouveau PIN'}">
      </div>
    </div>
    <div class="row2f">
      <div class="field"><label>Rôle</label>
        <select id="gf-manager">
          <option value="NON" ${d.manager!=='OUI'?'selected':''}>Vendeur</option>
          <option value="OUI" ${d.manager==='OUI'?'selected':''}>Manager</option>
        </select>
      </div>
      <div class="field"><label>Compte</label>
        <select id="gf-actif">
          <option value="OUI" ${d.actif!=='NON'?'selected':''}>Actif</option>
          <option value="NON" ${d.actif==='NON'?'selected':''}>Désactivé</option>
        </select>
      </div>
    </div>

    <div style="font-size:.84rem;font-weight:600;color:var(--text);margin-bottom:8px;margin-top:4px">Magasin & Rémunération</div>
    <div class="field"><label>Magasin principal</label>
      <select id="gf-magasin">
        <option value="">— Aucun —</option>
        ${optionsAvecValeur(magasinsList, d.magasin)}
      </select>
    </div>
    <div class="row2f">
      <div class="field"><label>Mode de paiement</label>
        <select id="gf-paiement" onchange="toggleSalaireFields()">
          <option value="A l'heure">À l'heure</option>
          <option value="au pourcentage" ${paiement==='au pourcentage'?'selected':''}>Au % du CA</option>
          ${!paiement || ["a l'heure",'au pourcentage'].includes(paiement) ? '' : `<option value="${esc(d.paiement)}" selected>${esc(d.paiement)}</option>`}
        </select>
      </div>
      <div class="field" id="gf-pctca-wrap"><label>% CA</label>
        <input id="gf-pctca" type="number" step="0.1" min="0" max="100" value="${numPourInput(d.pctCA, true)}" placeholder="ex: 5">
      </div>
    </div>
    <div class="row2f">
      <div class="field">
        <label style="display:flex;align-items:center;gap:5px">
          Salaire horaire
        </label>
        <input id="gf-salaire-horaire" type="number" step="0.01" min="0" value="${numPourInput(d.salaireHoraire, true)}" placeholder="ex: 12.50 €/h">
      </div>
      <div class="field">
        <label style="display:flex;align-items:center;gap:5px">
          Salaire % CA
        </label>
        <input id="gf-salaire-pct" type="number" step="0.1" min="0" max="100" value="${numPourInput(d.salaireCA, true)}" placeholder="ex: 3 %">
      </div>
    </div>
  `;
  document.getElementById('gestion-modal').style.display = 'block';
}


async function supprimerProduitGestion(rowIdx, nom) {
  if (!await confirmer(`Supprimer définitivement « ${nom} » ?`, { ok:'Supprimer', danger:true })) return;
  const dbId = getConfig('cfg-db-id');
  try {
    // Effacer la ligne complète (A→H) pour ne pas décaler les autres
    await sheetsPut(dbId, `Produit (à mettre à jour)!A${rowIdx}:K${rowIdx}`, [Array(11).fill('')]);
    logAction('delete', `Produit supprimé`, nom);
    showToast(`🗑️ "${nom}" supprimé`, 'success');
    // Retirer la ligne locale sans recharger depuis le sheet (évite reset des filtres)
    const pos = _rowsProduitsIdx.indexOf(rowIdx);
    if (pos >= 0) { _rowsProduits.splice(pos, 1); _rowsProduitsIdx.splice(pos, 1); }
    buildFiltresProduits();
    renderListeProduits();
    chargerCatalogue();
  } catch(e) {
    showToast('❌ ' + e.message, 'error');
  }
}
let _pinsVisibles = false;

function demanderPINManagerPourVoir() {
  // Modale de confirmation
  const u = utilisateurConnecte;
  if (!u) return;
  gestionModeEdit = { type:'__voir_pins__', rowIdx: null, d: {} };
  document.getElementById('gestion-modal-titre').textContent = 'Confirmer votre identité';
  document.getElementById('gestion-modal-contenu').innerHTML = `
    <p style="font-size:.82rem;color:var(--muted);margin-bottom:14px">
      Pour des raisons de sécurité, saisissez votre propre PIN pour afficher les PINs des collaborateurs.
    </p>
    <div class="field">
      <label>Votre PIN</label>
      <input id="gf-pin-confirm" type="password" placeholder="Votre PIN" autofocus
        onkeydown="if(event.key==='Enter') confirmerPINManager()">
    </div>
    <div id="gf-pin-erreur" style="color:var(--danger);font-size:.78rem;display:none;margin-top:4px">PIN incorrect</div>
  `;
  document.getElementById('gestion-modal-btn').textContent = 'Confirmer';
  document.getElementById('gestion-modal-btn').onclick = confirmerPINManager;
  document.getElementById('gestion-modal').style.display = 'block';
  setTimeout(() => document.getElementById('gf-pin-confirm')?.focus(), 100);
}


function togglePinVisu(i) {
  const val = document.getElementById('pin-val-'+i);
  const mask = document.getElementById('pin-mask-'+i);
  if (!val || !mask) return;
  const shown = val.style.display !== 'none';
  val.style.display = shown ? 'none' : 'inline';
  mask.style.display = shown ? 'inline' : 'none';
}

async function confirmerPINManager() {
  const pinSaisi = document.getElementById('gf-pin-confirm')?.value?.trim();
  if (!pinSaisi) return;
  const u = utilisateurConnecte;

  // Vérifier via l'API login
  try {
    const res = await fetch(VERCEL_URL + '/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ matricule: u.matricule, pin: pinSaisi })
    });
    if (!res.ok) {
      document.getElementById('gf-pin-erreur').style.display = 'block';
      return;
    }
    // PIN correct → afficher les PINs
    _pinsVisibles = true;
    fermerGestionModal();
    // Recharger la liste avec PINs visibles
    chargerCollabsGestion();
  } catch(e) {
    document.getElementById('gf-pin-erreur').style.display = 'block';
    document.getElementById('gf-pin-erreur').textContent = 'Erreur : ' + e.message;
  }
}

// ══ PRODUITS ══
let _rowsProduits = []; // données brutes du sheet produit (lignes non vides)
let _rowsProduitsIdx = []; // vrais numéros de ligne dans le sheet (pour put/delete correct)
let _prodFiltreType = '';
let _prodFiltreCategorie = '';
let _prodSearch = ''; // texte de recherche libre

function rechercherProduits(val) {
  _prodSearch = (val||'').trim().toLowerCase();
  const clearBtn = document.getElementById('gestion-prod-search-clear');
  if (clearBtn) clearBtn.style.display = _prodSearch ? 'block' : 'none';
  renderListeProduits();
}

function viderRechercheProduits() {
  _prodSearch = '';
  const input = document.getElementById('gestion-prod-search');
  if (input) input.value = '';
  const clearBtn = document.getElementById('gestion-prod-search-clear');
  if (clearBtn) clearBtn.style.display = 'none';
  renderListeProduits();
}

async function chargerProduitsGestion() {
  const dbId = getConfig('cfg-db-id');
  const div = document.getElementById('liste-produits');
  div.innerHTML = '<div style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent)"></div></div>';
  try {
    const allRows = await sheetsGet(dbId, 'Produit (à mettre à jour)!A2:K2000');
    _rowsProduits = [];
    _rowsProduitsIdx = [];
    allRows.forEach((r, i) => {
      if (r[0]) {
        _rowsProduits.push(r);
        _rowsProduitsIdx.push(i + 2); // i=0 → ligne 2 du sheet (car on lit depuis A2)
      }
    });
    _prodFiltreType = '';
    _prodFiltreCategorie = '';
    _prodSearch = '';
    const si = document.getElementById('gestion-prod-search'); if (si) si.value = '';
    const sc = document.getElementById('gestion-prod-search-clear'); if (sc) sc.style.display = 'none';
    buildFiltresProduits();
    renderListeProduits();
  } catch(e) { div.innerHTML = `<p style="color:var(--danger)">${esc(e.message)}</p>`; }
}

function buildFiltresProduits() {
  // Types
  const types = [...new Set(_rowsProduits.map(r=>(r[1]||'').trim()).filter(Boolean))].sort((a,b)=>a.localeCompare(b,'fr'));
  const zoneType = document.getElementById('gestion-prod-filtres-type');
  if (zoneType) {
    zoneType.innerHTML = `<button class="pill ${!_prodFiltreType?'active':''}" onclick="filtrerProduitsGestion('type','')">Tous</button>` +
      types.map(t => `<button class="pill ${_prodFiltreType===t?'active':''}" data-kbd-action="prodType" data-valeur="${esc(t)}">${esc(t)}</button>`).join('');
  }

  // Catégories — filtrées par type actif
  const sourceTypes = _prodFiltreType ? _rowsProduits.filter(r=>(r[1]||'').trim()===_prodFiltreType) : _rowsProduits;
  const cats = [...new Set(sourceTypes.map(r=>(r[7]||'').trim()).filter(Boolean))].sort((a,b)=>a.localeCompare(b,'fr'));
  const zoneCat = document.getElementById('gestion-prod-filtres-cat');
  if (zoneCat) {
    if (!cats.length) { zoneCat.style.display = 'none'; return; }
    zoneCat.style.display = 'flex';
    zoneCat.innerHTML = `<button class="pill ${!_prodFiltreCategorie?'active':''}" onclick="filtrerProduitsGestion('cat','')">Toutes catégories</button>` +
      cats.map(c => `<button class="pill ${_prodFiltreCategorie===c?'active':''}" data-kbd-action="prodCat" data-valeur="${esc(c)}">${esc(c)}</button>`).join('');
  }
}

function filtrerProduitsGestion(champ, val) {
  if (champ === 'type') { _prodFiltreType = val; _prodFiltreCategorie = ''; }
  if (champ === 'cat')  _prodFiltreCategorie = val;
  buildFiltresProduits();
  renderListeProduits();
}

function renderListeProduits() {
  const div = document.getElementById('liste-produits');
  let rows = _rowsProduits;
  if (_prodFiltreType)      rows = rows.filter(r => (r[1]||'').trim() === _prodFiltreType);
  if (_prodFiltreCategorie) rows = rows.filter(r => (r[7]||'').trim() === _prodFiltreCategorie);

  // Filtre de recherche libre : nom, code, catégorie, type
  if (_prodSearch) {
    rows = rows.filter(r =>
      (r[0]||'').toLowerCase().includes(_prodSearch) ||  // nom
      (r[8]||'').toLowerCase().includes(_prodSearch) ||  // code produit
      (r[7]||'').toLowerCase().includes(_prodSearch) ||  // catégorie
      (r[1]||'').toLowerCase().includes(_prodSearch)     // type
    );
  }

  if (!rows.length) {
    div.innerHTML = '<p style="color:var(--muted);text-align:center;padding:20px">Aucun produit pour ce filtre</p>';
    return;
  }

  // rowIdx = position dans _rowsProduits + 2 (ligne sheet)
  // Trouver les indices dans _rowsProduits pour les rows filtrés
  div.innerHTML = rows.map(r => {
    const posInAll = _rowsProduits.indexOf(r);
    const rowIdx = _rowsProduitsIdx[posInAll]; // vrai numéro de ligne dans le sheet
    const cat    = (r[7]||'').trim();
    const code   = (r[8]||'').trim();
    const achat  = parseFR(r[9]);
    const pvHT   = parseFR(r[4]);
    const marge  = pvHT > 0 && achat > 0 ? pvHT - achat : null;
    const margeP = marge !== null && achat > 0 ? (marge / achat * 100) : null;
    return `<div style="background:var(--surface);border-radius:8px;padding:10px 12px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;gap:8px">
      <div style="min-width:0;flex:1">
        <div style="font-weight:600;font-size:.85rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:flex;align-items:center;gap:6px">
          ${esc((r[0]||'').trim())}
          ${code ? `<span style="font-family:var(--font-num);font-size:.72rem;color:var(--muted);background:var(--card);padding:1px 5px;border-radius:4px">#${esc(code)}</span>` : ''}
        </div>
        <div style="font-size:.72rem;color:var(--muted)">${esc((r[1]||'').trim())} — ${esc((r[2]||'').trim())} — TVA ${esc(r[3]||'')}${cat ? ` · <span style="color:var(--accent3)">${esc(cat)}</span>` : ''}</div>
        <div class="prix-produit">
          <span>Vente: ${esc(r[5]||'—')} € TTC</span>
          ${achat > 0 ? `<span style="color:var(--muted)">Achat: ${achat.toLocaleString('fr-FR',FR2)} € HT</span>` : ''}
          ${marge !== null ? `<span style="color:${marge>=0?'var(--success)':'var(--danger)'}">Marge: ${marge.toLocaleString('fr-FR',FR2)} € (${margeP.toLocaleString('fr-FR',FR0)} %)</span>` : ''}
        </div>
      </div>
      <div style="display:flex;gap:5px;flex-shrink:0">
        <button class="btn-icone" aria-label="Modifier" title="Modifier" onclick="ouvrirFormulaireProduit(${rowIdx})">${ic('modifier')}</button>
        <button class="btn-icone danger" aria-label="Supprimer" title="Supprimer" data-kbd-action="prodSuppr" data-row="${rowIdx}" data-valeur="${esc(r[0]||'')}">${ic('supprimer')}</button>
      </div>
    </div>`;
  }).join('') || '<p style="color:var(--muted);text-align:center;padding:20px">Aucun produit</p>';
}

async function ouvrirFormulaireProduit(rowIdx=null) {
  const dbId = getConfig('cfg-db-id');
  let r = [];
  if (rowIdx) {
    let rows;
    try { rows = await sheetsGet(dbId, `Produit (à mettre à jour)!A${rowIdx}:K${rowIdx}`); }
    catch(e) { showToast('❌ ' + e.message, 'error'); return; }
    r = rows[0] || [];
  }
  gestionModeEdit = { type:'produit', rowIdx, r };
  document.getElementById('gestion-modal-titre').textContent = rowIdx ? 'Modifier le produit' : 'Nouveau produit';
  // Le Sheet contient 0.2, 20 ou « 20 % » selon les lignes : comparer les taux, pas les textes
  const tvaActuel = (r[3]||'20%').toString().trim();
  const tvaConnue = [['5,5%',.055],['10%',.1],['20%',.2]].find(([, t]) => Math.abs(tauxTVA(tvaActuel) - t) < .001)?.[0];

  // Types existants depuis le catalogue en mémoire + types par défaut
  const typesSuggeres = [...new Set([
    'Fromage','Epicerie fine','Parfums','Nougat','Calisson','Pate de fruit','Pate',
    ..._rowsProduits.map(p => (p[1]||'').trim()).filter(Boolean)
  ])].sort((a,b) => a.localeCompare(b,'fr'));

  // Catégories existantes depuis le catalogue en mémoire
  const catsSuggeres = [...new Set(
    _rowsProduits.map(p => (p[7]||'').trim()).filter(Boolean)
  )].sort((a,b) => a.localeCompare(b,'fr'));

  document.getElementById('gestion-modal-contenu').innerHTML = `
    <div class="field"><label>Nom du produit</label>
      <input id="gf-nom" value="${esc(r[0]||'')}" placeholder="ex: Nougat lavande">
    </div>
    <div class="field"><label>Type de produit <span style="font-size:.72rem;color:var(--muted);font-weight:400">— existant ou nouveau</span></label>
      <input id="gf-type" value="${esc((r[1]||'').trim())}" placeholder="ex: Fromage, Nougat, Huile…"
        list="types-produit-list" autocomplete="off">
      <datalist id="types-produit-list">
        ${typesSuggeres.map(t => `<option value="${esc(t)}">`).join('')}
      </datalist>
    </div>
    <div class="field"><label>Quotité</label>
      <select id="gf-quotite">
        ${optionsAvecValeur(['Kilogramme','Unité','Litre'], r[2]||'Kilogramme')}
      </select>
    </div>
    <div class="field"><label>Taux TVA</label>
      <select id="gf-tva" onchange="calcPrixHT()">
        <option value="5,5%" ${tvaConnue==='5,5%'?'selected':''}>5,5% (fromages, produits alimentaires de base)</option>
        <option value="10%" ${tvaConnue==='10%'?'selected':''}>10%</option>
        <option value="20%" ${tvaConnue==='20%'?'selected':''}>20% (autres produits)</option>
        ${tvaConnue ? '' : `<option value="${esc(tvaActuel)}" selected>${esc(tvaActuel)}</option>`}
      </select>
    </div>
    <div class="field"><label>Prix TTC (€) <span style="color:var(--muted);font-size:.72rem">— saisir ce montant</span></label>
      <input id="gf-pttc" type="number" step="0.01" value="${parseFR(r[5]||'0').toFixed(2)||''}" oninput="calcPrixHT()" placeholder="ex: 49.90">
    </div>
    <div class="field"><label>Prix HT (€) <span style="color:var(--muted);font-size:.72rem">— calculé automatiquement</span></label>
      <input id="gf-pht" type="number" step="0.01" value="${parseFR(r[4]||'0').toFixed(2)||''}" readonly style="opacity:.6;background:var(--surface)">
    </div>
    <div class="field"><label>Seuil d'alerte stock</label>
      <input id="gf-seuil" type="number" step="0.1" value="${numPourInput(r[6], true)}" placeholder="ex: 5 (laisser vide = aucun)">
    </div>
    <div class="field" style="margin-bottom:0">
      <label style="display:flex;align-items:center;gap:6px">
        Catégorie <span style="font-size:.72rem;color:var(--muted);font-weight:400">— existante ou nouvelle</span>
      </label>
      <input id="gf-categorie" value="${esc((r[7]||'').trim())}"
        placeholder="ex: Fromage de chèvre, AOP, Bio…"
        list="cats-produit-list" autocomplete="off">
      <datalist id="cats-produit-list">
        ${catsSuggeres.map(c => `<option value="${esc(c)}">`).join('')}
      </datalist>
    </div>
    <div class="field" style="margin-top:8px">
      <label style="display:flex;align-items:center;gap:6px">
        Code produit
      </label>
      <input id="gf-code-produit" value="${esc((r[8]||'').trim())}"
        placeholder="ex: 1, 42, NC001… (utilisé pour saisie rapide)"
        style="font-family:var(--font-num);letter-spacing:.05em">
    </div>
    <div class="field" style="margin-bottom:0">
      <label style="display:flex;align-items:center;gap:6px">
        Prix d'achat HT (€)
      </label>
      <input id="gf-prix-achat" type="number" step="0.01" min="0"
        value="${parseFR(r[9] !== undefined ? r[9] : '') > 0 ? parseFR(r[9]).toFixed(2) : ''}"
        placeholder="ex: 32.50 €"
        oninput="calcPrixHT()">
      <div id="gf-marge-preview" style="font-size:.72rem;margin-top:4px;color:var(--muted)"></div>
    </div>
  `;
  setTimeout(calcPrixHT, 50);
  const btn = document.getElementById('gestion-modal-btn');
  if (btn) { btn.onclick = sauvegarderGestion; btn.textContent = 'Enregistrer'; btn.disabled = false; }
  document.getElementById('gestion-modal').style.display = 'block';
}
async function chargerMagasinsGestion() {
  const dbId = getConfig('cfg-db-id');
  const div = document.getElementById('liste-magasins');
  div.innerHTML = '<div style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent)"></div></div>';
  try {
    const rows = await sheetsGet(dbId, 'Magasin (à mettre à jour)!A2:E50');
    rows.forEach((r, i) => { r._sheetRow = i + 2; }); // vrai n° de ligne avant filtrage
    // 🔐 Périmètre : ne montrer que les magasins autorisés (et jamais le mot-clé TOUS)
    const rowsMagFiltrees = rows.filter(r => {
      if (!r[0]) return false;
      if (normNom(r[0]) === normNom('TOUS')) return false;
      return aAccesTousMagasins() || peutVoirMagasin((r[0]||'').trim());
    });
    div.innerHTML = rowsMagFiltrees.map((r, i) => `
      <div style="background:var(--surface);border-radius:8px;padding:10px 12px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center">
        <div>
          <div style="font-weight:600;font-size:.85rem">${esc((r[0]||'').trim())}</div>
          <div style="font-size:.72rem;color:var(--muted)">${esc((r[1]||'').trim())} — ${esc((r[2]||'').trim())} — ${esc((r[3]||'').trim())}</div>
          <div style="font-size:.7rem;color:var(--muted);font-family:var(--font-num)">${esc((r[4]||'').trim())}</div>
        </div>
        <button class="btn-icone" aria-label="Modifier" title="Modifier" onclick="ouvrirFormulaireMagasin(${r._sheetRow})">${ic('modifier')}</button>
      </div>
    `).join('') || '<p style="color:var(--muted);text-align:center;padding:20px">Aucun magasin</p>';
  } catch(e) { div.innerHTML = `<p style="color:var(--danger)">${esc(e.message)}</p>`; }
}

async function ouvrirFormulaireMagasin(rowIdx=null) {
  const dbId = getConfig('cfg-db-id');
  let r = [];
  if (rowIdx) {
    let rows;
    try { rows = await sheetsGet(dbId, `Magasin (à mettre à jour)!A${rowIdx}:E${rowIdx}`); }
    catch(e) { showToast('❌ ' + e.message, 'error'); return; }
    r = rows[0] || [];
  }
  gestionModeEdit = { type:'magasin', rowIdx, r };
  document.getElementById('gestion-modal-titre').textContent = rowIdx ? 'Modifier le magasin' : 'Nouveau magasin';
  document.getElementById('gestion-modal-contenu').innerHTML = `
    <div class="field"><label>Nom du magasin</label><input id="gf-nom" value="${esc(r[0]||'')}" placeholder="ex: Maison Perrert Grasse"></div>
    <div class="field"><label>Entreprise</label>
      <select id="gf-entreprise">
        ${optionsAvecValeur(Object.keys(SOCIETES), r[1])}
      </select>
    </div>
    <div class="row2f">
      <div class="field"><label>Type de magasin</label>
        <select id="gf-type">
          ${optionsAvecValeur(['Confiserie','Couteau','Epiecierie fine','Parfums','Cosmetique','Service','Divers'], r[2])}
        </select>
      </div>
      <div class="field"><label>Région</label>
        <input id="gf-region" value="${esc((r[3]||'').trim())}" placeholder="ex: PACA, Île-de-France…"
          list="regions-list" autocomplete="off">
        <datalist id="regions-list">
          <option value="PACA">
          <option value="Île-de-France">
          <option value="Auvergne-Rhône-Alpes">
          <option value="Occitanie">
          <option value="Nouvelle-Aquitaine">
          <option value="Bretagne">
          <option value="Normandie">
          <option value="Hauts-de-France">
          <option value="Grand Est">
          <option value="Pays de la Loire">
          <option value="Bourgogne-Franche-Comté">
          <option value="Centre-Val de Loire">
          <option value="Corse">
        </datalist>
      </div>
    </div>
    <div class="field" style="margin-bottom:0"><label>Code magasin</label><input id="gf-code" value="${esc(r[4]||'')}" placeholder="ex: MPGrasse"></div>
  `;
  document.getElementById('gestion-modal').style.display = 'block';
}

// ══ SAUVEGARDER ══

// ══════════════════════════════════════════════════════════════
// SUIVI COLLABORATEURS — onglet Gestion
// Colonnes sheet : A=Nom, B=Prénom, C=Matricule, D=Date, E=Heures, F=Horaires, G=CA, H=URLs photos
// ══════════════════════════════════════════════════════════════
let _suiviRows = []; // cache des lignes brutes

async function chargerSuiviGestion() {
  const tdbId = getConfig('cfg-tdb-id');
  const div = document.getElementById('liste-suivi');
  if (!tdbId) { div.innerHTML = '<p style="color:var(--danger);text-align:center">ID TdB manquant</p>'; return; }
  div.innerHTML = '<div style="text-align:center;padding:30px"><div class="spinner" style="color:var(--accent)"></div></div>';
  try {
    const rows = await sheetsGet(tdbId, 'Suivi collaborateurs!A2:L');
    // Conserver le vrai numéro de ligne du sheet dans chaque entrée (_sheetRow)
    _suiviRows = rows
      .map((r, i) => { r._sheetRow = i + 2; return r; }) // +2 car A2 = ligne 2
      .filter(r => r[0] || r[1])
      // 🔐 Périmètre : col L (index 11) = magasin de la déclaration
      .filter(r => aAccesTousMagasins() || peutVoirMagasin((r[11]||'').trim()));

    // Remplir le filtre collaborateurs
    const sel = document.getElementById('suivi-filtre-collab');
    const noms = [...new Set(_suiviRows.map(r => ((r[1]||'').trim()+' '+(r[0]||'').trim()).trim()).filter(Boolean))].sort();
    sel.innerHTML = '<option value="">Tous les collaborateurs</option>' +
      noms.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join('');

    // Dates par défaut : J-30 à aujourd'hui
    const today = todayLocal();
    const j30 = new Date(); j30.setDate(j30.getDate()-30);
    const j30str = localDateStr(j30);
    const du = document.getElementById('suivi-filtre-du');
    const au = document.getElementById('suivi-filtre-au');
    if (!du.value) du.value = j30str;
    if (!au.value) au.value = today;

    filtrerSuivi();
  } catch(e) {
    div.innerHTML = `<p style="color:var(--danger);text-align:center">${esc(e.message)}</p>`;
  }
}

function filtrerSuivi() {
  const filtCollab = document.getElementById('suivi-filtre-collab')?.value || '';
  const filtDu    = document.getElementById('suivi-filtre-du')?.value || '';
  const filtAu    = document.getElementById('suivi-filtre-au')?.value || '';

  let rows = _suiviRows;

  // Filtre collaborateur
  if (filtCollab) {
    rows = rows.filter(r => {
      const nom = ((r[1]||'').trim()+' '+(r[0]||'').trim()).trim();
      return normNom(nom) === normNom(filtCollab);
    });
  }

  // Filtre dates (colonne D = DD/MM/YYYY)
  if (filtDu || filtAu) {
    const dMinSuivi = filtDu ? (() => { const p=filtDu.split('-'); return new Date(+p[0],+p[1]-1,+p[2]); })() : null;
    const dMaxSuivi = filtAu ? (() => { const p=filtAu.split('-'); return new Date(+p[0],+p[1]-1,+p[2],23,59,59,999); })() : null;
    rows = rows.filter(r => {
      const datStr = (r[3]||'').trim();
      if (!datStr) return true;
      const d = parseDateFR(datStr);
      if (!d) return true;
      if (dMinSuivi && d < dMinSuivi) return false;
      if (dMaxSuivi && d > dMaxSuivi) return false;
      return true;
    });
  }

  afficherSuivi(rows);
}

// Heures décimales d'après "10:00-19:00" ou "10:00-14:00 / 15:00-19:00" (0 si illisible)
function heuresDepuisHoraires(horaires) {
  let totalMinH = 0;
  horaires.split(/\s*[\/,;]\s*/).forEach(p => {
    const m = p.match(/(\d{1,2}):(\d{2})\s*[-–]\s*(\d{1,2}):(\d{2})/);
    if (m) {
      const debut = +m[1]*60 + +m[2];
      const fin   = +m[3]*60 + +m[4];
      if (fin > debut) totalMinH += fin - debut;
    }
  });
  return totalMinH / 60;
}

function afficherSuivi(rows) {
  const div = document.getElementById('liste-suivi');
  if (!rows.length) {
    div.innerHTML = '<p style="color:var(--muted);text-align:center;padding:30px">Aucune donnée pour cette période</p>';
    return;
  }

  // Trier par date décroissante
  const sorted = [...rows].sort((a, b) => {
    const toISO = d => { const p=(d||'').split('/'); return p.length===3?p[2]+'-'+p[1]+'-'+p[0]:''; };
    return toISO(b[3]) > toISO(a[3]) ? 1 : -1;
  });

  div.innerHTML = sorted.map((r, i) => {
    const prenom = (r[1]||'').trim();
    const nom    = (r[0]||'').trim();
    const mat    = (r[2]||'').trim();
    const date   = (r[3]||'').trim();
    const heuresRaw  = r[4] !== undefined && r[4] !== '' ? parseFR(r[4]) : null;
    const horaires   = (r[5]||'').trim();

    // La colonne E fait foi (parseFR lit aussi le format Durée « 8:06:00 ») ;
    // le texte des horaires ne sert que si elle est vide.
    let heures = heuresRaw;
    if (horaires && !(heuresRaw > 0)) heures = heuresDepuisHoraires(horaires) || heuresRaw;
    const ca     = r[6] !== undefined && r[6] !== '' ? parseFR(r[6]) : null;
    const urls   = (r[7]||'').trim();
    const cb     = r[8]  !== undefined && r[8]  !== '' ? parseFR(r[8])  : null;
    const esp    = r[9]  !== undefined && r[9]  !== '' ? parseFR(r[9])  : null;
    const autre  = r[10] !== undefined && r[10] !== '' ? parseFR(r[10]) : null;
    const mag    = (r[11]||'').trim();
    const rowIdx = r._sheetRow || (_suiviRows.indexOf(r) + 2);

    // Photos
    const photoLinks = urls ? urls.split('|').map(u => u.trim()).filter(Boolean).map((u, pi) =>
      `<a href="${esc(urlSure(u))}" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:4px;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:4px 8px;font-size:.72rem;color:var(--accent3);text-decoration:none;margin:2px">Photo ${pi+1}</a>`
    ).join('') : '<span style="font-size:.72rem;color:var(--muted)">Aucune photo</span>';

    return `<div style="background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px;margin-bottom:10px">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:8px">
        <div>
          <div style="font-weight:700;font-size:.9rem">${esc(prenom)} ${esc(nom)} <span style="font-size:.7rem;color:var(--muted);font-family:var(--font-num)">${esc(mat)}</span></div>
          <div style="font-size:.78rem;color:var(--muted);font-family:var(--font-num)">${esc(date)}${mag ? ' · '+esc(mag) : ''}</div>
        </div>
        <div style="display:flex;gap:6px;align-items:center">
          <button onclick="ouvrirModifSuivi(${rowIdx})" style="background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:5px 10px;font-size:.72rem;color:var(--text);cursor:pointer">Modifier</button>
          <button data-kbd-action="supprSuivi" data-row="${rowIdx}" data-valeur="${esc((prenom+' '+nom).trim())}" data-date="${esc(date)}"
            title="Supprimer cette entrée"
            style="background:rgba(239,68,68,.08);border:1px solid rgba(239,68,68,.3);border-radius:8px;padding:5px 9px;font-size:.72rem;color:var(--danger);cursor:pointer;transition:all .15s"
            onmouseenter="this.style.background='rgba(239,68,68,.18)'"
            onmouseleave="this.style.background='rgba(239,68,68,.08)'">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4h6v2"/></svg>
          </button>
        </div>
      </div>
      <div style="display:flex;gap:16px;margin-bottom:8px;flex-wrap:wrap">
        ${heures !== null ? `<div style="font-size:.82rem"><span style="color:var(--muted)">Heures : </span><strong style="color:var(--accent3)">${minutesEnHeures(heures * 60)}</strong>${horaires ? ` <span style="color:var(--muted);font-size:.72rem">(${esc(horaires)})</span>` : ''}</div>` : ''}
        ${ca !== null ? `<div style="font-size:.82rem"><span style="color:var(--muted)">CA : </span><strong style="color:var(--accent)">${ca.toLocaleString('fr-FR',{minimumFractionDigits:2})} €</strong></div>` : ''}
      </div>
      ${(cb !== null || esp !== null || autre !== null) ? `<div style="display:flex;gap:6px;margin-bottom:8px;flex-wrap:wrap">
        ${cb !== null ? `<div style="font-size:.75rem;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:3px 9px">CB : <strong>${cb.toLocaleString('fr-FR',{minimumFractionDigits:2})} €</strong></div>` : ''}
        ${esp !== null ? `<div style="font-size:.75rem;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:3px 9px">Esp : <strong>${esp.toLocaleString('fr-FR',{minimumFractionDigits:2})} €</strong></div>` : ''}
        ${autre !== null ? `<div style="font-size:.75rem;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:3px 9px">Autres : <strong>${autre.toLocaleString('fr-FR',{minimumFractionDigits:2})} €</strong></div>` : ''}
      </div>` : ''}
      <div style="display:flex;flex-wrap:wrap;gap:4px">${photoLinks}</div>
    </div>`;
  }).join('');
}

// Relit la ligne et vérifie que c'est toujours la journée attendue : un autre appareil a pu
// décaler les lignes depuis le chargement. Sinon : prévient, recharge la liste et renvoie null.
async function lireLigneSuivi(tdbId, rowIdx, attendue) {
  const rows = await sheetsGet(tdbId, `Suivi collaborateurs!A${rowIdx}:L${rowIdx}`);
  const r = rows[0] || [];
  // Nom, prénom, matricule, date, magasin
  if (attendue && [0, 1, 2, 3, 11].every(c => String(r[c]||'').trim() === String(attendue[c]||'').trim())) return r;
  showToast('⚠️ La liste a changé, action annulée. Rechargement…', 'error');
  chargerSuiviGestion();
  return null;
}

async function supprimerSuivi(rowIdx, nomComplet, date) {
  const attendue = _suiviRows.find(r => r._sheetRow === rowIdx);
  if (!await confirmer(`Supprimer la journée du ${date} pour ${nomComplet} ?

Cette action est irréversible.`)) return;

  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) { showToast('⚠️ ID TdB non configuré', 'error'); return; }

  try {
    showToast('⏳ Suppression en cours…', 'info');
    if (!await lireLigneSuivi(tdbId, rowIdx, attendue)) return;

    // Vider la ligne sans décaler les autres : une seule écriture, donc aucune perte si elle échoue
    await sheetsPut(tdbId, `Suivi collaborateurs!A${rowIdx}:L${rowIdx}`, [Array(12).fill('')]);

    logAction('delete', 'Entrée Suivi supprimée', `${nomComplet} · ${date} · ligne ${rowIdx}`);
    showToast(`🗑️ Entrée supprimée (${nomComplet} — ${date})`, 'success');

    // Recharger le suivi pour resynchroniser
    await chargerSuiviGestion();
  } catch(e) {
    showToast('❌ ' + e.message, 'error');
    console.error('supprimerSuivi:', e);
  }
}

async function ouvrirModifSuivi(rowIdx) {
  const tdbId = getConfig('cfg-tdb-id');
  // Lire toutes les colonnes A→L
  let r;
  try { r = await lireLigneSuivi(tdbId, rowIdx, _suiviRows.find(x => x._sheetRow === rowIdx)); }
  catch(e) { showToast('❌ ' + e.message, 'error'); return; }
  if (!r) return;

  const heuresDecimal = r[4] !== undefined && r[4] !== '' ? parseFR(r[4]) : null;
  // Afficher en format "7h10" plutôt que "7.1666..." pour éviter la confusion
  const heures   = heuresDecimal !== null && heuresDecimal > 0
    ? minutesEnHeuresInput(heuresDecimal)
    : '';
  const horaires = (r[5]||'').toString();
  const urls     = (r[7]||'').toString();
  const magasin  = (r[11]||'').toString();

  const caRaw = parseFR(r[6]) || 0;   // CA total (col G)
  let cb      = numPourInput(r[8]);   // col I
  let esp     = numPourInput(r[9]);   // col J
  let autre   = numPourInput(r[10]);  // col K

  // Si aucun détail de paiement n'a été saisi mais qu'un CA existe,
  // pré-remplir le CB avec le CA pour que le champ soit toujours modifiable.
  if (!cb && !esp && !autre && caRaw > 0) {
    cb = String(caRaw);
  }
  const ca = caRaw ? String(caRaw) : '';

  window._suiviEditRowIdx = rowIdx;
  window._suiviEditRow = r;

  // Récupérer la liste des magasins disponibles (depuis le select ca-magasin ou magasinsList)
  let magasins = Array.from(document.querySelectorAll('#ca-magasin option'))
    .map(o => o.value).filter(Boolean);
  // Fallback sur la variable globale magasinsList si le select n'est pas chargé
  if (!magasins.length && window.magasinsList?.length) magasins = window.magasinsList;
  // Fallback sur le magasin déjà enregistré
  if (!magasins.length && magasin) magasins = [magasin];

  const magOpts = magasins.map(m =>
    `<option value="${esc(m)}" ${normNom(m)===normNom(magasin)?'selected':''}>${esc(m)}</option>`
  ).join('');

  document.getElementById('gestion-modal-titre').textContent =
    '' + (r[1]||'').trim() + ' ' + (r[0]||'').trim() + ' — ' + (r[3]||'').trim();

  document.getElementById('gestion-modal-contenu').innerHTML = `
    <div class="field"><label>Magasin</label>
      <select id="suivi-edit-magasin" style="width:100%;background:var(--surface);border:1px solid var(--border);color:var(--text);border-radius:10px;padding:10px;font-size:.85rem;outline:none">
        <option value="">— Choisir —</option>${magOpts}
      </select>
    </div>
    <div class="field"><label>Heures travaillées</label>
      <input id="suivi-edit-heures" type="text" inputmode="text"
        value="${heures}" placeholder="ex: 7h30 ou 7:30"
        style="font-family:var(--font-num)"
        oninput="previewHeuresEdit(this)">
      <div id="suivi-edit-heures-preview" style="font-size:.7rem;color:var(--accent3);margin-top:3px;height:16px"></div>
    </div>
    <div class="field"><label>Horaires</label>
      <input id="suivi-edit-horaires" value="${esc(horaires)}" placeholder="ex: 09:00-17:00">
    </div>
    <div style="background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:12px">
      <div style="font-size:.84rem;font-weight:700;color:var(--text);margin-bottom:10px">Répartition CA</div>
      <div class="row2f" style="margin-bottom:8px">
        <div class="field" style="margin-bottom:0">
          <label>CB (€)</label>
          <input id="suivi-edit-cb" type="number" step="0.01" min="0" value="${cb}" placeholder="0.00" oninput="recalcTotalSuiviEdit()">
        </div>
        <div class="field" style="margin-bottom:0">
          <label>Espèces (€)</label>
          <input id="suivi-edit-esp" type="number" step="0.01" min="0" value="${esp}" placeholder="0.00" oninput="recalcTotalSuiviEdit()">
        </div>
      </div>
      <div class="field" style="margin-bottom:8px">
        <label>Autres (€)</label>
        <input id="suivi-edit-autre" type="number" step="0.01" min="0" value="${autre}" placeholder="0.00" oninput="recalcTotalSuiviEdit()">
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;padding:10px;background:var(--card);border-radius:8px;margin-top:4px">
        <span style="font-size:.8rem;color:var(--muted)">Total CA</span>
        <span id="suivi-edit-total-display" style="font-size:1rem;font-weight:700;color:var(--accent);font-family:var(--font-num)">
          ${ca ? parseFR(ca).toLocaleString('fr-FR',{minimumFractionDigits:2})+' €' : '0,00 €'}
        </span>
      </div>
    </div>
    <div class="field"><label>URLs photos (séparées par |)</label>
      <textarea id="suivi-edit-urls" rows="2" style="width:100%;background:var(--surface);border:1px solid var(--border);color:var(--text);border-radius:10px;padding:10px;font-size:.78rem;font-family:var(--font-num);outline:none;resize:vertical">${esc(urls)}</textarea>
    </div>
    ${urls ? `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:6px">
      ${urls.split('|').map((u,i) => u.trim() ? `<a href="${esc(urlSure(u))}" target="_blank" rel="noopener" style="font-size:.72rem;color:var(--accent3);border:1px solid var(--border);border-radius:8px;padding:4px 10px;text-decoration:none;background:var(--surface)">Photo ${i+1}</a>` : '').join('')}
    </div>` : ''}
  `;

  // Calculer le total initial depuis CB+Esp+Autres (ou CA si pas de détail)
  setTimeout(recalcTotalSuiviEdit, 50);

  gestionModeEdit = { type: 'suivi', rowIdx, d: r };
  document.getElementById('gestion-modal-btn').textContent = 'Enregistrer';
  document.getElementById('gestion-modal').style.display = 'block';
}

function recalcTotalSuiviEdit() {
  const cbEl    = document.getElementById('suivi-edit-cb');
  const espEl   = document.getElementById('suivi-edit-esp');
  const autreEl = document.getElementById('suivi-edit-autre');
  // parseFR gère virgule ET point, contrairement à parseFloat
  const cb    = parseFR(cbEl?.value)    || 0;
  const esp   = parseFR(espEl?.value)   || 0;
  const autre = parseFR(autreEl?.value) || 0;
  const total = cb + esp + autre;

  // Le total reflète toujours la somme des 3 champs (même à 0),
  // pour que l'utilisateur voie l'effet de ses modifications en direct.
  const el = document.getElementById('suivi-edit-total-display');
  if (el) el.textContent = total.toLocaleString('fr-FR',{minimumFractionDigits:2}) + ' €';
  const caEl = document.getElementById('suivi-edit-ca');
  if (caEl) caEl.value = total > 0 ? total.toFixed(2) : '';
}

async function sauvegarderSuivi() {
  const fiche  = gestionModeEdit;
  const tdbId  = getConfig('cfg-tdb-id');
  const rowIdx = window._suiviEditRowIdx;
  const r      = window._suiviEditRow || [];
  const btn    = document.getElementById('gestion-modal-btn');
  btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>';

  const magasin  = document.getElementById('suivi-edit-magasin')?.value.trim() || r[11]||'';
  const heuresTexte = document.getElementById('suivi-edit-heures').value.trim();
  // Convertir "7h10", "7:10", "7.25" → décimal propre → ex: 7.1666...
  let heuresDecimal = heuresTexte ? parseFR(heuresTexte) : null;
  const horaires = document.getElementById('suivi-edit-horaires').value.trim();
  // Horaires corrigés sans toucher aux heures → les heures suivent
  const heuresInchangees = heuresTexte === minutesEnHeuresInput(parseFR(r[4]));
  if (heuresInchangees && horaires !== String(r[5]||'').trim()) heuresDecimal = heuresDepuisHoraires(horaires) || heuresDecimal;
  const heures = heuresDecimal !== null && heuresDecimal > 0
    ? +heuresDecimal.toFixed(4)   // nombre pur, évite format Durée Google Sheets
    : '';
  const urls     = document.getElementById('suivi-edit-urls').value.trim();

  // Normaliser en nombres purs (parseFR gère virgule ET point).
  // On écrit des nombres, jamais des chaînes avec virgule → évite le bug d'affichage au ré-ouverture.
  const cbNum    = parseFR(document.getElementById('suivi-edit-cb')?.value)    || 0;
  const espNum   = parseFR(document.getElementById('suivi-edit-esp')?.value)   || 0;
  const autreNum = parseFR(document.getElementById('suivi-edit-autre')?.value) || 0;
  const cb    = cbNum    > 0 ? +cbNum.toFixed(2)    : '';
  const esp   = espNum   > 0 ? +espNum.toFixed(2)   : '';
  const autre = autreNum > 0 ? +autreNum.toFixed(2) : '';

  // Calculer le total depuis CB+Esp+Autres
  const total = cbNum + espNum + autreNum;
  const caFinal = total > 0 ? +total.toFixed(2) : (parseFR(document.getElementById('suivi-edit-ca')?.value) || '');

  // A=Nom B=Prénom C=Mat D=Date E=H F=Hor G=CA H=URLs I=CB J=Esp K=Autre L=Magasin
  const newRow = [
    r[0]||'', r[1]||'', r[2]||'', r[3]||'',
    heures, horaires, caFinal, urls,
    cb, esp, autre, magasin
  ];

  try {
    if (!await lireLigneSuivi(tdbId, rowIdx, r)) { if (gestionModeEdit === fiche) fermerGestionModal(); return; }
    await sheetsPut(tdbId, `Suivi collaborateurs!A${rowIdx}:L${rowIdx}`, [newRow]);
    showToast('✅ Suivi mis à jour', 'success');
    logAction('edit', `Suivi collaborateur modifié`, `${r[1]||''} ${r[0]||''} · ${r[3]||''} · ${heures}h · CA ${caFinal}€`);
    if (gestionModeEdit === fiche) fermerGestionModal();
    await chargerSuiviGestion();
  } catch(e) {
    showToast('❌ ' + e.message, 'error');
  }
  if (gestionModeEdit === fiche) { btn.disabled = false; btn.innerHTML = 'Enregistrer'; }
}

async function sauvegarderGestion() {
  const fiche = gestionModeEdit;
  const { type, rowIdx, d } = fiche;
  if (type === 'suivi') { await sauvegarderSuivi(); return; }
  const dbId = getConfig('cfg-db-id');
  const btn = document.getElementById('gestion-modal-btn');
  const val = id => document.getElementById(id).value.trim();
  // Nombre pur, jamais le texte « 12.5 » : un Sheet en français n'y lit pas un nombre
  const nombre = id => { const v = val(id); return v === '' ? '' : Number(v); };
  let manque = '';
  if (type === 'collab' && !rowIdx && !(val('gf-nom') && val('gf-matricule') && val('gf-pin'))) manque = 'Nom, matricule et PIN obligatoires';
  if ((type === 'produit' || type === 'magasin') && !val('gf-nom')) manque = 'Nom obligatoire';
  if (type === 'notif' && !val('gf-message')) manque = 'Message obligatoire';
  if (manque) { showToast('⚠️ ' + manque, 'error'); return; }
  btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>';

  try {
    let row = [], range = '', avertir = '';

    if (type === 'collab') {
      // Matricule saisi (création ou fiche qui n'en avait pas) : il sert d'identifiant, il doit être unique
      const matricule = val('gf-matricule');
      if (!d.matricule && matricule) {
        const existants = await sheetsGet(dbId, 'Collaborateurs (à mettre à jour)!C2:C500');
        if (existants.some(x => normNom(x[0]) === normNom(matricule))) throw new Error(`Le matricule ${matricule} est déjà utilisé`);
      }
      const pin = document.getElementById('gf-pin').value.trim();
      const nomComplet = (document.getElementById('gf-prenom').value.trim() + ' ' + document.getElementById('gf-nom').value.trim()).trim();
      // Récupérer la date de naissance depuis l'input date (YYYY-MM-DD → DD/MM/YYYY)
      const dateNaissVal = document.getElementById('gf-datenaissance')?.value || '';
      let dateNaissFR = d.dateNaissance || '';
      if (dateNaissVal) {
        const [yyyy,mm,dd] = dateNaissVal.split('-');
        dateNaissFR = `${dd}/${mm}/${yyyy}`;
      }
      row = [
        document.getElementById('gf-nom').value.trim(),        // A[0] Nom
        document.getElementById('gf-prenom').value.trim(),     // B[1] Prénom
        document.getElementById('gf-matricule').value.trim(),  // C[2] Matricule
        d.numMat || '',                                         // D[3] N° matricule (conservé)
        pin || (rowIdx ? (d.pin||'') : ''),                     // E[4] PIN
        dateNaissFR,                                            // F[5] Date naissance
        d.age || '',                                            // G[6] Age (conservé)
        document.getElementById('gf-sexe')?.value||'',         // H[7] Sexe
        document.getElementById('gf-ville')?.value||'',        // I[8] Ville
        document.getElementById('gf-cp')?.value||'',           // J[9] Code Postal
        document.getElementById('gf-numrue')?.value||'',       // K[10] N° rue
        document.getElementById('gf-typerue')?.value||'',      // L[11] Type rue
        document.getElementById('gf-nomrue')?.value||'',       // M[12] Nom rue
        nomComplet,                                             // N[13] Nom et Prénom
        document.getElementById('gf-manager').value,           // O[14] Manager
        document.getElementById('gf-magasin').value,           // P[15] Magasin principal
        document.getElementById('gf-paiement')?.value||'',     // Q[16] Paiement
        nombre('gf-pctca'),                                    // R[17] % CA
        document.getElementById('gf-actif').value,             // S[18] Compte actif
        nombre('gf-salaire-horaire'),                          // T[19] Salaire horaire (€)
        nombre('gf-salaire-pct')                               // U[20] Salaire % CA
      ];
      if (rowIdx) {
        if (!pin) {
          const existing = await sheetsGet(dbId, `Collaborateurs (à mettre à jour)!E${rowIdx}:E${rowIdx}`);
          row[4] = (existing[0]||[])[0] || '';
        }
        range = `Collaborateurs (à mettre à jour)!A${rowIdx}:U${rowIdx}`;
        await sheetsPut(dbId, range, [row]);
      } else {
        await sheetsAppend(dbId, 'Collaborateurs (à mettre à jour)!A2:U2', [row]);
      }
      chargerCollabsGestion();
    }

    if (type === 'produit') {
      const phtVal    = parseFloat(document.getElementById('gf-pht')?.value) || 0;
      const achatVal  = parseFloat(document.getElementById('gf-prix-achat')?.value) || 0;
      const margeHT   = phtVal > 0 && achatVal > 0 ? +(phtVal - achatVal).toFixed(4) : ''; // K auto
      const margePct  = phtVal > 0 && achatVal > 0
        ? +((phtVal - achatVal) / achatVal * 100).toFixed(2)
        : '';

      row = [
        document.getElementById('gf-nom').value.trim(),               // A
        document.getElementById('gf-type').value.trim(),              // B
        document.getElementById('gf-quotite').value,                  // C
        document.getElementById('gf-tva').value.trim(),               // D
        document.getElementById('gf-pht').value,                      // E
        document.getElementById('gf-pttc').value,                     // F
        nombre('gf-seuil'),                                           // G
        (document.getElementById('gf-categorie')?.value||'').trim(),  // H
        (document.getElementById('gf-code-produit')?.value||'').trim(), // I — éditable
        (document.getElementById('gf-prix-achat')?.value||''),        // J
        margeHT !== '' ? margeHT : '',                                 // K — marge brute HT auto
      ];
      if (rowIdx) await sheetsPut(dbId, `Produit (à mettre à jour)!A${rowIdx}:K${rowIdx}`, [row]);
      else await sheetsAppend(dbId, 'Produit (à mettre à jour)!A2:K2', [row]);
      // Recharger les données en conservant les filtres actifs
      // Le produit est déjà écrit : si la relecture échoue, ne pas laisser croire à un échec (2e essai = doublon)
      try {
        const fresh = await sheetsGet(dbId, 'Produit (à mettre à jour)!A2:K2000');
        _rowsProduits = []; _rowsProduitsIdx = [];
        fresh.forEach((r, i) => { if (r[0]) { _rowsProduits.push(r); _rowsProduitsIdx.push(i + 2); } });
        buildFiltresProduits();
        renderListeProduits();
      } catch(e) { avertir = 'liste non actualisée : ' + e.message; }
      chargerCatalogue();
    }

    if (type === 'magasin') {
      row = [
        document.getElementById('gf-nom').value.trim(),
        document.getElementById('gf-entreprise').value,
        document.getElementById('gf-type').value.trim(),
        document.getElementById('gf-region').value.trim(),
        document.getElementById('gf-code').value.trim()
      ];
      if (rowIdx) await sheetsPut(dbId, `Magasin (à mettre à jour)!A${rowIdx}:E${rowIdx}`, [row]);
      else await sheetsAppend(dbId, 'Magasin (à mettre à jour)!A2:E2', [row]);
      chargerMagasinsGestion();
      // Recharger la liste des magasins
      chargerMagasins();
    }

    if (type === 'notif') {
      const dbId2 = getConfig('cfg-db-id');
      row = [
        document.getElementById('gf-type').value,     // A Type
        document.getElementById('gf-jour').value.trim(), // B Jour/date
        document.getElementById('gf-heure').value.trim(), // C Heure
        document.getElementById('gf-message').value.trim(), // D Message
        document.getElementById('gf-dest').value,     // E Destinataire
        document.getElementById('gf-actif').value     // F Actif
      ];
      if (rowIdx) await sheetsPut(dbId2, `⚙️ Notifications!A${rowIdx}:F${rowIdx}`, [row]);
      else await sheetsAppend(dbId2, '⚙️ Notifications!A2:F2', [row]);
      chargerNotifsGestion();
    }

    showToast(avertir ? '⚠️ Enregistré, ' + avertir : '✅ Enregistré !', avertir ? 'error' : 'success');
    logAction('edit', `${rowIdx ? 'Modification' : 'Ajout'} — ${gestionTabActif}`, `Onglet: ${gestionTabActif}`);
    if (gestionModeEdit === fiche) fermerGestionModal();
  } catch(e) {
    showToast('❌ ' + e.message, 'error');
  }
  // Fiche annulée pendant l'envoi : le bouton appartient peut-être déjà à une autre fiche
  if (gestionModeEdit === fiche) { btn.disabled = false; btn.innerHTML = 'Enregistrer'; }
}

function fermerGestionModal() {
  document.getElementById('gestion-modal').style.display = 'none';
  gestionModeEdit = null;
  // La fenêtre PINs détourne ce bouton : toujours le remettre en état, même après « Annuler »
  const btn = document.getElementById('gestion-modal-btn');
  btn.textContent = 'Enregistrer'; btn.onclick = sauvegarderGestion; btn.disabled = false;
}


// ══ NOTIFICATIONS ══
async function chargerNotifsGestion() {
  const dbId = getConfig('cfg-db-id');
  const div = document.getElementById('liste-notifs');
  div.innerHTML = '<div style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent)"></div></div>';
  try {
    const rows = await sheetsGet(dbId, '⚙️ Notifications!A2:F50');
    rows.forEach((r, i) => { r._sheetRow = i + 2; }); // vrai n° de ligne avant filtrage
    if (!rows.filter(r=>r[0]).length) {
      div.innerHTML = '<p style="color:var(--muted);text-align:center;padding:20px">Aucune notification configurée</p>';
      return;
    }
    div.innerHTML = rows.filter(r=>r[0]).map((r, i) => {
      const actif = (r[5]||'Oui').trim().toLowerCase() === 'oui';
      const dest = (r[4]||'Tous').trim();
      return `
        <div style="background:var(--surface);border-radius:8px;padding:10px 12px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;${!actif?'opacity:.5':''}">
          <div>
            <div style="font-weight:600;font-size:.82rem">${esc((r[3]||'').trim())}</div>
            <div style="font-size:.72rem;color:var(--muted);margin-top:2px">
              ${esc((r[0]||'').trim())} — ${esc((r[1]||'').trim())} à ${esc((r[2]||'').trim())}
              — <span style="color:${dest.toLowerCase()==='manager'?'var(--accent2)':'var(--accent)'}">${esc(dest)}</span>
            </div>
            <div style="font-size:.7rem;color:${actif?'var(--success)':'var(--danger)'};margin-top:2px">${actif?'Active':'Désactivée'}</div>
          </div>
          <button class="btn-icone" aria-label="Modifier" title="Modifier" onclick="ouvrirFormulaireNotif(${r._sheetRow})">${ic('modifier')}</button>
        </div>`;
    }).join('');
  } catch(e) { div.innerHTML = `<p style="color:var(--danger)">${esc(e.message)}</p>`; }
}

async function ouvrirFormulaireNotif(rowIdx=null) {
  const dbId = getConfig('cfg-db-id');
  let r = [];
  if (rowIdx) {
    let rows;
    try { rows = await sheetsGet(dbId, `⚙️ Notifications!A${rowIdx}:F${rowIdx}`); }
    catch(e) { showToast('❌ ' + e.message, 'error'); return; }
    r = rows[0] || [];
  }
  gestionModeEdit = { type:'notif', rowIdx };
  const est = (v, attendu) => normNom(v) === attendu; // « non », « Manager  »… : même lecture que la liste
  document.getElementById('gestion-modal-titre').textContent = rowIdx ? 'Modifier la notification' : 'Nouvelle notification';
  document.getElementById('gestion-modal-contenu').innerHTML = `
    <div class="field">
      <label>Type</label>
      <select id="gf-type">
        <option value="Hebdo" ${!est(r[0],'ponctuel')?'selected':''}>Hebdomadaire (jour de la semaine)</option>
        <option value="Ponctuel" ${est(r[0],'ponctuel')?'selected':''}>Ponctuel (date précise)</option>
      </select>
    </div>
    <div class="field">
      <label>Jour / Date <span style="color:var(--muted);font-size:.72rem">(ex: Lundi, Mardi… ou 25/04/2026)</span></label>
      <input id="gf-jour" value="${esc(r[1]||'')}" placeholder="Mardi ou 25/04/2026">
    </div>
    <div class="field">
      <label>Heure <span style="color:var(--muted);font-size:.72rem">(ex: 10h00)</span></label>
      <input id="gf-heure" value="${esc(r[2]||'')}" placeholder="10h00">
    </div>
    <div class="field">
      <label>Message</label>
      <textarea id="gf-message" rows="3" style="width:100%;background:var(--card);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:10px;font-family:var(--font);font-size:.85rem;resize:vertical">${esc(r[3]||'')}</textarea>
    </div>
    <div class="field">
      <label>Destinataires</label>
      <select id="gf-dest">
        <option value="Tous" ${!est(r[4],'manager')?'selected':''}>Tous</option>
        <option value="Manager" ${est(r[4],'manager')?'selected':''}>Managers uniquement</option>
      </select>
    </div>
    <div class="field">
      <label>Statut</label>
      <select id="gf-actif">
        <option value="Oui" ${est(r[5]||'Oui','oui')?'selected':''}>Active</option>
        <option value="Non" ${!est(r[5]||'Oui','oui')?'selected':''}>Désactivée</option>
      </select>
    </div>
  `;
  document.getElementById('gestion-modal').style.display = 'block';
}

// ── Calcul automatique Prix HT depuis TTC + TVA ──
function calcPrixHT() {
  const pttcEl  = document.getElementById('gf-pttc');
  const phtEl   = document.getElementById('gf-pht');
  const tvaEl   = document.getElementById('gf-tva');
  const achatEl = document.getElementById('gf-prix-achat');
  const margeEl = document.getElementById('gf-marge-preview');
  if (!pttcEl || !phtEl || !tvaEl) return;
  const pttc   = parseFloat(pttcEl.value) || 0;
  const tva    = tauxTVA(tvaEl.value);
  const pht    = pttc > 0 ? pttc / (1 + tva) : 0;
  if (pht > 0) phtEl.value = pht.toFixed(2);

  // Aperçu marge brute si prix d'achat renseigné
  if (achatEl && margeEl) {
    const achat = parseFloat(achatEl.value) || 0;
    if (achat > 0 && pht > 0) {
      const marge  = pht - achat;
      const margeP = achat > 0 ? (marge / achat * 100) : 0;
      margeEl.innerHTML = `Marge brute : <strong style="color:${marge>=0?'var(--success)':'var(--danger)'}">
        ${marge.toLocaleString('fr-FR',FR2)} € HT &nbsp;(${margeP.toLocaleString('fr-FR',FR1)} %)
      </strong>`;
    } else {
      margeEl.textContent = '';
    }
  }
}

// ══ STOCKS EN DIRECT ══
async function chargerStocksGestion() {
  const tdbId = getConfig('cfg-tdb-id');
  const tbody = document.getElementById('stocks-gestion-tbody');
  tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:20px"><div class="spinner" style="color:var(--accent)"></div></td></tr>';
  try {
    const rows = await sheetsGet(tdbId, '📦 Stock Global!A3:L');
    // 🔐 Périmètre : col B (index 1) = magasin
    tousStocksGestion = rows.filter(r => r[0] && r[1])
      .filter(r => aAccesTousMagasins() || peutVoirMagasin((r[1]||'').trim()));

    // Remplir le select magasin avec les valeurs uniques
    const magasins = [...new Set(tousStocksGestion.map(r=>(r[1]||'').trim()).filter(Boolean))].sort((a,b)=>a.localeCompare(b,'fr'));
    const sel = document.getElementById('sfg-magasin');
    if (sel) {
      const curVal = sel.value;
      sel.innerHTML = '<option value="">Tous les magasins</option>' +
        magasins.map(m => `<option value="${esc(m)}" ${m===curVal?'selected':''}>${esc(m)}</option>`).join('');
    }

    afficherStocksGestion();
  } catch(e) {
    tbody.innerHTML = `<tr><td colspan="5" style="color:var(--danger);text-align:center;padding:20px">${esc(e.message)}</td></tr>`;
  }
}

function filtrerStocksGestion(statut) {
  filtreStocksGestion = statut;
  ['tous','rupture','bas','ok'].forEach(k => document.getElementById('sfg-'+k)?.classList.remove('active'));
  const map = {'':'tous','❌ Rupture':'rupture','⚠️ Bas':'bas','✅ OK':'ok'};
  document.getElementById('sfg-'+(map[statut]||'tous'))?.classList.add('active');
  afficherStocksGestion();
}

function afficherStocksGestion() {
  const tbody = document.getElementById('stocks-gestion-tbody');
  const magasinFil = (document.getElementById('sfg-magasin')?.value || '').trim();

  let filtres = filtreStocksGestion
    ? tousStocksGestion.filter(r => (r[11]||'').includes(filtreStocksGestion))
    : tousStocksGestion;

  if (magasinFil) filtres = filtres.filter(r => normNom(r[1]||'') === normNom(magasinFil));

  // Mettre à jour le titre
  const titre = document.getElementById('stocks-gestion-titre');
  if (titre) titre.textContent = `Stocks en direct — ${magasinFil || 'Tous magasins'}`;

  if (!filtres.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:20px">Aucun stock</td></tr>';
    return;
  }

  tbody.innerHTML = filtres.map(r => {
    const statut = (r[11]||'').trim();
    const classe = /rupture/i.test(statut) ? 'empty' : /bas|faible/i.test(statut) ? 'low' : 'ok';
    return `<tr>
      <td>${esc((r[0]||'').trim())}</td>
      <td style="font-size:.75rem;color:var(--muted)">${esc((r[1]||'').trim())}</td>
      <td style="font-size:.75rem;color:var(--muted)">${esc((r[2]||'').trim())}</td>
      <td style="text-align:center;font-weight:600">${esc(r[6]||'0')}</td>
      <td style="text-align:center">${statut ? `<span class="stock-badge ${classe}">${esc(sansEmoji(statut))}</span>` : '—'}</td>
    </tr>`;
  }).join('');
}


// ══════════════════════════════════════════════════════════════
// CA JOURNALIER — pré-remplir depuis les ventes du jour
// ══════════════════════════════════════════════════════════════
async function chargerCADuJour() {
  const u = utilisateurConnecte;
  if (!u) return;
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) return;

  // Pré-remplir employé, date et magasin
  const today = todayLocal();
  const empEl  = document.getElementById('ca-employe');
  const dateEl = document.getElementById('ca-date');
  const magEl  = document.getElementById('ca-magasin');

  if (empEl)  empEl.value = u.nomComplet || (u.prenom+' '+u.nom).trim();
  if (dateEl)  dateEl.value = today; // Toujours forcer la date du jour

  // Forcer le magasin par défaut de l'utilisateur
  const trySetMagasin = () => {
    const magEl2 = document.getElementById('ca-magasin');
    const magDefaut = magasinParDefaut();
    if (!magEl2 || !magDefaut) return false;
    const opts = Array.from(magEl2.options);
    const match = opts.find(o => normNom(o.value) === normNom(magDefaut));
    if (match) { magEl2.value = match.value; return true; }
    return false;
  };
  // Essayer immédiatement, puis retenter si les magasins ne sont pas encore chargés
  if (!trySetMagasin() && magasinParDefaut()) {
    // Attendre que chargerMagasins() finisse (jusqu'à 3 secondes)
    let tries = 0;
    const retry = setInterval(() => {
      if (trySetMagasin() || ++tries >= 6) clearInterval(retry);
    }, 500);
  }

  // Charger le récap depuis "Données brutes CA"
  await chargerRecapJour();
}

// ══════════════════════════════════════════════════════════════
// CA JOURNALIER
// ══════════════════════════════════════════════════════════════
function recalcTotal() {
  const cb=parseFloat(document.getElementById('m-cb').value)||0;
  const esp=parseFloat(document.getElementById('m-esp').value)||0;
  const autre=parseFloat(document.getElementById('m-autre').value)||0;
  const total=cb+esp+autre;
  document.getElementById('ca-total-display').textContent=total.toLocaleString('fr-FR',{minimumFractionDigits:2,maximumFractionDigits:2})+' €';
}

// ══════════════════════════════════════════════════════════════
// HORAIRES — saisie et calcul
// ══════════════════════════════════════════════════════════════
function parseTime(id) {
  const v = document.getElementById(id)?.value;
  if (!v) return null;
  const [h,m] = v.split(':').map(Number);
  return h*60+m;
}

function minutesEnHeures(min) {
  if (!min || min <= 0) return '0h00';
  const h = Math.floor(min/60);
  const m = Math.round(min%60);
  return h+'h'+(m<10?'0'+m:m);
}

// Format pour l'input éditable : "7h10" (sans le zéro en tête des heures)
function minutesEnHeuresInput(heuresDecimal) {
  if (!heuresDecimal || heuresDecimal <= 0) return '';
  const totalMin = Math.round(heuresDecimal * 60);
  const h = Math.floor(totalMin / 60);
  const m = totalMin % 60;
  return h + 'h' + (m < 10 ? '0' + m : m);
}

// Aperçu live dans la modal suivi
function previewHeuresEdit(input) {
  const preview = document.getElementById('suivi-edit-heures-preview');
  if (!preview) return;
  const val = parseFR(input.value.trim());
  if (!val || val <= 0) { preview.textContent = ''; return; }
  preview.textContent = '= ' + minutesEnHeures(val * 60);
}

function recalcHeures() {
  let totalMin = 0;
  const d1=parseTime('h1-debut'), f1=parseTime('h1-fin');
  if (d1!==null && f1!==null && f1>d1) totalMin += f1-d1;
  const p2 = document.getElementById('horaire-plage-2');
  if (p2 && p2.style.display !== 'none') {
    const d2=parseTime('h2-debut'), f2=parseTime('h2-fin');
    if (d2!==null && f2!==null && f2>d2) totalMin += f2-d2;
  }
  const box = document.getElementById('heures-total-box');
  const disp = document.getElementById('heures-total-display');
  if (!box || !disp) return;
  if (totalMin > 0) {
    box.style.display = 'flex';
    disp.textContent = minutesEnHeures(totalMin) + (totalMin > 600 ? ' (plus de 10 h)' : '');
    disp.style.color = totalMin > 600 ? 'var(--danger)' : 'var(--accent3)';
  } else {
    box.style.display = 'none';
  }
}

function togglePlage2() {
  const p2 = document.getElementById('horaire-plage-2');
  const btn = document.getElementById('btn-add-plage');
  if (!p2 || !btn) return;
  const estCache = p2.style.display === 'none' || p2.style.display === '';
  p2.style.display = estCache ? 'block' : 'none';
  btn.innerHTML = estCache ? 'Supprimer la pause' : 'Ajouter une pause';
  if (!estCache) {
    document.getElementById('h2-debut').value = '';
    document.getElementById('h2-fin').value = '';
    recalcHeures();
  }
}

function getHeuresDecimales() {
  let totalMin = 0;
  const d1=parseTime('h1-debut'), f1=parseTime('h1-fin');
  if (d1!==null && f1!==null && f1>d1) totalMin += f1-d1;
  const p2 = document.getElementById('horaire-plage-2');
  if (p2 && p2.style.display !== 'none') {
    const d2=parseTime('h2-debut'), f2=parseTime('h2-fin');
    if (d2!==null && f2!==null && f2>d2) totalMin += f2-d2;
  }
  // Retourner le décimal exact (ex: 7h10 → 7.1666...) sans arrondi forcé
  return totalMin > 0 ? totalMin / 60 : 0;
}

function getHorairesTexte() {
  const d1=document.getElementById('h1-debut')?.value;
  const f1=document.getElementById('h1-fin')?.value;
  if (!d1||!f1) return '';
  let txt = d1+'-'+f1;
  const p2 = document.getElementById('horaire-plage-2');
  if (p2 && p2.style.display !== 'none') {
    const d2=document.getElementById('h2-debut')?.value;
    const f2=document.getElementById('h2-fin')?.value;
    if (d2&&f2) txt += ' / '+d2+'-'+f2;
  }
  return txt;
}

function compresserImageBase64(file, maxPx = 1200, qualite = 0.82) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = reject;
    reader.onload = e => {
      const img = new Image();
      img.onerror = reject;
      img.onload = () => {
        let { width, height } = img;
        if (width > maxPx || height > maxPx) {
          if (width > height) { height = Math.round(height * maxPx / width); width = maxPx; }
          else { width = Math.round(width * maxPx / height); height = maxPx; }
        }
        const canvas = document.createElement('canvas');
        canvas.width = width; canvas.height = height;
        canvas.getContext('2d').drawImage(img, 0, 0, width, height);
        resolve(canvas.toDataURL('image/jpeg', qualite).split(',')[1]);
      };
      img.src = e.target.result;
    };
    reader.readAsDataURL(file);
  });
}


// ══════════════════════════════════════════════════════════
// FIN DE JOURNÉE — Chargement automatique du récap ventes
// ══════════════════════════════════════════════════════════
function recalcTotalCA() {
  const cb    = parseFloat(document.getElementById('m-cb')?.value) || 0;
  const esp   = parseFloat(document.getElementById('m-esp')?.value) || 0;
  const autre = parseFloat(document.getElementById('m-autre')?.value) || 0;
  const total = cb + esp + autre;
  const el = document.getElementById('ca-total-display');
  if (el) el.textContent = total.toLocaleString('fr-FR',{minimumFractionDigits:2}) + ' €';
}

let _recapDate = '';   // jour auquel correspondent les montants affichés

async function chargerRecapJour() {
  const tdbId  = getConfig('cfg-tdb-id');
  const u      = utilisateurConnecte;
  const div    = document.getElementById('ca-recap-ventes');
  if (!tdbId || !u) {
    if (div) div.innerHTML = '<div style="text-align:center;color:var(--muted);font-size:.82rem;padding:16px">Connectez-vous pour voir votre récapitulatif</div>';
    return;
  }
  if (div) div.innerHTML = '<div style="text-align:center;padding:16px"><div class="spinner"></div></div>';

  const dateEl = document.getElementById('ca-date');
  const date   = dateEl?.value || todayLocal();
  // Autre jour : ne jamais laisser à l'écran les montants du jour précédent, même si la lecture échoue
  if (_recapDate !== date) {
    ['m-cb','m-esp','m-autre'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
    recalcTotalCA();
    _recapDate = date;
  }

  try {
    const [yyyy, mm, dd] = date.split('-');
    const dateFR = dd + '/' + mm + '/' + yyyy; // format DD/MM/YYYY stocké dans col B

    if (magasinsList.length === 0) await chargerMagasinsPromise();

    // ── Lire depuis "📥 Données brutes vente produit" (source unique, plus de Données brutes CA) ──
    // Colonnes : B=Date(DD/MM/YYYY) C=Collaborateur D=Magasin E=N°Ticket F=Produit
    //            M=Total TTC  N=CB  O=Espèces  P=Autre
    const rawV = await sheetsGet(tdbId, '📥 Données brutes vente produit!A5:P');
    if ((dateEl?.value || todayLocal()) !== date) return;   // date changée pendant la lecture : réponse périmée

    // Filtrer : date du jour + ce collaborateur
    const nomU = normNomComplet(u.nomComplet || '');
    const lignesDuJour = rawV.filter(r =>
      (r[1]||'').trim() === dateFR &&
      normNomComplet((r[2]||'').trim()) === nomU
    );

    // Grouper par ticket pour les totaux (CB/Esp/Autre sont sur la 1ère ligne du ticket)
    const tickets = {};
    lignesDuJour.forEach(r => {
      const ticket = (r[4]||'').trim();
      const key    = ticket || ((r[1]||'')+'_'+(r[2]||''));
      if (!tickets[key]) {
        tickets[key] = {
          ticket,
          produits : [],
          cb    : parseFR(r[13]),   // col N — sur 1ère ligne ticket seulement
          esp   : parseFR(r[14]),   // col O
          autre : parseFR(r[15]),   // col P
          totalTTC : 0,
          magasin  : (r[3]||'').trim()
        };
      }
      tickets[key].produits.push({
        nom : (r[5]||'').trim(),
        qty : parseFR(r[8]),
        ttc : parseFR(r[12])
      });
      tickets[key].totalTTC += parseFR(r[12]);
    });

    const ticketList = Object.values(tickets);

    // Totaux paiement
    const totalCB    = ticketList.reduce((s,t) => s + t.cb,    0);
    const totalEsp   = ticketList.reduce((s,t) => s + t.esp,   0);
    const totalAutre = ticketList.reduce((s,t) => s + t.autre, 0);
    const totalCA    = ticketList.reduce((s,t) => s + t.totalTTC, 0);

    // Pré-remplir les champs
    const setCb    = document.getElementById('m-cb');
    const setEsp   = document.getElementById('m-esp');
    const setAutre = document.getElementById('m-autre');
    if (setCb)    setCb.value    = totalCB.toFixed(2);
    if (setEsp)   setEsp.value   = totalEsp.toFixed(2);
    if (setAutre) setAutre.value = totalAutre.toFixed(2);
    recalcTotalCA();

    // Afficher le récap
    if (div) {
      if (!ticketList.length) {
        div.innerHTML = '<div style="text-align:center;padding:16px;color:var(--muted);font-size:.82rem">Aucune vente enregistrée ce jour.</div>';
      } else {
        div.innerHTML = `<div style="font-size:.75rem;color:var(--muted);margin-bottom:8px">
          ${ticketList.length} ticket(s) — <strong style="color:var(--text)">${esc(dateFR)}</strong>
          · ${totalCA.toLocaleString('fr-FR',{minimumFractionDigits:2})} € TTC
        </div>` + ticketList.map(t => `
          <div style="background:var(--surface);border-radius:8px;padding:9px 11px;margin-bottom:7px;border:1px solid var(--border)">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px">
              <span style="font-size:.72rem;color:var(--muted);font-family:var(--font-num)">${t.ticket ? 'N°'+esc(t.ticket) : esc(t.magasin)}</span>
              <span style="font-family:var(--font-num);font-weight:800;color:var(--accent)">${t.totalTTC.toLocaleString('fr-FR',{minimumFractionDigits:2})} €</span>
            </div>
            ${t.produits.map(p =>
              `<div style="display:flex;justify-content:space-between;font-size:.76rem;padding:2px 0;border-top:1px solid var(--border)">
                <span>${esc(p.nom)} ${p.qty > 1 ? '×'+p.qty : ''}</span>
                <span style="font-family:var(--font-num);color:var(--text2)">${p.ttc.toLocaleString('fr-FR',FR2)} €</span>
              </div>`
            ).join('')}
            ${(t.cb||t.esp||t.autre) ? `<div style="display:flex;gap:8px;margin-top:5px;font-size:.72rem;color:var(--muted)">
              ${t.cb    > 0 ? `<span>CB ${t.cb.toLocaleString('fr-FR',FR2)} €</span>` : ''}
              ${t.esp   > 0 ? `<span>Espèces ${t.esp.toLocaleString('fr-FR',FR2)} €</span>` : ''}
              ${t.autre > 0 ? `<span>Autres ${t.autre.toLocaleString('fr-FR',FR2)} €</span>` : ''}
            </div>` : ''}
          </div>`
        ).join('');
      }
    }
  } catch(e) {
    if (div) div.innerHTML = '<div style="color:var(--danger);font-size:.78rem;padding:12px">' + esc(e.message) + '</div>';
  }
}

async function envoyerCA() {
  const date=document.getElementById('ca-date').value;
  const magasin=document.getElementById('ca-magasin').value.trim();
  const employe=document.getElementById('ca-employe').value.trim();
  const cb=arrondi2(document.getElementById('m-cb').value);
  const esp=arrondi2(document.getElementById('m-esp').value);
  const autre=arrondi2(document.getElementById('m-autre').value);
  const total=arrondi2(cb+esp+autre);
  if (!date)    { showToast('⚠️ Date requise','error'); return; }
  if (!magasin) { showToast('⚠️ Magasin requis','error'); return; }
  if (!employe) { showToast('⚠️ Employé requis','error'); return; }
  // CA non obligatoire — on peut déclarer juste des heures
  // Une plage est soit vide, soit complète avec une fin après le début
  const p2 = document.getElementById('horaire-plage-2');
  const plages = [['h1-debut','h1-fin']];
  if (p2 && p2.style.display !== 'none') plages.push(['h2-debut','h2-fin']);
  for (const [idD, idF] of plages) {
    const d = parseTime(idD), f = parseTime(idF);
    if (d === null && f === null) continue;
    if (d === null || f === null || f <= d) { showToast('⚠️ Horaires incomplets ou fin avant le début','error'); return; }
  }
  if (total <= 0 && getHeuresDecimales() <= 0 && !pjFiles.ca.some(Boolean)) { showToast('⚠️ Saisissez un montant ou des horaires','error'); return; }
  // Vérification heures > 10h
  const heures = getHeuresDecimales();
  if (heures > 10) {
    if (!await confirmer('Plus de 10 heures saisies ('+minutesEnHeures(heures*60)+'). Confirmer ?')) return;
  }
  // Vérification horaire fin > heure actuelle
  const maintenant = new Date();
  const dateCA = document.getElementById('ca-date').value;
  const h1fin = document.getElementById('h1-fin')?.value;
  if (h1fin && dateCA) {
    const [hh, mm] = h1fin.split(':').map(Number);
    const finSaisie = new Date(dateCA);
    finSaisie.setHours(hh, mm, 0, 0);
    if (finSaisie > maintenant) {
      const msgH = `L'heure de fin saisie (${h1fin}) est supérieure à l'heure actuelle (${maintenant.getHours().toString().padStart(2,'0')}:${maintenant.getMinutes().toString().padStart(2,'0')}). Continuer quand même ?`;
      if (!await confirmer(msgH)) return;
    }
  }
  demanderToken(()=>_doCA(date,magasin,employe,cb,esp,autre,total));
}

async function _doCA(date,magasin,employe,cb,esp,autre,total) {
  const btn=document.getElementById('btn-envoyer-ca');
  btn.disabled=true; btn.innerHTML='<span class="spinner"></span> Envoi…';
  const tdbId=getConfig('cfg-tdb-id');
  let caOk=false, erreurs=[];
  const u = utilisateurConnecte;
  const [yyyy,mm,dd] = date.split('-');
  const dateFR = dd+'/'+mm+'/'+yyyy;
  let heuresDec = getHeuresDecimales();
  let horairesTexte = getHorairesTexte();

  // 1. Upload photos → Vercel Blob (avant l'écriture dans le sheet)
  const photos = pjFiles.ca.filter(pj=>pj&&pj.status==='pending');
  if (photos.length > 0) {
    showToast('⏳ Upload '+photos.length+' photo(s)…','info');
    const pw=document.getElementById('ca-pj-progress-wrap');
    const pb=document.getElementById('ca-pj-progress-bar');
    pw.style.display='block';
    let done=0;
    for (let i=0;i<photos.length;i++) {
      const pj=photos[i];
      pj.status='uploading';
      const ov=document.createElement('div'); ov.className='pj-progress';
      ov.innerHTML='<div class="spinner" style="color:var(--accent3)"></div>';
      pj.thumbEl.appendChild(ov);
      try {
        const base64Data = await compresserImageBase64(pj.file, 1200, 0.82);
        const nomFichier = genererNomFichier(date, employe, pjFiles.ca.indexOf(pj), 'jpg');
        const blobRes = await apiCall('/api/drive', { filename: nomFichier, mimeType: 'image/jpeg', base64Data });
        if (!blobRes.success) throw new Error(blobRes.error || 'Erreur upload');
        pj.url = blobRes.url;   // gardé pour un nouvel essai si l'écriture du CA échoue
        pj.status='done'; ov.remove(); pj.thumbEl.classList.add('done');
        pj.thumbEl.querySelector('.pj-name').textContent=nomFichier;
        done++;
      } catch(e){pj.status='error';ov.innerHTML='<span style="color:var(--danger);font-size:.7rem">✕</span>';erreurs.push('Photo: '+e.message);}
      pb.style.width=Math.round((done/photos.length)*100)+'%';
    }
    setTimeout(()=>{pw.style.display='none';pb.style.width='0%';},2000);
  }

  // Photos en échec : de nouveau « à envoyer » au prochain essai
  let nbPhotosKo = 0;
  photos.filter(pj => pj.status==='error').forEach(pj => { pj.status='pending'; pj.thumbEl.querySelector('.pj-progress')?.remove(); nbPhotosKo++; });

  // 2. Tout va dans "Suivi collaborateurs" — source unique
  // Colonnes : A=Nom B=Prénom C=Matricule D=Date E=Heures F=Horaires G=CA H=Photos I=CB J=Esp K=Autre L=Magasin
  if (tdbId) {
    try {
      showToast('⏳ Enregistrement…','info');
      const suiviEx = await sheetsGet(tdbId, 'Suivi collaborateurs!A2:L');
      // Chercher la ligne existante : priorité au matricule, fallback sur nom complet
      const matriculeU = (u?.matricule||'').trim();
      const nomCompletU = normNom((u?.prenom||'')+' '+(u?.nom||''));
      const idxSuivi = suiviEx.findIndex(r => {
        const dateMatch = String(r[3]||'').trim() === dateFR;
        if (!dateMatch) return false;
        // Priorité : matricule (colonne C)
        if (matriculeU && normNom(String(r[2]||'').trim()) === normNom(matriculeU)) return true;
        // Fallback : nom complet (colonnes A+B)
        const nomFeuille = normNom((String(r[1]||'')+' '+String(r[0]||'')).trim());
        return nomCompletU && nomFeuille === nomCompletU;
      });
      const ex = idxSuivi >= 0 ? suiviEx[idxSuivi] : [];
      const exHeures = parseFR(ex[4]), exHoraires = String(ex[5]||'').trim(), exMagasin = String(ex[11]||'').trim();
      const exTotal = parseFR(ex[6]), exCb = parseFR(ex[8]), exEsp = parseFR(ex[9]), exAutre = parseFR(ex[10]);
      // Journée déjà déclarée : ne rien remplacer sans le dire
      const eur = v => v.toLocaleString('fr-FR', FR2) + ' €';
      const change = [];
      if (exMagasin && normNom(exMagasin) !== normNom(magasin)) change.push(`Magasin : ${exMagasin} → ${magasin}`);
      if (heuresDec > 0 && ((exHeures > 0 && Math.abs(exHeures - heuresDec) > 0.01) || (exHoraires && exHoraires !== horairesTexte)))
        change.push(`Heures : ${minutesEnHeures(exHeures*60)}${exHoraires ? ` (${exHoraires})` : ''} → ${minutesEnHeures(heuresDec*60)}${horairesTexte ? ` (${horairesTexte})` : ''}`);
      if (total > 0) [['Total CA', exTotal, total], ['CB', exCb, cb], ['Espèces', exEsp, esp], ['Autres', exAutre, autre]].forEach(([lbl, av, ap]) => {
        if (av > 0 && Math.abs(av - ap) > 0.005) change.push(`${lbl} : ${eur(av)} → ${eur(ap)}`);
      });
      if (change.length && !await confirmer(`Une journée est déjà enregistrée le ${dateFR}. Remplacer ?\n\n${change.join('\n')}`, { ok:'Remplacer' })) {
        btn.disabled=false; btn.innerHTML='Enregistrer le CA';
        return;
      }
      // Partie non saisie cette fois (heures ou montants) : on garde ce qui était déclaré
      if (!(heuresDec > 0)) { heuresDec = exHeures; horairesTexte = exHoraires; }
      if (!(total > 0)) { total = exTotal; cb = exCb; esp = exEsp; autre = exAutre; }
      const urlsStr = [...new Set([...String(ex[7]||'').split(' | '), ...pjFiles.ca.filter(pj => pj?.status==='done').map(pj => pj.url)])].filter(Boolean).join(' | ');
      const rowSuivi = [
        u?.nom||'', u?.prenom||'', u?.matricule||'',   // A B C
        dateFR,                                          // D
        heuresDec > 0 ? +heuresDec.toFixed(4) : '',  // E — nombre pur, évite le format Durée Sheets
        horairesTexte || '',                             // F
        total > 0 ? total : '',                          // G CA
        urlsStr,                                         // H photos (les existantes + les nouvelles)
        cb > 0 ? cb : '',                                // I CB
        esp > 0 ? esp : '',                              // J Esp
        autre > 0 ? autre : '',                          // K Autre
        magasin || '',                                   // L Magasin
      ];
      if (idxSuivi >= 0) {
        const rn = idxSuivi + 2;
        await sheetsPut(tdbId, 'Suivi collaborateurs!A'+rn+':L'+rn, [rowSuivi]);
      } else {
        await sheetsAppend(tdbId, 'Suivi collaborateurs!A:L', [rowSuivi]);
      }
      caOk = true;
    } catch(e){ erreurs.push('Enregistrement: '+e.message); }
  } else erreurs.push('ID TdB Manager manquant');

  btn.disabled=false; btn.innerHTML='Enregistrer le CA';
  if (!caOk){showToast('❌ '+erreurs.join(' | '),'error');return;}   // rien n'est vidé : on peut réessayer
  logAction('vente', `CA enregistré — ${magasin}`, `${employe} · ${total > 0 ? total.toFixed(2)+' € TTC' : 'heures seulement'} · ${dateFR}`);

  // ── Afficher la confirmation avec les chiffres soumis ──
  afficherConfirmationCA({ date: dateFR, magasin, employe, cb, esp, autre, total, heures: heuresDec, horaires: horairesTexte });
  if (nbPhotosKo) showToast(`⚠️ CA enregistré, ${nbPhotosKo} photo(s) non envoyée(s) — appuyez de nouveau sur Enregistrer`,'error');

  // ── Remettre le formulaire à zéro ──
  ['m-cb','m-esp','m-autre'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
  ['h1-debut','h1-fin','h2-debut','h2-fin'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
  const p2 = document.getElementById('horaire-plage-2'); if (p2) p2.style.display = 'none';
  const btnP = document.getElementById('btn-add-plage'); if (btnP) btnP.textContent = 'Ajouter une pause';
  document.getElementById('heures-total-box').style.display = 'none';
  recalcTotal();
  // Seules les photos envoyées quittent l'écran (null et non retirées : les boutons ✕ visent un indice fixe)
  pjFiles.ca.forEach((pj, i) => { if (pj?.status==='done') { URL.revokeObjectURL(pj.objectUrl); pj.thumbEl.remove(); pjFiles.ca[i] = null; } });

  // ── Recharger le récap du jour ──
  // (sauf photos à renvoyer : montants laissés vides pour que le nouvel envoi garde ceux qui viennent d'être écrits)
  if (!nbPhotosKo) chargerRecapJour();
}

// ── Affichage confirmation CA après envoi ──
function afficherConfirmationCA({ date, magasin, employe, cb, esp, autre, total, heures, horaires }) {
  const grid = document.getElementById('ca-confirm-grid');
  const box  = document.getElementById('ca-confirmation');
  if (!grid || !box) return;

  const fmt = v => v > 0 ? v.toLocaleString('fr-FR', { minimumFractionDigits: 2 }) + ' €' : '—';
  const items = [
    { lbl: 'Date',    val: date,                    cls: '' },
    { lbl: 'Magasin', val: magasin || '—',           cls: '' },
    { lbl: 'Employé', val: employe || '—',           cls: '' },
    { lbl: 'CB',      val: fmt(cb),                  cls: '' },
    { lbl: 'Espèces', val: fmt(esp),                 cls: '' },
    { lbl: 'Autres',  val: fmt(autre),               cls: '' },
    { lbl: 'Total CA',val: fmt(total),               cls: 'green' },
    { lbl: 'Heures',  val: heures > 0 ? minutesEnHeures(heures * 60) : '—', cls: 'amber' },
    { lbl: 'Horaires',val: horaires || '—',           cls: '' },
  ];

  grid.innerHTML = items.map(i =>
    `<div class="ca-confirm-item">
       <div class="lbl">${esc(i.lbl)}</div>
       <div class="val ${esc(i.cls)}">${esc(i.val)}</div>
     </div>`
  ).join('');

  box.classList.add('show');
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

  // Auto-masquer après 12 secondes
  clearTimeout(box._hideTimer);
  box._hideTimer = setTimeout(() => box.classList.remove('show'), 12000);
}

// ══════════════════════════════════════════════════════════════
// PHOTOS — utilitaires communs
// ══════════════════════════════════════════════════════════════
function genererNomFichier(date,employe,index,ext) {
  const [yyyy,mm,dd]=date.split('-');
  const now=new Date();
  const hh=String(now.getHours()).padStart(2,'0');
  const min=String(now.getMinutes()).padStart(2,'0');
  const nom=employe.replace(/\s+/g,'').replace(/[^a-zA-ZÀ-ÿ0-9]/g,'');
  return `${dd}${mm}${yyyy}${hh}-${min}_${esc(nom)}_${index+1}.${ext}`;
}

function pjAjouter(files,section) {
  const grid=document.getElementById(`${section}-pj-grid`);
  if (!pjFiles[section]) pjFiles[section]=[];
  Array.from(files).forEach(file=>{
    if (!file.type.startsWith('image/')) return;
    const objectUrl=URL.createObjectURL(file);
    const idx=pjFiles[section].length;
    const thumbEl=document.createElement('div');
    thumbEl.className='pj-thumb'; thumbEl.id=`pj-${section}-${idx}`;

    const imgEl=document.createElement('img');
    imgEl.src=objectUrl;
    imgEl.alt='';

    const nameEl=document.createElement('div');
    nameEl.className='pj-name';
    nameEl.textContent=file.name;

    const removeBtn=document.createElement('button');
    removeBtn.className='pj-remove';
    removeBtn.setAttribute('data-kbd-action','pjSuppr');
    removeBtn.setAttribute('data-valeur',section);
    removeBtn.setAttribute('data-row',String(idx));
    removeBtn.textContent='✕';

    thumbEl.appendChild(imgEl);
    thumbEl.appendChild(nameEl);
    thumbEl.appendChild(removeBtn);
    grid.appendChild(thumbEl);
    pjFiles[section].push({file,objectUrl,status:'pending',thumbEl});
  });
  document.getElementById(`${section}-pj-input`).value='';
}

function pjSupprimer(section,idx) {
  const pj=pjFiles[section][idx];
  if (!pj||pj.status==='uploading') return;
  URL.revokeObjectURL(pj.objectUrl);
  pj.thumbEl.remove();
  pjFiles[section][idx]=null;
}

function dzDragOver(e,id){e.preventDefault();document.getElementById(id).classList.add('drag-over');}
function dzDragLeave(id){document.getElementById(id).classList.remove('drag-over');}
function dzDrop(e,section){e.preventDefault();dzDragLeave(`${section}-drop-zone`);pjAjouter(e.dataTransfer.files,section);}

// ══════════════════════════════════════════════════════════════
// GRAPHIQUES — instances
// ══════════════════════════════════════════════════════════════
const charts = {};
// Dégradé de bleus et de gris : le vert et le rouge sont réservés à la marge et aux évolutions
const CHART_COLORS = ['#4c7ef3','#94b4fb','#64748b','#2f5bc4','#a3aec2','#0e7490','#7c8bd9','#475569','#67b3c7','#c3cad8'];

function detruireChart(id) {
  if (charts[id]) { charts[id].destroy(); delete charts[id]; }
}

// ── Thème des graphiques ──
// Les couleurs viennent des variables CSS : un seul endroit à modifier, et le mode clair suit tout seul.
function chartTheme() {
  const cs = getComputedStyle(document.body), v = n => cs.getPropertyValue(n).trim();
  return { text:v('--text'), text2:v('--text2'), muted:v('--muted'), border:v('--border'), card:v('--card'),
           accent:v('--accent'), font:cs.fontFamily };
}
// '#4c7ef3' + 0.4 → '#4c7ef366' (couleur avec transparence)
function hexAlpha(c, a) {
  return /^#[0-9a-f]{6}$/i.test(c) ? c + Math.round(a*255).toString(16).padStart(2,'0') : c;
}
function fmtEuroCourt(v) {
  const n = Number(v) || 0;
  return Math.abs(n) >= 1000 ? (n/1000).toLocaleString('fr-FR',{maximumFractionDigits:1})+' k€' : Math.round(n)+' €';
}
function fmtValeurChart(v, unite) {
  return unite === '€' ? Number(v).toLocaleString('fr-FR',{minimumFractionDigits:2,maximumFractionDigits:2})+' €'
                       : Number(v).toLocaleString('fr-FR');
}
// Met en avant la meilleure valeur, atténue les autres
function couleursMax(vals, base) {
  const max = Math.max(...vals);
  return vals.map(v => v === max && max > 0 ? base : hexAlpha(base, .4));
}
function fusionProfonde(cible, source) {
  for (const k of Object.keys(source || {})) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;   // ne jamais écrire dans le prototype
    const s = source[k], estObjet = s && typeof s === 'object' && !Array.isArray(s);
    if (estObjet && cible[k] && typeof cible[k] === 'object') fusionProfonde(cible[k], s);
    else cible[k] = s;
  }
  return cible;
}
// Total affiché au centre des anneaux
const pluginTotalCentre = {
  id: 'totalCentre',
  afterDraw(chart) {
    if (chart.config.type !== 'doughnut') return;
    const arc = chart.getDatasetMeta(0).data[0];
    if (!arc || arc.innerRadius < 30) return;
    const t = chartTheme(), ctx = chart.ctx;
    const total = chart.data.datasets[0].data.reduce((s,v,i)=> s + (chart.getDataVisibility(i) ? (Number(v)||0) : 0), 0);
    ctx.save();
    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.fillStyle = t.muted; ctx.font = `500 10px ${t.font}`;
    ctx.fillText('Total', arc.x, arc.y - 9);
    ctx.fillStyle = t.text; ctx.font = `600 13px ${t.font}`;
    ctx.fillText(fmtEuroCourt(total), arc.x, arc.y + 7);
    ctx.restore();
  }
};

// opts : { legend:bool, unite:'€' (défaut) ou '', extra:{options Chart.js propres au graphique} }
function creerChart(canvasId, type, labels, datasets, opts={}) {
  detruireChart(canvasId);
  const ctx = document.getElementById(canvasId);
  if (!ctx) { console.warn('Canvas manquant:', canvasId); return; }
  if (!window.Chart) { console.warn('Chart.js non chargé'); return; }
  if (!labels || !labels.length) { ctx.style.display='none'; return; }
  ctx.style.display='block';

  const t = chartTheme(), unite = opts.unite ?? '€', police = { family:t.font, size:11 };
  const anneau = type === 'doughnut', horiz = opts.extra?.indexAxis === 'y';

  const options = {
    responsive: true, maintainAspectRatio: false,
    plugins: {
      legend: { display: opts.legend ?? false, position: 'bottom' },
      tooltip: { callbacks: { label: c => {
        if (anneau) {
          const tot = c.dataset.data.reduce((s,v)=>s+(Number(v)||0),0);
          return ` ${c.label} : ${fmtValeurChart(c.parsed, unite)}` + (tot ? ` (${(c.parsed/tot*100).toLocaleString('fr-FR',FR1)} %)` : '');
        }
        const v = horiz ? c.parsed.x : c.parsed.y;
        const nom = c.chart.data.datasets.length > 1 && c.dataset.label ? c.dataset.label + ' : ' : '';
        return ' ' + nom + fmtValeurChart(v, unite);
      }}}
    }
  };
  if (anneau) options.cutout = '68%';
  else {
    options.interaction = { mode:'index', intersect:false, axis: horiz ? 'y' : 'x' };
    options.scales = { x:{}, y:{} };
  }
  fusionProfonde(options, opts.extra);

  // Le thème passe APRÈS la fusion : aucun graphique ne peut garder une couleur en dur.
  Object.assign(options.plugins.legend.labels = options.plugins.legend.labels || {},
    { color:t.text2, font:police, usePointStyle:true, pointStyle:'circle', boxWidth:7, boxHeight:7, padding:12 });
  Object.assign(options.plugins.tooltip, {
    backgroundColor:t.card, titleColor:t.text, bodyColor:t.text2, borderColor:t.border, borderWidth:1,
    padding:10, cornerRadius:8, usePointStyle:true, boxPadding:4,
    titleFont:{ family:t.font, size:12, weight:'600' }, bodyFont:police
  });
  if (!anneau) for (const axe of ['x','y']) {
    const s = options.scales[axe], valeurs = (axe === 'y') !== horiz;   // axe des valeurs ou des catégories ?
    s.ticks = Object.assign(s.ticks || {}, { color:t.muted, font:police });
    s.border = { display:false, dash: valeurs ? [3,3] : [] };
    s.grid = valeurs ? { color:t.border, drawTicks:false } : { display:false };
    if (valeurs) {
      s.beginAtZero = true;
      Object.assign(s.ticks, { padding:8, maxTicksLimit:5, callback: unite === '€' ? fmtEuroCourt : v => v });
    } else if (!horiz) Object.assign(s.ticks, { maxRotation:0, autoSkip:true, autoSkipPadding:12 });
  }

  const jeux = datasets.map(d => {
    const ds = { ...d };
    if (anneau) Object.assign(ds, { borderColor:t.card, borderWidth:2, hoverOffset:4,
      backgroundColor: labels.map((_,i) => CHART_COLORS[i % CHART_COLORS.length]) });
    else if (type === 'bar') { ds.borderRadius ??= 6; ds.maxBarThickness ??= 34; }
    else if (type === 'line') {
      if (ds.borderDash) Object.assign(ds, { borderColor:t.muted, borderWidth:1.5, pointRadius:0, pointHoverRadius:0 });
      else Object.assign(ds, {
        borderColor:t.accent, borderWidth:2, tension:.35, fill:true,
        pointRadius: labels.length > 31 ? 0 : 2.5, pointHoverRadius:5,
        pointBackgroundColor:t.card, pointBorderColor:t.accent, pointBorderWidth:2,
        backgroundColor: c => {   // dégradé sous la courbe
          const zone = c.chart.chartArea;
          if (!zone) return 'transparent';
          const g = c.chart.ctx.createLinearGradient(0, zone.top, 0, zone.bottom);
          g.addColorStop(0, hexAlpha(t.accent, .28)); g.addColorStop(1, hexAlpha(t.accent, 0));
          return g;
        }
      });
    }
    return ds;
  });

  charts[canvasId] = new Chart(ctx, { type, data:{labels,datasets:jeux}, options, plugins:[pluginTotalCentre] });
  charts[canvasId].$args = [type, labels, datasets, opts];
}

// Changement de thème : on redessine les graphiques visibles avec les nouvelles couleurs
function rethemerCharts() {
  Object.entries(charts).forEach(([id, ch]) => { if (ch && ch.$args) creerChart(id, ...ch.$args); });
}

function serialToDate(s) {
  if (!s) return null;
  // Nombre direct (sériel Google Sheets)
  if (typeof s === 'number') {
    if (s < 40000 || s > 60000) return null;
    const d = new Date((s - 25569) * 86400000);
    return d.getFullYear() >= 2020 ? d : null;
  }
  const str = String(s).trim();
  if (!str) return null;
  // Format DD/MM/YYYY (FORMATTED_STRING Google)
  if (/^\d{2}\/\d{2}\/\d{4}$/.test(str)) {
    const [dd,mm,yyyy] = str.split('/').map(Number);
    if (yyyy >= 2020 && yyyy <= 2100 && mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31)
      return new Date(yyyy, mm-1, dd);
  }
  // Format YYYY-MM-DD (ISO)
  if (/^\d{4}-\d{2}-\d{2}/.test(str)) {
    const d = new Date(str);
    if (!isNaN(d) && d.getFullYear() >= 2020) return d;
  }
  // Sériel en string
  const n = parseFloat(str);
  if (n >= 40000 && n <= 60000) {
    const d = new Date((n - 25569) * 86400000);
    return d.getFullYear() >= 2020 ? d : null;
  }
  return null;
}

// ══════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════
// HISTORIQUE — réécrit proprement
// ══════════════════════════════════════════════════════════════

// Nettoie un montant français : "1 554,89 €" → 1554.89
// ── Utilitaires date locale (évite le décalage UTC+1/+2) ──
// new Date().toISOString() retourne UTC → en France la nuit ça donne la veille
function todayLocal() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth()+1).padStart(2,'0');
  const j = String(d.getDate()).padStart(2,'0');
  return `${y}-${m}-${j}`;
}
function localDateStr(date) {
  // Convertit un objet Date en "YYYY-MM-DD" selon l'heure locale
  const y = date.getFullYear();
  const m = String(date.getMonth()+1).padStart(2,'0');
  const j = String(date.getDate()).padStart(2,'0');
  return `${y}-${m}-${j}`;
}

// ══════════════════════════════════════════════════════════════
// 🔒 SÉCURITÉ — Échappement HTML (protection XSS)
// Toute donnée provenant du Sheet ou d'un fichier utilisateur DOIT
// passer par escapeHtml() avant d'être injectée via innerHTML.
// Sans ça, un nom de produit comme <img src=x onerror="..."> exécute
// du code dans la session de la personne qui consulte la page.
// ══════════════════════════════════════════════════════════════
function escapeHtml(s) {
  if (s === undefined || s === null) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
// Alias court pour alléger les templates
const esc = escapeHtml;

// NOTE : escapeAttr() a été supprimé (v1.90).
//   Il servait à injecter des données dans du JS inline (onclick="fn('...')"),
//   ce qui impose un échappement manuel fragile — signalé par CodeQL comme
//   "Incomplete string escaping". Les données passent désormais par des
//   data-attributes lus au clic via délégation d'événements : plus aucune
//   donnée ne transite par du code JavaScript généré.

function parseFR(s) {
  if (s === null || s === undefined) return 0;
  if (typeof s === 'number') return s;
  const str = String(s).trim();

  // Format HH:MM:SS (Google Sheets Duration retourne ce format pour les décimaux)
  // ex: "8:06:00" = 8h06 = 8.1h, "9:00:00" = 9h = 9.0h
  const hhmmssMatch = str.match(/^(\d{1,3}):(\d{2}):(\d{2})$/);
  if (hhmmssMatch) {
    return parseInt(hhmmssMatch[1]) + parseInt(hhmmssMatch[2]) / 60 + parseInt(hhmmssMatch[3]) / 3600;
  }

  // Format HH:MM (ex: "7:10", "07:30") → convertir en décimal
  const hhmmMatch = str.match(/^(\d{1,2}):(\d{2})$/);
  if (hhmmMatch) return parseInt(hhmmMatch[1]) + parseInt(hhmmMatch[2]) / 60;

  // Format "7h10" ou "7H10" → convertir en décimal
  const hhmMatch = str.match(/^(\d{1,2})[hH](\d{1,2})$/);
  if (hhmMatch) return parseInt(hhmMatch[1]) + parseInt(hhmMatch[2]) / 60;

  // Nombre standard (virgule ou point décimal)
  const clean = str
    .replace(/[^\d,.\-]/g, '')
    .replace(',', '.');
  return parseFloat(clean) || 0;
}

// Parse une date française DD/MM/YYYY → Date ou null
function parseDateFR(s) {
  if (!s) return null;
  if (typeof s === 'number') {
    // Sériel Google Sheets → convertir en date locale sans décalage UTC
    if (s < 40000 || s > 60000) return null;
    // Utiliser getUTC* pour extraire la date sans décalage de fuseau
    const d = new Date(Math.round((s - 25569) * 86400000));
    const yyyy = d.getUTCFullYear(), mm = d.getUTCMonth(), dd = d.getUTCDate();
    return yyyy >= 2020 ? new Date(yyyy, mm, dd) : null;
  }
  const str = String(s).trim();
  // DD/MM/YYYY
  const m = str.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (m) {
    const [,dd,mm,yyyy] = m.map(Number);
    if (yyyy >= 2020 && yyyy <= 2100 && mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31)
      return new Date(yyyy, mm-1, dd);
  }
  // YYYY-MM-DD
  const m2 = str.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (m2) {
    const d = new Date(str);
    if (!isNaN(d) && d.getFullYear() >= 2020) return d;
  }
  // Sériel en string
  const n = parseFloat(str);
  if (n >= 40000 && n <= 60000) {
    const d = new Date((n - 25569) * 86400000);
    return d.getFullYear() >= 2020 ? d : null;
  }
  return null;
}

function normNomComplet(s) {
  return (s||'').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'')
    .replace(/[^a-z0-9\s]/g,'').trim().split(/\s+/).filter(Boolean).sort().join('');
}

function normNom(s) {
  return (s||'').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g,'').trim();
}

// ══════════════════════════════════════════════════════════════
// HISTORIQUE — 2 SOUS-ONGLETS
// ══════════════════════════════════════════════════════════════
let _histoTabActif = 'ca';
let _ventesHistoData = []; // cache des lignes ventes chargées
let _ventesHistoSheetRows = []; // numéros de ligne réels dans le sheet

function switchHistoTab(tab) {
  _histoTabActif = tab;
  ['ca','ventes'].forEach(t => {
    document.getElementById('histotab-'+t)?.classList.toggle('active', t===tab);
    const c = document.getElementById('histotab-content-'+t);
    if (c) c.style.display = t===tab ? 'block' : 'none';
  });
  // Charger l'onglet affiché avec les filtres en cours (avant : il fallait appuyer sur « Appliquer »)
  appliquerFiltresHisto();
}

function appliquerFiltresHisto() {
  if (_histoTabActif === 'ventes') chargerVentesHisto();
  else chargerHistorique();
}

async function chargerVentesHisto() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) { showToast('⚠️ ID TdB Manager manquant','error'); return; }
  const u = utilisateurConnecte;
  const estManager = u?.isAdmin || u?.isManager || false;

  const filtDu = document.getElementById('filtre-du')?.value || '';
  const filtAu = document.getElementById('filtre-au')?.value || '';
  const filtMag = document.getElementById('filtre-magasin')?.value || '';
  const filtEmp = document.getElementById('filtre-employe')?.value || '';

  const dMin = filtDu ? (() => { const p=filtDu.split('-'); return new Date(+p[0],+p[1]-1,+p[2]); })() : null;
  const dMax = filtAu ? (() => { const p=filtAu.split('-'); return new Date(+p[0],+p[1]-1,+p[2],23,59,59); })() : null;

  const list = document.getElementById('histo-ventes-list');
  list.innerHTML = '<div style="text-align:center;padding:24px"><div class="spinner" style="color:var(--accent);margin:0 auto"></div></div>';

  try {
    // Lire toutes les lignes (y compris lignes 1-4 = en-têtes) depuis la ligne 5
    const allRaw = await sheetsGet(tdbId, '📥 Données brutes vente produit!A5:Q');
    _ventesHistoData = [];
    _ventesHistoSheetRows = [];
    _ventesHistoLimite = VENTES_HISTO_TRANCHE;   // nouveau chargement : on repart de la première tranche

    allRaw.forEach((r, i) => {
      if (!r[1] && !r[2]) return; // ligne vide
      // 🔐 Périmètre magasins (col D = index 3)
      if (!aAccesTousMagasins() && !peutVoirMagasin(String(r[3] ?? '').trim())) return;
      // Une cellule peut arriver en nombre (ex. taux de TVA 0.2) : toujours la convertir en texte
      const txt = v => String(v ?? '').trim();
      const dateStr = txt(r[1]);
      const collab  = txt(r[2]);
      const magasin = txt(r[3]);
      const ticket  = txt(r[4]);
      const produit = txt(r[5]);
      const type    = txt(r[6]);
      const qte     = parseFR(r[8]);
      const ht      = parseFR(r[11]);
      const tva     = txt(r[10]);
      const ttc     = parseFR(r[12]);

      const date = parseDateFR(dateStr);
      if (!date) return;

      // Filtre rôle
      if (!estManager) {
        const nomU = normNom(u?.nomComplet||'');
        const matU = normNom(u?.matricule||'');
        if (normNom(collab) !== nomU && normNom(collab) !== matU) return;
      }

      // Filtres dates
      if (dMin && date < dMin) return;
      if (dMax && date > dMax) return;

      // Filtres magasin/employé (manager seulement)
      if (filtMag && normNom(magasin) !== normNom(filtMag)) return;
      if (!aAccesTousMagasins() && !peutVoirMagasin(magasin)) return; // périmètre
      if (filtEmp && normNom(collab) !== normNom(filtEmp)) return;

      _ventesHistoData.push({ dateStr, date, collab, magasin, ticket, produit, type, qte, ht, tva, ttc,
        cb:        parseFR(r[13])||0,  // col N : CB
        esp:       parseFR(r[14])||0,  // col O : Espèces
        autre:     parseFR(r[15])||0,  // col P : Autre
        promoRate: parseFR(r[16])||0,  // col Q : Taux promo
        num: r[0], quotite: r[7], puHT: r[9], tvaBrut: r[10],  // valeurs brutes, réécrites telles quelles à la modification
      });
      _ventesHistoSheetRows.push(i + 5);
    });

    // Trier du plus récent au plus ancien (les deux tableaux ensemble)
    const paires = _ventesHistoData.map((d, i) => ({ d, row: _ventesHistoSheetRows[i] }));
    paires.sort((a, b) => b.d.date - a.d.date);
    _ventesHistoData    = paires.map(p => p.d);
    _ventesHistoSheetRows = paires.map(p => p.row);

    renderVentesHisto();
    masquerAttente();
  } catch(e) {
    list.innerHTML = `<div style="color:var(--danger);padding:20px;text-align:center">${esc(e.message)}</div>`;
  }
}

const VENTES_HISTO_TRANCHE = 30;
let _ventesHistoLimite = VENTES_HISTO_TRANCHE;

function renderVentesHisto() {
  const list = document.getElementById('histo-ventes-list');
  const u = utilisateurConnecte;
  const estManager = u?.isAdmin || u?.isManager || false;
  const data = _ventesHistoData;

  // Stats
  const totTTC = data.reduce((s,r)=>s+r.ttc,0);
  const totHT  = data.reduce((s,r)=>s+r.ht,0);
  document.getElementById('hv-lignes').textContent = data.length;
  document.getElementById('hv-ttc').textContent = totTTC.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';
  document.getElementById('hv-ht').textContent  = totHT.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';

  if (!data.length) {
    list.innerHTML = '<div style="text-align:center;color:var(--muted);padding:32px;font-size:.82rem">Aucune vente sur cette période</div>';
    return;
  }

  // Grouper par ticket
  const byTicket = {};
  data.forEach((r, i) => {
    const k = r.ticket || (r.dateStr+'_'+r.collab);
    if (!byTicket[k]) byTicket[k] = { ticket:r.ticket, dateStr:r.dateStr, collab:r.collab, magasin:r.magasin, lignes:[] };
    byTicket[k].lignes.push({ ...r, _idx: i });
  });

  // Affichage par tranches : des centaines de tickets d'un coup rendaient la page interminable et lente
  const tickets = Object.values(byTicket), visibles = tickets.slice(0, _ventesHistoLimite), restants = tickets.length - visibles.length;
  list.innerHTML = `<div class="liste-compte">${visibles.length} ticket${visibles.length>1?'s':''} affiché${visibles.length>1?'s':''} sur ${tickets.length}, du plus récent au plus ancien</div>` + visibles.map(t => {
    const totTicket = t.lignes.reduce((s,l)=>s+l.ttc,0);
    const lignesHTML = t.lignes.map(l => {
      const i = l._idx;
      return `<div style="display:flex;justify-content:space-between;align-items:center;padding:7px 0;border-bottom:1px solid var(--border);gap:8px">
        <div style="flex:1;min-width:0">
          <div style="font-size:.8rem;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(l.produit)}</div>
          <div style="font-size:.72rem;color:var(--muted)">${esc(l.type)}${l.qte>0?' · '+esc(l.qte)+(normNom(l.type).includes('kilo')?' kg':' ×'):''}</div>
        </div>
        <div style="text-align:right;flex-shrink:0">
          <div style="font-size:.78rem;font-weight:600;color:var(--text);font-family:var(--font-num)">${l.ttc.toLocaleString('fr-FR',FR2)} €</div>
          <div style="font-size:.72rem;color:var(--muted)">HT: ${l.ht.toLocaleString('fr-FR',FR2)} €</div>
        </div>
        <div style="display:flex;gap:4px;flex-shrink:0">
          <button onclick="ouvrirModalVente(${i})" title="Modifier"
            class="btn-icone" aria-label="Modifier la ligne">${ic('modifier')}</button>
          ${estManager?`<button onclick="supprimerVente(${i})" title="Supprimer"
            class="btn-icone danger" aria-label="Supprimer la ligne">${ic('supprimer')}</button>`:''}
        </div>
      </div>`;
    }).join('');

    return `<div style="background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:12px;margin-bottom:10px">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:8px">
        <div>
          <div style="font-size:.7rem;color:var(--muted);font-family:var(--font-num)">${t.ticket ? 'N° '+esc(t.ticket) : ''}</div>
          <div style="font-weight:700;font-size:.88rem">${esc(t.dateStr)} · ${esc(t.collab)}</div>
          <div style="font-size:.72rem;color:var(--muted)">${esc(t.magasin)}</div>
        </div>
        <div style="text-align:right;flex-shrink:0">
          <div style="font-weight:700;color:var(--text);font-size:.92rem;font-family:var(--font-num)">${totTicket.toLocaleString('fr-FR',{minimumFractionDigits:2})} €</div>
          <div style="font-size:.72rem;color:var(--muted)">${t.lignes.length} produit${t.lignes.length>1?'s':''}</div>
        </div>
      </div>
      ${lignesHTML}
    </div>`;
  }).join('') + (restants > 0
    ? `<button class="btn btn-secondary btn-full" style="justify-content:center;margin-bottom:12px" onclick="_ventesHistoLimite += VENTES_HISTO_TRANCHE; renderVentesHisto()">Afficher ${Math.min(restants, VENTES_HISTO_TRANCHE)} tickets de plus (${restants} restant${restants>1?'s':''})</button>`
    : '');
}

// La ligne lue dans le Sheet est-elle toujours la vente affichée ? (un collègue a pu en supprimer une au-dessus)
function memeLigneVente(ligne, r) {
  const t = v => String(v ?? '').trim();
  return !!ligne && t(ligne[4]) === t(r.ticket) && t(ligne[5]) === t(r.produit) && t(ligne[2]) === t(r.collab)
    && Math.abs(parseFR(ligne[8]) - (parseFR(r.qte) || 0)) < 0.0005 && Math.abs(parseFR(ligne[12]) - r.ttc) < 0.006;
}

// ── Modal modification vente ──
let _venteEditR = null, _venteEditRow = null;   // vente ouverte et sa ligne dans le Sheet (pas sa position : la liste peut être rechargée entre-temps)
let _mvPrixInitial = '';       // prix affiché à l'ouverture (arrondi) : inchangé = on garde les montants exacts
let _venteOpEnCours = false;   // une seule écriture à la fois : deux réécritures croisées se perdraient

async function ouvrirModalVente(idx) {
  const r = _ventesHistoData[idx];
  if (!r) return;
  if (!catalogue.length) {
    await chargerCatalogue();
    if (_ventesHistoData[idx] !== r) return;   // liste rechargée entre-temps
  }
  _venteEditR = r; _venteEditRow = _ventesHistoSheetRows[idx];

  const prodOpts = catalogue.map(p =>
    `<option value="${esc(p.nom)}" ${p.nom===r.produit?'selected':''}>${esc(p.nom)}</option>`
  ).join('');

  document.getElementById('modal-modif-vente-contenu').innerHTML = `
    <div class="field"><label>Date</label><input id="mv-date" value="${esc(r.dateStr)}" style="font-family:var(--font-num);opacity:.6" readonly></div>
    <div class="field"><label>Ticket N°</label><input id="mv-ticket" value="${esc(r.ticket)}" style="font-family:var(--font-num);opacity:.6" readonly></div>
    <div class="field"><label>Collaborateur</label><input id="mv-collab" value="${esc(r.collab)}"></div>
    <div class="field"><label>Produit</label>
      <select id="mv-produit" onchange="changerProduitMV()">
        <option value="${esc(r.produit)}" selected>${esc(r.produit)}</option>
        ${prodOpts}
      </select>
    </div>
    <div class="field"><label>Quantité</label><input type="number" id="mv-qte" value="${r.qte}" step="0.001" min="0" oninput="recalcMV()"></div>
    <div class="field"><label>Prix TTC unitaire (€)</label><input type="number" id="mv-pttc" value="" step="0.01" oninput="recalcMV()" min="0" placeholder="0"></div>
    <div style="background:var(--surface);border-radius:var(--radius-sm);padding:10px;font-size:.78rem;display:flex;gap:12px;margin-bottom:4px">
      <div><span style="color:var(--muted)">HT : </span><strong class="mono" id="mv-ht-preview">${r.ht.toLocaleString('fr-FR',FR2)} €</strong></div>
      <div><span style="color:var(--muted)">TTC : </span><strong class="mono green" id="mv-ttc-preview">${r.ttc.toLocaleString('fr-FR',FR2)} €</strong></div>
    </div>
    <div style="font-size:.84rem;font-weight:700;color:var(--text);margin:10px 0 6px">Paiement (optionnel)</div>
    <div class="row2f">
      <div class="field" style="margin-bottom:0"><label>CB (€)</label><input type="number" id="mv-cb" value="${r.cb||''}" step="0.01" min="0" placeholder="0"></div>
      <div class="field" style="margin-bottom:0"><label>Espèces (€)</label><input type="number" id="mv-esp" value="${r.esp||''}" step="0.01" min="0" placeholder="0"></div>
    </div>
    <div class="field" style="margin-top:8px;margin-bottom:0"><label>Autre (€)</label><input type="number" id="mv-autre" value="${r.autre||''}" step="0.01" min="0" placeholder="0"></div>
  `;
  // Pré-remplir avec le prix réellement vendu (promo comprise), pas celui du catalogue
  _mvPrixInitial = r.qte > 0 ? (r.ttc / r.qte).toFixed(2) : prixCatalogueMV(r.produit);
  document.getElementById('mv-pttc').value = _mvPrixInitial;
  document.getElementById('modal-modif-vente').style.display = 'flex';
  recalcMV();
}

function prixCatalogueMV(nom) {
  const prod = catalogue.find(p => normNom(p.nom)===normNom(nom));
  return prod?.prixTTC ? prod.prixTTC.toFixed(2) : '';
}

// Autre produit → son prix catalogue ; retour au produit d'origine → le prix réellement vendu
function changerProduitMV() {
  const r = _venteEditR, nom = document.getElementById('mv-produit').value;
  document.getElementById('mv-pttc').value = r && normNom(nom) === normNom(r.produit) ? _mvPrixInitial : prixCatalogueMV(nom);
  recalcMV();
}

// Montants de la vente en cours de modification : même calcul pour l'aperçu et l'enregistrement
function calculerMV(r) {
  const prodNom = document.getElementById('mv-produit')?.value || r.produit;
  const qte     = parseFloat(document.getElementById('mv-qte')?.value);
  const saisi   = document.getElementById('mv-pttc')?.value ?? '';
  const prod    = catalogue.find(p => normNom(p.nom)===normNom(prodNom)) || {};
  const memeProduit = normNom(prodNom) === normNom(r.produit);
  const memePrix    = memeProduit && saisi === _mvPrixInitial;
  const tvaRate = memeProduit && r.tva ? tauxTVA(r.tva) : (prod.tva ?? 0.2);
  // Prix inchangé : partir du montant vendu, l'arrondi du prix unitaire fausserait le total (10 € pour 3)
  const pttc = memePrix && r.qte > 0 ? r.ttc / r.qte : parseFloat(saisi);
  const inchange = memePrix && qte === r.qte;
  const ttc = inchange ? r.ttc : pttc * qte;
  const ht  = inchange ? r.ht  : ttc / (1 + tvaRate);
  return { prodNom, prod, memeProduit, qte, pttc, tvaRate, ttc, ht };
}

function recalcMV() {
  const r = _venteEditR;
  if (!r) return;
  const { ht, ttc } = calculerMV(r);
  document.getElementById('mv-ht-preview').textContent  = (ht||0).toLocaleString('fr-FR',FR2)  + ' €';
  document.getElementById('mv-ttc-preview').textContent = (ttc||0).toLocaleString('fr-FR',FR2) + ' €';
}

function fermerModalVente() {
  document.getElementById('modal-modif-vente').style.display = 'none';
  _venteEditR = _venteEditRow = null;
}

async function sauvegarderModifVente() {
  const tdbId = getConfig('cfg-tdb-id');
  const sheetRow = _venteEditRow;
  const r = _venteEditR; // données AVANT modification
  if (!tdbId || !r || !sheetRow) return;

  const { prodNom, prod, memeProduit, qte, pttc, tvaRate, ttc, ht } = calculerMV(r);
  if (!(pttc >= 0)) { showToast('⚠️ Prix TTC unitaire manquant ou invalide','error'); return; }
  if (!(qte > 0) && qte !== r.qte) { showToast('⚠️ Quantité manquante ou invalide','error'); return; }
  if (_venteOpEnCours) { showToast('⏳ Une opération est déjà en cours, patientez','info'); return; }
  _venteOpEnCours = true;

  const btn = document.getElementById('btn-sauver-vente');
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>'; }

  const prodNomAncien = r.produit;
  const qteAncienne   = parseFR(r.qte) || 0;
  const collab        = document.getElementById('mv-collab')?.value.trim() || r.collab;
  const cb            = parseFloat(document.getElementById('mv-cb')?.value)    || 0;
  const esp           = parseFloat(document.getElementById('mv-esp')?.value)   || 0;
  const autre         = parseFloat(document.getElementById('mv-autre')?.value) || 0;
  // Produit inchangé : on garde la TVA, la quotité et le prix HT avant promo de la vente
  const tvaStr        = memeProduit && r.tva ? r.tvaBrut : (tvaRate * 100) + '%';
  const quotite       = memeProduit && r.quotite ? r.quotite : prod.quotite||'';
  const puHT          = memeProduit && r.puHT ? r.puHT : prod.prixHT || (ht / qte) || '';

  // ── Calcul des ajustements stock ──
  // On restitue l'ancienne vente, puis on débite la nouvelle
  const ajustements = [];
  if (memeProduit) {
    // Même produit : ajuster de la différence
    const delta = qteAncienne - qte; // positif = on remet du stock, négatif = on en retire plus
    if (Math.abs(delta) > 0.001) ajustements.push({ produit: prodNom, delta });
  } else {
    // Produit différent : remettre l'ancien, débiter le nouveau
    if (qteAncienne > 0) ajustements.push({ produit: prodNomAncien, delta: +qteAncienne });
    if (qte > 0)         ajustements.push({ produit: prodNom,       delta: -qte });
  }

  const newRow = [
    r.num||'', r.dateStr, collab, r.magasin, r.ticket,
    prodNom, prod.type||r.type, quotite,
    qte, puHT, tvaStr,
    ht.toFixed(2), ttc.toFixed(2),
    cb > 0 ? cb : '',     // N — CB
    esp > 0 ? esp : '',   // O — Espèces
    autre > 0 ? autre : '' // P — Autre
  ];
  if (!memeProduit) newRow.push(''); // Q — l'ancien taux de promo ne s'applique plus

  let erreurStock = null, sansStock = [];
  try {
    showToast('⏳ Modification en cours…', 'info');

    // 1. Vérifier que la ligne n'a pas bougé depuis l'affichage
    const [ligne] = await sheetsGet(tdbId, `📥 Données brutes vente produit!A${sheetRow}:Q${sheetRow}`);
    if (!memeLigneVente(ligne, r)) {
      fermerModalVente();
      await chargerVentesHisto();
      showToast('⚠️ La liste a changé entre-temps : elle a été actualisée, recommencez','error');
      return;
    }

    // 2. Mettre à jour la ligne vente (colonnes A→P, ou A→Q si le produit change)
    await sheetsPut(tdbId,
      `📥 Données brutes vente produit!A${sheetRow}:${memeProduit ? 'P' : 'Q'}${sheetRow}`,
      [newRow]
    );

    const i = _ventesHistoData.indexOf(r);   // -1 si la liste a été rechargée pendant l'enregistrement
    if (i >= 0) _ventesHistoData[i] = {
      ...r, collab, produit: prodNom, type: prod.type||r.type, qte, ht, ttc, cb, esp, autre,
      tva: String(tvaStr), tvaBrut: tvaStr, quotite, puHT, promoRate: memeProduit ? r.promoRate : 0
    };

    // 3. Ajuster le stock, après la vente : un nouvel essai ne peut pas l'ajuster deux fois
    if (ajustements.length) {
      try { sansStock = await ajusterStockVente(tdbId, r.magasin, ajustements); }
      catch(e) { erreurStock = e; console.error('sauvegarderModifVente (stock):', e); }
    }

    const detailStock = ajustements.length
      ? ajustements.map(a => `${a.produit} ${a.delta > 0 ? '+' : ''}${a.delta.toFixed(2)}`).join(', ')
      : 'stock inchangé';

    logAction('edit', erreurStock ? 'Vente modifiée, stock NON ajusté' : 'Vente modifiée + stock ajusté',
      `Ticket ${r.ticket} · ${prodNom} · ${ttc.toFixed(2)} € · ${detailStock}${sansStock.length ? ' · sans ligne de stock : ' + sansStock.join(', ') : ''}`);
    if (erreurStock) showToast(`⚠️ Vente modifiée, mais stock non ajusté (${detailStock}) : corrigez-le dans Stocks. ${erreurStock.message}`, 'error');
    else if (sansStock.length) showToast(`⚠️ Vente modifiée, mais aucune ligne de stock pour "${sansStock.join('", "')}" dans ce magasin`, 'error');
    else showToast('✅ Vente modifiée — stock mis à jour', 'success');
    if (_venteEditR === r) fermerModalVente();   // une autre vente a pu être ouverte pendant l'enregistrement
    if (i >= 0) renderVentesHisto(); else chargerVentesHisto();
  } catch(e) {
    showToast('❌ ' + e.message, 'error');
    console.error('sauvegarderModifVente:', e);
  } finally {
    _venteOpEnCours = false;
    if (btn) { btn.disabled = false; btn.innerHTML = 'Enregistrer'; }
  }
}

// ══════════════════════════════════════════════════════════════
// AJUSTEMENT STOCK — annulation / modification de vente
// delta > 0 = on remet en stock (annulation), delta < 0 = on débite (nouvelle vente)
// ══════════════════════════════════════════════════════════════
async function ajusterStockVente(tdbId, magasin, ajustements) {
  // ajustements = [{produit, delta}]  delta > 0 = retour en stock, < 0 = débit
  // Renvoie les produits sans ligne de stock dans ce magasin (rien n'a pu être ajusté pour eux)
  if (!tdbId || !magasin || !ajustements.length) return [];
  // Filtrer les delta nuls
  const aFaire = ajustements.filter(a => a.delta !== 0 && a.produit);
  if (!aFaire.length) return [];

  const introuvables = [];
  const lignesStock = await sheetsGet(tdbId, '📦 Stock Global!A3:L');

  let modifié = false;
  aFaire.forEach(({ produit, delta }) => {
    const idx = lignesStock.findIndex(r =>
      normNom(r[0]||'') === normNom(produit) &&
      normNom(r[1]||'') === normNom(magasin)
    );
    if (idx < 0) {
      introuvables.push(produit);
      return;
    }
    const stockActuel  = parseFR(lignesStock[idx][6]);
    const totalVendu   = parseFR(lignesStock[idx][5]);
    const prixHT       = parseFR(lignesStock[idx][7]);
    const seuil        = parseFR(lignesStock[idx][10]);

    const nouveauStock   = stockActuel + delta;          // delta + = retour, delta - = débit
    const nouveauVendu   = Math.max(0, totalVendu - delta); // inverse : si on restitue, vendu diminue

    lignesStock[idx][5]  = nouveauVendu.toFixed(2);
    lignesStock[idx][6]  = nouveauStock.toFixed(2);
    lignesStock[idx][8]  = (nouveauStock * prixHT).toFixed(2);
    lignesStock[idx][11] = nouveauStock <= 0
      ? '❌ Rupture'
      : (seuil && nouveauStock <= seuil ? '⚠️ Bas' : '✅ OK');

    modifié = true;
  });

  if (modifié) {
    // Même nombre de lignes : l'écriture suffit, sans effacer avant (une coupure viderait l'onglet)
    await sheetsPut(tdbId, '📦 Stock Global!A3', lignesStock);
  }
  return introuvables;
}

async function supprimerVente(idx) {
  const r = _ventesHistoData[idx];
  if (!r) return;

  const qteNum = parseFR(r.qte) || 0;
  const msg = `Supprimer cette ligne ?\n` +
    `${r.produit} × ${qteNum} — ${r.ttc.toLocaleString('fr-FR',FR2)} €\n\n` +
    `Le stock de "${r.produit}" sera remis à jour (+${qteNum}).`;
  if (!await confirmer(msg)) return;

  const tdbId = getConfig('cfg-tdb-id');
  const sheetRow = _ventesHistoSheetRows[idx];
  if (!tdbId || !sheetRow) return;

  const TAB = '📥 Données brutes vente produit';
  const START_ROW = 5; // données à partir de la ligne 5

  if (_venteOpEnCours) { showToast('⏳ Une opération est déjà en cours, patientez','info'); return; }
  _venteOpEnCours = true;
  try {
    showToast('⏳ Annulation en cours…', 'info');

    // 1. Lire toutes les lignes brutes et vérifier que la ligne n'a pas bougé depuis l'affichage
    const allRaw = await sheetsGet(tdbId, `${TAB}!A${START_ROW}:Q`);
    const rowIdxInArray = sheetRow - START_ROW;
    if (!memeLigneVente(allRaw[rowIdxInArray], r)) {
      await chargerVentesHisto();
      showToast('⚠️ La liste a changé entre-temps : elle a été actualisée, recommencez','error');
      return;
    }

    // 2. Réécrire sans la ligne supprimée, en une seule écriture : effacer avant ferait tout perdre
    // en cas de coupure. Lignes complétées à 17 colonnes (A→Q) pour recouvrir les anciennes valeurs,
    // et lignes vides à la fin pour effacer les dernières, devenues des doublons. Les lignes vides au milieu
    // sont retirées : l'enregistrement d'une vente compte les lignes remplies pour savoir où écrire le paiement.
    const gardees = allRaw.filter((l, i) => i !== rowIdxInArray && l.some(v => v !== '' && v != null));
    await sheetsPut(tdbId, `${TAB}!A${START_ROW}`,
      allRaw.map((_, i) => Array.from({ length: 17 }, (_, k) => gardees[i]?.[k] ?? '')));

    // 3. Remettre la quantité en stock, après la vente : un nouvel essai ne peut pas recréditer deux fois
    let erreurStock = null, sansStock = [];
    try { sansStock = await ajusterStockVente(tdbId, r.magasin, [{ produit: r.produit, delta: +qteNum }]); }
    catch(e) { erreurStock = e; console.error('supprimerVente (stock):', e); }

    logAction('delete', erreurStock || sansStock.length ? 'Vente annulée, stock NON ajusté' : 'Vente annulée + stock ajusté',
      `Ticket ${r.ticket} · ${r.produit} · +${qteNum} ${erreurStock ? 'à remettre en stock' : sansStock.length ? ': aucune ligne de stock' : 'remis en stock'}`);

    // 4. Recharger la liste affichée : les numéros de ligne ont changé
    await chargerVentesHisto();
    if (erreurStock) showToast(`⚠️ Vente supprimée, mais stock de "${r.produit}" non recrédité (+${qteNum}) : corrigez-le dans Stocks. ${erreurStock.message}`, 'error');
    else if (sansStock.length) showToast(`⚠️ Vente supprimée, mais aucune ligne de stock pour "${r.produit}" dans ce magasin`, 'error');
    else showToast(`🗑️ Vente supprimée — stock "${r.produit}" restauré`, 'success');
  } catch(e) {
    showToast('❌ ' + e.message, 'error');
    console.error('supprimerVente:', e);
  } finally {
    _venteOpEnCours = false;
  }
}

// Tableau des saisies de CA, affiché par tranches. Avant : seules 30 lignes s'affichaient,
// sans le dire, même si la période en contenait davantage.
const HISTO_TRANCHE = 50;
let _histoLignes = [], _histoLimite = HISTO_TRANCHE;
function rendreTableauHisto(estManager = isManager()) {
  const tbody = document.getElementById('histo-tbody'), pied = document.getElementById('histo-pied');
  if (!tbody) return;
  const visibles = _histoLignes.slice(0, _histoLimite), restants = _histoLignes.length - visibles.length;
  tbody.innerHTML = visibles.length
    ? visibles.map(l => `<tr><td class="mono">${l.date.toLocaleDateString('fr-FR')}</td><td>${esc(l.magasin)}</td>${estManager ? `<td>${esc(l.employe)}</td>` : ''}<td class="text-right mono text-accent">${l.total.toLocaleString('fr-FR',FR2)} €</td></tr>`).join('')
    : '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">Aucune saisie sur cette période</td></tr>';
  if (pied) pied.innerHTML = !_histoLignes.length ? '' :
    `<div class="liste-compte">${visibles.length} saisie${visibles.length>1?'s':''} affichée${visibles.length>1?'s':''} sur ${_histoLignes.length}</div>` +
    (restants > 0 ? `<button class="btn btn-secondary btn-full" style="justify-content:center;margin-bottom:12px" onclick="_histoLimite += HISTO_TRANCHE; rendreTableauHisto()">Afficher ${Math.min(restants, HISTO_TRANCHE)} saisies de plus (${restants} restante${restants>1?'s':''})</button>` : '');
}

async function chargerHistorique() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) { showToast('⚠️ ID TdB Manager manquant', 'error'); return; }

  const u = utilisateurConnecte;
  const estManager = u?.isAdmin || u?.isManager || false;
  const monNom = normNom(u?.nomComplet || '');

  // ⚠️ Garantir que le périmètre ET la liste des magasins sont chargés avant tout filtrage
  await chargerPerimetreUtilisateur();
  if (!magasinsList.length) {
    try { await chargerMagasinsPromise(); } catch(e) { console.warn('chargerMagasins:', e); }
  }

  // ── Filtres UI ──
  const filtDu = document.getElementById('filtre-du')?.value || '';
  const filtAu = document.getElementById('filtre-au')?.value || '';
  const filtMagVal = document.getElementById('filtre-magasin')?.value || '';
  const filtEmpVal = document.getElementById('filtre-employe')?.value || '';
  // Créer les dates en minuit LOCAL (évite le décalage UTC+2 qui exclut le 1er jour)
  const dMin = filtDu ? (() => { const p=filtDu.split('-'); return new Date(+p[0],+p[1]-1,+p[2],0,0,0,0); })() : null;
  const dMax = filtAu ? (() => { const p=filtAu.split('-'); return new Date(+p[0],+p[1]-1,+p[2],23,59,59,999); })() : null;

  // ══ SECTION 1 : CA JOURNALIER depuis Suivi collaborateurs (source unique) ══
  // Colonnes : A=Nom B=Prénom C=Matricule D=Date E=Heures F=Horaires G=CA H=Photos I=CB J=Esp K=Autre L=Magasin
  try {
    const raw = await sheetsGet(tdbId, "Suivi collaborateurs!A2:L");

    let lignes = [];
    for (const r of raw) {
      const nom      = (r[0] || '').trim();
      const prenom   = (r[1] || '').trim();
      const mat      = (r[2] || '').trim();
      const dateStr  = (r[3] || '').trim();
      const cb       = parseFR(r[8]);
      const esp      = parseFR(r[9]);
      const autres   = parseFR(r[10]);
      const total    = parseFR(r[6]);
      const magasin  = (r[11] || '').trim();
      const employe  = (prenom + ' ' + nom).trim();

      if (!employe || !dateStr) continue;
      if (dateStr === 'Date') continue;
      const date = parseDateFR(dateStr);
      if (!date) continue;
      if (total <= 0) continue;

      lignes.push({ magasin, employe, mat, date, cb, esp, autres, total });
    }

    // 🔐 Périmètre magasins — DOIT être appliqué AVANT tout autre calcul
    if (!aAccesTousMagasins()) {
      lignes = lignes.filter(l => peutVoirMagasin(l.magasin));
    }

    // Filtre rôle — vendeur voit seulement ses propres données (par matricule ou nom)
    let filtrées = estManager
      ? lignes
      : lignes.filter(l =>
          (u?.matricule && l.mat && normNom(l.mat) === normNom(u.matricule)) ||
          normNomComplet(l.employe) === normNomComplet(u?.nomComplet || '')
        );

    // Filtre dates
    if (dMin) filtrées = filtrées.filter(l => l.date >= dMin);
    if (dMax) filtrées = filtrées.filter(l => l.date <= dMax);

    // Filtre magasin/employé UI
    if (filtMagVal) filtrées = filtrées.filter(l => normNom(l.magasin) === normNom(filtMagVal));
    if (filtEmpVal) filtrées = filtrées.filter(l => normNom(l.employe) === normNom(filtEmpVal));

    // Remplir selects — magasins depuis le PÉRIMÈTRE (pas depuis les données)
    await remplirSelectMagasinsPerimetre('filtre-magasin', filtMagVal);
    const allEmp = [...new Set(lignes.map(l=>l.employe))].sort();
    const selEmp = document.getElementById('filtre-employe');
    if (selEmp) selEmp.innerHTML = '<option value="">Tous les employés</option>' + allEmp.map(e=>`<option value="${esc(e)}"${e===filtEmpVal?' selected':''}>${esc(e)}</option>`).join('');

    // KPIs
    const tCA  = filtrées.reduce((s,l)=>s+l.total, 0);
    const tCB  = filtrées.reduce((s,l)=>s+l.cb, 0);
    const tEsp = filtrées.reduce((s,l)=>s+l.esp, 0);
    document.getElementById('h-total').textContent = tCA.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';
    document.getElementById('h-saisies').textContent = filtrées.length;
    const tAutresKpi = filtrées.reduce((s,l)=>s+l.autres,0);
    document.getElementById('h-autres').textContent = tAutresKpi.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';
    document.getElementById('h-cb').textContent    = tCB.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';
    document.getElementById('h-esp').textContent   = tEsp.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';

    // Tableau
    const thead = document.getElementById('histo-thead');
    const tbody = document.getElementById('histo-tbody');
    if (thead) thead.innerHTML = estManager
      ? '<tr><th>Date</th><th>Magasin</th><th>Employé</th><th class="text-right">Total</th></tr>'
      : '<tr><th>Date</th><th>Magasin</th><th class="text-right">Total</th></tr>';
    // Du plus récent au plus ancien (tri par date, et non plus selon l'ordre des lignes du Sheet)
    _histoLignes = [...filtrées].sort((x, y) => y.date - x.date);
    _histoLimite = HISTO_TRANCHE;
    rendreTableauHisto(estManager);

    // Graphiques (attendre DOM)
    await new Promise(r => setTimeout(r, 60));

    // Courbe évolution
    const caParJour = {};
    filtrées.forEach(l => {
      const k = l.date.toLocaleDateString('fr-FR');
      caParJour[k] = (caParJour[k]||0) + l.total;
    });
    const evoEntries = Object.entries(caParJour).sort((a,b)=>{
      const [da,ma,ya]=a[0].split('/'); const [db,mb,yb]=b[0].split('/');
      return new Date(+ya,+ma-1,+da) - new Date(+yb,+mb-1,+db);
    });
    creerChart('chart-evolution','line',
      evoEntries.map(e=>e[0]),
      [{label:'CA',data:evoEntries.map(e=>e[1])}],
      {}
    );

    } catch(e) { showToast('❌ CA: '+e.message,'error'); console.error(e); }

  // ══ SECTION 2 : VENTES depuis 📥 Données brutes vente produit ══
  // Colonnes : A=N° B=Date C=Collaborateur D=Magasin E=N°Vente F=Produit G=Type H=Quotité I=Qté J=PrixHT K=TVA L=TotalHT M=TotalTTC
  try {
    const raw2 = (await sheetsGet(tdbId, '📥 Données brutes vente produit!A5:P')).filter(r => r[1] || r[2]);
    let ventes = [];
    {
      let raw2b = raw2;
      // Filtre rôle (col C=2 = Collaborateur)
      ventes = estManager ? raw2 : raw2.filter(r => normNom(r[2]||'') === monNom);
      // Filtre dates (col B=1 = Date)
      if (dMin || dMax) {
        ventes = ventes.filter(r => {
          const d = parseDateFR(r[1]); if (!d) return false;
          if (dMin && d < dMin) return false;
          if (dMax && d > dMax) return false;
          return true;
        });
      }
      // Filtre magasin/employé UI
      const fMag = document.getElementById('filtre-magasin')?.value || '';
      const fEmp = document.getElementById('filtre-employe')?.value || '';
      if (fMag) ventes = ventes.filter(r => normNom(r[3]||'') === normNom(fMag));
      if (fEmp) ventes = ventes.filter(r => normNom(r[2]||'') === normNom(fEmp));
    }

    const tbody2 = document.getElementById('ventes-tbody');
    const thead2 = document.getElementById('ventes-thead');
    if (thead2) thead2.innerHTML = estManager
      ? '<tr><th>Date</th><th>Collaborateur</th><th>Magasin</th><th>Produit</th><th class="text-right">TTC</th></tr>'
      : '<tr><th>Date</th><th>Produit</th><th class="text-right">TTC</th></tr>';

    const display2 = [...ventes].reverse().slice(0, 30);
    if (tbody2) tbody2.innerHTML = display2.length
      ? display2.map(r => {
          const d = parseDateFR(r[1]);
          const ds = d ? d.toLocaleDateString('fr-FR') : '—';
          const ttc = parseFR(r[12]); // col M = TotalTTC
          const vendeurCol = estManager ? `<td>${r[2]||'—'}</td><td>${r[3]||'—'}</td>` : '';
          return `<tr><td>${ds}</td>${vendeurCol}<td>${r[5]||'—'}</td><td class="text-right mono text-accent">${ttc.toLocaleString('fr-FR',{minimumFractionDigits:2})} €</td></tr>`;
        }).join('')
      : '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:20px">Aucune vente</td></tr>';

  } catch(e) { console.warn('Ventes histo:', e.message); }
}

// ══════════════════════════════════════════════════════════════
// TABLEAU DE BORD MANAGER
// ══════════════════════════════════════════════════════════════

// ══════════════════════════════════════════════════════════
// TdB — ONGLETS
// ══════════════════════════════════════════════════════════
let _tdbTabActif = 'global';

function switchTdbTab(tab) {
  ['global','collabs','produits','gestion','rentabilite','logs'].forEach(t => {
    document.getElementById('tdbtab-'+t)?.classList.toggle('active', t===tab);
    const c = document.getElementById('tdbtab-content-'+t);
    if (c) c.style.display = t===tab ? 'block' : 'none';
  });
  window._tdbTabActif = tab;
  if (tab==='gestion')      chargerGestion();
  if (tab==='logs')         chargerLogs();
  if (tab==='rentabilite')  chargerRentabilite();
  if (['global','collabs','produits'].includes(tab)) chargerTdb();   // les filtres ont pu changer dans un autre onglet
}

// Bouton "Appliquer" — route vers le bon handler selon l'onglet visible
// Raccourcis de période du tableau de bord : évitent de manipuler deux calendriers
// ecran : 'tdb' (tableau de bord) ou 'histo' (historique) — mêmes raccourcis, mêmes règles
const FILTRES_PERIODE = {
  tdb:   { du:'tdb-filtre-du', au:'tdb-filtre-au', appliquer: () => appliquerFiltresTdb() },
  histo: { du:'filtre-du',     au:'filtre-au',     appliquer: () => appliquerFiltresHisto() },
};
function periodeRapide(code, ecran = 'tdb') {
  const auj = new Date(), a = auj.getFullYear(), m = auj.getMonth(), j = auj.getDate();
  const lundi = new Date(a, m, j - ((auj.getDay() + 6) % 7));
  const bornes = {
    semaine:     [lundi, auj],
    semaineprec: [new Date(lundi.getFullYear(), lundi.getMonth(), lundi.getDate() - 7), new Date(lundi.getFullYear(), lundi.getMonth(), lundi.getDate() - 1)],
    mois:        [new Date(a, m, 1), auj],
    moisprec:    [new Date(a, m - 1, 1), new Date(a, m, 0)],
    annee:       [new Date(a, 0, 1), auj],
  }[code];
  const f = FILTRES_PERIODE[ecran];
  if (!bornes || !f) return;
  document.getElementById(f.du).value = isoLocal(bornes[0]);
  document.getElementById(f.au).value = isoLocal(bornes[1]);
  marquerPeriodeRapide(ecran, code);
  f.appliquer();
}
// Met en avant le raccourci actif ; code vide = dates choisies à la main, aucun raccourci actif
function marquerPeriodeRapide(ecran, code = '') {
  document.querySelectorAll(`.periode-rapide[data-ecran="${ecran}"] .pill`).forEach(b => b.classList.toggle('active', b.dataset.p === code));
}

// Évolution d'un indicateur par rapport à la période précédente de même durée
function afficherEvolution(id, actuel, precedent) {
  const carte = document.getElementById(id)?.closest('.stat-card');
  if (!carte) return;
  let el = carte.querySelector('.kpi-delta');
  if (!el) { el = document.createElement('div'); el.className = 'kpi-delta'; carte.appendChild(el); }
  // Rien à comparer (pas de période, ou aucune donnée avant) : on n'affiche rien plutôt qu'un chiffre trompeur
  if (!(precedent > 0)) { el.textContent = ''; el.className = 'kpi-delta'; return; }
  const pct = (actuel - precedent) / precedent * 100;
  el.className = 'kpi-delta ' + (pct > 0.05 ? 'hausse' : pct < -0.05 ? 'baisse' : '');
  el.textContent = (pct > 0 ? '+' : '') + pct.toLocaleString('fr-FR', FR1) + ' % vs période précédente';
}

function appliquerFiltresTdb() {
  const tab = window._tdbTabActif || 'global';
  if (tab === 'gestion') {
    // Si données déjà chargées, re-filtrer sans recharger le sheet
    if (window._gestionVentesFiltrees !== undefined || window._gestionHeuresFiltrees !== undefined) {
      const du  = document.getElementById('tdb-filtre-du')?.value || '';
      const au  = document.getElementById('tdb-filtre-au')?.value || '';
      const mag = document.getElementById('tdb-filtre-magasin')?.value || '';
      const emp = document.getElementById('tdb-filtre-employe')?.value || '';
      renderGestion(du, au, mag, emp);
    } else {
      chargerGestion(); // premier chargement
    }
  } else if (tab === 'logs') {
    filtrerLogs(); // re-filtrer les logs en mémoire
  } else if (tab === 'rentabilite') {
    chargerRentabilite();
  } else {
    chargerTdb(); // comportement normal pour global/collabs/produits
  }
}

// ══════════════════════════════════════════════════════════
// TdB — ÉVOLUTION CA avec sélecteur de période
// ══════════════════════════════════════════════════════════
function setEvoMode(mode) {
  window._evoMode = mode;
  ['jour','semaine','mois','annee'].forEach(m => {
    const b = document.getElementById('evo-btn-'+m);
    if (b) b.classList.toggle('active', m === mode);
  });
  if (window._tdbLignes) creerChartEvo(window._tdbLignes, mode);
}

function creerChartEvo(f, mode) {
  const aggr = {};
  f.forEach(l => {
    const d = l.date;
    let key;
    if (mode === 'jour') {
      key = d.toLocaleDateString('fr-FR');
    } else if (mode === 'semaine') {
      // Numéro de semaine ISO
      const tmp = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
      tmp.setUTCDate(tmp.getUTCDate() + 4 - (tmp.getUTCDay()||7));
      const yearStart = new Date(Date.UTC(tmp.getUTCFullYear(),0,1));
      const wn = Math.ceil((((tmp - yearStart) / 86400000) + 1) / 7);
      key = 'S'+String(wn).padStart(2,'0')+' '+tmp.getUTCFullYear();
    } else if (mode === 'mois') {
      key = d.toLocaleDateString('fr-FR',{month:'short',year:'numeric'});
    } else {
      key = String(d.getFullYear());
    }
    aggr[key] = (aggr[key]||0) + l.total;
  });

  // Trier chronologiquement
  let sorted;
  if (mode === 'jour') {
    sorted = Object.entries(aggr).sort((a,b)=>{
      const [da,ma,ya]=a[0].split('/'), [db,mb,yb]=b[0].split('/');
      return new Date(+ya,+ma-1,+da) - new Date(+yb,+mb-1,+db);
    });
  } else if (mode === 'semaine') {
    sorted = Object.entries(aggr).sort((a,b)=>{
      const pa = a[0].match(/S(\d+)\s(\d+)/), pb = b[0].match(/S(\d+)\s(\d+)/);
      if (!pa||!pb) return 0;
      return (+pa[2]*100 + +pa[1]) - (+pb[2]*100 + +pb[1]);
    });
  } else {
    sorted = Object.entries(aggr);
  }

  const labels = sorted.map(e=>e[0]);
  const values = sorted.map(e=>e[1]);
  const moy    = values.length ? values.reduce((a,b)=>a+b,0)/values.length : 0;

  creerChart('tdb-chart-evolution','line',labels,
    [
      {label:'CA',data:values},
      {label:'Moyenne',data:labels.map(()=>moy),borderDash:[4,4]},
    ],
    {}
  );
}

// ══════════════════════════════════════════════════════════
// TdB — ONGLET COLLABORATEURS
// ══════════════════════════════════════════════════════════
function remplirOngletCollabs(rawSuivi, dMin, dMax, filtEmpVal) {
  const suiviFiltre = (rawSuivi||[]).filter(r => {
    const d = parseDateFR((r[3]||'').trim());
    if (!d) return false;
    if (dMin && d < dMin) return false;
    if (dMax && d > dMax) return false;
    const nom = ((r[1]||'').trim()+' '+(r[0]||'').trim()).trim();
    if (filtEmpVal && normNomComplet(nom) !== normNomComplet(filtEmpVal)) return false;
    return true;
  });

  // Agréger par matricule
  const stats = {};
  suiviFiltre.forEach(r => {
    const mat   = (r[2]||'').trim() || normNomComplet(((r[1]||'')+' '+(r[0]||'')).trim());
    const nom   = ((r[1]||'').trim()+' '+(r[0]||'').trim()).trim();
    if (!nom) return;
    if (!stats[mat]) stats[mat] = {nom, heures:0, dates:new Set(), ca:0, avecPhoto:0, total:0, cb:0, esp:0, autres:0};
    const h = parseFR(r[4]);
    if (h > 0) stats[mat].heures += h;
    stats[mat].dates.add((r[3]||'').trim());
    stats[mat].ca     += parseFR(r[6]);
    stats[mat].cb     += parseFR(r[8]);
    stats[mat].esp    += parseFR(r[9]);
    stats[mat].autres += parseFR(r[10]);
    stats[mat].total++;
    if ((r[7]||'').trim()) stats[mat].avecPhoto++;
  });

  Object.values(stats).forEach(c => { c.jours = c.dates.size; });   // jours distincts, pas nombre de saisies
  const list = Object.values(stats).filter(c=>c.ca>0||c.heures>0).sort((a,b)=>b.ca-a.ca);
  const totalCA = list.reduce((s,c)=>s+c.ca,0);
  const totalH  = list.reduce((s,c)=>s+c.heures,0);
  const totalPh = suiviFiltre.length ? Math.round(suiviFiltre.filter(r=>(r[7]||'').trim()).length/suiviFiltre.length*100) : 0;
  const bestCah = list.reduce((best,c)=>{const cah=c.heures>0?c.ca/c.heures:0; return cah>best?cah:best;},0);

  // KPIs
  const setEl = (id, v) => { const e=document.getElementById(id); if(e) e.textContent=v; };
  setEl('tdb-col-heures',  totalH.toLocaleString('fr-FR',FR1)+' h');
  setEl('tdb-col-cah',     bestCah>0 ? bestCah.toLocaleString('fr-FR',FR2)+' €/h' : '—');
  setEl('tdb-col-photos',  totalPh+' %');
  setEl('tdb-col-nb',      list.length);

  // Classement
  const divList = document.getElementById('tdb-liste-collabs');
  if (divList) divList.innerHTML = list.map((c,i) => {
    const cah   = c.heures>0 ? (c.ca/c.heures).toLocaleString('fr-FR',FR2) : '—';
    const pct   = c.total>0  ? Math.round(c.avecPhoto/c.total*100) : 0;
    const pctCA = totalCA>0  ? (c.ca/totalCA*100).toLocaleString('fr-FR',FR1) : '0';
    const pctColor = pct>=80?'var(--success)':pct>=50?'var(--accent2)':'var(--danger)';
    return '<div style="background:var(--card);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:8px">'
      +'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">'
        +'<div style="display:flex;align-items:center;gap:8px">'
          +'<span class="rang'+(i<3?' rang-top':'')+'">'+(i+1)+'</span>'
          +'<div>'
            +'<div style="font-weight:700;font-size:.85rem">'+esc(c.nom)+'</div>'
            +'<div style="font-size:.7rem;color:var(--muted)">'+c.jours+' jour(s) · '+c.heures.toLocaleString('fr-FR',FR1)+' h</div>'
          +'</div>'
        +'</div>'
        +'<div style="text-align:right">'
          +'<div style="font-weight:700;color:var(--text);white-space:nowrap;font-family:var(--font-num);font-size:.88rem">'+c.ca.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €</div>'
          +'<div style="font-size:.7rem;color:var(--muted)">'+pctCA+' % du CA</div>'
        +'</div>'
      +'</div>'
      +'<div style="display:flex;gap:5px;flex-wrap:wrap">'
        +(c.heures>0?'<span style="font-size:.7rem;background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:2px 8px">'+cah+' €/h</span>':'')
        +'<span style="font-size:.7rem;border-radius:6px;padding:2px 8px;background:'+pctColor+'22;border:1px solid '+pctColor+'55;color:'+pctColor+'">Photos '+pct+' %</span>'
        +(c.cb>0?'<span style="font-size:.7rem;background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:2px 8px">CB '+c.cb.toLocaleString('fr-FR',{minimumFractionDigits:0})+' €</span>':'')
        +(c.esp>0?'<span style="font-size:.7rem;background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:2px 8px">Espèces '+c.esp.toLocaleString('fr-FR',{minimumFractionDigits:0})+' €</span>':'')
      +'</div>'
    +'</div>';
  }).join('');

  // Tableau horaires — alerte au-delà de 48 h si la période ne dépasse pas une semaine
  const uneSemaine = dMin && dMax && Math.round((dMax - dMin) / 86400000) <= 7;
  const tbody = document.getElementById('tdb-tbody-horaires');
  if (tbody) tbody.innerHTML = list.length
    ? list.map(c => {
        const cah = c.heures>0?(c.ca/c.heures).toLocaleString('fr-FR',FR2)+' €/h':'—';
        const pct = c.total>0?Math.round(c.avecPhoto/c.total*100)+' %':'—';
        const alerte = uneSemaine && c.heures > 48;
        return '<tr'+(alerte?' style="background:var(--danger-dim)"':'')+'>'
          +'<td>'+esc(c.nom)+(alerte?' <span style="color:var(--danger);font-size:.7rem">&gt;48h</span>':'')+'</td>'
          +'<td class="text-right mono">'+c.heures.toLocaleString('fr-FR',FR1)+' h</td>'
          +'<td class="text-right mono">'+c.jours+'</td>'
          +'<td class="text-right mono">'+cah+'</td>'
          +'<td class="text-right mono">'+pct+'</td>'
          +'<td class="text-right mono text-accent">'+c.ca.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €</td>'
          +'</tr>';
      }).join('')
    : '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:20px">Aucune donnée</td></tr>';

  // Graphiques
  const venMoyL = list.map(c=>c.nom.split(' ')[0]); // Prénom seulement pour lisibilité
  const venMoyV = list.map(c=>c.jours>0?c.ca/c.jours:0);
  creerChart('tdb-chart-moy-vendeur','bar',venMoyL,
    [{label:'CA moy/jour',data:venMoyV,backgroundColor:couleursMax(venMoyV,CHART_COLORS[0]),borderRadius:6,borderWidth:0}],
    {extra:{indexAxis:'y'}}
  );
  const venL = list.map(c=>c.nom), venV = list.map(c=>c.ca);
  creerChart('tdb-chart-vendeur','doughnut',venL,[{data:venV,backgroundColor:CHART_COLORS.slice(0,venL.length),borderWidth:0}],
    {legend:true,extra:{plugins:{legend:{position:'bottom'}}}}
  );
}

// ══════════════════════════════════════════════════════════
// TdB — ONGLET PRODUITS
// ══════════════════════════════════════════════════════════
function remplirOngletProduits(ventesRaw, dMin, dMax) {
  const ventes = (ventesRaw||[]).filter(r => {
    if (!r[1]) return false;
    const d = parseDateFR(String(r[1]).trim());
    if (d) {
      if (dMin && d < dMin) return false;
      if (dMax && d > dMax) return false;
    }
    return true;
  });

  // Agréger par produit
  const prodStats = {};
  ventes.forEach(r => {
    const produit = (r[5]||'').trim();
    const type    = (r[6]||'').trim();
    if (!produit) return;
    const qte = parseFR(r[8]), ttc = parseFR(r[12]);
    if (!prodStats[produit]) prodStats[produit] = {type, qte:0, ca:0};
    prodStats[produit].qte += qte;
    prodStats[produit].ca  += ttc;
  });

  const prodList = Object.entries(prodStats).sort((a,b)=>b[1].ca-a[1].ca);
  const totalProd = prodList.reduce((s,e)=>s+e[1].ca, 0);

  // KPIs
  const setEl = (id, v) => { const e=document.getElementById(id); if(e) e.textContent=v; };
  setEl('tdb-prod-ca', totalProd.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €');
  setEl('tdb-prod-top',  prodList[0]?prodList[0][0]:'—');
  setEl('tdb-prod-nb',    prodList.length);

  const prodL = prodList.map(e=>e[0]);
  const prodV = prodList.map(e=>e[1].ca);

  // Camembert
  if (prodL.length) {
    creerChart('tdb-chart-produits','doughnut',prodL,[{data:prodV,backgroundColor:CHART_COLORS.slice(0,prodL.length),borderWidth:0}],
      {legend:true,extra:{plugins:{legend:{position:'bottom'}}}}
    );
  }

  // Tableau classement
  const tbl = document.getElementById('tdb-tbody-produits-list');
  if (tbl) tbl.innerHTML = prodList.length
    ? prodList.map(([p,s]) =>
        '<tr><td>'+esc(p)+'</td><td style="color:var(--muted);font-size:.75rem">'+esc(s.type)+'</td>'
        +'<td class="text-right mono">'+s.qte.toLocaleString('fr-FR',FR2)+'</td>'
        +'<td class="text-right mono text-accent">'+s.ca.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €</td></tr>'
      ).join('')
    : '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">Aucune vente produit</td></tr>';

  // Dernières ventes
  const tventes = document.getElementById('tdb-tbody-v');
  if (tventes) tventes.innerHTML = ventes.length
    ? [...ventes].reverse().slice(0,25).map(r =>
        '<tr><td style="font-size:.75rem;font-family:var(--font-num)">'+esc(r[1])+'</td>'
        +'<td>'+esc(r[2])+'</td><td>'+esc(r[5])+'</td>'
        +'<td class="text-right mono text-accent">'+parseFR(r[12]).toLocaleString('fr-FR',{minimumFractionDigits:2})+' €</td></tr>'
      ).join('')
    : '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">Aucune vente</td></tr>';
}

async function chargerTdb() {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) { showToast('⚠️ ID TdB Manager manquant','error'); return; }


  const filtDu = document.getElementById('tdb-filtre-du')?.value || '';
  const filtAu = document.getElementById('tdb-filtre-au')?.value || '';
  // ⚠️ Garantir que le périmètre ET la liste des magasins sont chargés avant tout filtrage
  await chargerPerimetreUtilisateur();
  if (!magasinsList.length) {
    try { await chargerMagasinsPromise(); } catch(e) { console.warn('chargerMagasins:', e); }
  }
  const filtMagVal = document.getElementById('tdb-filtre-magasin')?.value || '';
  const filtEmpVal = document.getElementById('tdb-filtre-employe')?.value || '';
  const dMin = filtDu ? (() => { const p=filtDu.split('-'); return new Date(+p[0],+p[1]-1,+p[2],0,0,0,0); })() : null;
  const dMax = filtAu ? (() => { const p=filtAu.split('-'); return new Date(+p[0],+p[1]-1,+p[2],23,59,59,999); })() : null;

  try {
    // Source unique : Suivi collaborateurs
    // A=Nom B=Prénom C=Matricule D=Date E=Heures F=Horaires G=CA H=Photo I=CB J=Esp K=Autre L=Magasin
    const rawSuivi = await sheetsGet(tdbId, 'Suivi collaborateurs!A2:L');
    window._rawSuiviTdb = rawSuivi.filter(r=>r[0]||r[1]||r[3]);
    window._rawCATdb = window._rawSuiviTdb;
    const raw = window._rawSuiviTdb;

    let lignes = [];
    for (const r of raw) {
      const nom     = (r[0]||'').trim();
      const prenom  = (r[1]||'').trim();
      const employe = (prenom+' '+nom).trim();
      const dateStr = (r[3]||'').trim();
      const cb = parseFR(r[8]), esp = parseFR(r[9]), autres = parseFR(r[10]), total = parseFR(r[6]);
      const magasin = (r[11]||'').trim();
      if (!employe || !dateStr || dateStr==='Date') continue;
      const date = parseDateFR(dateStr);
      if (!date) continue;
      lignes.push({ magasin, employe, date, cb, esp, autres, total });
    }

    // 🔐 Restreindre au périmètre autorisé (sauf accès TOUS)
    if (!aAccesTousMagasins()) {
      lignes = lignes.filter(l => peutVoirMagasin(l.magasin));
    }

    // Remplir selects — magasins depuis le PÉRIMÈTRE (pas depuis les données)
    // Valeur lue maintenant : un choix fait pendant le chargement ne doit pas être annulé
    const choisi = id => document.getElementById(id)?.value || '';
    await remplirSelectMagasinsPerimetre('tdb-filtre-magasin', choisi('tdb-filtre-magasin'));
    const allEmp = [...new Set(lignes.map(l=>l.employe))].sort();
    const selEmp = document.getElementById('tdb-filtre-employe'), empChoisi = choisi('tdb-filtre-employe');
    if (selEmp) selEmp.innerHTML = '<option value="">Tous les employés</option>' + allEmp.map(e=>`<option value="${esc(e)}"${e===empChoisi?' selected':''}>${esc(e)}</option>`).join('');

    // Filtres
    let f = [...lignes];
    if (dMin) f = f.filter(l=>l.date>=dMin);
    if (dMax) f = f.filter(l=>l.date<=dMax);
    if (filtMagVal) f = f.filter(l=>normNom(l.magasin)===normNom(filtMagVal));
    if (filtEmpVal) f = f.filter(l=>normNom(l.employe)===normNom(filtEmpVal));

    // KPIs
    const tCA = f.reduce((s,l)=>s+l.total,0);
    const tCB = f.reduce((s,l)=>s+l.cb,0);
    const tEsp = f.reduce((s,l)=>s+l.esp,0);
    const nbJoursUniques = new Set(f.map(l=>l.date.toDateString())).size;
    const moyJour = nbJoursUniques > 0 ? tCA/nbJoursUniques : 0;

    document.getElementById('tdb-total').textContent = tCA.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';
    document.getElementById('tdb-moy-jour').textContent = moyJour.toLocaleString('fr-FR',{minimumFractionDigits:2,maximumFractionDigits:2})+' €';
    document.getElementById('tdb-cb').textContent = tCB.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';
    document.getElementById('tdb-esp').textContent = tEsp.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €';
    document.getElementById('tdb-saisies').textContent = f.length;

    // Comparaison avec la période précédente de même durée (mêmes filtres magasin / employé)
    let prec = null;
    if (dMin && dMax) {
      const jours = Math.round((dMax - dMin) / 86400000);            // durée de la période, en jours
      const pMin = new Date(dMin.getFullYear(), dMin.getMonth(), dMin.getDate() - jours);
      const pMax = new Date(dMin.getTime() - 1);
      const p = lignes.filter(l => l.date >= pMin && l.date <= pMax
        && (!filtMagVal || normNom(l.magasin) === normNom(filtMagVal))
        && (!filtEmpVal || normNom(l.employe) === normNom(filtEmpVal)));
      const pCA = p.reduce((s,l)=>s+l.total,0), pJours = new Set(p.map(l=>l.date.toDateString())).size;
      prec = { ca:pCA, moy: pJours ? pCA/pJours : 0, cb:p.reduce((s,l)=>s+l.cb,0), esp:p.reduce((s,l)=>s+l.esp,0), n:p.length };
    }
    afficherEvolution('tdb-total',    tCA,      prec && prec.ca);
    afficherEvolution('tdb-moy-jour', moyJour,  prec && prec.moy);
    afficherEvolution('tdb-cb',       tCB,      prec && prec.cb);
    afficherEvolution('tdb-esp',      tEsp,     prec && prec.esp);
    afficherEvolution('tdb-saisies',  f.length, prec && prec.n);

    await new Promise(r=>setTimeout(r,60));

    // Graphique évolution — stocker les données pour le sélecteur de période
    window._tdbLignes = f;
    window._evoMode = window._evoMode || 'jour';
    creerChartEvo(f, window._evoMode);
    // Stocker pour onglets
    window._tdbDMin = dMin; window._tdbDMax = dMax;
    window._tdbFiltEmp = filtEmpVal;

    // Camembert magasins
    const caParMag={};
    f.forEach(l=>{caParMag[l.magasin]=(caParMag[l.magasin]||0)+l.total;});
    const magL=Object.keys(caParMag), magV=Object.values(caParMag);
    creerChart('tdb-chart-magasin','doughnut',magL,[{data:magV,backgroundColor:CHART_COLORS.slice(0,magL.length),borderWidth:0}],
      {legend:true,extra:{plugins:{legend:{position:'bottom'}}}}
    );

    // Camembert collaborateurs
    const caParVen={};
    f.forEach(l=>{caParVen[l.employe]=(caParVen[l.employe]||0)+l.total;});
    const venL=Object.keys(caParVen), venV=Object.values(caParVen);
    creerChart('tdb-chart-vendeur','doughnut',venL,[{data:venV,backgroundColor:CHART_COLORS.slice(0,venL.length),borderWidth:0}],
      {legend:true,extra:{plugins:{legend:{position:'bottom'}}}}
    );

    // Barres paiements
    const tAutres=f.reduce((s,l)=>s+l.autres,0);
    creerChart('tdb-chart-paiements','bar',['CB','Espèces','Autres'],
      [{data:[tCB,tEsp,tAutres],backgroundColor:CHART_COLORS[0],borderRadius:6,borderWidth:0}]
    );

    // CA moyen par jour de semaine (Lun=0..Dim=6)
    const JOURS_SEM = ['Lundi','Mardi','Mercredi','Jeudi','Vendredi','Samedi','Dimanche'];
    const caJourSem = Array(7).fill(0), joursVus = Array.from({ length:7 }, () => new Set()); // dates distinctes, pas nombre de saisies
    f.forEach(l=>{
      const j = (l.date.getDay()+6)%7; // 0=Lundi
      caJourSem[j] += l.total;
      joursVus[j].add(l.date.toDateString());
    });
    const moyJourSem = caJourSem.map((ca,i)=>joursVus[i].size?ca/joursVus[i].size:0);
    creerChart('tdb-chart-joursem','bar',JOURS_SEM.map(j=>j.slice(0,3)),
      [{label:'CA moy (€)',data:moyJourSem,backgroundColor:couleursMax(moyJourSem,CHART_COLORS[0]),borderRadius:6,borderWidth:0}],
      {}
    );

    // CA moyen par collaborateur (CA / nb jours uniques travaillés)
    const vendeurStats = {};
    f.forEach(l=>{
      if (!vendeurStats[l.employe]) vendeurStats[l.employe]={ca:0, jours:new Set()};
      vendeurStats[l.employe].ca += l.total;
      vendeurStats[l.employe].jours.add(l.date.toDateString());
    });
    const venMoyL = Object.keys(vendeurStats).sort();
    const venMoyV = venMoyL.map(v=>vendeurStats[v].ca/Math.max(vendeurStats[v].jours.size,1));
    creerChart('tdb-chart-moy-vendeur','bar',venMoyL,
      [{label:'CA moy/jour (€)',data:venMoyV,backgroundColor:couleursMax(venMoyV,CHART_COLORS[0]),borderRadius:6,borderWidth:0}],
      {extra:{indexAxis:'y'}}
    );

    // Tableau CA
    const display = [...f].reverse().slice(0,30);
    document.getElementById('tdb-tbody-ca').innerHTML = display.length
      ? display.map(l=>`<tr><td>${l.date.toLocaleDateString('fr-FR')}</td><td>${esc(l.magasin)}</td><td>${esc(l.employe)}</td><td class="text-right mono text-accent">${l.total.toLocaleString('fr-FR',{minimumFractionDigits:2})} €</td></tr>`).join('')
      : '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">Aucune donnée</td></tr>';

  } catch(e) { showToast('❌ TdB: '+e.message,'error'); console.error(e); }

  // 🔐 Périmètre et filtre magasin, communs aux deux onglets ci-dessous
  const magOk = m => { m = String(m ?? '').trim(); return peutVoirMagasin(m) && (!filtMagVal || normNom(m) === normNom(filtMagVal)); };

  // ═══ Onglet Collaborateurs ═══
  try {
    const rawSuivi2 = window._rawSuiviTdb || await sheetsGet(tdbId, 'Suivi collaborateurs!A2:L').then(r=>r.filter(x=>x[0]||x[1]||x[3]));
    remplirOngletCollabs(rawSuivi2.filter(r => magOk(r[11])), dMin, dMax, filtEmpVal);
  } catch(e) { console.error('Collabs:', e.message); }

  // ═══ Onglet Produits ═══
  try {
    const ventesRaw2 = (await sheetsGet(tdbId, '📥 Données brutes vente produit!A5:P'))
      .filter(r => magOk(r[3]) && (!filtEmpVal || normNom(String(r[2] ?? '')) === normNom(filtEmpVal)));
    remplirOngletProduits(ventesRaw2, dMin, dMax);
  } catch(e) { console.error('Produits:', e.message); }
}

// ══════════════════════════════════════════════════════════════
// EXPORT PDF TDB MANAGER
// ══════════════════════════════════════════════════════════════
// Les polices standard du PDF ne connaissent pas les espaces insécables de toLocaleString('fr-FR')
const txtPdf = v => String(v ?? '').replace(/[\u202f\u00a0]/g, ' ');
// Tableau CA commun aux deux exports : du plus récent au plus ancien, depuis les données et non depuis l'écran
function lignesCAPdf(lignes) {
  const eur = n => (n||0).toLocaleString('fr-FR', FR2) + ' €';
  return [...lignes].sort((x, y) => y.date - x.date)
    .map(l => [l.date.toLocaleDateString('fr-FR'), l.magasin, l.employe, eur(l.cb), eur(l.esp), eur(l.autres), eur(l.total)]);
}

async function exporterTdb() {
  if (!window.jspdf) { showToast('⏳ Chargement jsPDF…','info'); await new Promise(r=>setTimeout(r,1200)); }
  showToast('⏳ Génération du PDF…','info');
  try {
    const {jsPDF} = window.jspdf;
    const pdf = new jsPDF({orientation:'landscape',unit:'mm',format:'a4'});
    const pW=297, pH=210;
    const C = {fond:[13,15,20],card:[30,34,48],vert:[30,79,216],blanc:[255,255,255],gris:[150,160,180],accent:[91,143,249],bleu:[96,165,250],amber:[245,158,11],ligne1:[22,25,35],ligne2:[30,34,48]};
    const now = new Date();
    const dateStr = now.toLocaleDateString('fr-FR');
    if (!window._tdbLignes) await chargerTdb();
    if (!window._tdbLignes) throw new Error('données non chargées, réessayez');
    // Période des données affichées (et non des champs, qui ont pu changer sans « Appliquer »)
    const jourFR = (d, vide) => d ? d.toLocaleDateString('fr-FR') : vide;
    const periode = `${jourFR(window._tdbDMin, 'début')} au ${jourFR(window._tdbDMax, 'fin')}`;

    function header(titre) {
      pdf.setFillColor(...C.fond); pdf.rect(0,0,pW,pH,'F');
      pdf.setFillColor(...C.vert); pdf.rect(0,0,pW,16,'F');
      pdf.setTextColor(...C.blanc); pdf.setFont('helvetica','bold'); pdf.setFontSize(13);
      pdf.text('AllinOne App', 10, 11);
      pdf.setFont('helvetica','normal'); pdf.setFontSize(10);
      pdf.text(titre, 48, 11);
      pdf.setFontSize(8);
      pdf.text(`${periode} | Généré le ${dateStr}`, pW-8, 11, {align:'right'});
    }

    function tableHeader(cols, widths, y) {
      pdf.setFillColor(...C.vert); pdf.rect(8,y,pW-16,8,'F');
      pdf.setTextColor(...C.blanc); pdf.setFont('helvetica','bold'); pdf.setFontSize(7.5);
      let x=10; cols.forEach((c,i)=>{pdf.text(c,x+1,y+5.5);x+=widths[i];}); return y+8;
    }
    function tableRow(cells,widths,y,ri) {
      if(ri%2===0){pdf.setFillColor(...C.ligne2);}else{pdf.setFillColor(...C.ligne1);}
      pdf.rect(8,y,pW-16,7,'F');
      pdf.setTextColor(...C.blanc); pdf.setFont('helvetica','normal'); pdf.setFontSize(7);
      let x=10; cells.forEach((c,i)=>{pdf.text(txtPdf(c||'—').trim().slice(0,35),x+1,y+4.8);x+=widths[i];}); return y+7;
    }

    // ── PAGE 1 : KPIs + graphiques ──
    header('Tableau de bord Manager');
    const kpis=[
      {id:'tdb-total',lbl:'CA Total',col:C.accent},
      {id:'tdb-moy-jour',lbl:'CA moy/jour',col:C.bleu},
      {id:'tdb-cb',lbl:'Total CB',col:C.blanc},
      {id:'tdb-esp',lbl:'Espèces',col:C.amber},
      {id:'tdb-saisies',lbl:'Nb saisies',col:C.gris},
    ];
    const kW=(pW-20)/5;
    kpis.forEach((k,i)=>{
      const x=10+i*kW, y=19;
      pdf.setFillColor(...C.card); pdf.roundedRect(x,y,kW-3,18,2,2,'F');
      pdf.setTextColor(...C.gris); pdf.setFont('helvetica','bold'); pdf.setFontSize(6);
      pdf.text(k.lbl.toUpperCase(),x+3,y+6);
      pdf.setTextColor(...k.col); pdf.setFont('helvetica','bold'); pdf.setFontSize(9);
      pdf.text(txtPdf(document.getElementById(k.id)?.textContent||'—'),x+3,y+14);
    });

    // Graphiques
    const gY=40;
    const cvEvo=document.getElementById('tdb-chart-evolution');
    const cvMag=document.getElementById('tdb-chart-magasin');
    const cvVen=document.getElementById('tdb-chart-vendeur');
    const cvPay=document.getElementById('tdb-chart-paiements');
    const cvJS=document.getElementById('tdb-chart-joursem');
    const cvMV=document.getElementById('tdb-chart-moy-vendeur');

    // Évolution (large gauche)
    pdf.setFillColor(...C.card); pdf.roundedRect(8,gY,pW*0.46-6,60,2,2,'F');
    pdf.setTextColor(...C.gris); pdf.setFont('helvetica','bold'); pdf.setFontSize(7);
    pdf.text('EVOLUTION DU CA',10,gY+6);
    if(cvEvo?.width>10) pdf.addImage(cvEvo.toDataURL('image/png'),'PNG',10,gY+8,pW*0.46-10,49);

    // 4 petits graphiques
    const gW2=pW*0.135, gX=[pW*0.46+2,pW*0.46+gW2+4,pW*0.46+gW2*2+6,pW*0.46+gW2*3+8];
    const gLbl=['PAR MAGASIN','PAR VENDEUR','PAIEMENTS','CA/JOUR SEM.'];
    [cvMag,cvVen,cvPay,cvJS].forEach((cv,i)=>{
      pdf.setFillColor(...C.card); pdf.roundedRect(gX[i],gY,gW2,60,2,2,'F');
      pdf.setTextColor(...C.gris); pdf.setFont('helvetica','bold'); pdf.setFontSize(5.5);
      pdf.text(gLbl[i],gX[i]+2,gY+6);
      if(cv?.width>10) pdf.addImage(cv.toDataURL('image/png'),'PNG',gX[i]+1,gY+8,gW2-2,49);
    });

    // CA moyen collaborateur (horizontal)
    const gY2=gY+63;
    pdf.setFillColor(...C.card); pdf.roundedRect(8,gY2,pW-16,45,2,2,'F');
    pdf.setTextColor(...C.gris); pdf.setFont('helvetica','bold'); pdf.setFontSize(7);
    pdf.text('CA MOYEN PAR VENDEUR (PAR JOUR TRAVAILLE)',10,gY2+6);
    if(cvMV?.width>10) pdf.addImage(cvMV.toDataURL('image/png'),'PNG',10,gY2+8,pW-20,34);

    // Tableau CA
    let tY=gY2+48;
    const colsCA=['Date','Magasin','Employé','CB','Espèces','Autres','Total'];
    const wCA=[28,60,48,24,24,22,30];
    tY=tableHeader(colsCA,wCA,tY);
    lignesCAPdf(window._tdbLignes || []).forEach((cells,ri)=>{
      if(tY>pH-10){pdf.addPage();header('Saisies de CA (suite)');tY=tableHeader(colsCA,wCA,19);}
      tY=tableRow(cells,wCA,tY,ri);
    });

    // ── PAGE 2 : Détail ventes ──
    const colsV=['Date','Collaborateur','Produit','Total TTC'];
    const vRows=[...document.querySelectorAll('#tdb-tbody-v tr')].filter(tr=>tr.querySelectorAll('td').length===colsV.length);
    if(vRows.length){
      pdf.addPage();
      header('Dernières ventes');
      const wV=[30,65,140,40];
      let tY2=tableHeader(colsV,wV,19);
      vRows.forEach((tr,ri)=>{
        if(tY2>pH-10){pdf.addPage();pdf.setFillColor(...C.fond);pdf.rect(0,0,pW,pH,'F');tY2=tableHeader(colsV,wV,5);}
        const cells=[...tr.querySelectorAll('td')].map(td=>td.textContent.trim());
        if(!cells.length) return;
        tY2=tableRow(cells,wV,tY2,ri);
      });
    }

    pdf.save(`TdB_Manager_${dateStr.replace(/\//g,'-')}.pdf`);
    showToast('✅ PDF exporté !','success');
    logAction('system', `Export PDF TDB téléchargé`, `Période: ${periode}`);
  } catch(e){ showToast('❌ '+e.message,'error'); console.error(e); }
}

// ══════════════════════════════════════════════════════════════
// GESTION DES STOCKS
// ══════════════════════════════════════════════════════════════

// État local des stocks (produit+magasin → quantité)
let stocksData = []; // lignes de 📦 Stock Global
let catalogueStocks = []; // produits de la BDD
let stockTypeFiltre = '';

// Remplir les selects magasin dans l'écran stock
function remplirSelectsStock() {
  ['stock-magasin','transfert-source','transfert-dest'].forEach(id => {
    const sel = document.getElementById(id);
    if (!sel) return;
    const cur = sel.value;
    sel.innerHTML = '<option value="">— Choisir —</option>' +
      magasinsList.map(m=>`<option value="${esc(m)}"${m===cur?' selected':''}>${esc(m)}</option>`).join('');
  });
  // Pré-sélectionner le magasin principal
  const mag = utilisateurConnecte?.magasinPrincipal || '';
  if (mag) {
    const sel = document.getElementById('stock-magasin');
    if (sel && !sel.value) sel.value = mag;
  }
}

// Catalogue proposé dans l'écran Stocks (état, transferts)
async function chargerCatalogueStocks() {
  const rawProd = await sheetsGet(getConfig('cfg-db-id'), "Produit (à mettre à jour)!A2:K2000");
  catalogueStocks = rawProd.filter(r=>r[0]).map(r => ({
    nom: (r[0]||'').trim(),
    type: (r[1]||'').trim(),
    quotite: (r[2]||'').trim(),
    tva: parseFloat(r[3]) || 0.2,
    prixHT: parseFR(r[4]),
    prixTTC: parseFR(r[5]),
    seuil: parseFR(r[6]) || 0
  }));
}

// Charger les stocks depuis le sheet
async function chargerStocks() {
  const magasin = document.getElementById('stock-magasin')?.value;
  const tdbId = getConfig('cfg-tdb-id');
  const tbody = document.getElementById('stock-tbody');

  // Remplir les selects si pas encore fait
  if (magasinsList.length) remplirSelectsStock();

  if (!magasin) {
    tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:30px">Choisissez un magasin</td></tr>';
    return;
  }

  tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:20px"><div class="spinner" style="color:var(--accent)"></div></td></tr>';


  try {
    // 1. Charger le catalogue produits depuis BDD
    await chargerCatalogueStocks();

    // 2. Charger les stocks existants depuis 📦 Stock Global
    stocksData = (await sheetsGet(tdbId, "📦 Stock Global!A3:L")).filter(r=>r[0]&&r[1]);
    // Magasin changé pendant le chargement : l'autre appel affichera le bon
    if (document.getElementById('stock-magasin').value !== magasin) return;

    // 3. Construire les filtres type
    const types = [...new Set(catalogueStocks.map(p=>p.type).filter(Boolean))].sort();
    const filtresDiv = document.getElementById('stock-filtres-type');
    filtresDiv.innerHTML = `<button class="pill ${stockTypeFiltre===''?'active':''}" onclick="filtrerStockType('')" id="sfilt-tous">Tous</button>` +
      types.map(t=>`<button class="pill ${stockTypeFiltre===t?'active':''}" data-kbd-action="stockType" data-valeur="${esc(t)}">${esc(t)}</button>`).join('');

    // 4. Afficher le tableau
    afficherTableauStocks(magasin);
    // 5. Remplir aussi le tableau état des stocks
    remplirEtatStocks();
    logAction('system', `Stocks consultés`, `Magasin: ${magasin}`);

  } catch(e) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--danger);padding:20px">${esc(e.message)}</td></tr>`;
    showToast('❌ Stocks: '+e.message,'error');
  }
}

function filtrerStockType(type) {
  stockTypeFiltre = type;
  document.querySelectorAll('#stock-filtres-type .pill').forEach(b => b.classList.remove('active'));
  const id = type ? null : 'sfilt-tous';
  if (id) document.getElementById(id)?.classList.add('active');
  else {
    // Trouver le bouton correspondant
    document.querySelectorAll('#stock-filtres-type .pill').forEach(b => {
      if (b.textContent === type) b.classList.add('active');
    });
  }
  const magasin = document.getElementById('stock-magasin')?.value || '';
  afficherTableauStocks(magasin);
}

function afficherTableauStocks(magasin) {
  const tbody = document.getElementById('stock-tbody');
  const prods = stockTypeFiltre ? catalogueStocks.filter(p=>p.type===stockTypeFiltre) : catalogueStocks;

  if (!prods.length) {
    tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:20px">Aucun produit</td></tr>';
    return;
  }

  tbody.innerHTML = prods.map(prod => {
    // Chercher le stock de ce produit pour ce magasin
    const ligneStock = stocksData.find(r =>
      normNom(r[0]||'') === normNom(prod.nom) &&
      normNom(r[1]||'') === normNom(magasin)
    );
    const stockActuel = ligneStock ? parseFR(ligneStock[6]) : null;
    const seuil = prod.seuil || (ligneStock ? parseFR(ligneStock[10]) : 0);

    // Statut
    let statut = 'ok', statutLabel = 'OK';
    if (stockActuel === null) { statut = 'ok'; statutLabel = '— N/A'; }
    else if (stockActuel <= 0) { statut = 'empty'; statutLabel = 'Rupture'; }
    else if (seuil > 0 && stockActuel <= seuil) { statut = 'low'; statutLabel = 'Bas'; }

    const pHT = prod.prixHT ? prod.prixHT.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €' : '—';
    const pTTC = prod.prixTTC ? prod.prixTTC.toLocaleString('fr-FR',{minimumFractionDigits:2})+' €' : '—';

    return `<tr>
      <td style="font-weight:600">${esc(prod.nom)}${prod.quotite && normNom(prod.quotite) !== 'unite' ? `<span class="stock-quotite">par ${esc(prod.quotite.toLowerCase())}</span>` : ''}</td>
      <td style="color:var(--muted)">${esc(prod.type)}</td>
      <td style="color:var(--muted);text-align:center">${esc(prod.quotite)}</td>
      <td style="text-align:center;font-family:var(--font-num);font-weight:600;color:${stockActuel===null?'var(--muted)':stockActuel<=0?'var(--danger)':'var(--text)'}">
        ${stockActuel===null ? '—' : stockActuel}
      </td>
      <td style="text-align:right;font-family:var(--font-num);font-size:.75rem">${pHT}</td>
      <td style="text-align:right;font-family:var(--font-num);font-size:.75rem">${pTTC}</td>
      <td style="text-align:center;color:var(--muted)">${seuil || '—'}</td>
      <td style="text-align:center"><span class="stock-badge ${statut}">${statutLabel}</span></td>
    </tr>`;
  }).join('');
}

// Réécrit un bloc de lignes SANS vider d'abord : effacer puis écrire faisait tout perdre
// si le réseau coupait entre les deux. Une seule écriture : les lignes sont complétées par des
// cellules vides (l'API n'écrase que les cellules envoyées), y compris sur le surplus de l'ancien bloc.
async function ecrirePuisTronquer(id, onglet, ligne1, derniereCol, lignes, nbAvant) {
  const nbCols = derniereCol.charCodeAt(0) - 64;
  const nb = Math.max(lignes.length, nbAvant);
  if (nb) await sheetsPut(id, `${onglet}!A${ligne1}`, grillePleine(lignes, nb, nbCols));
}

// ── État des stocks ──
function toggleEtatStocks() {
  const zone = document.getElementById('zone-etat-stocks');
  const visible = zone.style.display !== 'none';
  zone.style.display = visible ? 'none' : 'block';
  document.getElementById('zone-transfert').style.display = 'none';
  document.getElementById('zone-commandes-manager').style.display = 'none';
  fermerCommande();
  if (!visible) remplirEtatStocks();
}

function remplirEtatStocks() {
  const tbody  = document.getElementById('etat-tbody');
  const magasin = document.getElementById('stock-magasin')?.value || '';
  tbody.dataset.magasin = magasin;
  if (!catalogueStocks.length) {
    tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">Choisissez un magasin</td></tr>';
    return;
  }

  // Enrichir avec le stock actuel pour pouvoir trier
  const prods = catalogueStocks.map((prod, i) => {
    const ligneStock = stocksData.find(r =>
      normNom(r[0]||'') === normNom(prod.nom) &&
      normNom(r[1]||'') === normNom(magasin)
    );
    const stockActuel = ligneStock ? parseFR(ligneStock[6]) : null;
    return { prod, i, stockActuel };
  });

  // Tri : stock > 0 d'abord (desc), puis rupture (= 0), puis non saisis
  prods.sort((a, b) => {
    const sa = a.stockActuel, sb = b.stockActuel;
    if (sa !== null && sb !== null) return sb - sa;   // les deux saisis : plus grand en haut
    if (sa !== null) return -1;                        // a saisi, b non → a en haut
    if (sb !== null) return 1;                         // b saisi, a non → b en haut
    return a.prod.nom.localeCompare(b.prod.nom, 'fr'); // les deux non saisis : alpha
  });

  tbody.innerHTML = prods.map(({ prod, i, stockActuel }) => {
    const valeurInput = stockActuel !== null ? stockActuel : '';
    const inputStyle  = stockActuel !== null
      ? 'border-color:rgba(91,143,249,.4);background:rgba(91,143,249,.06)'
      : '';
    return `<tr>
      <td style="font-weight:600">${esc(prod.nom)}</td>
      <td style="color:var(--muted)">${esc(prod.type)}</td>
      <td style="text-align:center;font-family:var(--font-num)">${stockActuel===null?'—':stockActuel}</td>
      <td style="text-align:center"><input type="number" class="stock-input" id="etat-${i}" min="0" step="0.01" placeholder="0" value="${valeurInput}" style="${inputStyle}" oninput="this.style.borderColor='';this.style.background=''"></td>
    </tr>`;
  }).join('');
}

async function envoyerEtatStocks() {
  const magasin = document.getElementById('stock-magasin')?.value;
  const tdbId = getConfig('cfg-tdb-id');
  if (!magasin || !tdbId) { showToast('⚠️ Magasin requis','error'); return; }
  // Magasin changé mais tableau pas (encore) rechargé : ces quantités sont celles de l'ancien
  if (document.getElementById('etat-tbody').dataset.magasin !== magasin) { showToast('⚠️ Tableau pas encore chargé pour ce magasin — touchez « Actualiser les stocks »','error'); return; }

  const lignesAEcrire = [];
  catalogueStocks.forEach((prod, i) => {
    const input = document.getElementById(`etat-${i}`);
    const val = input ? parseFloat(input.value) : null;
    if (val === null || isNaN(val) || input.value === '') return;
    if (input.value === input.defaultValue) return; // non modifié : garder stock initial et total vendu

    const prixHT = prod.prixHT || 0;
    const valeurHT = val * prixHT;
    const valeurTTC = val * (prod.prixTTC || 0);
    const seuil = prod.seuil || '';
    let statut = '✅ OK';
    if (val <= 0) statut = '❌ Rupture';
    else if (seuil && val <= seuil) statut = '⚠️ Bas';

    lignesAEcrire.push([
      prod.nom, magasin, prod.type, prod.quotite,
      val, 0, val, // Stock Initial = stock saisi, Total vendu = 0, Stock actuel = stock saisi
      prixHT.toFixed(2), valeurHT.toFixed(2), valeurTTC.toFixed(2),
      seuil, statut
    ]);
  });

  if (!lignesAEcrire.length) { showToast('⚠️ Aucune quantité modifiée','error'); return; }

  const btn = document.getElementById('btn-envoyer-etat');
  btn.disabled = true;
  demanderToken(async () => {
    try {
      showToast('⏳ Enregistrement…','info');

      // Lire toutes les lignes existantes
      let existantes = await sheetsGet(tdbId, "📦 Stock Global!A3:L");

      // Retirer seulement les lignes ressaisies : un champ vide = produit inchangé
      const saisis = new Set(lignesAEcrire.map(l => normNom(l[0])));
      const conservees = existantes.filter(r => normNom(r[1]||'') !== normNom(magasin) || !saisis.has(normNom(r[0]||'')));

      // Réécrire : lignes conservées + nouvelles lignes
      await ecrirePuisTronquer(tdbId, '📦 Stock Global', 3, 'L', [...conservees, ...lignesAEcrire], existantes.length);

      showToast(`✅ ${lignesAEcrire.length} lignes enregistrées !`,'success');
      document.getElementById('zone-etat-stocks').style.display='none';
      chargerStocks(); // Rafraîchir
    } catch(e) { showToast('❌ '+e.message,'error'); console.error(e); }
    finally { btn.disabled = false; }
  });
}

// ── Transfert de stock ──
function toggleTransfert() {
  const zone = document.getElementById('zone-transfert');
  const visible = zone.style.display !== 'none';
  zone.style.display = visible ? 'none' : 'block';
  document.getElementById('zone-etat-stocks').style.display = 'none';
  document.getElementById('zone-commandes-manager').style.display = 'none';
  fermerCommande();
  window._commandeEnCours = null; // transfert libre : ne pas valider une commande abandonnée
  if (!visible) {
    remplirSelectsStock();
    document.getElementById('transfert-lignes').innerHTML = '';
    ajouterLigneTransfert();
  }
}

// Changement de magasin source : les produits proposés sont les mêmes pour tous les
// magasins, on garde donc les lignes saisies (ou pré-remplies depuis une commande).
// (Appelée par onchange de #transfert-source.)
function remplirProduitsTransfert() {
  const lignes = document.getElementById('transfert-lignes');
  if (lignes && !lignes.children.length) ajouterLigneTransfert();
}

let transfertLigneId = 0;
function ajouterLigneTransfert() {
  const id = ++transfertLigneId;
  const source = document.getElementById('transfert-source')?.value || '';
  const div = document.createElement('div');
  div.className = 'transfer-ligne';
  div.id = `trf-${id}`;

  const opts = catalogueStocks.map(p=>`<option value="${esc(p.nom)}">${esc(p.nom)} (${esc(p.type)})</option>`).join('');

  div.innerHTML =
    `<button onclick="document.getElementById('trf-${id}').remove()" style="position:absolute;top:8px;right:8px;background:none;border:none;color:var(--muted);cursor:pointer">✕</button>` +
    `<div class="row2f">` +
      `<div class="field" style="flex:2;margin-bottom:0"><label style="font-size:.75rem;color:var(--muted)">Produit</label>` +
        `<select id="trf-prod-${id}" style="width:100%;background:var(--card);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:9px;font-size:.82rem;font-family:var(--font);outline:none">` +
          `<option value="">— Choisir —</option>${opts}` +
        `</select></div>` +
      `<div class="field" style="flex:1;margin-bottom:0"><label style="font-size:.75rem;color:var(--muted)">Quantité</label>` +
        `<input type="number" id="trf-qty-${id}" min="0.01" step="0.01" class="stock-input" style="width:100%;padding:9px" placeholder="0">` +
      `</div>` +
    `</div>`;

  document.getElementById('transfert-lignes').appendChild(div);
}

async function envoyerTransfert() {
  const source = document.getElementById('transfert-source')?.value;
  const dest = document.getElementById('transfert-dest')?.value;
  const tdbId = getConfig('cfg-tdb-id');

  if (!source || !dest) { showToast('⚠️ Choisir source et destination','error'); return; }
  if (normNom(source) === normNom(dest)) { showToast('⚠️ Source et destination identiques','error'); return; }

  // Collecter les lignes
  const transferts = [];
  const lignesDiv = [...document.getElementById('transfert-lignes').children];
  for (const div of lignesDiv) {
    const id = div.id.replace('trf-','');
    const prodNom = document.getElementById(`trf-prod-${id}`)?.value;
    const qty = parseFloat(document.getElementById(`trf-qty-${id}`)?.value);
    if (!prodNom || !qty || qty <= 0) continue;
    transferts.push({prodNom, qty, commande: div.dataset.commande});
  }

  if (!transferts.length) { showToast('⚠️ Aucun produit sélectionné','error'); return; }

  const btn = document.getElementById('btn-envoyer-transfert');
  btn.disabled = true;
  demanderToken(async () => {
    try {
      showToast('⏳ Transfert en cours…','info');

      // Lire le stock actuel
      let lignes = await sheetsGet(tdbId, "📦 Stock Global!A3:L");
      const nbAvant = lignes.length;

      // Appliquer les transferts
      for (const {prodNom, qty} of transferts) {
        const prod = catalogueStocks.find(p=>p.nom===prodNom);
        if (!prod) continue;

        // Source débitée (peut être négatif), destination créditée. Ligne absente → créée
        // des deux côtés, sinon la marchandise apparaissait sans avoir été retirée.
        for (const [magasin, delta] of [[source, -qty], [dest, qty]]) {
          let ligne = lignes.find(r=>normNom(r[0]||'')===normNom(prodNom)&&normNom(r[1]||'')===normNom(magasin));
          if (!ligne) {
            ligne = [prod.nom, magasin, prod.type, prod.quotite, '', '', '0', (prod.prixHT||0).toFixed(2), '', '', prod.seuil||'', ''];
            lignes.push(ligne);
          }
          const stock = parseFR(ligne[6]) + delta;
          ligne[6] = stock.toFixed(2);
          ligne[8] = (stock * (prod.prixHT||0)).toFixed(2);
          ligne[9] = (stock * (prod.prixTTC||0)).toFixed(2);
          ligne[11] = stock <= 0 ? '❌ Rupture' : (prod.seuil && stock <= prod.seuil ? '⚠️ Bas' : '✅ OK');
        }
      }

      // Réécrire tout
      await ecrirePuisTronquer(tdbId, '📦 Stock Global', 3, 'L', lignes, nbAvant);

      showToast(`✅ Transfert effectué (${transferts.length} produit(s)) !`,'success');
      logAction('edit', `Transfert de stock`, `${source} → ${dest} · ${transferts.length} produit(s) : ${transferts.map(t=>t.prodNom+' ×'+t.qty).join(', ')}`);
      document.getElementById('zone-transfert').style.display='none';
      document.getElementById('transfert-lignes').innerHTML='';
      chargerStocks();

      // Si ce transfert vient d'une validation de commande → mettre à jour le sheet
      const commande = window._commandeEnCours;
      window._commandeEnCours = null;
      if (commande && normNom(dest) === normNom(commande.magasin)) {
        const { cmds } = commande;
        const restants = [...transferts];
        let nbValidees = 0;
        try {
          for (const c of cmds) {
            // Seulement les produits réellement transférés : les autres restent « En cours »
            let i = restants.findIndex(t => t.commande === String(c.rowIdx));
            if (i < 0) i = restants.findIndex(t => !t.commande && normNom(t.prodNom) === normNom(c.produit));   // ligne ajoutée à la main
            if (i < 0) continue;
            const [t] = restants.splice(i, 1); // même produit commandé deux fois : une ligne chacun
            await sheetsPut(tdbId, `Commande de stock!M${c.rowIdx}:O${c.rowIdx}`, [['Validée', source, t.qty]]);
            nbValidees++;
          }
          if (nbValidees) {
            showToast(nbValidees === cmds.length ? '✅ Commande marquée comme validée !' : `✅ ${nbValidees} produit(s) validé(s) sur ${cmds.length} — le reste est toujours « En cours »`,'success');
            logAction('edit', `Commande validée`, `Magasin: ${commande.magasin||'—'} · ${nbValidees} produit(s) transféré(s)`);
          } else {
            showToast('⚠️ Stock transféré, mais aucun produit ne correspond à la commande : elle reste « En cours »','error');
          }
        } catch(e) {
          console.warn('MAJ commande:', e.message);
          showToast(`❌ Stock transféré, mais commande non marquée « Validée » (${nbValidees}/${cmds.length}) : ${e.message}`,'error');
        }
        // Recharger les commandes manager
        if (document.getElementById('zone-commandes-manager').style.display !== 'none') {
          chargerCommandesManager();
        }
      }
    } catch(e) { showToast('❌ '+e.message,'error'); console.error(e); }
    finally { btn.disabled = false; }
  });
}

// Appeler remplirSelectsStock quand on charge l'écran stock
// ══════════════════════════════════════════════════════════════
// TOAST
// ══════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════
// EXPORT PLANNING
// ══════════════════════════════════════════════════════════════
async function exporterPlanning() {
  const lundi = getLundiSemaine(currentPlanningTab === 'next' ? 1 : 0);
  const dates = getDatesSeamaine(lundi);
  const data = currentPlanningTab === 'next' ? planningNextData : planningCurrentData;

  if (!data || !data.length) { showToast('⚠️ Aucun planning à exporter', 'error'); return; }

  showToast('⏳ Génération du PDF…', 'info');

  const JOURS = ['Lundi','Mardi','Mercredi','Jeudi','Vendredi','Samedi','Dimanche'];

  // Créer un tableau HTML stylisé pour l'export
  const semaineLbl = `Semaine du ${formatDateCourt(dates[0])} au ${formatDateCourt(dates[6])}`;

  const tableHTML = `
    <div id="planning-export-tmp" style="font-family:Arial,sans-serif;padding:20px;background:#fff;color:#111;min-width:900px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
        <div>
          <div style="font-size:18px;font-weight:700;color:#111">Planning — ${semaineLbl}</div>
          <div style="font-size:12px;color:#666;margin-top:3px">Généré le ${new Date().toLocaleDateString('fr-FR')} à ${new Date().toLocaleTimeString('fr-FR',{hour:'2-digit',minute:'2-digit'})}</div>
        </div>
        <div style="font-size:14px;font-weight:700;color:#1d4ed8">AllinOne App</div>
      </div>
      <table style="width:100%;border-collapse:collapse;font-size:12px">
        <thead>
          <tr style="background:#1d4ed8;color:#fff">
            <th style="padding:10px 12px;text-align:left;border:1px solid #1e3a8a;min-width:140px">Magasin / Jour</th>
            ${JOURS.map((j,i) => `<th style="padding:10px 8px;text-align:center;border:1px solid #1e3a8a">${j}<br><span style="font-weight:400;font-size:10px">${formatDateCourt(dates[i])}</span></th>`).join('')}
          </tr>
        </thead>
        <tbody>
          ${data.map((p, ri) => `
            <tr style="background:${ri%2===0?'#f5f8ff':'#fff'}">
              <td style="padding:8px 12px;border:1px solid #c7d5f5;font-weight:600;color:#1e3a8a">${esc(p.magasin)}</td>
              ${p.jours.map((emp, i) => {
                const noms = (emp||'').split('|').map(n => n.trim()).filter(Boolean);
                const estMoi = noms.some(estMoiPlanning);
                const bg = emp ? (estMoi ? '#bfd3ff' : '#e4ecff') : '#f8f8f8';
                const color = emp ? (estMoi ? '#1e3a8a' : '#1d4ed8') : '#ccc';
                return `<td style="padding:8px 6px;border:1px solid #c7d5f5;text-align:center;background:${bg};color:${color};font-weight:${emp?'600':'400'}">${noms.map(n => esc(n)).join('<br>') || '—'}</td>`;
              }).join('')}
            </tr>`).join('')}
        </tbody>
      </table>
      <div style="margin-top:12px;font-size:10px;color:#999;text-align:right">AllinOne App — Usage interne</div>
    </div>`;

  // Injecter temporairement dans le DOM
  const tmp = document.createElement('div');
  tmp.style.cssText = 'position:fixed;left:-9999px;top:0;z-index:-1';
  tmp.innerHTML = tableHTML;
  document.body.appendChild(tmp);

  try {
    const el = tmp.querySelector('#planning-export-tmp');
    const canvas = await html2canvas(el, { scale:2, backgroundColor:'#fff', useCORS:true });
    const imgData = canvas.toDataURL('image/png');

    // Calculer les dimensions PDF
    const { jsPDF } = window.jspdf;
    const imgW = canvas.width / 2;
    const imgH = canvas.height / 2;
    const pdfW = 297; // A4 landscape mm
    const pdfH = 210;
    const ratio = Math.min(pdfW / imgW, pdfH / imgH) * 0.95;
    const pdf = new jsPDF({ orientation: imgW > imgH ? 'landscape' : 'portrait', unit:'mm', format:'a4' });
    const x = (pdf.internal.pageSize.getWidth() - imgW*ratio) / 2;
    const y = 10;
    pdf.addImage(imgData, 'PNG', x, y, imgW*ratio, imgH*ratio);

    const nomFichier = `Planning_${semaineLbl.replace(/\//g,'-').replace(/ /g,'_')}.pdf`;
    pdf.save(nomFichier);
    showToast('✅ Planning téléchargé !', 'success');
    logAction('system', `Planning PDF téléchargé`, nomFichier);
  } catch(e) {
    console.error(e);
    showToast('❌ Erreur export: '+e.message, 'error');
  } finally {
    document.body.removeChild(tmp);
  }
}

// ══════════════════════════════════════════════════════════════
// EXPORT PDF HISTORIQUE
// ══════════════════════════════════════════════════════════════
async function exporterHistorique() {
  if (!window.jspdf) { showToast('⏳ Chargement jsPDF…','info'); await new Promise(r=>setTimeout(r,1200)); }
  if (!_histoLignes.length) await chargerHistorique();
  if (!_histoLignes.length) { showToast('⚠️ Aucune saisie à exporter : vérifiez la période ou actualisez','error'); return; }
  showToast('⏳ Génération du PDF…','info');
  try {
    const {jsPDF} = window.jspdf;
    const pdf = new jsPDF({orientation:'landscape',unit:'mm',format:'a4'});
    const pW=297, pH=210;

    // Couleurs
    const C = {
      fond:[13,15,20], card:[30,34,48], vert:[30,79,216],
      blanc:[255,255,255], gris:[150,160,180], accent:[91,143,249],
      bleu:[96,165,250], amber:[245,158,11], ligne1:[22,25,35], ligne2:[30,34,48]
    };
    const now = new Date();
    const dateStr = now.toLocaleDateString('fr-FR');

    function header(titre) {
      pdf.setFillColor(...C.fond); pdf.rect(0,0,pW,pH,'F');
      pdf.setFillColor(...C.vert); pdf.rect(0,0,pW,16,'F');
      pdf.setTextColor(...C.blanc); pdf.setFont('helvetica','bold'); pdf.setFontSize(13);
      pdf.text('AllinOne App', 10, 11);
      pdf.setFont('helvetica','normal'); pdf.setFontSize(10);
      pdf.text(titre, 45, 11);
      pdf.setFontSize(8);
      pdf.text(`Généré le ${dateStr}`, pW-8, 11, {align:'right'});
    }

    function tableHeader(cols, widths, y, color=C.vert) {
      pdf.setFillColor(...color); pdf.rect(8,y,pW-16,8,'F');
      pdf.setTextColor(...C.blanc); pdf.setFont('helvetica','bold'); pdf.setFontSize(7.5);
      let x=10; cols.forEach((c,i)=>{pdf.text(c,x+1,y+5.5);x+=widths[i];});
      return y+8;
    }

    function tableRow(cells, widths, y, ri, maxLen=30) {
      pdf.setFillColor(...(ri%2===0?C.ligne2:C.ligne1));
      pdf.rect(8,y,pW-16,7,'F');
      pdf.setTextColor(...C.blanc); pdf.setFont('helvetica','normal'); pdf.setFontSize(7);
      let x=10;
      cells.forEach((c,i)=>{
        const txt = txtPdf(c||'—').trim().slice(0,maxLen);
        pdf.text(txt,x+1,y+4.8);
        x+=widths[i];
      });
      return y+7;
    }

    // ── PAGE 1 : KPIs + graphiques + tableau CA ──
    header('Rapport CA');

    // KPIs
    const kpis=[
      {id:'h-total',lbl:'CA Total',col:C.accent},
      {id:'h-saisies',lbl:'Saisies',col:C.bleu},
      {id:'h-cb',lbl:'Total CB',col:C.blanc},
      {id:'h-esp',lbl:'Espèces',col:C.amber},
    ];
    const kW=(pW-20)/4;
    kpis.forEach((k,i)=>{
      const x=10+i*kW, y=19;
      pdf.setFillColor(...C.card); pdf.roundedRect(x,y,kW-3,18,2,2,'F');
      pdf.setTextColor(...C.gris); pdf.setFont('helvetica','bold'); pdf.setFontSize(6.5);
      pdf.text(k.lbl.toUpperCase(),x+3,y+6);
      pdf.setTextColor(...k.col); pdf.setFont('helvetica','bold'); pdf.setFontSize(10);
      pdf.text(txtPdf(document.getElementById(k.id)?.textContent||'—'),x+3,y+14);
    });

    // Évolution du CA, sur toute la largeur (proportions du graphique conservées)
    const gY=40, cvEvo=document.getElementById('chart-evolution');
    pdf.setFillColor(...C.card); pdf.roundedRect(8,gY,pW-16,65,2,2,'F');
    pdf.setTextColor(...C.gris); pdf.setFont('helvetica','bold'); pdf.setFontSize(7);
    pdf.text('EVOLUTION DU CA',10,gY+6);
    if(cvEvo?.width>10){
      const k=Math.min((pW-20)/cvEvo.width,54/cvEvo.height), w=cvEvo.width*k, h=cvEvo.height*k;
      pdf.addImage(cvEvo.toDataURL('image/png'),'PNG',(pW-w)/2,gY+8,w,h);
    }

    // Tableau CA
    let tY=gY+68;
    pdf.setTextColor(...C.gris); pdf.setFont('helvetica','bold'); pdf.setFontSize(7.5);
    pdf.text('SAISIES DE CA',10,tY); tY+=4;
    const colsCA=['Date','Magasin','Employé','CB','Espèces','Autres','Total'];
    const wCA=[28,62,48,24,24,22,30];
    tY=tableHeader(colsCA,wCA,tY);
    lignesCAPdf(_histoLignes).forEach((cells,ri)=>{
      if(tY>pH-10){pdf.addPage();header('Rapport CA (suite)');tY=tableHeader(colsCA,wCA,19);}
      tY=tableRow(cells,wCA,tY,ri,25);
    });

    pdf.save(`Rapport_CA_${dateStr.replace(/\//g,'-')}.pdf`);
    showToast('✅ PDF exporté !','success');
    logAction('system', `Rapport CA PDF téléchargé`, `Date: ${dateStr}`);
  } catch(e){ showToast('❌ '+e.message,'error'); console.error(e); }
}

// ══════════════════════════════════════════════════════════════
// DISPONIBILITÉS MULTI-MAGASINS
// ══════════════════════════════════════════════════════════════
let dispoLigneId = 0;

async function ajouterLigneDispo() {
  const id = ++dispoLigneId;
  const container = document.getElementById('dispo-lignes');
  // Charger magasins si vide
  if (!magasinsList.length) await chargerMagasins();
  const opts = magasinsList.length
    ? magasinsList.map(m=>`<option value="${m}">${m}</option>`).join('')
    : '<option value="">Aucun magasin disponible</option>';
  const div = document.createElement('div');
  div.id = `dispo-ligne-${id}`;
  div.style.cssText = 'background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:10px;position:relative';
  div.innerHTML =
    '<button onclick="document.getElementById(\'dispo-ligne-'+id+'\').remove()" style="position:absolute;top:8px;right:8px;background:none;border:none;color:var(--muted);cursor:pointer;font-size:1.1rem">✕</button>' +
    '<div class="field" style="margin-bottom:10px">' +
      '<label style="font-size:.78rem;color:var(--muted);font-weight:600">Magasin</label>' +
      '<select id="dispo-mag-'+id+'" style="width:100%;background:var(--card);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:10px 12px;font-family:var(--font);outline:none;font-size:.9rem;margin-top:4px">' +
        '<option value="">— Choisir un magasin —</option>' + opts +
      '</select>' +
    '</div>' +
    '<div style="font-size:.75rem;color:var(--muted);margin-bottom:8px;font-weight:600">Jours disponibles</div>' +
    '<div style="display:grid;grid-template-columns:repeat(7,1fr);gap:5px">' +
    ['Lun','Mar','Mer','Jeu','Ven','Sam','Dim'].map((j,i) =>
      '<div style="display:flex;flex-direction:column;align-items:center;gap:3px">' +
        '<input type="checkbox" id="dispo-'+id+'-'+i+'" style="display:none">' +
        '<div id="dispo-btn-'+id+'-'+i+'" onclick="toggleDispoJour('+id+','+i+')" ' +
          'style="width:38px;height:38px;border-radius:9px;background:var(--card);border:2px solid var(--border);display:flex;align-items:center;justify-content:center;font-size:.7rem;font-weight:700;color:var(--muted);cursor:pointer;transition:all .15s">'+j+'</div>' +
      '</div>'
    ).join('') +
    '</div>';
  container.appendChild(div);
}

function toggleDispoJour(ligneId, jourIdx) {
  const cb = document.getElementById(`dispo-${ligneId}-${jourIdx}`);
  const btn = document.getElementById(`dispo-btn-${ligneId}-${jourIdx}`);
  if (!cb || !btn) return;
  cb.checked = !cb.checked;
  btn.style.background = cb.checked ? 'var(--accent)' : 'var(--card)';
  btn.style.color = cb.checked ? '#000' : 'var(--muted)';
  btn.style.borderColor = cb.checked ? 'var(--accent)' : 'var(--border)';
}

function toggleDispoForm() {
  const f = document.getElementById('dispo-form');
  const visible = f.style.display !== 'none';
  f.style.display = visible ? 'none' : 'block';
  if (!visible) {
    // Initialiser avec une ligne si vide
    const container = document.getElementById('dispo-lignes');
    if (!container.children.length) ajouterLigneDispo();
  }
}

async function envoyerDisponibilites() {
  const u = utilisateurConnecte;
  if (!u) return;

  const JOURS_NOM = ['Lundi','Mardi','Mercredi','Jeudi','Vendredi','Samedi','Dimanche'];
  const container = document.getElementById('dispo-lignes');
  const lignes = [...container.children];

  if (!lignes.length) { showToast('⚠️ Ajoute au moins un magasin','error'); return; }

  const rows = [];
  for (const el of lignes) {
    const id = el.id.replace('dispo-ligne-','');
    const magasin = document.getElementById(`dispo-mag-${id}`)?.value;
    if (!magasin) { showToast('⚠️ Choisissez un magasin pour chaque ligne','error'); return; }
    const joursCoches = JOURS_NOM.filter((_,i) => document.getElementById(`dispo-${id}-${i}`)?.checked);
    if (!joursCoches.length) { showToast('⚠️ Coche au moins un jour par magasin','error'); return; }
    rows.push([new Date().toLocaleString('fr-FR'), u.nomComplet, magasin, joursCoches.join(', ')]);
  }

  const btn = document.getElementById('btn-envoyer-dispo');
  btn.disabled = true; btn.innerHTML = '<span class="spinner"></span> Envoi…';

  demanderToken(async () => {
    try {
      const tdbId = getConfig('cfg-tdb-id');

      // 0. Nouvelle semaine ? Purge d'abord, pour ne pas réécrire d'anciennes dispos
      await purgerDisposSiNouvelleSemaine();

      // 1. Lire les dispo existantes de cette semaine (les anciennes ne sont jamais recopiées)
      const brutes = await sheetsGet(tdbId, 'Planning!A2:D500');
      const existantes = filtrerDisposSemaineCourante(brutes);

      // 2. Supprimer les lignes de ce collaborateur (garder les autres)
      const nomNormU = normNom(u.nomComplet);
      const autresDispos = existantes.filter(r => normNom(r[1]||'') !== nomNormU);

      // 3. Réécrire : autres dispo + nouvelles dispo du collaborateur
      const nouvellesLignes = [...autresDispos, ...rows];

      // 4. Réécrire
      await ecrirePuisTronquer(tdbId, 'Planning', 2, 'D', nouvellesLignes, brutes.length);

      showToast(`✅ Disponibilités enregistrées !`,'success');
      document.getElementById('dispo-form').style.display='none';
      document.getElementById('dispo-lignes').innerHTML='';
      dispoLigneId = 0;
    } catch(e) { showToast('❌ '+e.message,'error'); }
    btn.disabled=false; btn.innerHTML='Envoyer mes disponibilités';
  });
}

// ══════════════════════════════════════════════════════════════
// PLANNING MANAGER — liste tous les collaborateurs
// ══════════════════════════════════════════════════════════════
// Remplacer afficherEditeur pour utiliser collaborateurs complets
// ══════════════════════════════════════════════════════════════
// NOTIFICATIONS IN-APP
// ══════════════════════════════════════════════════════════════
let notifTimer = null;

function afficherNotif(texte, type='planning', duree=0) {
  const banner = document.getElementById('notif-banner');
  const textEl = document.getElementById('notif-text');
  if (!banner || !textEl) return;
  textEl.textContent = texte;
  banner.className = 'notif-banner ' + type;
  // Forcer reflow pour que la transition se déclenche
  banner.offsetHeight;
  banner.classList.add('show');
  clearTimeout(notifTimer);
  if (duree > 0) {
    notifTimer = setTimeout(() => fermerNotif(), duree);
  }
}

function fermerNotif() {
  const banner = document.getElementById('notif-banner');
  if (banner) banner.classList.remove('show');
}

// ── Notification native (push) ──
function envoyerNotifNative(titre, corps, type='default', tag=type) {
  if ('Notification' in window && Notification.permission === 'granted') {
    try {
      const notif = new Notification(titre, {
        body: corps,
        icon: './icon-192.png',
        badge: './icon-192.png',
        tag, // évite les doublons d'une même notification
        renotify: false
      });
      notif.onclick = () => { window.focus(); notif.close(); };
      return;
    } catch(e) { console.warn('Notification native:', e.message); } // Android : constructeur interdit
  }
  // Fallback : bannière in-app
  afficherNotif(titre + ' — ' + corps, type === 'planning' ? 'planning' : 'rappel');
}

async function demanderPermissionNotif() {
  if (!('Notification' in window)) return;
  if (Notification.permission === 'default') {
    await Notification.requestPermission();
  }
}

let _timerRappel = null;
function verifierNotifications() {
  clearTimeout(_timerRappel);
  const u = utilisateurConnecte;
  if (!u) return;
  demanderPermissionNotif();
  // Charger les notifs depuis le sheet
  const dbId = getConfig('cfg-db-id');
  if (!dbId) return;
  sheetsGet(dbId, '⚙️ Notifications!A2:F50').then(rows => {
    const now = new Date();
    const jourActuel = now.getDay(); // 0=Dim 1=Lun 2=Mar 3=Mer 4=Jeu 5=Ven 6=Sam
    const minutesActuelles = now.getHours() * 60 + now.getMinutes();
    const dateStr = localDateStr(now);
    const joursMap = { lundi:1, mardi:2, mercredi:3, jeudi:4, vendredi:5, samedi:6, dimanche:0 };
    const dus = [];        // rappels à afficher maintenant
    let prochain = null;   // minutes du prochain rappel de la journée

    rows.forEach(r => {
      const type = (r[0]||'').toLowerCase().trim();       // hebdo / ponctuel
      const jourDate = (r[1]||'').toLowerCase().trim();   // "mardi", "mercredi", ou "25/04/2026"
      const heureStr = (r[2]||'').trim(); // "10h00" — le remplacement 'h'→'h' était sans effet
      const message = (r[3]||'').trim();
      const destinataire = (r[4]||'').toLowerCase().trim(); // "tous" ou "manager"
      const actif = (r[5]||'').toLowerCase().trim();       // "oui"

      if (actif !== 'oui' || !message) return;
      // Filtre destinataire
      if (destinataire === 'manager' && !u.isAdmin && !u.isManager) return;

      // Parser l'heure : "10h45", "09:00" ou "10"
      const h = heureStr.match(/(\d{1,2})\s*(?:[h:]\s*(\d{0,2}))?/i);
      const minutesNotif = h ? (+h[1]) * 60 + (+h[2] || 0) : 0;

      let matchJour = false;
      if (type === 'hebdo') {
        const jourNum = joursMap[jourDate];
        matchJour = (jourNum !== undefined && jourActuel === jourNum);
      } else if (type === 'ponctuel') {
        // Format JJ/MM/AAAA
        const parts = jourDate.split('/');
        if (parts.length === 3) {
          const dateNotif = new Date(parts[2], parts[1]-1, parts[0]);
          matchJour = dateNotif.toDateString() === now.toDateString();
        }
      }

      if (!matchJour) return;
      if (minutesActuelles < minutesNotif) { // Pas encore l'heure
        if (prochain === null || minutesNotif < prochain) prochain = minutesNotif;
        return;
      }

      // Clé unique pour éviter de re-notifier
      const cle = `notif_${dateStr}_${jourDate}_${minutesNotif}_${message}`;
      if (localStorage.getItem(cle)) return;  // Déjà envoyée aujourd'hui
      localStorage.setItem(cle, '1');
      dus.push({ message, cle, type: message.toLowerCase().includes('planning') ? 'planning' : 'rappel' });
    });

    // Revenir au prochain rappel du jour, même si l'app reste ouverte
    if (prochain !== null) {
      _timerRappel = setTimeout(verifierNotifications, (prochain - minutesActuelles) * 60000 - now.getSeconds() * 1000);
    }

    // Une seule bannière pour tous : chacune remplacerait la précédente
    const texte = dus.map(d => d.message).join(' • ');
    dus.forEach(d => envoyerNotifNative('AllinOne — Rappel', d.message, d.type, d.cle));
    if (dus.length) afficherNotif(texte, dus[0].type, 8000);
    return texte;
  }).catch(e => {
    console.warn('Rappels:', e);
    if (isManager()) showToast('⚠️ Rappels non vérifiés : ' + e.message, 'error');
    return '';
  }).then(verifierNouveauPlanning); // ensuite, pour ne pas s'effacer mutuellement
}

// Empreintes des plannings déjà vus par cet utilisateur : { "2026-S50": "…" }
function clePlanningVu() {
  return 'planning_empreintes_' + utilisateurConnecte?.matricule;
}

// Empreinte du contenu d'une grille (magasins affectés et noms). '' si personne n'est planifié.
function empreintePlanning(rows) {
  const contenu = rows.slice(1)
    .map(r => Array.from({length:8}, (_, i) => (r[i]||'').trim()))
    .filter(r => r.slice(1).some(Boolean));
  if (!contenu.length) return '';
  let h = 5381;
  for (const c of JSON.stringify(contenu)) h = (h * 33 + c.codePointAt(0)) >>> 0;
  return String(h);
}

// Les empreintes sont rangées par semaine : le passage de S+1 à la semaine en cours
// (même contenu, autre emplacement) ne déclenche donc rien.
async function verifierNouveauPlanning(rappels = '') {
  const tdbId = getConfig('cfg-tdb-id');
  if (!tdbId) return;

  try {
    const grilles = [await sheetsGet(tdbId, 'Planning!G1:N50'), await sheetsGet(tdbId, 'Planning!Y1:AF50')];
    const semaine = cleSemaineCourante();
    const cle = clePlanningVu();
    const dejaVu = JSON.parse(localStorage.getItem(cle) || 'null');

    const vues = {};
    Object.keys(dejaVu || {}).filter(s => s >= semaine).forEach(s => { vues[s] = dejaVu[s]; });
    const lues = new Set();
    let nouveau = false;
    grilles.forEach(rows => {
      const s = semaineDeLaGrille(rows);
      if (!s || s < semaine || lues.has(s)) return;
      lues.add(s);
      const empreinte = empreintePlanning(rows);
      if (empreinte && empreinte !== vues[s]) nouveau = true;
      vues[s] = empreinte;
    });
    localStorage.setItem(cle, JSON.stringify(vues));

    // Premier passage sur cet appareil : on mémorise sans alerter
    if (nouveau && dejaVu) {
      afficherNotif([rappels, 'Un nouveau planning est disponible ! Consulte l’onglet Planning.'].filter(Boolean).join(' • '), 'planning');
    }
  } catch(e) {
    console.warn('verifierNouveauPlanning:', e);
    if (isManager()) showToast('⚠️ Nouveau planning non vérifié : ' + e.message, 'error');
  }
}

// ══════════════════════════════════════════════════════════════
// PWA — INSTALLATION
// ══════════════════════════════════════════════════════════════
let deferredPrompt = null;

window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  deferredPrompt = e;
  // Afficher la bannière d'installation après 3 secondes
  setTimeout(() => afficherBanniereInstall(), 3000);
});

window.addEventListener('appinstalled', () => {
  deferredPrompt = null;
  document.getElementById('install-banner')?.remove();
});

function afficherBanniereInstall() {
  if (!deferredPrompt) return;
  if (localStorage.getItem('pwa_installed') === '1') return;
  if (document.getElementById('install-banner')) return;

  const banner = document.createElement('div');
  banner.id = 'install-banner';
  banner.style.cssText = 'position:fixed;bottom:80px;left:16px;right:16px;max-width:588px;margin:0 auto;background:#1e2230;border:1px solid #5b8ff944;border-radius:14px;padding:14px 16px;z-index:250;display:flex;align-items:center;gap:12px;box-shadow:0 8px 32px #0008';
  banner.innerHTML = `
    <img src="icon-192.png" style="width:44px;height:44px;border-radius:10px;flex-shrink:0">
    <div style="flex:1;min-width:0">
      <div style="font-size:.88rem;font-weight:600;color:#e8eaf0">AllinOne App</div>
      <div style="font-size:.75rem;color:#6b7280">Ajouter a l'ecran d'accueil pour un acces rapide</div>
    </div>
    <button onclick="installerPWA()" style="background:#5b8ff9;color:#061229;border:none;border-radius:8px;padding:8px 14px;font-size:.82rem;font-weight:600;cursor:pointer;white-space:nowrap;font-family:var(--font)">Installer</button>
    <button onclick="document.getElementById('install-banner').remove()" style="background:none;border:none;color:#6b7280;cursor:pointer;font-size:1.2rem;padding:0;flex-shrink:0">✕</button>
  `;
  document.body.appendChild(banner);
}

async function installerPWA() {
  if (!deferredPrompt) return;
  deferredPrompt.prompt();
  const result = await deferredPrompt.userChoice;
  if (result.outcome === 'accepted') {
    localStorage.setItem('pwa_installed', '1');
  }
  deferredPrompt = null;
  document.getElementById('install-banner')?.remove();
}

// Enregistrer le Service Worker
if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    // Chemin relatif depuis l'emplacement du HTML
    navigator.serviceWorker.register('./sw.js', {scope: './'})
      .then(reg => console.log('SW OK', reg.scope))
      .catch(err => console.warn('SW non enregistré:', err));
  });
}

// ══════════════════════════════════════════════════════════════
// 🔒 DÉLÉGATION D'ÉVÉNEMENTS — remplace les onclick="fn('donnée')"
//    Injecter une donnée dans du JavaScript inline oblige à l'échapper à la
//    main (quotes, antislashs, \n, \u2028…) : fragile et signalé par CodeQL
//    ("Incomplete string escaping"). On passe la valeur via un data-attribute
//    — échappé en HTML, donc sûr — et on lit dataset.valeur au clic.
//    Aucune donnée ne transite plus par du code JS généré.
// ══════════════════════════════════════════════════════════════
document.addEventListener('click', function (e) {
  const btn = e.target.closest('[data-kbd-action]');
  if (!btn) return;
  const action = btn.dataset.kbdAction;
  const val    = btn.dataset.valeur || '';
  const row    = btn.dataset.row;

  switch (action) {
    case 'filtreType':  appliquerFiltreType(val); break;
    case 'filtreCat':   appliquerFiltreCategorie(val); break;
    case 'cmdModifier': modifierCommande(val); break;
    case 'cmdRefuser':  refuserCommande(val); break;
    case 'cmdValider':  validerCommande(val); break;
    case 'prodType':    filtrerProduitsGestion('type', val); break;
    case 'prodCat':     filtrerProduitsGestion('cat', val); break;
    case 'prodSuppr':   supprimerProduitGestion(Number(row), val); break;
    case 'stockType':   filtrerStockType(val); break;
    case 'ajoutRapide': ajouterProduitRapide(val); break;
    case 'ouvrirQtyTop10': ouvrirModalTop10(val); break;
    case 'supprSuivi':  supprimerSuivi(Number(row), val, btn.dataset.date || ''); break;
    case 'pjSuppr':     pjSupprimer(val, Number(row)); break;
  }
});

let toastTimer;
// Fenêtre de confirmation au style de l'app (remplace confirm() du navigateur).
// Renvoie une promesse : true si l'utilisateur confirme. Échap ou clic à côté = annuler.
function confirmer(message, { ok = 'Confirmer', annuler = 'Annuler', danger = false } = {}) {
  return new Promise(resolve => {
    const fond = document.createElement('div');
    fond.className = 'confirm-fond';
    fond.innerHTML = `<div class="confirm-boite" role="alertdialog" aria-modal="true">
      <p class="confirm-texte"></p>
      <div class="confirm-actions">
        <button type="button" class="btn btn-secondary" data-r="0"></button>
        <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-r="1"></button>
      </div></div>`;
    fond.querySelector('.confirm-texte').textContent = message;   // textContent : jamais de HTML injecté
    const [bNon, bOui] = fond.querySelectorAll('button');
    bNon.textContent = annuler; bOui.textContent = ok;
    const fermer = r => { document.removeEventListener('keydown', clavier); fond.remove(); resolve(r); };
    const clavier = e => { if (e.key === 'Escape') fermer(false); };
    const ouvertA = Date.now();   // le 2e clic d'un double-clic ne doit pas refermer la fenêtre sans qu'on l'ait lue
    fond.addEventListener('click', e => { if (e.target === fond) { if (Date.now() - ouvertA > 400) fermer(false); } else if (e.target.dataset.r) fermer(e.target.dataset.r === '1'); });
    document.addEventListener('keydown', clavier);
    document.body.appendChild(fond);
    bOui.focus();
  });
}

// ══ ASSISTANT : questions sur les données (managers et administrateur) ══
// Masquer la bulle n'est qu'un confort : le rôle et les magasins autorisés sont vérifiés par le serveur.
const ASSISTANT_DELAI_MS = 58000;   // le serveur abandonne à 50 s
const ASSISTANT_EXEMPLES = ['Quel est le CA moyen par jour de chaque magasin ce mois-ci ?', 'Quels sont les 5 produits les plus vendus ces 30 derniers jours ?', 'Quel jour de la semaine rapporte le plus ?', 'Quels produits sont à réapprovisionner ?'];
let _assistantFil = [];             // [{role, content}] : gardé en mémoire seulement, effacé à la déconnexion
let _assistantEnvoi = null;         // question en cours ; remis à null si la conversation est effacée

function majBulleAssistant() {
  const bulle = document.getElementById('assistant-bulle');
  if (bulle) bulle.hidden = !isManager();
}
function ouvrirAssistant() {
  if (!isManager()) return;
  kbdFermer();
  document.getElementById('assistant').hidden = false;
  document.body.classList.add('assistant-ouvert');
  rendreAssistant();
  // Au doigt, on n'ouvre pas le clavier tout de suite : il cacherait les exemples
  if (matchMedia('(hover:hover)').matches) document.getElementById('assistant-question').focus();
}
function fermerAssistant() {
  document.getElementById('assistant').hidden = true;
  document.body.classList.remove('assistant-ouvert');
  document.getElementById('assistant-bulle').focus();
}
function effacerAssistant() {
  _assistantFil = []; _assistantEnvoi = null;
  rendreAssistant();
}
function rendreAssistant(erreur = '') {
  const fil = document.getElementById('assistant-fil');
  fil.textContent = '';
  const ajouter = (classe, texte) => { const d = document.createElement('div'); d.className = classe; d.textContent = texte; fil.appendChild(d); return d; };   // textContent : la réponse n'est jamais interprétée comme du HTML
  if (!_assistantFil.length && !_assistantEnvoi) {
    ajouter('assistant-intro', 'Posez une question sur le CA, les heures, les ventes ou les stocks de vos magasins.');
    for (const q of ASSISTANT_EXEMPLES) {
      const b = document.createElement('button');
      b.type = 'button'; b.className = 'assistant-exemple'; b.textContent = q;
      b.onclick = () => demanderAssistant(q);
      fil.appendChild(b);
    }
  }
  _assistantFil.forEach(m => ajouter('assistant-msg ' + (m.role === 'user' ? 'moi' : 'ia'), m.content));
  if (_assistantEnvoi) { ajouter('assistant-msg moi', _assistantEnvoi.question); ajouter('assistant-msg ia attente', 'Analyse des données en cours…'); }
  if (erreur) ajouter('assistant-erreur', erreur);
  document.getElementById('assistant-envoyer').disabled = !!_assistantEnvoi;
  document.getElementById('assistant-effacer').disabled = !_assistantFil.length && !_assistantEnvoi;
  // Une réponse longue se lit depuis le début : on amène la dernière question en haut
  const questions = fil.querySelectorAll('.moi'), derniere = questions[questions.length - 1];
  fil.scrollTop = erreur ? fil.scrollHeight : derniere ? derniere.offsetTop - 12 : 0;
}
async function demanderAssistant(texte) {
  const champ = document.getElementById('assistant-question');
  const question = (texte ?? champ.value).trim();
  if (!question || _assistantEnvoi) return;
  const envoi = _assistantEnvoi = { question };
  if (texte === undefined) champ.value = '';
  rendreAssistant();
  try {
    const messages = [..._assistantFil.slice(-16), { role: 'user', content: question }];
    const r = await apiCall('/api/assistant', { spreadsheetId: getConfig('cfg-tdb-id'), messages }, false, ASSISTANT_DELAI_MS);
    if (_assistantEnvoi !== envoi) return;   // conversation effacée entre-temps
    if (!r.reponse) throw new Error('Réponse vide : réessayez');
    _assistantFil.push({ role: 'user', content: question }, { role: 'assistant', content: r.reponse });
    _assistantEnvoi = null;
    rendreAssistant();
  } catch (e) {
    if (_assistantEnvoi !== envoi) return;
    _assistantEnvoi = null;
    if (!champ.value) champ.value = question;   // rien à retaper pour réessayer
    // 404 : l'application est à jour mais pas encore le serveur
    rendreAssistant(/HTTP 404|Erreur réseau/.test(e.message) ? 'Assistant pas encore disponible sur le serveur.' : e.message);
  }
}
document.getElementById('assistant-question')?.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); demanderAssistant(); }
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && document.body.classList.contains('assistant-ouvert') && !document.querySelector('.confirm-fond')) fermerAssistant();
});

// ══ NOUVEAUTÉS : clic sur « V2.x.x » en haut de l'écran ══
// Le fichier Changelog sert de source : une ligne « V2.7.0 » (ou « v1.63 — date »), puis une ligne par nouveauté.
const RE_VERSION_CHANGELOG = /^[Vv](\d+(?:\.\d+){1,2})(?:\s*[—–-].*)?$/;
function analyserChangelog(texte) {
  const versions = [];
  for (const brut of String(texte).split(/\r?\n/)) {
    const ligne = brut.trim();
    if (!ligne) continue;
    const m = ligne.match(RE_VERSION_CHANGELOG);
    if (m) versions.push({ titre: ligne.replace(/^v/, 'V'), items: [] });
    else if (versions.length) versions[versions.length - 1].items.push(ligne);
  }
  return versions;
}
function majPastilleNouveautes() {
  const lbl = document.getElementById('app-version-label');
  if (!lbl) return;
  let vue = null;
  try { vue = localStorage.getItem('nouveautes-vues'); } catch (e) {}
  lbl.classList.toggle('nouveau', vue !== APP_VERSION);
}
majPastilleNouveautes();   // l'en-tête est déjà dans le DOM quand app.js s'exécute
async function ouvrirNouveautes() {
  if (document.querySelector('.notes-boite')) return;
  try { localStorage.setItem('nouveautes-vues', APP_VERSION); } catch (e) {}
  majPastilleNouveautes();
  const fond = document.createElement('div');
  fond.className = 'confirm-fond';
  const boite = document.createElement('div');
  boite.className = 'confirm-boite notes-boite';
  boite.setAttribute('role', 'dialog');
  boite.setAttribute('aria-modal', 'true');
  boite.setAttribute('aria-label', 'Nouveautés');
  const titre = document.createElement('div');
  titre.className = 'notes-titre';
  titre.textContent = 'Nouveautés';
  const liste = document.createElement('div');
  liste.className = 'notes-liste';
  liste.textContent = 'Chargement…';
  const actions = document.createElement('div');
  actions.className = 'confirm-actions';
  const bPlus = document.createElement('button');
  bPlus.type = 'button'; bPlus.className = 'btn btn-secondary'; bPlus.textContent = 'Versions précédentes'; bPlus.hidden = true;
  const bFermer = document.createElement('button');
  bFermer.type = 'button'; bFermer.className = 'btn btn-primary'; bFermer.textContent = 'Fermer';
  actions.append(bPlus, bFermer);
  boite.append(titre, liste, actions);
  fond.appendChild(boite);
  const fermer = () => { document.removeEventListener('keydown', clavier); fond.remove(); document.getElementById('app-version-label')?.focus(); };
  const clavier = e => { if (e.key === 'Escape') fermer(); };
  fond.addEventListener('click', e => { if (e.target === fond) fermer(); });
  bFermer.onclick = fermer;
  document.addEventListener('keydown', clavier);
  document.body.appendChild(fond);
  bFermer.focus();

  let versions;
  try {
    const r = await fetch('./Changelog?v=' + encodeURIComponent(APP_VERSION));
    if (!r.ok) throw new Error('HTTP ' + r.status);
    versions = analyserChangelog(await r.text());
    if (!versions.length) throw new Error('Changelog vide');
  } catch (e) {
    console.warn('Nouveautés indisponibles :', e);
    liste.textContent = 'Notes de version indisponibles pour le moment (vérifiez votre connexion).';
    return;
  }
  liste.textContent = '';
  let affichees = 0;
  const afficher = n => {
    for (const v of versions.slice(affichees, affichees + n)) {
      const bloc = document.createElement('section');
      bloc.className = 'notes-version';
      const h = document.createElement('h3');
      h.textContent = v.titre;
      if (v.titre === 'V' + APP_VERSION) {
        const tag = document.createElement('span');
        tag.className = 'notes-actuelle';
        tag.textContent = 'version actuelle';
        h.appendChild(tag);
      }
      const ul = document.createElement('ul');
      for (const it of v.items) { const li = document.createElement('li'); li.textContent = it; ul.appendChild(li); }
      bloc.append(h, ul);
      liste.appendChild(bloc);
    }
    affichees = Math.min(versions.length, affichees + n);
    bPlus.hidden = affichees >= versions.length;
  };
  afficher(3);
  bPlus.onclick = () => { afficher(5); };
}

// Traduit les erreurs techniques en messages utiles : ce qui s'est passé + quoi faire.
const ERREURS_LISIBLES = [
  [/Failed to fetch|NetworkError|Load failed/i, () => 'Pas de connexion — vérifiez votre réseau'],
  [/Unable to parse range:?\s*'?([^'!]+)/i, m => `Onglet « ${m[1].trim()} » introuvable dans le Google Sheet — vérifiez son nom`],
  [/exceeds grid limits/i, () => "Le Google Sheet n'a pas assez de lignes ou de colonnes — ajoutez-en dans l'onglet concerné"],
  [/Quota exceeded|RESOURCE_EXHAUSTED|HTTP 429/i, () => 'Trop de demandes envoyées à Google — réessayez dans une minute'],
  [/HTTP 401|Unauthorized|jwt expired|Session expirée/i, () => 'Session expirée — reconnectez-vous'],
  [/HTTP 403|PERMISSION_DENIED|Forbidden/i, () => "Accès refusé — vos droits ne permettent pas cette action"],
  [/HTTP 5\d\d|Internal Server Error|Erreur réseau/i, () => 'Le serveur a rencontré un problème — réessayez dans un instant'],
  [/is not defined|is not a function|Cannot read propert|of undefined|of null/i, () => "Erreur inattendue — rechargez la page ; si elle revient, prévenez votre responsable"],
];
function rendreLisible(texte) {
  for (const [re, fn] of ERREURS_LISIBLES) {
    const m = texte.match(re);
    if (!m) continue;
    console.warn('Erreur d\'origine :', texte);                     // le détail technique reste dans la console
    const debut = texte.slice(0, m.index).replace(/[\s:—-]+$/, '');  // « Export Excel : … » → on garde le contexte
    return (debut && debut.length < 40 ? debut + ' : ' : '') + fn(m);
  }
  return texte;
}

const TOAST_ETATS = { '✅':'success', '❌':'error', '⚠':'warn', '⏳':'wait' };
// Fin d'un chargement : on retire le message d'attente, sans annoncer un succès que l'écran montre déjà
function masquerAttente() {
  const t = document.getElementById('toast');
  if (t && t.dataset.etat === 'wait') t.classList.remove('show');
}
function showToast(msg,type=''){
  const brut=String(msg ?? ''), etat=TOAST_ETATS[(brut.match(/^\s*(✅|❌|⚠|⏳)/)||[])[1]] || type || '';
  const lisible = etat === 'error' || type === 'error' ? rendreLisible(sansEmoji(brut)) : sansEmoji(brut);
  const t=document.getElementById('toast');t.textContent=lisible;t.className='show '+(type||'');
  t.dataset.etat=etat;
  clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.className='',type==='error'?5000:3200);
}

// ══════════════════════════════════════════════════════════════
// ⌨️  CLAVIER INTÉGRÉ — Vente + PIN
//    Bloque le clavier natif (readonly + inputmode=none) et pilote
//    la saisie en JS. Déclenche les events 'input' pour que les
//    recalculs existants (calculerLigne, etc.) continuent de marcher.
// ══════════════════════════════════════════════════════════════
let _kbdCible = null;      // input actuellement piloté
let _kbdMode  = 'num';
let _kbdMaj   = false;
let _kbdAcc   = false;
let _kbdRemplacer   = false;   // la 1re touche remplace la valeur déjà présente (« 1 » pré-rempli : taper 3 donne 3)
let _kbdClicOuvrant = false;   // le clic qui suit l'appui d'ouverture (souris) ne doit pas refermer le clavier

const KBD_NUM   = [['1','2','3'],['4','5','6'],['7','8','9'],[',','0','⌫']];
const KBD_ALPHA = [
  ['a','z','e','r','t','y','u','i','o','p'],
  ['q','s','d','f','g','h','j','k','l','m'],
  ['⇧','w','x','c','v','b','n','⌫'],
];
const KBD_ACCENTS = ['é','è','ê','à','ç','ù','â','î','ô'];

function kbdRender() {
  // Pavé numérique
  const pad = document.getElementById('kbd-num-pad');
  if (pad) pad.innerHTML = KBD_NUM.map(ligne =>
    `<div class="kbd-row">` + ligne.map(t =>
      `<button class="kbd-key ${t==='⌫'?'del':''}" onclick="kbdTaper('${t}')">${t}</button>`
    ).join('') + `</div>`
  ).join('');

  // Pavé alphabétique
  const alpha = document.getElementById('kbd-alpha');
  if (alpha) alpha.innerHTML = KBD_ALPHA.map(ligne =>
    `<div class="kbd-row">` + ligne.map(t => {
      const cls = t==='⌫' ? 'del wide' : t==='⇧' ? `shift wide ${_kbdMaj?'on':''}` : '';
      const lbl = (t==='⇧') ? (_kbdMaj?'⬆':'⇧') : (_kbdMaj && t.length===1 && /[a-z]/.test(t) ? t.toUpperCase() : t);
      return `<button class="kbd-key ${cls}" onclick="kbdTaper('${t}')">${lbl}</button>`;
    }).join('') + `</div>`
  ).join('') +
  `<div class="kbd-row">
     <button class="kbd-key" onclick="kbdTaper('-')">-</button>
     <button class="kbd-key space" onclick="kbdTaper(' ')">espace</button>
     <button class="kbd-key ok wide" onclick="kbdValider()">OK</button>
   </div>`;

  // Accents
  const acc = document.getElementById('kbd-accents');
  if (acc) acc.innerHTML = KBD_ACCENTS.map(a =>
    `<button class="kbd-key" onclick="kbdTaper('${a}')">${a}</button>`).join('');
}

function kbdSetMode(mode) {
  _kbdMode = mode;
  document.getElementById('kbd-num').style.display   = mode==='num'   ? 'block' : 'none';
  document.getElementById('kbd-alpha').style.display = mode==='alpha' ? 'block' : 'none';
  document.getElementById('kbd-mode-num').classList.toggle('on', mode==='num');
  document.getElementById('kbd-mode-alpha').classList.toggle('on', mode==='alpha');
  document.getElementById('kbd-mode-acc').style.display = mode==='alpha' ? '' : 'none';
  if (mode !== 'alpha') { _kbdAcc = false; document.getElementById('kbd-accents').style.display = 'none'; }
  kbdRender();
}

function kbdToggleAccents() {
  _kbdAcc = !_kbdAcc;
  document.getElementById('kbd-accents').style.display = _kbdAcc ? 'flex' : 'none';
  document.getElementById('kbd-mode-acc').classList.toggle('on', _kbdAcc);
}

function kbdTaper(t) {
  if (!_kbdCible) return;
  if (t === '⇧') { _kbdMaj = !_kbdMaj; kbdRender(); return; }

  let v = _kbdCible.value || '';
  if (_kbdRemplacer && t !== '⌫') v = '';
  _kbdRemplacer = false;
  if (t === '⌫') {
    v = v.slice(0, -1);
  } else {
    let car = t;
    if (_kbdMode === 'alpha' && _kbdMaj && /[a-zà-ÿ]/.test(t)) car = t.toUpperCase();
    // Une seule virgule décimale dans les champs numériques
    if (car === ',' && /[.,]/.test(v)) return;   // le point est l'écriture interne de la virgule
    if (car === ',' && !v && _kbdCible.dataset.kbdNum === '1') v = '0';
    v += car;
    // maxlength n'est appliqué par le navigateur qu'à la saisie native
    if (_kbdCible.maxLength > 0 && v.length > _kbdCible.maxLength) return;
    if (_kbdMaj) { _kbdMaj = false; kbdRender(); }
    if (_kbdAcc) kbdToggleAccents();
  }
  kbdEcrire(v);
}

// Écrit dans le champ ET déclenche les events pour que la logique existante réagisse
function kbdEcrire(v) {
  if (!_kbdCible) return;
  // Les inputs type=number refusent la virgule → on écrit le point en interne
  const estNum = _kbdCible.dataset.kbdNum === '1';
  _kbdCible.value = estNum ? v.replace(',', '.') : v;
  _kbdCible.dispatchEvent(new Event('input',  { bubbles: true }));
  _kbdCible.dispatchEvent(new Event('change', { bubbles: true }));
}

function kbdOuvrir(input, modeInit) {
  if (!input) return;
  // Retirer le focus visuel du champ précédent
  document.querySelectorAll('.kbd-focus').forEach(e => e.classList.remove('kbd-focus'));
  // Seulement au changement de champ : kbdOuvrir est appelé plusieurs fois par appui
  if (_kbdCible !== input) _kbdRemplacer = input.dataset.kbdNum === '1' && !!input.value;
  _kbdCible = input;
  input.classList.add('kbd-focus');

  const kbd = document.getElementById('kbd');
  kbd.classList.add('open');
  document.body.classList.add('kbd-open');

  // Libellé d'aide
  const lbl = input.closest('.field')?.querySelector('label')?.textContent
            || input.getAttribute('placeholder') || '';
  const hint = document.getElementById('kbd-hint');
  if (hint) hint.textContent = lbl ? lbl.trim() : '';

  kbdSetMode(modeInit || (input.dataset.kbdNum === '1' ? 'num' : 'alpha'));

  // Faire remonter le champ au-dessus du clavier
  setTimeout(() => {
    input.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }, 60);
}

function kbdFermer() {
  const kbd = document.getElementById('kbd');
  if (kbd) kbd.classList.remove('open');
  document.body.classList.remove('kbd-open');
  document.querySelectorAll('.kbd-focus').forEach(e => e.classList.remove('kbd-focus'));
  _kbdCible = null;
}

// Touche OK : ferme le clavier et, sur l'écran de connexion, valide le PIN
function kbdValider() {
  const cible = _kbdCible;
  kbdFermer();
  if (cible?.id === 'login-pin' && cible.value) validerPin();
}

// Rend un input pilotable par le clavier intégré
function kbdAttacher(input, opts = {}) {
  if (!input || input.dataset.kbdOn === '1') return;
  input.dataset.kbdOn  = '1';
  input.dataset.kbdNum = opts.num ? '1' : '0';

  // ⚠️ type="number" ET type="password" sont notoirement peu fiables avec
  //    readonly/inputmode="none" : plusieurs navigateurs mobiles (Android/Chrome
  //    en tête) ignorent ces attributs pour ces types précis et affichent quand
  //    même leur clavier natif dédié. On repasse en type="text" : readonly y est
  //    respecté de façon universelle. Pour le PIN (password), on masque visuellement
  //    la saisie nous-mêmes via -webkit-text-security en CSS pour ne pas perdre
  //    la confidentialité de la saisie.
  // type="number", "password" ET "search" ont tous le même défaut connu :
  // readonly/inputmode="none" y sont mal respectés par certains navigateurs mobiles.
  // On les repasse systématiquement en type="text", seul type universellement fiable.
  if (['number', 'password', 'search'].includes(input.type)) {
    const etaitPassword = input.type === 'password';
    ['min','max','step'].forEach(a => {
      if (input.hasAttribute(a)) { input.dataset['kbd'+a] = input.getAttribute(a); input.removeAttribute(a); }
    });
    input.type = 'text';
    input.setAttribute('autocomplete', 'off');
    if (etaitPassword) {
      input.dataset.kbdPassword = '1';
      input.style.webkitTextSecurity = 'disc';
      input.style.textSecurity = 'disc';
    }
  }

  input.setAttribute('readonly', 'readonly');
  input.setAttribute('inputmode', 'none');
  input.style.cursor = 'pointer';
  input.style.caretColor = 'transparent';

  // ⚠️ Technique de blocage : empêcher le focus AVANT qu'il ne se produise.
  //    preventDefault() sur pointerdown/mousedown/touchstart bloque à la fois
  //    le focus natif et donc l'ouverture du clavier système, tout en laissant
  //    l'événement se propager pour qu'on ouvre notre propre clavier.
  const ouvrir = (e) => {
    e.preventDefault();          // pas de focus natif → pas de clavier système
    e.stopPropagation();
    _kbdClicOuvrant = true;
    kbdOuvrir(input, opts.num ? 'num' : 'alpha');
  };

  input.addEventListener('pointerdown', ouvrir);
  // Repli pour les navigateurs sans Pointer Events
  input.addEventListener('touchstart', ouvrir, { passive: false });
  input.addEventListener('mousedown',  ouvrir);
  // ⚠️ Dernier rempart : un .focus() appelé en JS (setTimeout, autofocus, code tiers)
  //    ouvre le clavier natif SANS passer par pointerdown — preventDefault n'y peut
  //    rien. On neutralise en retirant le focus immédiatement et en ouvrant le nôtre.
  input.addEventListener('focus', e => {
    e.target.blur();
    kbdOuvrir(input, opts.num ? 'num' : 'alpha');
  });

  // On remplace aussi la méthode .focus() de CET élément : tout appel programmatique
  // ouvrira notre clavier au lieu du clavier système, sans jamais donner le focus natif.
  input.focus = function() {
    kbdOuvrir(input, opts.num ? 'num' : 'alpha');
  };
  // .select() donne aussi le focus → même traitement que .focus()
  input.select = function() {
    kbdOuvrir(input, opts.num ? 'num' : 'alpha');
  };
}

// Attache automatiquement les champs de l'écran Vente + le PIN
function kbdInit(racine = document) {
  // PIN de connexion (type password)
  const pin = racine.querySelector?.('#login-pin') || (racine.id === 'login-pin' ? racine : null);
  if (pin) kbdAttacher(pin, { num: true });

  // ⚠️ Ne JAMAIS utiliser un sélecteur composé du type "#screen-vente input[...]"
  //    ici : quand `racine` est un sous-élément (ex: une ligne produit fraîchement
  //    créée), querySelectorAll ne trouve rien car #screen-vente n'est pas dans le
  //    sous-arbre de racine. On récupère tous les champs concernés dans `racine`
  //    (quelle qu'elle soit), puis on vérifie le contexte via `.closest()`.
  const tousLesChamps = racine.matches?.('input, select')
    ? [racine]
    : Array.from(racine.querySelectorAll('input, select'));

  tousLesChamps.forEach(champ => {
    const dansVente    = champ.closest('#screen-vente');
    const dansPaiement = champ.closest('#paiement-modal');
    const dansQtyTop10 = champ.closest('#modal-qty-top10'); // saisie rapide (mode paysage)
    if (!dansVente && !dansPaiement && !dansQtyTop10) return;

    const type = champ.type || champ.tagName.toLowerCase();
    // Champs numériques (quantité, prix, promo, CB/Esp/Autre, saisie rapide) → pavé 123
    // On reconnaît aussi par l'identifiant : certains champs sont déclarés en
    // type="text" dans le HTML pour éviter que le navigateur n'impose son clavier.
    const idNum = /^(qty|pht|promo|mqt-qty|pm-)/.test(champ.id || '');
    if (type === 'number' || idNum) { kbdAttacher(champ, { num: true }); return; }
    // Recherche produit et nom vendeur → clavier alphabétique
    if (type === 'search' || (type === 'text' && champ.id === 'v-vendeur')) {
      kbdAttacher(champ, { num: false });
    }
    // Les <select> gardent leur menu déroulant natif (pas de clavier nécessaire)
    // Le <input type="date"> garde son sélecteur natif (meilleure UX qu'un clavier custom)
  });
}

// Fermer si on touche ailleurs
// (au toucher, aucun clic ne suit l'ouverture : l'appui suivant remet le drapeau à zéro)
document.addEventListener('pointerdown', () => { _kbdClicOuvrant = false; }, true);
document.addEventListener('click', e => {
  if (_kbdClicOuvrant) { _kbdClicOuvrant = false; return; }
  if (!_kbdCible) return;
  if (e.target.closest('#kbd')) return;
  if (e.target === _kbdCible) return;
  if (e.target.dataset?.kbdOn === '1') return; // passage direct à un autre champ
  kbdFermer();
});

// Observateur : attache automatiquement le clavier aux champs créés dynamiquement
// (lignes produit ajoutées après coup, modales ouvertes plus tard…)
function kbdObserver() {
  const cibles = ['#screen-vente', '#paiement-modal', '#modal-qty-top10'];
  const obs = new MutationObserver(muts => {
    for (const m of muts) {
      for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        // Utilise kbdInit sur le nœud ajouté : couvre numérique + recherche + vendeur
        // de façon cohérente avec l'attachement initial (une seule logique, pas deux).
        kbdInit(n);
      }
    }
  });
  cibles.forEach(sel => {
    const el = document.querySelector(sel);
    if (el) obs.observe(el, { childList: true, subtree: true });
  });
}

function kbdBoot() {
  kbdRender();
  kbdInit();
  kbdObserver();

  // 🛡️ Filet global : si un champ piloté reçoit malgré tout le focus (autofill,
  //    navigation Tab, code tiers…), on le retire aussitôt et on ouvre notre clavier.
  //    Capture=true pour intercepter avant que le navigateur n'ouvre son clavier.
  document.addEventListener('focusin', e => {
    const el = e.target;
    if (el?.dataset?.kbdOn === '1') {
      el.blur();
      kbdOuvrir(el, el.dataset.kbdNum === '1' ? 'num' : 'alpha');
    }
  }, true);
  console.log('⌨️ Clavier intégré actif —',
    document.querySelectorAll('[data-kbd-on="1"]').length, 'champ(s) attaché(s)');
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', kbdBoot);
} else {
  kbdBoot(); // le DOM est déjà prêt
}



// Année du pied de page « © … Voltis Solutions » (jamais à mettre à jour à la main)
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.annee-courante').forEach(e => { e.textContent = new Date().getFullYear(); });
});
