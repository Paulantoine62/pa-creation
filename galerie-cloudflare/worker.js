/**
 * P.A. Galerie — portail clients pour P.A. Création
 * Cloudflare Workers + D1 (comptes/sélections) + R2 (photos)
 *
 * Rôles :
 *  - admin (photographe) : événements paramétrables, envoi des photos, comptes clients,
 *    codes invités, export CSV, téléchargement complet (ZIP).
 *  - client (mariés)     : connexion e-mail + mot de passe, galerie, sélection de N photos
 *    (quota album / quota tirages, comptés côté serveur), téléchargement de la sélection.
 *  - invité              : simple code, galerie + téléchargement selon le réglage de l'événement.
 *
 * Tout est vérifié CÔTÉ SERVEUR (mots de passe PBKDF2, sessions signées, quotas, accès aux fichiers).
 */

const COOKIE = "pa_gal";
const SESSION_HOURS = 24 * 14; // session de 14 jours

/* ================= Utilitaires ================= */

const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const tb64 = (s) => { const b = atob(s); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; };
function rnd(n) {
  let out = "";
  while (out.length < n) out += btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(12)))).replace(/[+/=]/g, "");
  return out.slice(0, n);
}

async function pbkdf2(pass, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, key, 256);
  return b64(bits);
}

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return b64(sig);
}

async function signToken(env, payload) {
  payload.exp = Math.floor(Date.now() / 1000) + SESSION_HOURS * 3600;
  const body = btoa(JSON.stringify(payload));
  return body + "." + await hmac(env.SESSION_SECRET, body);
}
async function readToken(env, token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  if (sig !== await hmac(env.SESSION_SECRET, body)) return null;
  try {
    const p = JSON.parse(atob(body));
    return p.exp > Date.now() / 1000 ? p : null;
  } catch { return null; }
}

function getCookie(req, name) {
  const h = req.headers.get("Cookie") || "";
  for (const part of h.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return null;
}
const cookieHeader = (val, maxAge = SESSION_HOURS * 3600) =>
  `${COOKIE}=${encodeURIComponent(val)}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax`;

const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
const html = (body, status = 200) => new Response(body, { status, headers: { "Content-Type": "text/html; charset=utf-8" } });
const redirect = (to, cookie) => new Response(null, { status: 302, headers: { Location: to, ...(cookie ? { "Set-Cookie": cookie } : {}) } });
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/* ================= Base de données ================= */

const INIT_SQL = [
  `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, pass_salt TEXT NOT NULL, pass_hash TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin','client')), event_id INTEGER, name TEXT, created TEXT DEFAULT (datetime('now')))`,
  `CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, couple TEXT NOT NULL, wedding_date TEXT, quota_album INTEGER DEFAULT 0, quota_tirages INTEGER DEFAULT 0, guest_code TEXT, guest_download INTEGER DEFAULT 1, client_download INTEGER DEFAULT 1, active INTEGER DEFAULT 1, created TEXT DEFAULT (datetime('now')))`,
  `CREATE TABLE IF NOT EXISTS photos (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, base TEXT NOT NULL, preview_key TEXT, original_key TEXT, size_preview INTEGER DEFAULT 0, size_original INTEGER DEFAULT 0, uploaded TEXT DEFAULT (datetime('now')), UNIQUE (event_id, base))`,
  `CREATE TABLE IF NOT EXISTS selections (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, user_id INTEGER NOT NULL, photo_id INTEGER NOT NULL, category TEXT NOT NULL CHECK (category IN ('album','tirages')), created TEXT DEFAULT (datetime('now')), UNIQUE (event_id, user_id, category, photo_id))`,
  `CREATE TABLE IF NOT EXISTS quotes (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER, client_name TEXT, client_email TEXT, client_phone TEXT, event_date TEXT, venue TEXT, items TEXT DEFAULT '[]', total REAL DEFAULT 0, status TEXT DEFAULT 'brouillon', notes TEXT, created TEXT DEFAULT (datetime('now')))`,
  `CREATE TABLE IF NOT EXISTS contracts (id INTEGER PRIMARY KEY AUTOINCREMENT, quote_id INTEGER, event_id INTEGER, client_name TEXT, client_email TEXT, event_date TEXT, venue TEXT, items TEXT DEFAULT '[]', total REAL DEFAULT 0, token TEXT UNIQUE, signed_name TEXT, signed_at TEXT, created TEXT DEFAULT (datetime('now')))`,
  `CREATE TABLE IF NOT EXISTS invoices (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER, client_name TEXT, client_email TEXT, event_date TEXT, venue TEXT, items TEXT DEFAULT '[]', total REAL DEFAULT 0, status TEXT DEFAULT 'brouillon', created TEXT DEFAULT (datetime('now')))`,
  `CREATE TABLE IF NOT EXISTS steps (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, k TEXT NOT NULL, done INTEGER DEFAULT 0, done_at TEXT, UNIQUE (event_id, k))`,
  `CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, user_id INTEGER, stars INTEGER DEFAULT 5, text TEXT, created TEXT DEFAULT (datetime('now')))`,
  `CREATE TABLE IF NOT EXISTS leads (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT, phone TEXT, ev_date TEXT, place TEXT, msg TEXT, status TEXT DEFAULT 'nouveau', devis_id INTEGER, event_id INTEGER, created TEXT DEFAULT (datetime('now')), ip TEXT)`,
  `CREATE TABLE IF NOT EXISTS event_files (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, name TEXT NOT NULL, key TEXT NOT NULL, size INTEGER DEFAULT 0, ctype TEXT, visible INTEGER DEFAULT 1, created TEXT DEFAULT (datetime('now')))`,
  `CREATE TABLE IF NOT EXISTS site_photos (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, caption TEXT, created TEXT DEFAULT (datetime('now')))`,
  `CREATE TABLE IF NOT EXISTS site_kv (k TEXT PRIMARY KEY, v TEXT)`,
  `CREATE TABLE IF NOT EXISTS event_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, body TEXT NOT NULL, created TEXT DEFAULT (datetime('now')))`,
];

/* Catalogue maison (aligné sur la page tarifs du site) — sert aux devis & factures */
const CATALOG = [
  { g: "Formules", items: [
    { l: "Formule Classique — préparatifs & mairie, cérémonie, photos de couple & de groupe, cocktail, galerie HD en ligne, déplacement jusqu'à 50 km offert", p: 995 },
    { l: "Formule GOLD — tout la Classique + photo de groupe au drone offerte + soirée jusqu'à la pièce montée, galerie HD en ligne, déplacement jusqu'à 50 km offert", p: 1495 },
  ] },
  { g: "Options", items: [
    { l: "Borne photo — 400 tirages (avec La Box à Souvenirs)", p: 350 },
    { l: "Borne photo seule (jusqu'à 400 tirages)", p: 250 },
    { l: "Séance photo de couple (1 h)", p: 150 },
    { l: "Heure supplémentaire le jour J", p: 100 },
    { l: "Supplément kilométrique (au-delà de 50 km offerts)", p: 0.4 },
  ] },
];
const STEP_DEFS = [["devis", "Devis & réservations"], ["contrat", "Contrat signé"], ["acompte", "Acompte reçu"], ["jourj", "Journée du mariage"], ["galerie", "Galerie livrée"], ["avis", "Votre avis"]];
const WHATS = "33672515268";
const CONTACT_MAIL = "contact@" + "pa" + "creation" + ".fr";
const GOGLE_REVIEW = "https://urls.fr/NZ9LFl";
/* --- Garde-fou stockage en ligne (R2) : plafond gratuit 10 Go, ne jamais payer --- */
const R2_LIMITE = 10_000_000_000; /* 10 Go */
let _r2usage = { at: 0, octets: 0 };
async function r2Octets(BUCKET) {
  if (Date.now() - _r2usage.at < 300000) return _r2usage.octets; /* cache 5 min */
  let octets = 0, cursor;
  try {
    do {
      const lst = await BUCKET.list({ limit: 1000, cursor });
      for (const o of lst.objects) octets += o.size;
      cursor = lst.truncated ? lst.cursor : undefined;
    } while (cursor);
    _r2usage = { at: Date.now(), octets };
  } catch { /* si list échoue, on garde la dernière valeur connue */ }
  return _r2usage.octets;
}
function goFmt(n) { return (n / 1_000_000_000).toFixed(2).replace(".", ",") + " Go"; }
async function gardeFouStockage(BUCKET, need) {
  const used = await r2Octets(BUCKET);
  if (used + (need || 0) > R2_LIMITE) {
    return `Attention : stockage en ligne saturé (${goFmt(used)} sur 10 Go, la limite gratuite Cloudflare). Supprime d'abord d'anciennes photos (onglet Site ou galerie) pour libérer de la place — rien ne sera facturé.`;
  }
  return null;
}
/* les deux prénoms des mariés à partir du nom du dossier (« Sophie & Marc Evrard »), sinon le prénom du compte */
function prenoms(ev, u) {
  const f = (ev && ev.couple) ? String(ev.couple).split("&").map(x => x.trim().split(/[\s/]+/)[0]).filter(Boolean).slice(0, 2).join(" & ") : "";
  return f || (u && u.name ? String(u.name).trim().split(/\s+/)[0] : "");
}
function tutoSteps() {
  return `<ol>
    <li><b>Avant le grand jour</b> — votre décompte « J-… » s'affiche tout en haut ; le jour passé, place aux félicitations… et à la promesse de vos photos.</li>
    <li><b>Mes documents</b> — dans le menu en haut : devis, contrat, factures. Signez en ligne, les copies signées restent rangées ici.</li>
    <li><b>La galerie</b> — dès que je publie vos photos, elles apparaissent dans « Ma galerie », classées par moments de la journée.</li>
    <li><b>Vos préférées</b> — touchez le petit cœur sur une photo. Elles se retrouvent dans « Mes favoris », et vous enregistrez où vous voulez : vos favoris, une catégorie, ou toute la galerie.</li>
    <li><b>Votre avis</b> — une fois la galerie en ligne, un lien vous guide pour laisser un avis Google ; ça m'aide énormément.</li>
    <li><b>Vos invités</b> — votre espace affiche le code à partager avec votre famille : elle verra la galerie sans créer de compte.</li>
  </ol>`;
}
/* e-mail pré-rempli envoyant au client le lien où il crée son profil */
function inviteMailLink(link) {
  const body = "Bonjour,\n\nMoi c'est Paul, votre photographe. J'ai préparé votre dossier photo.\n\nPour y accéder (devis, contrat, galerie, documents), ouvrez ce lien et choisissez vous-même votre mot de passe :\n\n" + link + "\n\nCe lien ne fonctionne qu'une fois — gardez-le précieusement. En cas de problème, répondez simplement à cet e-mail.\n\nÀ très bientôt,\nPaul — P.A. Création\nPhotographe mariage & drone · Saint-Omer (62)";
  return `mailto:?subject=${encodeURIComponent("Votre accès à votre dossier photo — P.A. Création")}&body=${encodeURIComponent(body)}`;
}
function mailLink(txt) { return `mailto:${CONTACT_MAIL}?subject=${encodeURIComponent("Dossier photo — " + txt)}&body=${encodeURIComponent(txt + "\n\n(Précisez votre nom et la date de votre événement.)\n")}`; }
function applyRemise(sub, r) { r = Math.min(90, Math.max(0, +r || 0)); return Math.round(sub * (1 - r / 100) * 100) / 100; }

function money(n) { return (Math.round(+n * 100) / 100).toLocaleString("fr-FR", { minimumFractionDigits: 0, maximumFractionDigits: 2 }) + " €"; }
function fmtSize(b) { b = +b || 0; return b > 1048576 ? (b / 1048576).toFixed(1).replace(".", ",") + " Mo" : Math.max(1, Math.round(b / 1024)) + " Ko"; }
function parseItems(j) { try { const a = JSON.parse(j || "[]"); return Array.isArray(a) ? a.map(x => ({ l: String(x.l || "").slice(0, 300), q: Math.max(1, Math.min(999, +x.q || 1)), p: Math.max(0, Math.min(1000000, +x.p || 0)) })).slice(0, 60) : []; } catch { return []; } }
function itemsTotal(items) { return items.reduce((s, x) => s + x.q * x.p, 0); }
/* lignes calculées depuis le formulaire express (formules, options, km) — identique à la création et à la modification */
function expressItems(f) {
  const kmLine = CATALOG[1].items[4].l;
  // regle d'or : des que Paul a des lignes sous les yeux (createur), CE SONT SES PRIX QUI COMPTENT,
  // meme s'il a coche une formule — la formule n'est qu'un point de depart (geste commercial possible).
  const manual = parseItems(f.items).filter(x => x.l !== kmLine);
  let items;
  if (manual.length) {
    items = manual;
  } else if (f.express) {
    items = [];
    const fo = CATALOG[0].items[f.express === "gold" ? 1 : 0];
    items.push({ l: fo.l, q: 1, p: fo.p });
    const addOpt = (key, idx) => { if (f[key]) { const it = CATALOG[1].items[idx]; items.push({ l: it.l, q: 1, p: it.p }); } };
    addOpt("opt_borne", 0); addOpt("opt_bornes", 1); addOpt("opt_seance", 2); addOpt("opt_hsup", 3);
  } else {
    items = [];
  }
  const km = Math.max(0, Math.min(2000, +f.km || 0));
  if (km > 0) { const it = CATALOG[1].items[4]; items.push({ l: it.l, q: km, p: it.p }); }
  return items;
}
function remiseFrom(f) { return Math.min(90, Math.max(0, +f.remise || 0)); }
/* compte client créé par le photographe : le client choisit lui-même son mot de passe via un lien d'activation */
async function inviteClient(email, name, eventId, email2, firstName, lastName) {
  const em = String(email || "").toLowerCase().trim();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) return null;
  const clash = await DB.prepare(`SELECT id FROM users WHERE lower(email)=? OR lower(COALESCE(email2,''))=?`).bind(em, em).first();
  if (clash) return { exists: true };
  const e2 = String(email2 || "").toLowerCase().trim();
  let e2ok = null;
  if (e2 && e2 !== em && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e2)) {
    const c2 = await DB.prepare(`SELECT id FROM users WHERE lower(email)=? OR lower(COALESCE(email2,''))=?`).bind(e2, e2).first();
    if (!c2) e2ok = e2;
  }
  const fn = String(firstName || "").trim().slice(0, 60) || null;
  const ln = String(lastName || "").trim().slice(0, 60) || null;
  const disp = String(name || "").trim().slice(0, 120) || [fn, ln].filter(Boolean).join(" ") || null;
  const tok = rnd(24);
  try {
    await DB.prepare(`INSERT INTO users (email, pass_salt, pass_hash, role, event_id, name, email2, invited, invite_token, first_name, last_name) VALUES (?,?,?,?,?,?,?,1,?,?,?)`)
      .bind(em, rnd(16), rnd(30), "client", eventId || null, disp, e2ok, tok, fn, ln).run();
    return { token: tok };
  } catch { return { exists: true }; }
}
async function setStep(db, evId, k, done) {
  if (!evId) return;
  await db.prepare(`INSERT INTO steps (event_id, k, done, done_at) VALUES (?,?,?,CASE WHEN ?=1 THEN datetime('now') ELSE NULL END)
    ON CONFLICT(event_id,k) DO UPDATE SET done=excluded.done, done_at=excluded.done_at`).bind(evId, k, done ? 1 : 0, done ? 1 : 0).run();
}
/* devis validé (signé/accepté) -> le contrat naît tout seul s'il n'existe pas encore */
async function ensureContractForQuote(q) {
  if (!q) return null;
  const ex = await DB.prepare(`SELECT id FROM contracts WHERE quote_id=? ORDER BY id DESC LIMIT 1`).bind(q.id).first();
  if (ex) return ex.id;
  const r = await DB.prepare(`INSERT INTO contracts (quote_id, event_id, client_name, client_email, phone, event_date, venue, acompte_pct, items, total, token, address) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
    .bind(q.id, q.event_id, q.client_name, q.client_email, q.client_phone || null, q.event_date || null, q.venue || null, 20, q.items, q.total || itemsTotal(parseItems(q.items)), rnd(12), q.address || null).run();
  return r.meta.last_row_id;
}
/* copie signée rangée dans le dossier R2 de l'événement */
async function archiveSignedDoc(kind, x, bodyHtml) {
  try {
    const ref = kind === "c" ? `CONTRAT-${String(x.id).padStart(3, "0")}` : `DEV-${(x.created || "").slice(0, 4)}-${String(x.id).padStart(3, "0")}`;
    const key = `dossiers/evenement-${x.event_id || "hors-dossier"}/${ref}-signe.html`;
    await BUCKET.put(key, bodyHtml, { httpMetadata: { contentType: "text/html; charset=utf-8" } });
    return key;
  } catch { return null; }
}

let dbReady = false;
async function ensureDb(env) {
  if (dbReady) return;
  await env.DB.batch(INIT_SQL.map(sql => env.DB.prepare(sql)));
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN welcome TEXT`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN cover_photo_id INTEGER`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN prep_json TEXT`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN published INTEGER DEFAULT 0`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE photos ADD COLUMN categorie TEXT`).run(); } catch { }
  for (const col of ["address TEXT", "phone TEXT", "duree TEXT", "start_t TEXT", "end_t TEXT", "acompte_pct INTEGER DEFAULT 20", "balance_due TEXT", "signed_key TEXT"]) {
    try { await env.DB.prepare(`ALTER TABLE contracts ADD COLUMN ${col}`).run(); } catch { }
  }
  for (const col of ["phone TEXT", "email2 TEXT", "phone2 TEXT", "invited INTEGER DEFAULT 0", "invite_token TEXT", "first_name TEXT", "last_name TEXT", "first2 TEXT", "last2 TEXT", "address TEXT"]) {
    try { await env.DB.prepare(`ALTER TABLE users ADD COLUMN ${col}`).run(); } catch { }
  }
  for (const col of ["client_email2 TEXT", "client_phone2 TEXT", "token TEXT", "signed_name TEXT", "signed_at TEXT", "signed_key TEXT", "remise REAL DEFAULT 0", "first1 TEXT", "name1 TEXT", "first2 TEXT", "name2 TEXT"]) {
    try { await env.DB.prepare(`ALTER TABLE quotes ADD COLUMN ${col}`).run(); } catch { }
  }
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN facture_demandee TEXT`).run(); } catch { }
  try { await env.DB.prepare(`CREATE TABLE IF NOT EXISTS favorites (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, user_id INTEGER NOT NULL, photo_id INTEGER NOT NULL, created TEXT DEFAULT (datetime('now')), UNIQUE (user_id, photo_id))`).run(); } catch { }
  try { await env.DB.prepare(`CREATE TABLE IF NOT EXISTS photo_cats (id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, name TEXT NOT NULL, created TEXT DEFAULT (datetime('now')), UNIQUE (event_id, name))`).run(); } catch { }
  try { await env.DB.prepare(`CREATE TABLE IF NOT EXISTS cat_models (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, cats TEXT NOT NULL, created TEXT DEFAULT (datetime('now')))`)  .run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE site_photos ADD COLUMN album TEXT`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN acompte REAL DEFAULT 0`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE site_photos ADD COLUMN visible INTEGER DEFAULT 1`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE quotes ADD COLUMN relance1 TEXT`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE quotes ADD COLUMN relance2 TEXT`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE quotes ADD COLUMN address TEXT`).run(); } catch { }
  for (const col of ["first1 TEXT", "name1 TEXT", "first2 TEXT", "name2 TEXT", "address TEXT"]) { try { await env.DB.prepare(`ALTER TABLE leads ADD COLUMN ${col}`).run(); } catch { } }
  try { await env.DB.prepare(`CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE quotes ADD COLUMN paid_amount REAL`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE quotes ADD COLUMN paid_at TEXT`).run(); } catch { }
  try { await env.DB.prepare(`CREATE TABLE IF NOT EXISTS rdvs (id INTEGER PRIMARY KEY, quote_id INTEGER, client_email TEXT, client_name TEXT, slot TEXT, status TEXT DEFAULT 'demandé', token TEXT, key TEXT, created TEXT DEFAULT (datetime('now')))`).run(); } catch { }
  try { await env.DB.prepare(`UPDATE site_photos SET album = replace(album, char(157), char(45)) WHERE album LIKE '%' || char(157) || '%'`).run(); } catch { }
  try { await env.DB.prepare(`UPDATE agenda SET notes = replace(notes, char(157), char(45)) WHERE notes LIKE '%' || char(157) || '%'`).run(); } catch { }
  try {
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS agenda (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      adate TEXT, client TEXT, lieu TEXT, notes TEXT,
      tarif REAL DEFAULT 0, acompte REAL DEFAULT 0, borne REAL DEFAULT 0,
      statut TEXT DEFAULT '', declare REAL DEFAULT 0,
      event_id INTEGER, source TEXT DEFAULT 'manuel',
      created TEXT DEFAULT (datetime('now')))`).run();
  } catch { }
  try {
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS social_posts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      reseau TEXT DEFAULT 'instagram', caption TEXT DEFAULT '', hashtags TEXT DEFAULT '',
      photos TEXT DEFAULT '', planned_at TEXT, statut TEXT DEFAULT 'programme',
      published_at TEXT, created TEXT DEFAULT (datetime('now')))`)

      .run();  } catch { }
  try { await env.DB.prepare(`CREATE TABLE IF NOT EXISTS stats_day (d TEXT PRIMARY KEY, hits INTEGER DEFAULT 0)`).run(); } catch { }
  try {
    const noTok = await env.DB.prepare(`SELECT id FROM quotes WHERE token IS NULL`).all();
    for (const row of noTok.results) await env.DB.prepare(`UPDATE quotes SET token=? WHERE id=?`).bind(rnd(12), row.id).run();
  } catch { }
  const admin = await env.DB.prepare(`SELECT id FROM users WHERE role='admin' LIMIT 1`).first();
  if (!admin && env.ADMIN_EMAIL && env.ADMIN_INIT_PASSWORD) {
    const salt = rnd(16);
    await env.DB.prepare(`INSERT INTO users (email, pass_salt, pass_hash, role) VALUES (?, ?, ?, 'admin')`)
      .bind(env.ADMIN_EMAIL, salt, await pbkdf2(env.ADMIN_INIT_PASSWORD, salt)).run();
  }
  dbReady = true;
}

async function login(env, email, password) {
  const em = String(email).toLowerCase().trim();
  const u = await env.DB.prepare(`SELECT * FROM users WHERE lower(email)=? OR lower(COALESCE(email2,''))=?`).bind(em, em).first();
  if (!u) return null;
  return (await pbkdf2(password, u.pass_salt)) === u.pass_hash ? u : null;
}
/* les deux e-mails d'un même compte (les 2 mariés) */
function emailsOf(u) {
  const a = [];
  if (u && u.email) a.push(String(u.email).toLowerCase());
  if (u && u.email2) a.push(String(u.email2).toLowerCase());
  return a;
}
function docMatchesUser(x, u) {
  if (!x) return false;
  const ems = emailsOf(u);
  const e1 = String(x.client_email || "").toLowerCase(), e2 = String(x.client_email2 || "").toLowerCase();
  return (e1 && ems.includes(e1)) || (e2 && ems.includes(e2));
}

async function session(req, env) {
  const p = await readToken(env, getCookie(req, COOKIE));
  if (!p) return null;
  if (p.g) { // invité
    const ev = await env.DB.prepare(`SELECT * FROM events WHERE id=? AND active=1 AND guest_code IS NOT NULL AND guest_code<>''`).bind(p.g).first();
    return ev ? { role: "guest", event: ev } : null;
  }
  const u = await env.DB.prepare(`SELECT * FROM users WHERE id=?`).bind(p.u).first();
  if (!u) return null;
  let event = null;
  if (u.event_id) event = await env.DB.prepare(`SELECT * FROM events WHERE id=? AND active=1`).bind(u.event_id).first();
  return { role: u.role, user: u, event };
}

/* ================= Pages ================= */

const SITE_HOME = "https://www." + "pa" + "creation" + ".fr/";
function initialsOf(u) {
  const src = (u && (u.first_name || u.name)) || (u && u.email ? String(u.email).split("@")[0] : "") || "";
  const parts = src.replace(/[^\p{L}\p{N} '-]+/gu, " ").trim().split(/[\s-]+/).filter(Boolean);
  if (!parts.length) return "?";
  return (parts[0][0] + (parts[1] ? parts[1][0] : "")).toUpperCase();
}
function layout(title, body, opts = {}) {
  const av = opts.avatar || (opts.nav === ADMIN_NAV ? `<span class="avatar avatar--logo" title="P.A. Création"><img src="${SITE_HOME}assets/img/logo-diaphragme.png" alt=""></span>` : "");
  const logoutHtml = opts.logout ? `<form method="post" action="/logout" style="margin:0"><button class="btn ghost small" formmethod="post">Déconnexion</button></form>` : "";
  const isAdm = opts.nav === ADMIN_NAV;
  const snavHtml = isAdm ? `<aside class="snav"><a class="brand snav-brand" href="/admin"><img src="${SITE_HOME}assets/img/logo-diaphragme.png" alt="">P.A. Création</a><nav class="snavlist">${opts.nav}</nav>${logoutHtml}</aside>` : "";
  return `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>P.A. Création — ${esc(title)}</title>
<meta property="og:site_name" content="P.A. Création">
<meta name="application-name" content="P.A. Création">
<meta name="robots" content="noindex">
<link rel="icon" type="image/png" href="https://www.pacreation.fr/assets/img/logo-diaphragme.png">
<style>
:root{--bg:#faf6f0;--ink:#231c16;--muted:#6f675e;--acc:#c9a24b;--acc2:#a9843c;--line:#e5dccf;--card:#fff;--blue:#3d6a8f;--r:12px;--sh:0 8px 24px rgba(38,34,30,.08)}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"Segoe UI",Roboto,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.55;font-size:15.5px}
a{color:var(--acc2)}h1,h2,h3{font-family:Georgia,serif;margin:.2em 0 .5em}
.wrap{max-width:1200px;margin:0 auto;padding:0 1rem}
header.top{background:rgba(250,246,240,.95);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20}
header.top .wrap{display:flex;align-items:center;gap:1rem;min-height:60px;flex-wrap:wrap}
@media (max-width:640px){header.top .wrap{gap:.55rem}.headright{min-width:0}.headright .btn.small{padding:.4rem .65rem;font-size:.72rem}.brand img{width:30px;height:30px}}
.brand{display:flex;gap:.6rem;align-items:center;font-family:Georgia,serif;font-weight:700;font-size:1.1rem;color:var(--ink);text-decoration:none;white-space:nowrap}
.brand img{width:36px;height:36px;border-radius:50%}
.brand-sub{font-family:-apple-system,"Segoe UI",Roboto,Arial,sans-serif;font-size:.72rem;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);border-left:1px solid var(--line);padding-left:.7rem;margin-left:.15rem}
@media (max-width:520px){.brand-sub{display:none}}
.headright{display:inline-flex;gap:.7rem;align-items:center;flex-wrap:nowrap;justify-content:flex-end}
header.top .headright .btn.small{padding:.4rem .62rem;font-size:.76rem;white-space:nowrap}
@media (max-width:1180px){header.top .headright{gap:.4rem}header.top .headright .btn.small{padding:.34rem .5rem;font-size:.7rem}}
header.top .headright{min-width:0}
header.top .mn{display:flex;align-items:center;gap:.45rem;flex-wrap:wrap;order:99;flex-basis:100%;justify-content:flex-start;padding:.05rem 0 .6rem;border-top:1px solid var(--line);margin-top:.15rem}
header.top .mn>*{flex:0 0 auto}
aside.snav{display:none;position:fixed;top:0;left:0;bottom:0;width:230px;background:#fffdf9;border-right:1px solid var(--line);padding:1.1rem .9rem;overflow-y:auto;z-index:25;flex-direction:column;gap:.4rem}
aside.snav .snavlist{display:flex;flex-direction:column;gap:.4rem}
aside.snav a.btn{display:block;text-align:left;width:100%;text-transform:uppercase;letter-spacing:.09em;font-size:.72rem;padding:.52rem .7rem;border-radius:8px}
aside.snav form{margin:.6rem 0 0}
aside.snav form .btn{width:100%}
aside.snav .snav-brand{font-size:.98rem;margin-bottom:.7rem}
@media (min-width:981px){body.has-snav{padding-left:230px}body.has-snav aside.snav{display:flex}body.has-snav header.top .mn{display:none}}
.mnav-toggle{display:none;background:none;border:0;padding:.55rem .4rem;cursor:pointer;flex:0 0 auto}
.mnav-toggle span{display:block;width:24px;height:2.5px;background:var(--ink);margin:4.5px 0;border-radius:2px}
.mnav-drop{display:none}
@media (max-width:980px){
  .mnav-toggle{display:block}
  .headright .mn{display:none}
  .mnav-drop{position:absolute;top:100%;left:0;right:0;background:rgba(250,246,240,.98);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);box-shadow:var(--sh);padding:.7rem 1rem 1rem;flex-direction:column;gap:.55rem;align-items:stretch;z-index:25}
  .mnav-drop.open{display:flex}
  .mnav-drop .btn{display:block;text-align:center;width:100%}
  .mnav-drop form{margin:0}
}
.mn .subcat{display:none}
.mnav-drop a.subcat{display:block;padding:.32rem 0 .32rem 1.1rem;margin-left:.35rem;border-left:2px solid var(--line);color:var(--acc2);text-decoration:none;font-weight:600;font-size:.88rem}
.cover-hero .cd{display:inline-block;background:var(--acc);color:#1d1a17;border-radius:999px;padding:.18rem .8rem;font-weight:800;font-size:1rem;vertical-align:middle;box-shadow:0 2px 8px rgba(0,0,0,.25)}
.cover-hero .cdsub{font-size:.85em;font-weight:500;opacity:.92;margin-top:.35rem}
.avatar{width:32px;height:32px;border-radius:50%;background:#fbf4e4;border:1.5px solid var(--acc);display:inline-flex;align-items:center;justify-content:center;font-weight:800;font-size:.8rem;color:var(--acc2);flex:0 0 auto}
.avatar--logo{background:#fff;padding:0}
.avatar img{width:26px;height:26px;border-radius:50%;display:block}
.spacer{flex:1}
.btn{display:inline-block;border:0;cursor:pointer;font:inherit;font-weight:700;padding:.6rem 1.15rem;border-radius:4px;background:var(--acc);color:#fff;text-decoration:none;text-transform:uppercase;letter-spacing:.12em;font-size:.8rem;transition:.2s}
.btn:hover{background:var(--ink)}
.btn.ghost{background:transparent;border:1.5px solid var(--ink);color:var(--ink)}
.btn.ghost:hover{background:var(--ink);color:#fff}
.btn.small{padding:.38rem .75rem;font-size:.72rem}
td.rowacts{white-space:normal}.rowacts .btn.small{margin:.18rem .12rem}.rowacts form{display:inline;margin:0}
.badge{text-transform:uppercase;letter-spacing:.08em;font-size:.7rem}
h1,h2,h3{letter-spacing:.01em}
.welcome{border-left:3px solid var(--acc);background:#fbf7ef;padding:.9rem 1.1rem;border-radius:0 10px 10px 0;font-style:italic;color:#4a4238;margin:0 0 1.1rem}
#lb{position:fixed;inset:0;background:rgba(20,16,12,.95);z-index:60;display:none;align-items:center;justify-content:center}
#lb.on{display:flex}
#lb img{max-width:92vw;max-height:84vh;border-radius:4px;box-shadow:0 20px 60px rgba(0,0,0,.55)}
#lb .navig{position:absolute;top:50%;transform:translateY(-50%);border:0;background:rgba(255,255,255,.12);color:#fff;font-size:1.9rem;width:50px;height:76px;cursor:pointer;border-radius:8px;line-height:1}
#lb .navig:hover{background:var(--acc)}
#lb .prev{left:12px}#lb .next{right:12px}
#lb .lbbar{position:absolute;top:14px;left:0;right:0;text-align:center;color:#e9dfcd;font-size:.9rem;letter-spacing:.1em;text-transform:uppercase}
#lb .close{position:absolute;top:8px;right:16px;background:none;border:0;color:#fff;font-size:2rem;cursor:pointer;line-height:1}
#lb .close:hover{color:var(--acc)}
.cell{cursor:zoom-in}
.pman{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:.6rem;position:relative;user-select:none}
.pcell{position:relative;border:2px solid transparent;border-radius:8px;overflow:hidden;cursor:pointer;background:#eee;line-height:0}
.pcell.sel{border-color:var(--acc);box-shadow:0 0 0 2px #f6ecd8}
.pcell img{width:100%;aspect-ratio:3/2;object-fit:cover;display:block}
.pch{position:absolute;top:6px;left:6px;z-index:2;background:rgba(255,255,255,.88);border-radius:6px;padding:2px 5px;line-height:1;margin:0}
.covform{position:absolute;top:5px;right:5px;z-index:3;margin:0;line-height:0}
.covflag{padding:.2rem .5rem;font-size:.62rem;font-weight:800;letter-spacing:.1em;border-radius:5px;border:1px solid rgba(0,0,0,.2);background:rgba(255,255,255,.9);color:#6b5836;cursor:pointer;line-height:1}
.covflag.on{background:#f2c94c;border-color:#c9971c;color:#3f2f00}
.covflag:hover{outline:2px solid var(--acc)}
.marquee{position:fixed;border:1.5px dashed var(--acc);background:rgba(201,162,75,.14);z-index:90;pointer-events:none}
.chip-cat{border:1.5px solid var(--line);background:#fff;border-radius:999px;padding:.35rem .85rem;font-size:.78rem;font-weight:700;cursor:pointer}
.chip-cat:hover{border-color:var(--acc)}
.chip-cat.dragover{background:#f6ecd8;border-color:var(--acc);transform:scale(1.06)}
.selbar{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;background:#fbf4e4;border:1px solid var(--acc);border-radius:10px;padding:.6rem .9rem;margin:.8rem 0}
.selbar label{display:flex;gap:.3rem;align-items:center;font-size:.85rem}
.f-cat{border:1px solid var(--line);background:#fff;border-radius:999px;padding:.25rem .7rem;font-size:.75rem;cursor:pointer}
.f-cat.on{background:var(--ink);color:#fff;border-color:var(--ink)}
.secat{font-size:1.05rem;letter-spacing:.12em;text-transform:uppercase;color:var(--acc2);margin:1.6rem 0 .7rem;display:flex;align-items:center;gap:.7rem}
.secat::after{content:"";flex:1;height:1px;background:var(--line)}
.tabs{display:flex;gap:.5rem;flex-wrap:wrap;margin:0 0 1.2rem;border-bottom:1px solid var(--line);padding-bottom:.8rem}
.tabs button{border:1px solid var(--line);background:#fff;border-radius:999px;padding:.45rem 1.15rem;font-weight:700;font-size:.84rem;cursor:pointer;letter-spacing:.02em}
.tabs button:hover{border-color:var(--acc)}
.tabs button.on{background:var(--ink);border-color:var(--ink);color:#fff}
.tabpanel[hidden]{display:none}
.pmanwrap{display:block}
.psec{margin-bottom:.4rem}
.pcathead{font-size:.92rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--acc2);margin:1.1rem 0 .5rem;display:flex;gap:.5rem;align-items:baseline}
.chip-cat .cc{background:var(--ink);color:#fff;border-radius:999px;font-size:.68rem;padding:.05rem .45rem;margin-left:.2rem}
.chip-cat .ccx{margin-left:.35rem;color:var(--muted);font-weight:800;cursor:pointer;padding:0 .15rem}
.chip-cat .ccx:hover{color:#c0392b}
.favbtn{position:absolute;top:6px;left:6px;width:34px;height:34px;border-radius:50%;border:0;background:rgba(255,255,255,.9);color:#777;font-size:1.1rem;line-height:1;cursor:pointer;box-shadow:0 1px 5px rgba(0,0,0,.2);z-index:2}
.favbtn.on{color:#e0245e;background:#fff}
.favbtn:active{transform:scale(1.15)}
.secat .dlcat{margin-left:auto;font-size:.72rem;font-weight:700;letter-spacing:.04em;text-transform:none;color:var(--acc2);border:1.5px solid var(--line);border-radius:999px;padding:.25rem .7rem;text-decoration:none;background:#fff}
.secat .dlcat:hover{border-color:var(--acc)}
.dlbar{position:sticky;top:54px;z-index:22;display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;margin:.9rem 0 .3rem;padding:.55rem .5rem;background:rgba(250,246,240,.96);backdrop-filter:blur(6px);border:1px solid var(--line);border-radius:12px;box-shadow:0 4px 14px rgba(0,0,0,.06)}
@media (max-width:640px){.dlbar{top:50px;padding:.45rem .4rem;gap:.4rem}.dlbar .btn.small{padding:.4rem .6rem;font-size:.74rem}}
html,body{max-width:100%;overflow-x:hidden}
#docs,#devis,#contrat,#facture,#pieces,#pieces *,#avis{scroll-margin-top:130px}
@media (max-width:640px){
  .card{padding:1rem .85rem}
  .card table{display:block;overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}
  .card table th,.card table td{padding:.45rem .5rem;font-size:.83rem}
  .card table .btn.small{padding:.35rem .55rem;font-size:.72rem;white-space:nowrap}
  .wrap{overflow-wrap:break-word}
  .cover-hero .legende{font-size:1.15rem;padding:1.8rem 1rem .8rem}
}
.tl{display:flex;margin-top:1rem}
.tl .tstep{flex:1;text-align:center;position:relative;font-size:.76rem;font-weight:600;color:var(--muted)}
.tl .tstep::before{content:"";position:absolute;top:9px;left:-50%;width:100%;height:2px;background:var(--line);z-index:0}
.tl .tstep:first-child::before{display:none}
.tl .dot{width:18px;height:18px;border-radius:50%;background:var(--line);margin:0 auto .35rem;position:relative;z-index:1;border:2px solid var(--bg)}
.tl .tstep.done{color:var(--ink)}
.tl .tstep.done .dot{background:var(--acc)}
.tl .tstep.done::before{background:var(--acc)}
.tl .tstep.done .dot::after{content:"✓";position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:#fff;font-size:.68rem;font-weight:800;line-height:1}
.tl .tstep.now{color:var(--ink)}
.tl .tstep.now .dot{background:#fff;border:3px solid var(--acc);box-shadow:0 0 0 4px #fbf4e4;animation:pulse 1.8s ease-out infinite}
.tl .tstep.now::before{background:var(--acc)}
@keyframes pulse{0%{box-shadow:0 0 0 3px #fbf4e4}70%{box-shadow:0 0 0 8px rgba(201,162,75,.15)}100%{box-shadow:0 0 0 3px #fbf4e4}}
@media (max-width:640px){.tl{flex-wrap:wrap;gap:.6rem 0}.tl .tstep{flex:1 0 33%;font-size:.68rem}}
.livetest{position:sticky;bottom:.6rem;background:#fff;border:1.5px solid var(--acc);border-radius:12px;box-shadow:var(--sh);padding:.7rem 1.1rem;display:flex;gap:1rem;align-items:baseline;flex-wrap:wrap;margin-top:1rem}
.livetest b{font-family:Georgia,serif;font-size:1.5rem}
.itemrow td{padding:.3rem .4rem}
.itemrow input,.itemrow select{padding:.35rem .5rem;font-size:.85rem}
.qtab{width:100%}
.doclink{white-space:nowrap}
#pop,#popav,#tutopop{position:fixed;inset:0;background:rgba(35,28,22,.58);z-index:70;display:flex;align-items:center;justify-content:center;padding:1rem}
#pop .box,#popav .box,#tutopop .box{background:#fff;max-width:460px;width:100%;border-radius:14px;padding:1.7rem 1.5rem;text-align:center;box-shadow:0 24px 60px rgba(0,0,0,.35);max-height:88vh;overflow-y:auto}
#pop h2,#popav h2,#tutopop h2{font-size:1.35rem;margin:0 0 .5rem}
#pop .obj{display:inline-block;background:#fbf4e4;border:1px solid var(--acc);color:#7a5a1e;border-radius:999px;padding:.4rem 1rem;font-weight:700;margin:.4rem .15rem}
#tutopop ol,#tutopop ul{margin:.6rem 0 1rem;padding-left:1.3rem;text-align:left;font-size:.92rem;line-height:1.55}
#tutopop li{margin:.5rem 0}
.cover-hero{position:relative;border-radius:var(--r);overflow:hidden;margin-bottom:1.2rem;box-shadow:var(--sh)}
.cover-hero img{width:100%;max-height:340px;object-fit:cover;display:block}
.cover-hero .legende{position:absolute;left:0;right:0;bottom:0;padding:2.2rem 1.3rem .9rem;background:linear-gradient(transparent,rgba(20,16,12,.82));color:#fff;font-family:Georgia,serif;font-size:1.55rem;letter-spacing:.02em}
.cover-hero--plain{min-height:210px;display:flex;align-items:flex-end;background:#201b16 url("https://galerie.pacreation.fr/site-photo/450") center/cover}
.cover-hero--plain .legende{position:static;width:100%}
.covergrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(104px,1fr));gap:.5rem;max-height:280px;overflow:auto;padding:.2rem}
.covergrid form{margin:0}
.covergrid button{padding:0;border:2px solid transparent;border-radius:8px;overflow:hidden;cursor:pointer;background:none;line-height:0;width:100%}
.covergrid button:hover{border-color:var(--line)}
.covergrid .on{border-color:var(--acc);box-shadow:0 0 0 2px #fff inset}
.covergrid img{width:100%;aspect-ratio:3/2;object-fit:cover;display:block}
.pill{display:inline-block;border-radius:999px;padding:.14rem .8rem;font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.08em;background:#efe9df;color:#7a6c58}
.pill.ok{background:#e8f3e6;color:#2c6e35}
.pill.pub{background:#e8f3e6;color:#2c6e35}
.pill.draft{background:#efe9df;color:#7a6c58}
.btn.danger{background:#b3402e}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--sh);padding:1.3rem;margin-bottom:1.2rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:.8rem}
.cell{position:relative;border-radius:var(--r);overflow:hidden;background:#eee}
.cell img{width:100%;display:block;aspect-ratio:3/2;object-fit:cover}
.cell .tick{position:absolute;top:8px;left:8px;right:8px;display:flex;gap:6px}
.cell .tick button{flex:1;border:0;border-radius:8px;padding:.3rem .2rem;font-size:.75rem;font-weight:700;cursor:pointer;background:rgba(255,255,255,.88);color:var(--ink)}
.cell .tick button.on-album{background:var(--acc);color:#fff}
.cell .tick button.on-tirages{background:var(--blue);color:#fff}
.badge{display:inline-block;background:var(--acc);color:#fff;border-radius:999px;padding:.15rem .7rem;font-size:.8rem;font-weight:700}
.badge.blue{background:var(--blue)}
input,select,textarea{font:inherit;padding:.6rem .75rem;border:1px solid var(--line);border-radius:8px;background:#fff;width:100%}
@media (max-width:640px){input,select,textarea{font-size:16px}}
label{font-weight:600;font-size:.88rem;display:block;margin:.7rem 0 .25rem}
.row{display:flex;gap:.8rem;flex-wrap:wrap;align-items:end}
.row>*{flex:1;min-width:150px}
table{width:100%;border-collapse:collapse;font-size:.92rem}
td,th{padding:.5rem .6rem;border-bottom:1px solid var(--line);text-align:left}
.muted{color:var(--muted);font-size:.9rem}
.center{text-align:center}
.hero-login{min-height:72vh;display:flex;align-items:center;background:#201b16 url("https://galerie.pacreation.fr/site-photo/450") center/cover;position:relative}
.hero-login::after{content:"";position:absolute;inset:0;background:rgba(20,15,10,.55)}
.hero-login .card{position:relative;z-index:1;max-width:420px;margin:2rem auto}
.hero-login h1{color:var(--ink)}
.tabbtns{display:flex;gap:.4rem;margin-bottom:1rem}
.tabbtns button{flex:1;border:1px solid var(--line);background:#fff;border-radius:999px;padding:.5rem;cursor:pointer;font-weight:600}
.tabbtns button.on{background:var(--acc);color:#fff;border-color:var(--acc)}
.counters{display:flex;gap:.6rem;flex-wrap:wrap;align-items:center}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--ink);color:#fff;padding:.7rem 1.3rem;border-radius:999px;opacity:0;transition:.3s;z-index:50;pointer-events:none}
#toast.show{opacity:1}
.bar{height:8px;border-radius:999px;background:var(--line);overflow:hidden;margin-top:.5rem;display:none}
.bar i{display:block;height:100%;background:var(--acc);width:0;transition:width .2s}
</style></head><body${isAdm ? " class=\"has-snav\"" : ""}>
${snavHtml}<header class="top"><div class="wrap">
<a class="brand" href="${SITE_HOME}"><img src="${SITE_HOME}assets/img/logo-diaphragme.png" alt="">P.A. Création${title && title !== "Portail" ? `<span class="brand-sub">${esc(String(title).replace(/ \d+.*$/, ""))}</span>` : ""}</a>
<span class="spacer"></span><span class="headright">${av}<span class="mn">${opts.nav || `<span class="muted">${esc(opts.who || "")}</span>`}${logoutHtml}</span></span>${(opts.nav || opts.logout) ? `<button class="mnav-toggle" aria-label="Ouvrir le menu" aria-expanded="false" onclick="var d=document.getElementById('mnav');if(d){d.classList.toggle('open');this.setAttribute('aria-expanded',String(d.classList.contains('open')))}"><span></span><span></span><span></span></button>` : ""}
</div>${(opts.nav || opts.logout) ? `<nav class="mnav-drop" id="mnav">${opts.nav || ""}${logoutHtml}</nav>` : ""}</header>
${body}
<footer style="border-top:1px solid var(--line);padding:1rem;text-align:center;font-size:.8rem" class="muted"><a href="/legal">Mentions légales &amp; confidentialité</a> · SSL · Hébergement UE</footer>
<div id="toast"></div>
<script>
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');clearTimeout(t._x);t._x=setTimeout(()=>t.classList.remove('show'),2600)}
async function post(url,data){const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'fetch'},body:JSON.stringify(data)});const j=await r.json().catch(()=>({ok:r.ok}));if(!r.ok)throw new Error(j.error||'Erreur');return j}
try{var _sk="sy:"+location.pathname+location.search;var _sv=sessionStorage.getItem(_sk);if(_sv!==null){sessionStorage.removeItem(_sk);var _pa=_sv.split(",");if(Date.now()-+_pa[0]<15000){addEventListener("load",function(){scrollTo(0,parseInt(_pa[1],10)||0);});}}document.addEventListener("submit",function(e){try{if(e.target&&e.target.tagName==="FORM")sessionStorage.setItem(_sk,Date.now()+","+scrollY);}catch(_){}});}catch(_){}
document.addEventListener("DOMContentLoaded",function(){var best=null,bl=0;document.querySelectorAll("header.top a.btn,aside.snav a.btn").forEach(function(a){try{var p=new URL(a.href).pathname;if(location.pathname===p||location.pathname.indexOf(p+"/")===0){if(p.length>bl){best=a;bl=p.length;}}}catch(_){}});if(best){best.style.boxShadow="inset 0 -3px 0 var(--acc)";best.style.color="var(--acc2)";}});
(function(){
  var box=null, cur=null, tm=null;
  function close(){ if(box) box.style.display="none"; }
  function place(inp){
    if(!box){ box=document.createElement("div"); box.style.cssText="position:fixed;z-index:40;background:#fff;border:1px solid var(--line);border-radius:8px;box-shadow:0 8px 24px rgba(38,34,30,.18);max-height:230px;overflow:auto;display:none"; document.body.appendChild(box);
      box.addEventListener("mousedown",function(ev){ var it=ev.target.closest("[data-val]"); if(it&&cur){ cur.value=it.getAttribute("data-val"); close(); } ev.preventDefault(); }); }
  }
  document.addEventListener("input",function(e){
    var el=e.target;
    if(!el.getAttribute||el.getAttribute("data-addr")!=="1") return;
    cur=el; var q=el.value.trim(); clearTimeout(tm);
    if(q.length<3){ close(); return; }
    tm=setTimeout(function(){
      fetch("https://api-adresse.data.gouv.fr/search/?q="+encodeURIComponent(q)+"&limit=6&autocomplete=1")
      .then(function(r){ return r.ok?r.json():{features:[]}; })
      .then(function(j){
        var f=(j&&j.features)||[];
        if(!f.length){ close(); return; }
        place(cur); box.replaceChildren();
        f.slice(0,6).forEach(function(x){
          var d=document.createElement("div");
          d.textContent=x.properties.label; d.setAttribute("data-val",x.properties.label);
          d.style.cssText="padding:.5rem .8rem;cursor:pointer;font-size:.9rem;border-bottom:1px solid var(--line)";
          d.onmouseenter=function(){ d.style.background="#fbf4e4"; }; d.onmouseleave=function(){ d.style.background=""; };
          box.appendChild(d);
        });
        var b=cur.getBoundingClientRect();
        box.style.left=b.left+"px"; box.style.top=(b.bottom+2)+"px"; box.style.width=Math.max(b.width,260)+"px"; box.style.display="block";
      }).catch(function(){});
    },320);
  });
  document.addEventListener("click",function(e){ if(box&&e.target!==cur&&(!box.contains||!box.contains(e.target))) close(); },true);
  document.addEventListener("submit",close);
})();
</script>
</body></html>`;
}

/* ============ Portail : invité + client en grand, photographe en discret ============ */
function portalPage(msg) {
  return layout("Portail", `
<section class="hero-login" style="min-height:88vh"><div class="wrap" style="position:relative;z-index:1;padding:3rem 1rem;display:flex;flex-direction:column;min-height:82vh">
  ${msg ? `<p class="center" style="margin:0 0 1rem"><span class="card" style="display:inline-block;padding:.6rem 1.2rem;color:#b3402e;font-weight:600">${esc(msg)}</span></p>` : ""}
  <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(280px,100%),1fr));gap:1.2rem;max-width:880px;margin:auto;width:100%">
    <div class="card" style="padding:2rem 1.8rem">
      <h3 style="font-size:1.25rem;margin:0 0 .4rem">Vous êtes invité</h3>
      <p class="muted" style="margin:0 0 1.1rem">Entrez le code que vous ont transmis les mariés.</p>
      <form method="post" action="/guest"><input name="code" placeholder="Code d'accès" style="text-transform:uppercase;letter-spacing:.2em;font-weight:700" required autocomplete="off"><p style="margin:.9rem 0 0"><button class="btn" style="width:100%">Accéder à la galerie</button></p></form>
    </div>
    <div class="card" style="padding:2rem 1.8rem">
      <h3 style="font-size:1.25rem;margin:0 0 .4rem">Vous êtes client</h3>
      <p class="muted" style="margin:0 0 1.1rem">Accédez à votre profil et à votre expérience.</p>
      <form method="post" action="/login"><input name="email" type="email" placeholder="Votre e-mail" required autocomplete="username"><input name="pass" type="password" placeholder="Votre mot de passe" required autocomplete="current-password" style="margin-top:.6rem"><p style="margin:.9rem 0 0"><button class="btn" style="width:100%">Se connecter</button></p></form>
      <p class="center" style="margin:.8rem 0 0;font-size:.86rem">Pas encore de compte ? <a href="/register">Créer mon accès</a></p>
    </div>
  </div>
  <p class="center" style="margin-top:auto;padding-top:1.6rem;font-size:.72rem;color:#fff;opacity:.55">
    <details style="display:inline-block;text-align:left">
      <summary style="cursor:pointer;opacity:.8;font-size:.72rem">Accès photographe</summary>
      <form method="post" action="/login" style="margin-top:.7rem">
        <input name="email" type="email" placeholder="e-mail" required style="width:min(220px,100%);padding:.35rem .6rem" autocomplete="username">
        <input name="pass" type="password" placeholder="mot de passe" required style="width:min(220px,100%);padding:.35rem .6rem;margin-top:.4rem" autocomplete="current-password">
        <button class="btn small" style="margin-top:.4rem">Connexion</button>
      </form>
    </details>
  </p>
</div></section>`, { nav: "" });
}

/* ============ Inscription client ============ */
function registerPage(msg) {
  return layout("Créer mon compte", `
<section class="hero-login"><div class="card" style="max-width:460px">
  <h1>Créer mon compte</h1>
  <p class="muted">${msg || "Votre accès reste ouvert du premier devis jusqu'à l'avis, et même après."}</p>
  <form method="post" action="/register">
    <label>Vos prénoms (affichés dans votre espace)</label><input name="name" required placeholder="Jeanne & Rémi">
    <label>E-mail</label><input name="email" type="email" required>
    <label>Mot de passe (8 caractères minimum)</label><input name="pass" type="password" minlength="8" required autocomplete="new-password">
    <label>Confirmer le mot de passe</label><input name="confirm" type="password" minlength="8" required autocomplete="new-password">
    <p style="margin-top:1rem"><button class="btn" style="width:100%">Créer mon accès</button></p>
  </form>
  <p class="center" style="margin:.8rem 0 0;font-size:.88rem">Déjà un compte ? <a href="/">Se connecter</a></p>
</div></section>`, { nav: "" });
}

/* ============ Espace client ============ */
async function espacePage(s) {
  const ev = s.event, u = s.user;
  const ems = emailsOf(u); if (!ems.length) ems.push("§");
  const ph = ems.map(() => "?").join(",");
  const matchSql2 = `(client_email IS NOT NULL AND lower(client_email) IN (${ph})) OR (client_email2 IS NOT NULL AND lower(client_email2) IN (${ph}))`;
  const matchSql1 = `(client_email IS NOT NULL AND lower(client_email) IN (${ph}))`;
  const qDocs = (t, two) => {
    const m = two ? matchSql2 : matchSql1;
    const sql = ev
      ? `SELECT * FROM ${t} WHERE event_id=? OR ${m} ORDER BY id DESC`
      : `SELECT * FROM ${t} WHERE ${m} ORDER BY id DESC`;
    const args = ev ? (two ? [ev.id, ...ems, ...ems] : [ev.id, ...ems]) : (two ? [...ems, ...ems] : [...ems]);
    return DB.prepare(sql).bind(...args).all().then(r => r.results);
  };
  const quotes = await qDocs("quotes", true);
  const invoices = await qDocs("invoices", false);
  const contracts = await qDocs("contracts", false);
  const dossierFiles = ev ? await DB.prepare(`SELECT id, name, size FROM event_files WHERE event_id=? AND visible=1 ORDER BY id DESC`).bind(ev.id).all().then(r => r.results) : [];
  const steps = ev ? (await DB.prepare(`SELECT k, done FROM steps WHERE event_id=?`).bind(ev.id).all()).results : [];
  const myAvis = ev ? await DB.prepare(`SELECT * FROM reviews WHERE event_id=? AND user_id=?`).bind(ev.id, u.id).first() : null;
  let cover = null;
  if (ev && ev.published) {
    cover = (ev.cover_photo_id ? await DB.prepare(`SELECT id FROM photos WHERE event_id=? AND id=? AND preview_key IS NOT NULL`).bind(ev.id, ev.cover_photo_id).first() : null)
      || await DB.prepare(`SELECT id FROM photos WHERE event_id=? AND preview_key IS NOT NULL ORDER BY id ASC LIMIT 1`).bind(ev.id).first();
  }
  let firstTodo = -1;
  STEP_DEFS.forEach(([k], i) => { if (firstTodo < 0 && !(steps.find(x => x.k === k) || {}).done) firstTodo = i; });
  const tl = STEP_DEFS.map(([k, label], i) => {
    const st = steps.find(x => x.k === k);
    const cls = st && st.done ? "done" : (i === firstTodo ? "now" : "");
    return `<div class="tstep ${cls}"><div class="dot"></div>${esc(label)}</div>`;
  }).join("");
  const nowLabel = firstTodo >= 0 ? STEP_DEFS[firstTodo][1] : "";
  const docs = [];
  quotes.forEach(q => docs.push({ t: "Devis", n: `DEV-${(q.created || "").slice(0, 4)}-${String(q.id).padStart(3, "0")}`, s: q.signed_at ? "signé ✓" : q.status, u: `/doc/q/${q.id}`, signer: (!q.signed_at && (q.status === "envoyé" || q.status === "accepté") && q.token) ? `/signq/${q.token}` : "", arch: q.signed_key ? `/archive/q/${q.id}` : "" }));
  contracts.forEach(c => docs.push({ t: "Contrat", n: `CONTRAT-${String(c.id).padStart(3, "0")}`, s: c.signed_at ? "signé ✓" : "à signer", u: `/doc/c/${c.id}`, signer: c.signed_at ? "" : `/sign/${c.token}`, arch: c.signed_key ? `/archive/c/${c.id}` : "" }));
  invoices.forEach(i => docs.push({ t: "Facture", n: `FAC-${(i.created || "").slice(0, 4)}-${String(i.id).padStart(3, "0")}`, s: i.status, u: `/doc/f/${i.id}`, signer: "", arch: "" }));
  const pendingSign = [...quotes.filter(q => !q.signed_at && q.token && (q.status === "envoyé" || q.status === "accepté")).map(q => ({ t: "devis", u: `/signq/${q.token}` })), ...contracts.filter(c => !c.signed_at && c.token).map(c => ({ t: "contrat", u: `/sign/${c.token}` }))];
  const ANCH = { Devis: "devis", Contrat: "contrat", Facture: "facture" };
  const seenT = {};
  const docsHtml = docs.length ? docs.map(d => { const a = !seenT[d.t] ? (ANCH[d.t] || "") : ""; seenT[d.t] = 1; return `<tr${a ? ` id="${a}"` : ""}><td><b>${d.t}</b></td><td>${d.n}</td><td>${d.signer ? `<a href="${d.signer}" style="text-decoration:none">${pillStatus(d.s)}</a>` : pillStatus(d.s)}</td><td style="text-align:right;white-space:nowrap">${d.signer ? `<a class="btn small" style="background:#0d0d0f;color:#e9c96b;border:0" href="${d.signer}">Signer</a> ` : ""}<a class="btn small ghost" href="${d.u}">Ouvrir</a>${d.arch ? ` <a class="btn small ghost" href="${d.arch}">Copie signée</a>` : ""}</td></tr>`; }).join("") : `<tr><td class="muted" colspan="4">Rien pour l'instant — votre devis apparaîtra ici.</td></tr>`;
  const waLink = (t) => `https://wa.me/${WHATS}?text=${encodeURIComponent("Bonjour Paul, c'est " + (u.name || u.email) + (ev ? " (dossier " + ev.couple + ")" : "") + ". " + t)}`;
  const firstName = prenoms(ev, u);
  let cd = null;
  if (ev && ev.wedding_date) {
    const wd = new Date(String(ev.wedding_date) + "T12:00:00");
    if (!isNaN(wd.getTime())) {
      const t0 = new Date(); const midi = new Date(t0.getFullYear(), t0.getMonth(), t0.getDate(), 12);
      const days = Math.round((wd.getTime() - midi.getTime()) / 86400000);
      if (days > 0) cd = { big: "J-" + days, sub: days === 1 ? "Encore un tout petit jour avant votre grand jour !" : `Plus que <b>${days} jours</b> avant votre grand jour`, past: false };
      else if (days === 0) cd = { big: "J-0", sub: "C'est <b>aujourd'hui</b> ! Profitez de chaque instant.", past: false };
      else cd = { big: null, sub: "", past: true };
    }
  }
  return layout("Mon espace", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:900px">
  <div class="cover-hero${cover ? "" : " cover-hero--plain"}">${cover ? `<img src="/p/${cover.id}/preview" alt="">` : ""}<div class="legende">${ev && cd && cd.past && !ev.published ? `Toutes nos félicitations !<div class="cdsub">Votre galerie sera mise en ligne très prochainement — vos photos sont en cours de tri et de retouche.</div>` : `Bonjour ${esc(firstName || "vous")}${cd && cd.big ? ` <span class="cd">${cd.big}</span>` : ""}${cd && cd.sub ? `<div class="cdsub">${cd.sub}</div>` : ""}`}</div></div>
  ${ev ? `<p class="muted" style="margin-top:-.3rem">Dossier <b>${esc(ev.couple)}</b>${ev.wedding_date ? ` · mariage du ${esc(ev.wedding_date)}` : ""}</p>` : `<div class="card" style="border-left:4px solid var(--acc)">Votre compte est créé ✓ Je vais le relier à votre dossier — vous recevrez un e-mail dès que vos documents et votre galerie y apparaîtront.</div>`}
  ${ev && cd && cd.past && !ev.published ? `<div class="card" style="border-left:4px solid var(--acc)"><h3>Vos photos arrivent !</h3>
    <p class="muted" style="margin-bottom:.6rem">Votre mariage du ${esc(String(ev.wedding_date).slice(8, 10) + "/" + String(ev.wedding_date).slice(5, 7) + "/" + String(ev.wedding_date).slice(0, 4))} est passé — je trie, je sélectionne et je retouche déjà vos plus belles images. La galerie s'ouvrira ici même dès la livraison — vous recevrez un e-mail.</p>
    <p style="margin:0" class="muted">L'avis Google ne vous sera demandé qu'une fois la galerie ouverte — chaque chose en son temps, les photos d'abord.</p>
  </div>` : ""}
  ${pendingSign.length ? `<div class="card" style="border:1.5px solid var(--acc);background:#fbf4e4"><h3 style="margin-top:0">Un document vous attend</h3><p class="muted" style="margin:.2rem 0 .8rem">Ouvrez-le et tapez vos prénoms en bas de page : c'est signé en 30 secondes, sans rien installer.</p><p style="margin:0">${pendingSign.map(x => `<a class="btn" style="background:#0d0d0f;color:#e9c96b;border:0;margin:0 .5rem .4rem 0" href="${x.u}">Signer mon ${x.t}</a>`).join("")}</p></div>` : ""}
  ${ev ? `<div class="card"><h3>Où en est votre prestation ?</h3><div class="tl">${tl}</div>
    ${nowLabel ? `<p class="muted" style="margin-bottom:0"><b style="color:var(--ink)">« ${esc(nowLabel)} »</b> — c'est l'étape que je traite en ce moment. ${firstTodo > 0 ? "Les étapes validées à gauche sont terminées." : "Tout commence ici."} Besoin d'un renseignement entre-temps ? <a href="${waLink(`Où en est « ${nowLabel} » ?`)}" target="_blank" rel="noopener">Écrire sur WhatsApp</a> ou <a href="${mailLink(`Où en est « ${nowLabel} » ?`)}">par e-mail</a>.</p>` : `<p class="muted" style="margin-bottom:0">Toutes les étapes sont validées — merci pour votre confiance.</p>`}
  </div>` : ""}
  <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:1rem">
    <div class="card center">
      <h3>Votre galerie</h3>
      ${ev && ev.published ? `<p class="muted">Vos photos sont en ligne.</p><a class="btn" style="width:100%" href="/galerie">Ouvrir ma galerie</a>` : `<p class="muted"><b style="color:var(--ink)">En cours</b> — elles apparaîtront ici dès que je vous les livre.</p><p style="margin-bottom:0"><a class="btn ghost" style="width:100%" href="/galerie">Voir la galerie</a></p><p class="muted" style="margin:.5rem 0 0;font-size:.8rem">Une question sur la livraison ? <a href="${waLink("Où en est la livraison de nos photos ?")}" target="_blank" rel="noopener">WhatsApp</a> · <a href="${mailLink("Où en est la livraison de nos photos ?")}">e-mail</a></p>`}
    </div>
    <div class="card center">
      <h3>Contacter Paul</h3>
      <p class="muted">Je réponds en direct sur WhatsApp, sans passer par les e-mails.</p>
      <a class="btn small" style="width:100%;margin-bottom:.4rem" target="_blank" rel="noopener" href="${waLink("J'ai une question sur mon dossier.")}">Question sur mon dossier</a>
      <a class="btn small ghost" style="width:100%;margin-bottom:.4rem" target="_blank" rel="noopener" href="${waLink("Où en est la livraison de nos photos ?")}" >État d'avancement</a>
      <a class="btn small ghost" style="width:100%" target="_blank" rel="noopener" href="${waLink("Nous tenions à vous remercier !")}" >Un merci</a>
    </div>
    <div class="card center">
      <h3>Laisser un avis</h3>
      ${myAvis ? `<p class="muted">Merci ! Votre avis est déposé (${myAvis.stars}/5).</p><p class="welcome" style="text-align:left;margin-bottom:0">« ${esc((myAvis.text || "").slice(0, 140))}${(myAvis.text || "").length > 140 ? "…" : ""} »</p>` : ev && ev.published ? `<p class="muted">Votre galerie est en ligne — quelques mots sur Google m'aideraient beaucoup !</p><a class="btn" style="width:100%" target="_blank" rel="noopener" href="https://urls.fr/NZ9LFl">Laisser un avis Google ↗</a>` : `<p class="muted">Proposé dès la publication de votre galerie.</p>`}
    </div>
  </div>
  <div class="card" style="display:flex;gap:1rem;align-items:center;flex-wrap:wrap">
    <img src="${SITE_HOME}assets/img/logo-diaphragme.png" alt="Logo P.A. Création" style="width:60px;height:60px;border-radius:50%;object-fit:cover;background:#fff;border:2px solid var(--acc);padding:4px">
    <div style="flex:1;min-width:200px"><b style="font-size:1.05rem">Paul · P.A. Création</b><br><span class="muted">Une question sur votre dossier ? Écrivez-moi, je réponds en direct.</span></div>
    <div style="display:flex;gap:.5rem;flex-wrap:wrap"><a class="btn small ghost" href="${waLink("Bonjour, j'ai une question sur mon dossier.")}" target="_blank" rel="noopener">WhatsApp</a> <a class="btn small ghost" href="${mailLink("Bonjour, j'ai une question sur mon dossier.")}">E-mail</a></div>
  </div>
  ${ev && ev.guest_code ? `<div class="card" id="partage"><h3>Partager votre galerie avec vos invités</h3>
    <p class="muted" style="margin-top:0">Une fois la galerie publiée, votre famille la découvre avec ce simple code — sans créer de compte.</p>
    <div style="display:flex;gap:.6rem;flex-wrap:wrap;align-items:center;margin:.2rem 0 .9rem">
      <span class="badge" style="font-size:1.02rem;padding:.5rem 1rem">Code invités : <b style="letter-spacing:.14em;font-size:1.08rem">${esc(ev.guest_code)}</b></span>
    </div>
    <div style="display:flex;gap:.5rem;flex-wrap:wrap">
      <button class="btn small" id="sharebtn">Partager</button>
      <button class="btn small ghost" id="copybtn">Copier le lien + le code</button>
      <a class="btn small ghost" target="_blank" rel="noopener" href="${waLink("Voici l'accès à notre galerie photo : " + (ORIGIN || "") + "/ — code : " + ev.guest_code)}">WhatsApp</a>
      <a class="btn small ghost" href="mailto:?subject=${encodeURIComponent("Notre galerie photo")}&body=${encodeURIComponent((ORIGIN || "") + "/ — code : " + ev.guest_code + "\n\n(Ouvre le lien et tape le code)")}">E-mail</a>
    </div>
    <p class="muted" style="margin:.7rem 0 0;font-size:.82rem">« Partager » ouvre les applications de votre téléphone : WhatsApp, messages, e-mail, réseaux sociaux… Vous choisissez, rien à recopier.</p>
  </div>
  <script>(function(){
    var st = ${JSON.stringify((ORIGIN || "https://" + "") + "/ — code : " + (ev ? ev.guest_code : ""))};
    var sb = document.getElementById('sharebtn');
    if (sb) sb.onclick = function () {
      if (navigator.share) { navigator.share({ title: "Notre galerie P.A. Création", text: st }).catch(function () { }); }
      else if (navigator.clipboard) { navigator.clipboard.writeText(st).then(function () { toast("Lien et code copiés — collez où vous voulez !"); }); }
      else { toast(st); }
    };
    var cb = document.getElementById('copybtn');
    if (cb) cb.onclick = function () {
      if (navigator.clipboard) navigator.clipboard.writeText(st).then(function () { toast("Lien et code copiés — collez où vous voulez !"); });
      else toast(st);
    };
  })();</script>` : ""}
  <div class="card" id="docs"><h3>Mes documents</h3>
    <table><thead><tr><th>Type</th><th>Référence</th><th>État</th><th></th></tr></thead><tbody>${docsHtml}</tbody></table>
    <p class="muted" style="margin-bottom:0">Signer = taper votre nom sous « Bon pour accord ». La copie signée est rangée automatiquement dans votre dossier, et reste téléchargeable ici.</p>
  </div>
  ${!invoices.length ? `<div class="card"><h3>Votre facture</h3>
    ${ev && ev.facture_demandee ? `<p style="margin-bottom:0">Votre demande est bien transmise — je prépare votre facture, elle apparaîtra ici dès qu'elle sera émise.</p>` : ev ? `<p class="muted" style="margin-top:0">La facture n'est pas automatique : demandez-la quand vous en avez besoin (après le devis signé ou pour l'acompte).</p><form method="post" action="/espace/demande-facture" style="margin-bottom:0"><button class="btn">Demander la création de ma facture</button></form>` : `<p class="muted" style="margin-bottom:0">Votre facture apparaîtra ici dès que votre compte sera relié à un dossier.</p>`}
  </div>` : ""}
  ${dossierFiles.length ? `<div class="card" id="pieces"><h3>Documents de votre dossier</h3>
    <ul style="margin:.3rem 0 0;padding-left:1.2rem">${dossierFiles.map(x => `<li style="margin:.35rem 0"><a href="/docu/${x.id}" target="_blank" rel="noopener">${esc(x.name)}</a> <span class="muted">(${fmtSize(x.size)})</span></li>`).join("")}</ul>
    <p class="muted" style="margin:.6rem 0 0">J'ai déposé ces documents pour vous.</p>
  </div>` : ""}
  <div class="card"><h3>Votre compte</h3>
    <p class="muted" style="margin-top:0">Vous êtes deux ? Renseignez le deuxième e-mail et les téléphones : vos documents vous parviennent dès que l'un des deux est reconnu. Connectez-vous avec l'un ou l'autre e-mail.</p>
    <form method="post" action="/espace/coordonnees">
      <label>E-mail de connexion</label><input value="${esc(u.email)}" disabled>
      <div class="row">
        <div><label>2ᵉ e-mail (votre moitié)</label><input name="email2" type="email" value="${esc(u.email2 || "")}"></div>
        <div><label>Votre téléphone</label><input name="phone" value="${esc(u.phone || "")}"></div>
        <div><label>2ᵉ téléphone</label><input name="phone2" value="${esc(u.phone2 || "")}"></div>
      </div>
      <p style="margin-top:.8rem"><button class="btn small">Enregistrer</button></p>
    </form>
  </div>
  ${ev && ev.published && !myAvis ? `
  <div class="card" id="avis"><h3>Votre avis</h3>
    <form method="post" action="/espace/avis">
      <div class="row"><div style="max-width:180px"><label>Votre note</label><select name="stars"><option>5 — Parfait</option><option>4</option><option>3</option><option>2</option><option>1</option></select></div></div>
      <label>Vos mots (quelques lignes suffisent)</label><textarea name="text" rows="4" required placeholder="Ce que vous avez apprécié, un souvenir, un détail qui a fait la différence…"></textarea>
      <p style="margin-top:.8rem"><button class="btn">Publier mon avis</button> <span class="muted">Visible par moi seul ; avec votre accord, je pourrai le montrer à de futurs mariés.</span></p>
    </form>
  </div>` : ""}
  <div id="tutopop" style="display:none"><div class="box">
    <h2>Bienvenue dans votre espace</h2>
    <p class="muted" style="margin-top:0">Deux minutes de lecture et vous saurez tout.</p>
    ${tutoSteps()}
    <p style="margin:0;display:flex;gap:.5rem;justify-content:center;flex-wrap:wrap"><button class="btn" id="tutook">C'est compris !</button><a class="btn ghost" href="/tutoriel">Revoir plus tard : onglet « Tutoriel »</a></p>
  </div></div>
  <script>(function(){var p=document.getElementById('tutopop');if(!p)return;var k='tuto-${u.id}';var vu=false;try{vu=localStorage.getItem(k)==='1'}catch(e){}
    if(vu){p.remove();return}
    p.style.display='flex';
    function bye(){p.remove();try{localStorage.setItem(k,'1')}catch(e){}}
    document.getElementById('tutook').onclick=bye;
    p.addEventListener('click',function(e){if(e.target===p)bye()});
  })();</script>
</div>`, { nav: `<a class="btn ghost small" href="/galerie">Ma galerie</a> <a class="btn ghost small" href="#docs">Mes documents</a><a class="subcat" href="#devis">Devis</a><a class="subcat" href="#contrat">Contrat</a><a class="subcat" href="#facture">Facture</a><a class="subcat" href="#pieces">Documents du dossier</a> <a class="btn ghost small" href="/tutoriel">Tutoriel</a>`, logout: true, who: esc(u.name || u.email), avatar: `<span class="avatar" title="${esc(u.name || u.email)}">${esc(initialsOf(u))}</span>` });
}
function pillStatus(st) {
  const map = { brouillon: "draft", envoyé: "pub", signé: "pub", "signé ✓": "pub", payée: "pub", acompte: "pub", accepté: "pub", "à signer": "draft", envoyée: "pub", contrat: "pub" };
  return `<span class="pill ${map[st] || "draft"}">${esc(st || "—")}</span>`;
}

/* ============ Documents imprimables ============ */
function docCss() {
  return `<style>
.doc{max-width:820px;margin:1.4rem auto;background:#fff;border:1px solid var(--line);border-radius:12px;padding:2.4rem 2.6rem;box-shadow:var(--sh)}
.dochead{display:flex;gap:1rem;align-items:center;border-bottom:2px solid var(--acc);padding-bottom:1rem;margin-bottom:1.4rem}
.dochead img{width:54px;height:54px;border-radius:50%}
.dochead b{font-family:Georgia,serif;font-size:1.15rem}
.doc h1{font-size:1.5rem;margin:.6rem 0 .2rem}
.doc table{margin:1rem 0}
.doc .tot{text-align:right;font-size:1.2rem;font-weight:700;font-family:Georgia,serif;border-top:2px solid var(--acc);padding-top:.6rem}
.doc .legal{font-size:.75rem;color:var(--muted);margin-top:2rem;border-top:1px solid var(--line);padding-top:.8rem}
/* contrat style maison */
.ct{max-width:820px;margin:1.4rem auto;background:#fff;border:1px solid var(--line);border-radius:12px;padding:2.6rem 2.8rem;box-shadow:var(--sh);font-size:.9rem;line-height:1.6;color:#2b241d}
.ct .band{position:relative;border-top:7px double var(--ink);border-bottom:7px double var(--ink);padding:.5rem 0;text-align:center;margin-bottom:1.6rem;letter-spacing:.55em;font-family:Georgia,serif;font-size:1.6rem;font-weight:700;text-indent:.55em;background:repeating-linear-gradient(90deg,transparent 0 9px,rgba(35,28,22,.14) 9px 13px)}
.ct .parties{margin-bottom:1.2rem}
.ct h2{font-size:1rem;margin:1.3rem 0 .3rem;color:var(--ink);font-family:Georgia,serif}
.ct h2 span{color:#a9843c}
.ct p{margin:.25rem 0}
.ct em.f{background:#f6efdf;border-bottom:1px solid #c9a24b;padding:0 .4rem;font-style:normal;font-weight:600;white-space:pre-wrap}
.ct .desc{background:#faf6f0;border:1px solid #e5dccf;border-radius:8px;padding:1rem 1.2rem;margin-top:1.2rem}
.ct .sign{display:flex;gap:2rem;margin-top:2rem}
.ct .sign div{flex:1;border:1px dashed #cbbfae;border-radius:8px;min-height:130px;padding:.8rem;text-align:center}
.ct .sign b{display:block;margin-bottom:.4rem}
@media print{@page{size:A4;margin:14mm}header.top,footer,#toast{display:none!important}body{background:#fff}.doc,.ct{border:0;box-shadow:none;border-radius:0;max-width:100%;margin:0;padding:0}.ct h2{page-break-after:avoid}.ct,.doc{page-break-inside:auto}em.f{background:#fff}}
</style>`;
}
function docHead(titre, ref, dateTxt) {
  const d = "pa" + "creation";
  return `${docCss()}<div class="doc"><div class="dochead"><img src="https://www.pacreation.fr/assets/img/logo-diaphragme.png" alt=""><div><b>P.A. Création</b><br><span class="muted" style="font-size:.8rem">Photographe mariage &amp; drone · Saint-Omer (62)<br>SIRET 909 041 378 00011 · contact@${d}.fr · 06 72 51 52 68</span></div></div>
<h1>${titre} ${esc(ref)}</h1><p class="muted" style="margin-top:0">Émis le ${esc(dateTxt || "")}</p>`;
}
function docClientBlock(name, email, phone, evDate, venue, email2, phone2) {
  return `<div style="display:flex;gap:2rem;flex-wrap:wrap;margin:1.2rem 0">
  <div><label style="margin-top:0">Clients</label><b>${esc(name || "—")}</b><br><span class="muted">${[email, email2].filter(Boolean).map(esc).join(" · ")}${phone ? " · " + esc(phone) : ""}${phone2 ? " / " + esc(phone2) : ""}</span></div>
  ${evDate ? `<div><label style="margin-top:0">Date de la prestation</label><b>${esc(evDate)}</b></div>` : ""}
  ${venue ? `<div><label style="margin-top:0">Lieu</label><b>${esc(venue)}</b></div>` : ""}</div>`;
}
function docItemsTable(items) {
  return `<table><thead><tr><th>Prestation</th><th style="width:70px;text-align:center">Qté</th><th style="width:110px;text-align:right">P.U.</th><th style="width:110px;text-align:right">Total</th></tr></thead>
  <tbody>${items.map(x => `<tr><td>${esc(x.l)}</td><td style="text-align:center">${x.q}</td><td style="text-align:right">${money(x.p)}</td><td style="text-align:right">${money(x.q * x.p)}</td></tr>`).join("")}</tbody></table>`;
}
const DOC_LEGAL = `TVA non applicable, art. 293 B du CGI (franchise en base de TVA). P.A. Création — SIRET 909 041 378 00011.`;
function docQuotePage(q, isAdmin, conId, accLink) {
  const items = parseItems(q.items);
  const sub = itemsTotal(items);
  const remise = +q.remise || 0;
  const fin = applyRemise(sub, remise);
  const ref = `DEV-${(q.created || "").slice(0, 4)}-${String(q.id).padStart(3, "0")}`;
  const urlSign = ORIGIN + "/signq/" + (q.token || "");
  const mailHref = "mailto:" + String(q.client_email || "").trim() + "?subject=" + encodeURIComponent("Devis " + ref + " — PA Creation") + "&body=" + encodeURIComponent("Bonjour " + String(q.client_name || "").trim() + ",\n\nVoici votre devis " + ref + " d'un montant de " + money(fin) + ".\n\nPour le valider, ouvrez ce lien puis tapez votre nom en bas de page (signature électronique, 30 secondes) :\n" + urlSign + "\n\nDevis valable 30 jours. Toute l'équipe vous remercie de sa confiance.\n\nBien à vous,\nPaul — PA Creation");
  const remiseLine = remise > 0 ? `<p style="text-align:right;margin:.3rem 0;color:#7a5a1e">Remise accordée : <b>${String(remise).replace(".", ",")} %</b> (− ${money(sub - fin)})</p>` : "";
  const accBox = isAdmin && accLink ? `<div class="no-print" style="margin-top:1.2rem;background:#eef3fa;border:1px solid var(--blue);border-radius:10px;padding:1rem"><b>Accès à l'espace client — à transmettre (le client choisit lui-même son mot de passe) :</b>
    <p style="margin:.5rem 0;word-break:break-all"><code>${esc(accLink)}</code> <button class="btn ghost small" onclick="navigator.clipboard.writeText('${esc(accLink)}');toast('Lien copié')">Copier</button></p>
    <a class="btn small" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent("Bonjour ! Votre devis est prêt. Voici votre accès personnel (choisissez vous-même votre mot de passe) : " + accLink)}">Envoyer par WhatsApp</a></div>` : "";
  const signBlock = q.signed_at ? `<div style="border:1.5px dashed #cbbfae;border-radius:8px;padding:.9rem 1.2rem;margin-top:1.2rem;text-align:center"><b>Bon pour accord</b><br><span style="font-family:Georgia,serif;font-size:1.1rem">${esc(q.signed_name)}</span><br><span class="muted" style="font-size:.75rem">signé électroniquement le ${esc((q.signed_at || "").slice(0, 16))}</span></div>` : "";
  const shareBox = isAdmin && !q.signed_at && q.token ? `<div class="no-print" style="margin-top:1.2rem;background:#fbf4e4;border:1px solid var(--acc);border-radius:10px;padding:1rem"><b>Lien de signature du devis à transmettre :</b>
    <p style="margin:.5rem 0;word-break:break-all"><code>${esc(urlSign)}</code> <button class="btn ghost small" onclick="navigator.clipboard.writeText('${esc(urlSign)}');toast('Lien copié')">Copier</button></p>
    <a class="btn small" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent("Bonjour ! Voici votre devis à signer en ligne (il suffit de taper votre nom en bas de page) : " + urlSign)}">Envoyer par WhatsApp</a> <a class="btn small" href="${mailHref}">Envoyer par e-mail</a> <a class="btn small ghost" href="/signq/${esc(q.token)}">Voir la page de signature</a> <a class="btn small ghost" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent("Bonjour ! Voici un lien pour choisir un créneau d'appel vidéo avec Paul (15 minutes, rien à installer) : " + ORIGIN + "/rdv/" + (q.token || ""))}">Créneau visio</a></div>` : "";
  return layout("Devis " + q.id, `${docHead("Devis", ref, (q.created || "").slice(0, 10))}
  ${docClientBlock(q.client_name, q.client_email, q.client_phone, q.event_date, q.venue, q.client_email2, q.client_phone2)}
  ${docItemsTable(items)}
  ${remiseLine}
  <p class="tot">Total : ${money(fin)}</p>
  ${q.notes ? `<p style="white-space:pre-wrap">${esc(q.notes)}</p>` : ""}
  <p class="muted">Devis gratuit et sans engagement, valable 30 jours. Réservation du créneau confirmée par devis signé + acompte.</p>
  ${signBlock}
  <p class="legal">${DOC_LEGAL}</p>
  ${shareBox}
  ${accBox}
  ${isAdmin ? `<p style="margin-top:1.2rem" class="no-print"><a class="btn small ghost" href="/admin/devis/${q.id}/edit">Modifier ce devis</a> ${q.status === "brouillon" ? `<form method="post" action="/admin/devis/${q.id}/status" style="display:inline"><input type="hidden" name="status" value="envoyé"><button class="btn small">Marquer envoyé</button></form> ` : ""}${conId ? `<a class="btn small ghost" href="/doc/c/${conId}">Voir le contrat lié (n° ${conId})</a> ` : (q.status !== "signé" && q.status !== "refusé" ? `<a class="btn small ghost" href="/admin/devis/${q.id}/contrat">Générer le contrat à signer</a> ` : "")}<form method="post" action="/admin/devis/${q.id}/to-facture" style="display:inline"><button class="btn small ghost">Convertir en facture</button></form>${q.signed_key ? ` <a class="btn small ghost" href="/archive/q/${q.id}">Copie signée archivée</a>` : ""}</p>` : ""}
  <p style="margin-top:1rem"><button class="btn ghost small" onclick="window.print()">Imprimer / PDF</button> <a class="btn ghost small" href="${isAdmin ? "/admin/devis" : "/espace"}">← Retour</a></p></div>`);
}
function docInvoicePage(v, isAdmin) {
  const items = parseItems(v.items);
  return layout("Facture " + v.id, `${docHead("Facture", `FAC-${(v.created || "").slice(0, 4)}-${String(v.id).padStart(3, "0")}`, (v.created || "").slice(0, 10))}
  ${docClientBlock(v.client_name, v.client_email, "", v.event_date, v.venue)}
  ${docItemsTable(items)}
  <p class="tot">Total : ${money(itemsTotal(items))}</p>
  <p class="muted">À régler à réception. L'acompte (20 % de la prestation) est demandé à la signature du contrat, le solde avant la remise des photos.</p>
  <p class="legal">${DOC_LEGAL}</p>
  ${isAdmin ? `<p class="no-print" style="margin-top:1.2rem"><form method="post" action="/admin/factures/${v.id}/status" style="display:inline"><input type="hidden" name="status" value="envoyée"><button class="btn small ghost">Marquer envoyée</button></form> <form method="post" action="/admin/factures/${v.id}/status" style="display:inline"><input type="hidden" name="status" value="acompte"><button class="btn small ghost">Acompte reçu</button></form> <form method="post" action="/admin/factures/${v.id}/status" style="display:inline"><input type="hidden" name="status" value="payée"><button class="btn small">Marquer payée</button></form></p>` : ""}
  <p style="margin-top:1rem"><button class="btn ghost small" onclick="window.print()">Imprimer / PDF</button> <a class="btn ghost small" href="${isAdmin ? "/admin/factures" : "/espace"}">← Retour</a></p></div>`);
}
function f(t, def) { return `<em class="f">${esc(t || def || "—")}</em>`; }
function docContractPage(c, signedView, isAdmin) {
  const items = parseItems(c.items);
  const sub = itemsTotal(items);
  const total = +c.total || sub;
  const remNote = sub - total > 0.5 ? ` (${money(sub)} moins une remise accordée de ${money(sub - total)})` : "";
  const pct = c.acompte_pct || 20;
  const ac = Math.round(total * pct) / 100;
  const urlSign = ORIGIN + "/sign/" + c.token;
  return layout("Contrat " + c.id, `${docCss()}
<div class="ct">
  <div class="band">CONTRAT</div>
  <div class="parties">
    <p><b>Entre P.A. Création</b><br>Ci-dessous désigné « le Photographe »<br>SIRET 909 041 378 00011 · Saint-Omer (62)</p>
    <p style="margin-top:.6rem"><b>Et ${f(c.client_name, "Mme & Mr X")}</b><br>Ci-dessous désignés « les Clients »<br>Demeurants : ${f(c.address)} · Port : ${f(c.phone)}</p>
    <p style="margin-top:.8rem;text-transform:uppercase;letter-spacing:.05em">Il a été expressément convenu et accepté ce qui suit :</p>
  </div>
  <h2>Article 1 <span>– Objet du contrat</span></h2>
  <p>Les Clients mandatent le Photographe pour le reportage photographique de leur mariage, selon les prestations convenues ensemble et détaillées au devis accepté.</p>
  <h2>Article 2 <span>– Déroulement de la prestation</span></h2>
  <p>La prestation sera réalisée le ${f(c.event_date, "00/00/0000")}, à ${f(c.venue, "[nom de la ville]")}. Les horaires d'intervention suivent le déroulé convenu ensemble : préparatifs, cérémonies, séance de couple, vin d'honneur et soirée ; la couverture s'achève au dessert, celui-ci étant servi jusqu'à 2 h du matin maximum.</p>
  <h2>Article 3 <span>– Prix</span></h2>
  <p>La prestation sera réalisée pour un prix de ${f(money(total), "X €")}${remNote}.</p>
  <p>Il comprend les frais de déplacement, le travail de prise de vue et le travail de postproduction.</p>
  <p>Ne sont pas compris certains frais annexes éventuels liés à la réalisation de la prestation, comme, par exemple, les frais de stationnement, entrées, péages, etc., qui sont à la charge des Clients.</p>
  <p>De sa propre initiative, ou à la demande des Clients, le Photographe pourra traiter quelques photos, en plus du traitement habituel, d'une façon particulière (noir et blanc), dans la limite d'environ 5 % du nombre total des photos.</p>
  <p>Toute demande spécifique au-delà des 5 % sera facturée à un tarif horaire.</p>
  <p>Toute modification au présent contrat entraînant la modification du prix convenu fera l'objet de la rédaction d'un nouveau contrat.</p>
  <h2>Article 4 <span>– Modalité de paiements et moyens de paiement</span></h2>
  <p>Les Clients versent un acompte de ${f(String(pct) + " %", "__ %")} ce jour, soit ${f(money(ac), "__ €")}. La date de la prestation sera réservée dès la réception du paiement. Le solde, soit ${f(money(total - ac), "X €")} sera réglé au plus tard avant la remise des photos numériques${c.balance_due ? `, et au plus tard le ${f(c.balance_due)}` : ""}. Le taux des pénalités (par jour) de retard est égal à 10 % du solde à régler. Les moyens de paiements acceptés sont les chèques à l'ordre de « Paul ANTOINE », les virements bancaires au compte du Photographe et les paiements en espèces.</p>
  <h2>Article 5 <span>– Annulation</span></h2>
  <p>En cas d'impossibilité majeure pour le Photographe d'assurer lui-même la prestation convenue, il en informera les Clients qui obtiendront un remboursement de l'acompte versé.</p>
  <h2>Article 6 <span>– Obligations des Clients</span></h2>
  <p>Les Clients reconnaissent avoir engagé le Photographe en grande partie en raison de son style photographique auquel ils adhérent : ils lui laissent toute liberté pour réaliser le reportage et éditer les photos selon sa seule inspiration.</p>
  <p><b>Les Clients sont responsables d'obtenir l'autorisation de photographier la cérémonie dans les lieux de culte ou tout autre lieu où cela peut se révéler nécessaire</b> (lieux privés, par exemple) : en l'absence d'autorisation, le Photographe ne pourra être tenu responsable de l'inexécution de sa mission dans ces lieux. Les Clients s'engagent à tout mettre en œuvre pour faciliter le travail du Photographe, comme par exemple (liste non limitative) :</p>
  <p>– lui présenter avant les cérémonies les personnes de la famille proche (parents, grands parents, frères et sœurs, etc.) et toute autre personne que le Photographe aurait à connaître pour la bonne exécution de sa prestation<br>
  – lui expliquer, le cas échéant, les situations familiales délicates pour lui éviter de commettre des impairs<br>
  – la remise d'un « guide de l'événement » détaillant les moments-clés spécifiques à ce mariage pour lesquels les Clients souhaiteraient des photos, comme tout autre évènement ou chronologie spécifique que le Photographe aurait à connaître. Dans ce cadre, la coopération d'une personne désignée par les Clients pour aider le Photographe dans sa mission est souhaitée.<br>
  – l'organisation des lieux ainsi que la consigne donnée à la famille et tous les invités de ne pas gêner le Photographe dans son travail<br>
  – la constitution d'une liste des groupes à photographier, avec un coordinateur affecté à l'organisation de cette prise de vue</p>
  <h2>Article 7 <span>– Obligations du Photographe</span></h2>
  <p>Le Photographe s'engage :</p>
  <p>– à mettre toute son expérience et sa sensibilité artistique au service du reportage du mariage visé par le présent contrat.<br>
  – à réaliser son reportage avec toute la discrétion voulue et à mettre tous les moyens techniques en œuvre pour mener la reportage à bonne fin<br>
  – à photographier tous les évènements spécifiques à ce mariage et toutes les personnes importantes, dès lors que ceux-ci lui auront été désignés.<br>
  – à fournir des supports de qualité professionnelle<br>
  – à livrer l'intégralité des photos qu'il estime à la hauteur de la prestation sous 30 jours après le mariage (format web + HD).</p>
  <p>En cas de perte, de vol ou de destruction des images prises dans le cadre de ce contrat, le Photographe s'engage à restituer toutes les sommes perçues au titre de sa prestation.</p>
  <p>Le Photographe conserve les fichiers pendant 1 an après la date du mariage.</p>
  <h2>Article 8 <span>– Délais</span></h2>
  <p>Les photos sont mises en ligne (galerie privée) sur le site du Photographe au maximum 30 jours après la date de la dernière séance de prise de vue. Elles y resteront à disposition pendant 1 an, renouvelable une fois sur simple demande.</p>
  <h2>Article 9 <span>– Propriété intellectuelle et droit d'auteur</span></h2>
  <p><b>Principes</b></p>
  <p>L'auteur d'une œuvre jouit d'un droit de propriété exclusif dès sa création (article L.111-1 et L.123-1 du code de la propriété intellectuelle).</p>
  <p>Le droit moral permet à l'auteur de jouir du droit au respect de son nom, de sa qualité et de son œuvre (article L.121-1). Il s'agit d'un droit illimité, inaliénable et perpétuel.</p>
  <p>Le droit au respect de l'œuvre protège l'intégrité de l'œuvre qui ne doit être ni modifiée, ni dénaturée. Toute reproduction d'image est illégale. Le droit patrimonial permet à l'auteur d'obtenir une rémunération pour l'exploitation de son œuvre et de décider de quelle façon elle sera exploitée.</p>
  <p><b>Application</b></p>
  <p>Les photos sont la propriété du Photographe et peuvent être utilisées sur ses supports de communication.</p>
  <p>Les images fournies aux Clients ne peuvent être utilisées que dans un cadre familial, à titre strictement personnel et privé.</p>
  <p>Cependant, le Photographe autorise les Clients à reproduire et diffuser ses images sur les réseaux sociaux, blog personnel, site ou support d'information locale ou générale dès lors que les Clients :</p>
  <p>– mentionnent le nom du Photographe, sous une forme ou sous une autre (ex. : @pacreation ou « Photographe : PA Création »). Cette mention doit figurer au regard de chaque photo dans des conditions permettant, sans ambiguïté ni confusion, l'identification de l'auteur et de la photographie (pour un ensemble de photos, un « crédit photo » peut suffire)<br>
  – s'engagent à ne pas modifier les images (couleurs, contrastes, recadrage, etc.), pour quelque raison que ce soit</p>
  <p>Si les clients souhaitent dépasser ces cadres, ils devront adresser une demande en ce sens au Photographe en étant très précis sur les conditions de cette utilisation (étendue de leur exploitation, destination par exemple, supports, durée, etc.). Il pourra être demandé une compensation financière en rapport avec l'usage des images sur lesquelles portent cette demande. Les clients s'engagent à respecter scrupuleusement l'utilisation déclarée. Toute autre utilisation, réutilisation, extension d'utilisation devra faire l'objet, pour être licite, d'une nouvelle demande d'autorisation préalable et du paiement de nouveaux droits.</p>
  <h2>Article 10 <span>– Droit des personnes représentées (droit à l'image)</span></h2>
  <p>Les Clients sont informés que le Photographe pourra utiliser certaines photos prises lors du reportage.</p>
  <p>Cette diffusion répond à un certain nombre de critères très stricts que le Photographe s'engage à respecter :</p>
  <p>– Elle ne concerne que la seule promotion de l'activité du photographe : il s'agit de ne montrer que des photos mettant en valeur son travail et lui permettant de promouvoir et développer son activité<br>
  – Elle ne concerne que des supports d'une durée de vie limitée (galeries de sites internet, pages professionnelles des réseaux sociaux, expositions)<br>
  – Dans le respect des textes, aucune photo susceptible de porter atteinte à la réputation des personnes représentées, ou risquant de leur nuire d'une façon quelconque, ne sera diffusée.<br>
  – Aucun nom ou lieu ne sera divulgué</p>
  <p>Pour toute autre utilisation, le Photographe devra obtenir un accord écrit des Clients.</p>
  <h2>Article 11 <span>– Descriptif</span></h2>
  <div class="desc">
    <p>Date du reportage : ${f(c.event_date, "00/00/0000")}</p>
    <p>Montant de la prestation : ${f(money(total), "X €")}</p>
    <p>Un dépôt d'arrhes de ${f(money(ac), "X €")} est versé à la date du ${f((c.created || "").slice(0, 10), "00/00/0000")}.</p>
    <p>Modalité de paiement : Chèque / Virement</p>
    <p>Le solde, soit ${f(money(total - ac), "X €")} sera réglé à la remise du support des photos, soit au maximum le ${f(c.balance_due, "00/00/2000")}.</p>
  </div>
  <p style="margin-top:1.2rem">Le présent contrat a été établi le ${f((c.created || "").slice(0, 10), "00/00/2000")} en autant d'exemplaires que de parties.</p>
  <p><b>SIGNATURES</b></p>
  <div class="sign">
    <div><b>Du Photographe</b>${c.signed_at ? "" : ""}</div>
    <div><b>Des Clients</b>précédée de la mention « Bon pour accord »${c.signed_at ? `<p style="margin-top:.6rem;font-family:Georgia,serif;font-size:1.05rem">Bon pour accord<br><b>${esc(c.signed_name)}</b><br><span class="muted" style="font-size:.75rem">signé électroniquement le ${esc((c.signed_at || "").slice(0, 16))}</span></p>` : ""}</div>
  </div>
  <p class="legal">${DOC_LEGAL}</p>
</div>
${isAdmin && !c.signed_at ? `<div class="wrap"><div style="max-width:820px;margin:0 auto 1rem;background:#fbf4e4;border:1px solid var(--acc);border-radius:10px;padding:1rem"><b>Lien de signature à transmettre au client :</b>
    <p style="margin:.5rem 0;word-break:break-all"><code>${esc(urlSign)}</code> <button class="btn ghost small" onclick="navigator.clipboard.writeText('${esc(urlSign)}');toast('Lien copié')">Copier</button></p>
    <a class="btn small" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent("Bonjour ! Voici votre contrat à signer en ligne (il suffit de taper votre nom en bas de page) : " + urlSign)}">Envoyer par WhatsApp</a> <a class="btn small ghost" href="/sign/${esc(c.token)}">Voir la page de signature</a></div></div>` : ""}
${c.signed_at ? `<p class="wrap center" style="margin-bottom:1.6rem"><span class="card" style="display:inline-block;border-left:4px solid var(--acc)">Contrat signé par <b>${esc(c.signed_name)}</b> le ${esc((c.signed_at || "").slice(0, 16))} ✓ ${c.signed_key ? `<a class="btn small ghost" href="/archive/c/${c.id}">Copie signée archivée</a>` : ""}</span></p>` : ""}
${signedView ? `<div class="wrap"><form method="post" action="/sign/${c.token}" style="max-width:640px;margin:0 auto 2rem" class="card"><h3>Signature électronique</h3><p class="muted" style="margin-top:0">En application de l'article 1366 du Code civil, la saisie de votre nom complet accompagnée de la case à cocher ci-dessous vaut signature électronique.</p><label>Je soussigné(e), nom complet *</label><input name="signed_name" required placeholder="Prénom et nom"><p style="margin-top:.7rem"><label style="display:flex;gap:.5rem;align-items:flex-start;font-weight:500"><input type="checkbox" name="accept" value="1" required style="width:auto;margin-top:.25rem"> J'ai lu l'intégralité du contrat et j'accepte ses conditions (dont l'acompte). Ma saisie du nom ci-dessus vaut signature.</label></p><p style="margin-top:.9rem"><button class="btn">Signer le contrat</button></p></form></div>` : ""}
<p class="center" style="margin-bottom:2.4rem"><button class="btn ghost small" onclick="window.print()">Imprimer / PDF</button> <a class="btn ghost small" href="${isAdmin ? "/admin/devis" : "/espace"}">← Retour</a></p>`);
}

function loginPage(msg) {
  return layout("Connexion", `
<section class="hero-login"><div class="card">
  <h1>Votre galerie en ligne</h1>
  <p class="muted">${msg || "Espace privé des clients de P.A. Création."}</p>
  <div class="tabbtns">
    <button id="tb1" class="on" onclick="tab(1)">Compte client / photographe</button>
    <button id="tb2" onclick="tab(2)">Code invité</button>
  </div>
  <form id="f1" method="post" action="/login">
    <label for="email">Adresse e-mail</label><input id="email" name="email" type="email" required autocomplete="username">
    <label for="pass">Mot de passe</label><input id="pass" name="pass" type="password" required autocomplete="current-password">
    <p style="margin-top:1rem"><button class="btn" type="submit">Se connecter</button></p>
  </form>
  <form id="f2" method="post" action="/guest" style="display:none">
    <label for="code">Code d'accès reçu par le photographe</label>
    <input id="code" name="code" required style="text-transform:uppercase;letter-spacing:.25em;font-weight:700" maxlength="12">
    <p style="margin-top:1rem"><button class="btn" type="submit">Accéder aux photos</button></p>
  </form>
  <p class="muted" style="margin-top:1rem">Besoin d'aide ? <a href="mailto:contact@${"pa" + "creation"}.fr">contact@${"pa" + "creation"}.fr</a></p>
  <p class="muted" style="font-size:.8rem;margin:.6rem 0 0">Échanges chiffrés (SSL) · mots de passe hachés · photos stockées en Union européenne · <a href="/legal">mentions &amp; confidentialité</a></p>
</div></section>
<script>function tab(n){document.getElementById('f1').style.display=n===1?'':'none';document.getElementById('f2').style.display=n===2?'':'none';document.getElementById('tb1').classList.toggle('on',n===1);document.getElementById('tb2').classList.toggle('on',n===2)}</script>`);
}

function legalPage() {
  return layout("Mentions & confidentialité", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:760px">
  <div class="card">
    <h3>Mentions légales</h3>
    <p><b>P.A. Création</b> — entreprise individuelle de photographie, Paul Antoine, Saint-Omer (62), France.<br>
    E-mail : <a href="mailto:contact@${"pa" + "creation"}.fr">contact@${"pa" + "creation"}.fr</a> · Tél / WhatsApp : 06 72 51 52 68 · SIRET : 909 041 378 00011.</p>
    <p>Hébergement de cette galerie : Cloudflare Inc. — exécution et stockage sur centres de données de l'<b>Union européenne</b>. Site vitrine : GitHub Pages.</p>
    <p>Photographies : © P.A. Création — toute reproduction ou diffusion sans accord écrit est interdite (Code de la propriété intellectuelle). Les fichiers livrés sont cédés pour usage privé uniquement.</p>
  </div>
  <div class="card">
    <h3>Protection de vos données (RGPD)</h3>
    <ul>
      <li><b>Compte client</b> : e-mail, nom affiché et sélections de photos — uniquement pour vous livrer vos images. Mot de passe <b>haché</b> (PBKDF2), jamais lisible.</li>
      <li><b>Codes invités</b> : accès lecture (et téléchargement si activé), révocables à tout moment par le photographe.</li>
      <li><b>Aucun cookie publicitaire</b>, aucun traceur tiers, aucune revente de données.</li>
      <li><b>Sécurité</b> : chiffrement SSL/TLS sur toutes les pages, accès protégé par identifiant ou code, serveurs européens.</li>
      <li><b>Durée</b> : galerie et photos supprimées après livraison et clôture de la prestation (sur simple demande également).</li>
    </ul>
    <p>Vos droits (accès, rectification, effacement, opposition) : écrivez à <a href="mailto:contact@${"pa" + "creation"}.fr">contact@${"pa" + "creation"}.fr</a> — réponse sous 30 jours. Réclamation possible auprès de la CNIL (cnil.fr).</p>
  </div>
  <p><a href="/">← Retour à la connexion</a></p>
</div>`, { who: "Informations légales" });
}

/* ---------- Galerie (client ou invité) ---------- */

async function galleryPage(s, mode) {
  const ev = s.event;
  const photos = await env_Photos(ev.id);
  const isAdmin = mode === "admin-preview";
  let selAlbum = new Set(), selTir = new Set(), favSet = new Set();
  if (mode === "client") {
    const rows = await DB.prepare(`SELECT photo_id, category FROM selections WHERE user_id=? AND event_id=?`).bind(s.user.id, ev.id).all();
    for (const r of rows.results) (r.category === "album" ? selAlbum : selTir).add(r.photo_id);
    const fr = await DB.prepare(`SELECT photo_id FROM favorites WHERE user_id=? AND event_id=?`).bind(s.user.id, ev.id).all();
    for (const r of fr.results) favSet.add(r.photo_id);
  }
  const galAvis = mode === "client" ? await DB.prepare(`SELECT id FROM reviews WHERE event_id=? AND user_id=?`).bind(ev.id, s.user.id).first() : null;
  const canDL = mode === "guest" ? !!ev.guest_download : !!ev.client_download;
  const quotasOn = mode === "client" && (ev.quota_album > 0 || ev.quota_tirages > 0);
  const cover = ev.cover_photo_id ? photos.find(p => p.id === ev.cover_photo_id && p.preview_key) : null;

  if (mode !== "admin-preview" && !ev.published) {
    return layout("Galerie en préparation", `
<div class="wrap" style="padding:3rem 1rem">
  <div class="card center" style="max-width:520px;margin:0 auto">
    <h2>Votre galerie est en cours de préparation</h2>
    <p class="muted">Je trie et retouche encore les plus belles images de votre journée.<br>Vous recevrez le lien définitif dès la publication — c'est pour très bientôt&nbsp;!</p>
    <p style="margin-top:1.2rem">${mode === "guest" ? '<a class="btn ghost" href="/">Retour</a>' : '<form method="post" action="/logout" style="display:inline"><button class="btn ghost">Se déconnecter</button></form>'}</p>
  </div>
</div>`, mode === "client" ? { nav: `<a class="btn ghost small" href="/espace#docs">Mes documents</a><a class="subcat" href="/espace#devis">Devis</a><a class="subcat" href="/espace#contrat">Contrat</a><a class="subcat" href="/espace#facture">Facture</a><a class="subcat" href="/espace#pieces">Documents du dossier</a> <a class="btn ghost small" href="/tutoriel">Tutoriel</a>`, logout: true, who: ev.couple, avatar: s.user ? `<span class="avatar" title="${esc(s.user.name || s.user.email || "")}">${esc(initialsOf(s.user))}</span>` : "" } : { who: ev.couple, logout: mode === "client" });
  }

  const cellOf = p => {
    const inA = selAlbum.has(p.id), inT = selTir.has(p.id), isF = favSet.has(p.id);
    let tools = "";
    if (mode === "client" && p.preview_key) {
      const btns = [];
      if (ev.quota_album > 0) btns.push(`<button class="${inA ? "on-album" : ""}" onclick="pick(${p.id},'album',this)">${inA ? "✓ Album" : "Album"}</button>`);
      if (ev.quota_tirages > 0) btns.push(`<button class="${inT ? "on-tirages" : ""}" onclick="pick(${p.id},'tirages',this)">${inT ? "✓ Tirages" : "Tirages"}</button>`);
      if (btns.length) tools = `<div class="tick">${btns.join("")}</div>`;
    }
    const heart = mode === "client" && p.preview_key ? `<button class="favbtn${isF ? " on" : ""}" onclick="fav(${p.id},this)" title="${isF ? "Retirer de mes favoris" : "Ajouter à mes photos préférées"}" aria-label="Photo préférée">${isF ? "♥" : "♡"}</button>` : "";
    const dl = canDL ?
      `<a class="btn small" style="position:absolute;bottom:8px;right:8px" href="/p/${p.id}/download">Télécharger</a>` : "";
    return `<div class="cell" data-id="${p.id}" data-fav="${isF ? 1 : 0}">
      ${p.preview_key ? `<img loading="lazy" src="/p/${p.id}/preview" alt="Photo ${esc(p.base)}">` : `<div style="aspect-ratio:3/2;display:flex;align-items:center;justify-content:center" class="muted">aperçu à envoyer</div>`}
      ${heart}${tools}${dl}</div>`;
  };
  const anyCat = photos.some(p => p.categorie);
  let sectionsHtml;
  if (anyCat) {
    const cats = [];
    PHOTO_CATS.forEach(c => { if (photos.some(p => (p.categorie || "") === c)) cats.push(c); });
    photos.forEach(p => { const c = p.categorie; if (c && cats.indexOf(c) === -1) cats.push(c); });
    const dlCat = (c) => canDL && mode !== "admin-preview" ? `<a class="dlcat" href="/zip?which=cat&amp;cat=${encodeURIComponent(c)}">Télécharger cette catégorie</a>` : "";
    sectionsHtml = cats.map(c => `<h3 class="secat">${esc(c)}${dlCat(c)}</h3><div class="grid">${photos.filter(p => (p.categorie || "") === c).map(cellOf).join("")}</div>`).join("");
    const nc = photos.filter(p => !p.categorie);
    if (nc.length) sectionsHtml += `<h3 class="secat">À classer</h3><div class="grid">${nc.map(cellOf).join("")}</div>`;
  } else {
    sectionsHtml = `<div class="grid">${photos.map(cellOf).join("")}</div>`;
  }

  const quotaBar = photos.length && (mode === "client" || (canDL && mode === "guest")) ? `
    <div class="counters">
      ${ev.quota_album ? `<span class="badge" id="c-album">Album : ${selAlbum.size} / ${ev.quota_album}</span>` : ""}
      ${ev.quota_tirages ? `<span class="badge blue" id="c-tirages">Tirages : ${selTir.size} / ${ev.quota_tirages}</span>` : ""}
      ${mode === "client" ? `<span class="badge" id="c-fav">Favoris : ${favSet.size}</span>` : ""}
    </div>` : "";

  return layout(ev.couple, `
<div class="wrap" style="padding-top:1.6rem;padding-bottom:3rem">
  ${cover ? `<div class="cover-hero"><img src="/p/${cover.id}/preview" alt=""><div class="legende">${esc(ev.couple)}${ev.wedding_date ? ` <span style="opacity:.75;font-size:.75em">· ${esc(ev.wedding_date)}</span>` : ""}</div></div>` : ""}
  <div class="card" style="display:flex;gap:1rem;flex-wrap:wrap;align-items:center;justify-content:space-between">
    <div><h2 style="margin:0">${esc(ev.couple)}${ev.wedding_date ? ` · ${esc(ev.wedding_date)}` : ""}</h2>
    <p class="muted" style="margin:.2rem 0 0">${mode === "guest" ? `Bienvenue sur la galerie de ${esc(ev.couple)} — merci de ne pas partager le code.` : `Bonjour ${esc(prenoms(ev, s.user) || ev.couple)} — choisissez vos photos, la sélection est enregistrée automatiquement.`}</p></div>
    ${quotaBar}
  </div>
  ${ev.welcome ? `<div class="welcome">${esc(ev.welcome)}</div>` : ""}
  ${mode === "client" && (ev.quota_album > 0 || ev.quota_tirages > 0) ? `
  <div id="pop"><div class="box">
    <h2>Bonjour ${esc(prenoms(ev, s.user) || ev.couple)}</h2>
    <p>Le plus beau moment est arrivé&nbsp;: <b>choisissez vos photos préférées&nbsp;!</b></p>
    <p>${ev.quota_album > 0 ? `<span class="obj">${ev.quota_album} photos pour l'album</span>` : ""}${ev.quota_tirages > 0 ? `<span class="obj">${ev.quota_tirages} pour les tirages</span>` : ""}</p>
    <p class="muted">Touchez les boutons «&nbsp;Album&nbsp;» / «&nbsp;Tirages&nbsp;» directement sur les photos — tout est enregistré automatiquement, vous pouvez revenir quand vous voulez.</p>
    <p style="margin:1rem 0 0"><button class="btn" id="popok">C'est parti&nbsp;!</button></p>
  </div></div>
  <script>(function(){var p=document.getElementById('pop');if(!p)return;try{if(localStorage.getItem('pop-${ev.id}')==='1')p.remove()}catch(e){}var b=document.getElementById('popok');if(b)b.onclick=function(){p.remove();try{localStorage.setItem('pop-${ev.id}','1')}catch(e){}}})();</script>` : ""}
  ${mode === "client" && photos.length ? `<div class="dlbar" id="favbar">
    <button class="f-cat on" data-v="all">Toutes les photos</button>
    <button class="f-cat" data-v="fav" id="favtab">Mes favoris (<span id="favcount">${favSet.size}</span>)</button>
    ${canDL ? `<span style="display:flex;gap:.5rem;flex-wrap:wrap;margin-left:auto;align-items:center">
      <a class="btn small" href="/zip?which=all">Télécharger toute la galerie</a>
      <a class="btn small ghost" href="/zip?which=fav">Télécharger mes favoris</a>
      ${quotasOn ? `<a class="btn small ghost" href="/zip?which=selection">Télécharger ma sélection</a>` : ""}
    </span>` : ""}
  </div>
  <p class="muted" id="favempty" style="display:none">Aucun favori pour l'instant — touche le petit cœur en haut à gauche d'une photo pour le retrouver ici.</p>` : ""}
  ${mode === "guest" && photos.length && canDL ? `<div class="dlbar"><a class="btn small" href="/zip?which=all">Télécharger toute la galerie</a></div>` : ""}
  ${photos.length ? `<div id="grid">${sectionsHtml}</div>` : `<div class="card center muted">Les photos arrivent bientôt — à très vite !</div>`}
  ${mode === "client" && ev.published && !galAvis ? `<div id="popav" style="display:none"><div class="box">
    <h2>Votre galerie est en ligne !</h2>
    <p>Merci pour votre confiance. Si cette aventure vous a plu, un petit mot sur Google m'aide énormément à faire connaître mon travail — deux minutes chrono.</p>
    <p style="margin:1rem 0 0;display:flex;gap:.5rem;justify-content:center;flex-wrap:wrap"><a class="btn" target="_blank" rel="noopener" href="${GOGLE_REVIEW}">Laisser un avis Google ↗</a><button class="btn ghost" id="avok">Plus tard</button></p>
  </div></div>` : ""}
  <div id="lb" aria-hidden="true"><div class="lbbar"></div><button class="close" aria-label="Fermer">×</button><button class="navig prev" aria-label="Précédente">‹</button><img alt=""><button class="navig next" aria-label="Suivante">›</button></div>
  <script>
  (function(){
    var lb=document.getElementById('lb');if(!lb)return;
    var img=lb.querySelector('img'),bar=lb.querySelector('.lbbar'),srcs=[],i=0;
    document.getElementById('grid')&&document.getElementById('grid').addEventListener('click',function(e){
      if(e.target.tagName!=='IMG')return;
      srcs=[].map.call(document.querySelectorAll('#grid img'),function(x){return x.src});
      i=srcs.indexOf(e.target.src);open();
    });
    function open(){lb.classList.add('on');show()}
    function show(){img.src=srcs[i];bar.textContent=(i+1)+' / '+srcs.length}
    function mv(d){i=(i+d+srcs.length)%srcs.length;show()}
    lb.querySelector('.prev').onclick=function(e){e.stopPropagation();mv(-1)};
    lb.querySelector('.next').onclick=function(e){e.stopPropagation();mv(1)};
    lb.querySelector('.close').onclick=function(){lb.classList.remove('on')};
    lb.addEventListener('click',function(e){if(e.target===lb||e.target===img)lb.classList.remove('on')});
    document.addEventListener('keydown',function(e){
      if(!lb.classList.contains('on'))return;
      if(e.key==='Escape')lb.classList.remove('on');
      if(e.key==='ArrowRight')mv(1);if(e.key==='ArrowLeft')mv(-1);
    });
    var tx=null;
    lb.addEventListener('touchstart',function(e){tx=e.changedTouches[0].clientX});
    lb.addEventListener('touchend',function(e){var d=e.changedTouches[0].clientX-tx;if(Math.abs(d)>50)mv(d<0?1:-1)});
  })();
  </script>
</div>
${mode === "client" ? `<script>
async function pick(id,cat,btn){
  try{
    const j=await post('/api/pick',{photoId:id,category:cat});
    document.getElementById('c-album')&&(document.getElementById('c-album').textContent='Album : '+j.album.count+' / '+j.album.max);
    document.getElementById('c-tirages')&&(document.getElementById('c-tirages').textContent='Tirages : '+j.tirages.count+' / '+j.tirages.max);
    const cell=btn.closest('.cell');
    cell.querySelectorAll('.tick button').forEach(b=>{
      const c=b.textContent.replace('✓ ','').toLowerCase()==='album'?'album':'tirages';
      const on=j[c];b.classList.toggle('on-album',c==='album'&&on);b.classList.toggle('on-tirages',c==='tirages'&&on);
      b.textContent=(on?'✓ ':'')+(c==='album'?'Album':'Tirages');
    });
  }catch(e){toast(e.message)}
}
async function fav(id,btn){
  try{
    const j=await post('/api/fav',{photoId:id});
    btn.classList.toggle('on',j.on);btn.textContent=j.on?'♥':'♡';
    btn.title=j.on?'Retirer de mes favoris':'Ajouter à mes photos préférées';
    const cell=btn.closest('.cell');cell.dataset.fav=j.on?'1':'0';
    const fc=document.getElementById('favcount');if(fc)fc.textContent=j.count;
    const fb=document.getElementById('c-fav');if(fb)fb.textContent='Favoris : '+j.count;
    const tab=document.getElementById('favtab');
    if(tab&&tab.classList.contains('on')&&!j.on)cell.style.display='none';
    toast(j.on?'Ajoutée à vos favoris — vous la retrouverez dans l’onglet « Mes favoris »':'Retirée de vos favoris');
  }catch(e){toast(e.message)}
}
(function(){
  var tab=document.getElementById('favtab');if(!tab)return;
  var chips=document.querySelectorAll('#favbar .f-cat');
  function apply(v){
    chips.forEach(function(c){c.classList.toggle('on',c.dataset.v===v)});
    var cells=document.querySelectorAll('#grid .cell'),shown=0;
    cells.forEach(function(c){var ok=(v==='all')||c.dataset.fav==='1';c.style.display=ok?'':'none';if(ok)shown++;});
    document.querySelectorAll('#grid .secat').forEach(function(h){
      var g=h.nextElementSibling;
      var vis=g&&[].some.call(g.querySelectorAll('.cell'),function(c){return c.style.display!=='none'});
      h.style.display=vis?'':'none';if(g)g.style.display=vis?'':'none';
    });
    document.getElementById('favempty').style.display=(v==='fav'&&!shown)?'':'none';
  }
  chips.forEach(function(c){c.onclick=function(){apply(c.dataset.v)}});
})();
(function(){
  var a=document.getElementById('popav');if(!a)return;
  var k='popav-${ev.id}';var v=false;try{v=localStorage.getItem(k)==='1'}catch(e){}
  if(v){a.remove();return}
  function bye(){a.remove();try{localStorage.setItem(k,'1')}catch(e){}}
  var ok=document.getElementById('avok');if(ok)ok.onclick=bye;
  a.addEventListener('click',function(e){if(e.target===a)bye()});
  var p=document.getElementById('pop');
  if(p){var po=document.getElementById('popok');
    var openAv=function(){setTimeout(function(){var x=document.getElementById('popav');if(x)x.style.display='flex'},200)};
    if(po)po.addEventListener('click',openAv);
    p.addEventListener('click',function(e){if(e.target===p)openAv()});
  } else a.style.display='flex';
})();
</script>` : ""}`, mode === "client" ? { nav: `<a class="btn ghost small" href="/galerie">Ma galerie</a> <a class="btn ghost small" href="/espace#docs">Mes documents</a><a class="subcat" href="/espace#devis">Devis</a><a class="subcat" href="/espace#contrat">Contrat</a><a class="subcat" href="/espace#facture">Facture</a><a class="subcat" href="/espace#pieces">Documents du dossier</a> <a class="btn ghost small" href="/tutoriel">Tutoriel</a>`, logout: true, who: esc((s.user && s.user.name) || ""), avatar: s.user ? `<span class="avatar" title="${esc(s.user.name || s.user.email || "")}">${esc(initialsOf(s.user))}</span>` : "" } : mode === "guest" ? { logout: true } : {});

  // NB : env_Photos/DB sont injectés par closure via globalRuntime (voir plus bas)
}

/* Injection minimaliste des liaisons Cloudflare pour les fonctions de rendu */
let DB, BUCKET, ENV, ORIGIN;

/* Pré-catégories = étapes de la journée de mariage (modifiables ici) */
const PHOTO_CATS = ["Préparatifs", "Cérémonie", "Cocktail", "Portrait de couple", "Soirée", "Drone", "Famille", "Détails & décor"];
function bindEnv(env) { DB = env.DB; BUCKET = env.BUCKET; ENV = env; }
async function env_Photos(eventId) {
  const r = await DB.prepare(`SELECT * FROM photos WHERE event_id=? ORDER BY base`).bind(eventId).all();
  return r.results;
}

/* ---------- Admin ---------- */

async function adminHome() {
  const events = await DB.prepare(`SELECT * FROM events ORDER BY active DESC, wedding_date DESC, id DESC`).all();
  const nDemandes = (await DB.prepare(`SELECT COUNT(*) n FROM leads WHERE status IN ('nouveau','rappel')`).first()).n;
  const attenteFact = events.results.filter(e => e.facture_demandee);
  /* pilotage : devis, signatures, avis, trafic site */
  const nDevisEnvoyes = (await DB.prepare(`SELECT COUNT(*) n FROM quotes WHERE status='envoyé' AND signed_at IS NULL`).first()).n;
  const nDevisAcceptes = (await DB.prepare(`SELECT COUNT(*) n FROM quotes WHERE status='accepté' AND signed_at IS NULL`).first()).n;
  const nContratsSigner = (await DB.prepare(`SELECT COUNT(*) n FROM contracts WHERE signed_at IS NULL`).first()).n;
  const derniersDevis = (await DB.prepare(`SELECT id, client_name, client_email, total, status, created FROM quotes ORDER BY id DESC LIMIT 5`).all()).results;
  const derniersAvis = (await DB.prepare(`SELECT r.stars, r.text, r.created, e.couple, u.email FROM reviews r LEFT JOIN events e ON e.id=r.event_id LEFT JOIN users u ON u.id=r.user_id ORDER BY r.id DESC LIMIT 5`).all()).results;
  const stats = (await DB.prepare(`SELECT d, hits FROM stats_day ORDER BY d DESC LIMIT 31`).all()).results;
  const iso = (dd) => new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Paris" }).format(new Date(Date.now() - dd * 86400000));
  const hit = (dd) => (stats.find(s2 => s2.d === dd) || { hits: 0 }).hits;
  const visitsJour = hit(iso(0)), visits7 = stats.filter(s2 => s2.d >= iso(6)).reduce((a, s2) => a + s2.hits, 0), visits30 = stats.reduce((a, s2) => a + s2.hits, 0);
  const usedOctets = await r2Octets(BUCKET);
  const usedPct = Math.round(usedOctets / R2_LIMITE * 100);
  const usedCouleur = usedPct >= 90 ? "#b3402e" : usedPct >= 75 ? "var(--acc2)" : "var(--ink)";
  const cards = events.results.map(e => `
    <div class="card">
      <div style="display:flex;gap:.8rem;flex-wrap:wrap;align-items:center;justify-content:space-between">
        <div>
          <h3 style="margin:0">${esc(e.couple)} ${e.published ? `<span class="pill pub">En ligne</span>` : `<span class="pill draft">Brouillon</span>`} ${e.facture_demandee ? `<span class="pill" style="background:#fbeeec;color:#b3402e">facture demandée</span>` : ""} ${e.active ? "" : `<span class="muted">(inactif)</span>`}</h3>
          <span class="muted">${esc(e.wedding_date || "")} · album ${e.quota_album || "—"} · tirages ${e.quota_tirages || "—"} · code invités ${e.guest_code ? `<b>${esc(e.guest_code)}</b>` : "aucun"}</span>
        </div>
        <div style="display:flex;gap:.4rem;flex-wrap:wrap">
          <a class="btn small" href="/admin/event/${e.id}">Gérer</a>
          <a class="btn small ghost" href="/admin/gallery/${e.id}">Aperçu galerie</a>
        </div>
      </div>
    </div>`).join("");
  return layout("Tableau de bord", `
<div class="wrap" style="padding:1.6rem 1rem 3rem">
  ${nDemandes ? `<div class="card" style="border-left:4px solid var(--acc);display:flex;align-items:center;gap:1rem;flex-wrap:wrap"><b>${nDemandes} demande${nDemandes > 1 ? "s" : ""} de devis à traiter</b><span class="muted">reçues via le formulaire du site</span><a class="btn small" style="margin-left:auto" href="/admin/demandes">Ouvrir les demandes</a></div>` : ""}
  ${attenteFact.length ? `<div class="card" style="border-left:4px solid #b3402e;display:flex;align-items:center;gap:1rem;flex-wrap:wrap"><b>${attenteFact.length} dossier${attenteFact.length > 1 ? "s" : ""} attendent une facture</b><span class="muted">le client a demandé « création de la facture »</span>${attenteFact.map(e => ` <a class="btn small" href="/admin/event/${e.id}">${esc(e.couple)}</a>`).join("")}</div>` : ""}
  <div class="card">
    <h3>Pilotage — votre activité en un coup d'œil</h3>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.7rem;margin:.6rem 0 .9rem">
      <a href="/admin/demandes" class="card center" style="margin:0;padding:.9rem;text-decoration:none"><div style="font-size:1.7rem;font-weight:800;color:${nDemandes ? "var(--acc2)" : "var(--ink)"}">${nDemandes}</div><span class="muted">demandes du site à traiter</span></a>
      <a href="/admin/devis" class="card center" style="margin:0;padding:.9rem;text-decoration:none"><div style="font-size:1.7rem;font-weight:800;color:${nDevisEnvoyes ? "var(--acc2)" : "var(--ink)"}">${nDevisEnvoyes}</div><span class="muted">devis envoyés, sans réponse</span></a>
      <a href="/admin/devis" class="card center" style="margin:0;padding:.9rem;text-decoration:none"><div style="font-size:1.7rem;font-weight:800;color:${nDevisAcceptes ? "var(--acc2)" : "var(--ink)"}">${nDevisAcceptes}</div><span class="muted">devis acceptés, contrat à signer</span></a>
      <a href="/admin/devis" class="card center" style="margin:0;padding:.9rem;text-decoration:none"><div style="font-size:1.7rem;font-weight:800;color:${nContratsSigner ? "var(--acc2)" : "var(--ink)"}">${nContratsSigner}</div><span class="muted">contrats en attente de signature</span></a>
      <div class="card center" style="margin:0;padding:.9rem"><div style="font-size:1.7rem;font-weight:800;color:var(--ink)">${visitsJour}</div><span class="muted">visites du site aujourd'hui</span></div>
      <div class="card center" style="margin:0;padding:.9rem"><div style="font-size:1.7rem;font-weight:800;color:var(--ink)">${visits7}</div><span class="muted">visites 7 jours</span><div class="muted" style="font-size:.78rem">${visits30} sur 30 jours</div></div>
      <a href="/admin/site" class="card center" style="margin:0;padding:.9rem;text-decoration:none"><div style="font-size:1.7rem;font-weight:800;color:${usedCouleur}">${(usedOctets / 1_000_000_000).toFixed(1).replace(".", ",")} Go</div><span class="muted">stockage en ligne sur 10 Go (${usedPct} %)</span></a>
    </div>
    ${usedPct >= 75 ? `<div class="card" style="border-left:4px solid ${usedCouleur};margin:0 0 1rem"><b>${usedPct >= 90 ? "Stop — stockage bientôt plein" : "Attention — stockage en ligne à " + usedPct + " %"}</b><div class="muted">${goFmt(usedOctets)} utilisés sur 10 Go (limite gratuite Cloudflare). Au-delà, Cloud facture. Pense à supprimer les vieilles photos des galeries publiées devenues inutiles, ou les anciennes photos du site (onglet Site). Les fichiers restent disponibles en téléchargement chez toi avant suppression.</div></div>` : ""}
    ${(derniersDevis.length || derniersAvis.length) ? `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1rem">
      <div>
        <b style="font-size:.85rem;letter-spacing:.08em;text-transform:uppercase;color:var(--acc2)">Derniers devis</b>
        ${derniersDevis.length ? `<table style="margin-top:.4rem">${derniersDevis.map(q => `<tr><td><a href="/admin/devis/${q.id}/edit"><b>${esc(q.client_name || q.client_email || "—")}</b></a><br><span class="muted" style="font-size:.78rem">${esc((q.created || "").slice(0, 10))} · ${money(q.total || 0)}</span></td><td style="text-align:right">${pillStatus(q.status)}</td></tr>`).join("")}</table>` : `<p class="muted">Aucun devis pour l'instant.</p>`}
      </div>
      <div>
        <b style="font-size:.85rem;letter-spacing:.08em;text-transform:uppercase;color:var(--acc2)">Retours clients</b>
        ${derniersAvis.length ? derniersAvis.map(a => `<div style="border-left:3px solid var(--acc);padding:.35rem .7rem;margin:.5rem 0"><b>${"★".repeat(Math.max(0, Math.min(5, +a.stars || 0)))}</b> <span class="muted" style="font-size:.8rem">${esc(a.couple || a.email || "")}</span><div class="muted" style="font-size:.85rem">« ${esc(String(a.text || "").slice(0, 110))}${String(a.text || "").length > 110 ? "…" : ""} »</div></div>`).join("") : `<p class="muted">Les avis déposés par vos clients apparaîtront ici.</p>`}
      </div>
    </div>` : ""}
  </div>
  <div class="card">
    <h3>Nouvel événement</h3>
    <form method="post" action="/admin/event/new">
      <div class="row">
        <div><label>Noms du couple *</label><input placeholder="Prénom & Prénom — les deux prénoms s'affichent chez les mariés" name="couple" required placeholder="Jeanne & Rémi"></div>
        <div><label>Date du mariage</label><input name="wedding_date" type="date"></div>
      </div>
      <p style="margin-top:.9rem"><button class="btn">Créer l'événement</button></p>
    </form>
  </div>
  ${cards || `<div class="card center muted">Aucun événement pour l'instant.</div>`}
</div>`, { nav: ADMIN_NAV, logout: true });
}

async function adminUsers(msg, invUser) {
  const users = await DB.prepare(`SELECT u.id, u.email, u.email2, u.phone, u.phone2, u.role, u.name, u.event_id, u.invited, u.invite_token, u.first_name, u.last_name, u.first2, u.last2, u.address, e.couple FROM users u LEFT JOIN events e ON e.id = u.event_id ORDER BY CASE u.role WHEN 'admin' THEN 0 ELSE 1 END, u.email`).all();
  const events = (await DB.prepare(`SELECT id, couple FROM events ORDER BY id DESC LIMIT 100`).all()).results;
  const attSel = (cur) => `<select name="event_id" style="width:auto;padding:.2rem .4rem;font-size:.8rem"><option value="">— aucun dossier —</option>${events.map(ev2 => `<option value="${ev2.id}" ${String(ev2.id) === String(cur || "") ? "selected" : ""}>${esc(ev2.couple)}</option>`).join("")}</select>`;
  const rows = users.results.map(u => `
    <tr>
      <td><b>${esc(u.email)}</b>${u.name ? ` <span class="muted">(${esc(u.name)})</span>` : ""}${u.invited ? ` <span class="pill draft">invitation envoyée</span>` : ""}
        ${u.role === "client" ? `<form method="post" action="/admin/client/${u.id}/contact" style="display:flex;gap:.35rem;flex-wrap:wrap;margin-top:.4rem;align-items:center">
          <input name="f1" placeholder="prénom 1" value="${esc(u.first_name || "")}" style="width:100px;padding:.25rem .45rem;font-size:.78rem"><input name="n1" placeholder="nom 1" value="${esc(u.last_name || "")}" style="width:110px;padding:.25rem .45rem;font-size:.78rem"><input name="f2" placeholder="prénom 2" value="${esc(u.first2 || "")}" style="width:100px;padding:.25rem .45rem;font-size:.78rem"><input name="n2" placeholder="nom 2" value="${esc(u.last2 || "")}" style="width:110px;padding:.25rem .45rem;font-size:.78rem"><input name="addr" placeholder="adresse" value="${esc(u.address || "")}" style="min-width:200px;flex:1;padding:.25rem .45rem;font-size:.78rem">
          <input name="email2" type="email" placeholder="2ᵉ e-mail (moitié)" value="${esc(u.email2 || "")}" style="width:auto;min-width:170px;padding:.25rem .45rem;font-size:.78rem">
          <input name="phone" placeholder="tél. 1" value="${esc(u.phone || "")}" style="width:100px;padding:.25rem .45rem;font-size:.78rem">
          <input name="phone2" placeholder="tél. 2" value="${esc(u.phone2 || "")}" style="width:100px;padding:.25rem .45rem;font-size:.78rem">
          <button class="btn small ghost">Enregistrer</button></form>` : ""}</td>
      <td>${u.role === "admin" ? '<span class="badge">photographe</span>' : `<span class="badge blue">client</span> <form method="post" action="/admin/client/${u.id}/attach" style="display:inline-flex;gap:.35rem;margin-left:.4rem;flex-wrap:wrap;align-items:center">${attSel(u.event_id)}<button class="btn small ${u.event_id ? "ghost" : ""}">${u.event_id ? "Changer de dossier" : "Relier au dossier"}</button></form>${u.event_id ? "" : ` <span class="muted" style="font-size:.8rem">relier = accès à ce dossier et à sa galerie</span>`}`}</td>
      <td style="text-align:right;white-space:nowrap">
        ${u.role === "client" ? `
          ${u.invited && u.invite_token ? `<a class="btn small" href="${inviteMailLink(ORIGIN + "/activer/" + u.invite_token)}">Renvoyer le lien</a> <a class="btn small ghost" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent("Bonjour ! Voici votre accès à votre dossier photo (choisissez vous-même votre mot de passe) : " + ORIGIN + "/activer/" + u.invite_token)}">WhatsApp</a> ` : ""}
          <form method="post" action="/admin/client/${u.id}/reset" style="display:inline" onsubmit="return confirm('R\u00e9initialiser le mot de passe de ${esc(u.email)} ?')">
            <button class="btn small ghost">Nouveau mot de passe</button></form>
          <form method="post" action="/admin/client/${u.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer ce compte et ses selections ?')">
            <button class="btn small danger">Supprimer</button></form>` : `<span class="muted">—</span>`}
      </td>
    </tr>`).join("");
  return layout("Utilisateurs", `
<div class="wrap" style="padding:1.6rem 1rem 3rem">
  ${msg ? `<div class="card" style="border-left:4px solid var(--acc)">${msg}</div>` : ""}
  ${invUser ? `<div class="card" style="border:1px solid var(--blue);background:#eef3fa"><b>Lien d'activation créé pour ${esc(invUser.email)} — le client choisira lui-même son mot de passe :</b>
    <p style="margin:.5rem 0;word-break:break-all"><code>${esc(ORIGIN)}/activer/${esc(invUser.invite_token)}</code> <button class="btn ghost small" onclick="navigator.clipboard.writeText('${esc(ORIGIN)}/activer/${esc(invUser.invite_token)}');toast('Lien copié')">Copier</button></p>
    <a class="btn small" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent("Bonjour ! Voici votre accès personnel à votre dossier photo (choisissez vous-même votre mot de passe) : " + ORIGIN + "/activer/" + invUser.invite_token)}">Envoyer par WhatsApp</a> <a class="btn small ghost" href="${inviteMailLink(ORIGIN + "/activer/" + invUser.invite_token)}">Envoyer par e-mail</a></div>` : ""}
  <div class="card">
    <h3>Créer un profil client — sans devis</h3>
    <p class="muted" style="margin-top:0">Rattaché tout de suite à un dossier (donc à sa galerie), ou plus tard avec « Relier au dossier » dans le tableau. Le client reçoit un lien d'activation et choisit lui-même son mot de passe.</p>
    <form method="post" action="/admin/client/new">
      <div class="row">
        <div><label>E-mail *</label><input name="email" type="email" required></div>
        <div><label>Prénom *</label><input name="first" required placeholder="Jeanne"></div>
        <div><label>Nom *</label><input name="last" required placeholder="Dupont"></div>
        <div><label>Dossier galerie</label>${attSel("")}</div>
        <div><label>Prénom 2 (optionnel)</label><input name="first2" placeholder="Rémi"></div>
        <div><label>Nom 2 (optionnel)</label><input name="last2" placeholder="Durand"></div>
        <div><label>Adresse (optionnelle)</label><input name="adresse" placeholder="12 rue des Lilas, 62500"></div>
      </div>
      <p style="margin-top:.9rem"><button class="btn">Créer le profil</button></p>
    </form>
  </div>
  <div class="card">
    <h3>Tous les comptes</h3>
    <p class="muted" style="margin-top:0">Chaque profil peut être relié (ou changé) à n'importe quel dossier, même s'il n'apparaît dans aucun devis : le client retrouve alors la galerie et les documents de ce dossier.</p>
    <table>
      <thead><tr><th>Compte</th><th>Rôle &amp; dossier</th><th></th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>
  <p><a class="btn" href="/admin">← Retour aux événements</a></p>
</div>`, { nav: ADMIN_NAV, logout: true });
}

async function adminAccount(msg, uid) {
  const me = await DB.prepare(`SELECT id, email FROM users WHERE id=?`).bind(uid).first();
  return layout("Mon compte", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:640px">
  ${msg ? `<div class="card" style="border-left:4px solid var(--acc)">${msg}</div>` : ""}
  <div class="card">
    <h3>Changer mon mot de passe</h3>
    <p class="muted" style="margin-top:0">Connecté en tant que <b>${esc(me ? me.email : "")}</b>. Choisissez un mot de passe long (une phrase entière est idéale).</p>
    <form method="post" action="/admin/account/change">
      <label>Mot de passe actuel</label><input name="current" type="password" required autocomplete="current-password">
      <label>Nouveau mot de passe (8 caractères minimum)</label><input name="next" type="password" required minlength="8" autocomplete="new-password">
      <label>Confirmer le nouveau</label><input name="confirm" type="password" required minlength="8" autocomplete="new-password">
      <p style="margin-top:1rem"><button class="btn">Enregistrer</button></p>
    </form>
  </div>
  <p><a class="btn ghost" href="/admin">← Retour aux événements</a></p>
</div>`, { nav: ADMIN_NAV, logout: true });
}

/* Tri des photos du site : une clique = afficher / masquer (rien n'est supprime) */
async function adminSelection(q) {
  const showHidden = q && q.get("masquees");
  const sps = await DB.prepare(`SELECT id, album, caption, visible FROM site_photos ORDER BY id DESC LIMIT 600`).all().then(r => r.results);
  const albums = [...new Set(sps.map(p => p.album).filter(Boolean))];
  const nbVisible = sps.filter(p => p.visible !== 0).length;
  const sel = q && q.get("a") ? q.get("a") : "";
  const rows = sps.filter(p => (!sel || p.album === sel) && (showHidden || p.visible !== 0));
  return layout("Sélection des photos du site", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:1200px">
  <p><a href="/admin/site">← Onglet Site</a></p>
  <div class="card" style="border-left:4px solid var(--acc2)">
    <b>Tape une photo pour la retirer du site — retape pour la remettre</b>
    <div class="muted">Les photos masquées restent enregistrées (rien n'est supprimé), elles n'apparaissent plus sur pacreation.fr. Garde uniquement les photos qui font vendre : émotions nettes, lumière soignée. Une photo un peu floue, une ambiance de soirée, un doublon : tape dessus. <b>${nbVisible} photo(s) visible(s) sur ${sps.length}</b>.</div>
  </div>
  <div style="display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;margin:1rem 0">
    <select id="fsel" style="width:auto;padding:.4rem">
      <option value="">Toutes les séances</option>
      ${albums.map(a => `<option ${a === sel ? "selected" : ""} value="${esc(a)}">${esc(a)}</option>`).join("")}
    </select>
    <a class="btn ghost small" href="/admin/site/selection${sel ? "?a=" + encodeURIComponent(sel) : ""}">${showHidden ? "Masquer les retirées" : "Voir les retirées"}</a>
    <select id="fpage" style="display:none"></select>
  </div>
  <div id="selgrid" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:.5rem">
    ${rows.map(p => `<button type="button" class="selcell" data-id="${p.id}" data-v="${p.visible === 0 ? 0 : 1}" style="position:relative;padding:0;border:0;cursor:pointer;background:none" title="${esc(p.album || "")}">
      <img src="/site-photo/${p.id}" loading="lazy" alt="" style="width:100%;aspect-ratio:1;object-fit:cover;display:block;border-radius:10px;${p.visible === 0 ? "filter:grayscale(1) brightness(.55)" : ""}">
      <span style="position:absolute;left:.3rem;bottom:.3rem;right:.3rem;font-size:.62rem;color:#fff;text-shadow:0 1px 3px #000;text-align:left;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(p.album || "")}</span>
      ${p.visible === 0 ? `<span style="position:absolute;right:.3rem;top:.3rem;background:#b3402e;color:#fff;font-size:.6rem;font-weight:700;border-radius:999px;padding:.1rem .45rem">retirée</span>` : ""}
    </button>`).join("")}
  </div>
  <p class="muted center" style="margin-top:1rem">${rows.length} photo(s) affichée(s) ici</p>
</div>
<script>
document.getElementById('fsel').addEventListener('change',function(){location.href='/admin/site/selection?a='+encodeURIComponent(this.value)+(new URLSearchParams(location.search).get('masquees')?'&masquees=1':'');});
document.querySelectorAll('.selcell').forEach(function(b){b.addEventListener('click',async function(){
  var v=b.getAttribute('data-v')==='1'?0:1;
  var r=await fetch('/admin/site/photos/'+b.getAttribute('data-id')+'/visible',{method:'POST',body:new URLSearchParams({visible:v})});
  if(r.ok){b.setAttribute('data-v',v);var img=b.querySelector('img');var badge=b.querySelector('span:last-child');
    img.style.filter=v?'':'grayscale(1) brightness(.55)';
    if(v){if(badge&&badge.textContent==='retirée')badge.remove();}
    else if(!badge||badge.textContent!=='retirée'){var s=document.createElement('span');s.style.cssText='position:absolute;right:.3rem;top:.3rem;background:#b3402e;color:#fff;font-size:.6rem;font-weight:700;border-radius:999px;padding:.1rem .45rem';s.textContent='retirée';b.appendChild(s);}
  }});});
</script>`, { nav: ADMIN_NAV, logout: true });
}

/* ================= Chiffre d'affaires, agenda des mariages, contacts (admin) ================= */
/* regle de la maison : un mariage dont le devis est accepte/signe entre dans l'agenda ;
   s'il a un acompte encaisse, il est « valide » et compte dans le CA de SON annee. */
async function syncAgenda() {
  const rows = (await DB.prepare(`SELECT e.id, e.couple, e.wedding_date, e.acompte,
      (SELECT COALESCE(SUM(q.total),0) FROM quotes q WHERE q.event_id=e.id AND q.status IN ('accepté','signé')) AS totalq,
      (SELECT COUNT(*) n FROM quotes q WHERE q.event_id=e.id AND q.status IN ('accepté','signé')) AS nq
    FROM events e WHERE e.wedding_date IS NOT NULL AND e.wedding_date <> ''`).all()).results;
  for (const ev of rows) {
    if (!ev.nq) continue;
    const st = ev.acompte > 0 ? "Validé, acompte reçu" : "Validé — acompte en attente";
    const ex = await DB.prepare(`SELECT id FROM agenda WHERE event_id=?`).bind(ev.id).first();
    if (ex) {
      if (estValide(ex)) {
        await DB.prepare(`UPDATE agenda SET adate=?, client=?, tarif=?, acompte=? WHERE id=?`)
          .bind(ev.wedding_date, ev.couple, ev.totalq, ev.acompte || 0, ex.id).run();
      } else {
        await DB.prepare(`UPDATE agenda SET adate=?, client=?, tarif=?, acompte=?, statut=? WHERE id=?`)
          .bind(ev.wedding_date, ev.couple, ev.totalq, ev.acompte || 0, st, ex.id).run();
      }
    } else {
      await DB.prepare(`INSERT INTO agenda (adate, client, tarif, acompte, statut, event_id, source) VALUES (?,?,?,?,?,?,'auto')`)
        .bind(ev.wedding_date, ev.couple, ev.totalq, ev.acompte || 0, st, ev.id).run();
    }
  }
}
function estValide(ag) {
  const s = (ag.statut || "").toLowerCase();
  return /valid/.test(s) || /acompte.*(reçu|recu|encaiss)/.test(s) || /acompte\s*(de\s+)?\d/.test(s);
}
const MOIS_COURTS = ["J", "F", "M", "A", "M", "J", "J", "A", "S", "O", "N", "D"];

async function adminCA(msg) {
  await syncAgenda();
  const all = (await DB.prepare(`SELECT * FROM agenda ORDER BY adate`).all()).results;
  const ans = [...new Set(all.map(a => (a.adate || "").slice(0, 4)).filter(y => y))];
  const nowAns = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Paris" }).format(new Date()).slice(0, 4);
  if (!ans.includes(nowAns)) ans.push(nowAns);
  ans.sort();
  const an = /^\d{4}$/.test(String(msg || "")) ? String(msg) : nowAns;
  const rows = all.filter(a => (a.adate || "").startsWith(an));
  const valide = rows.filter(estValide);
  const attente = rows.filter(a => !estValide(a));
  const ca = valide.reduce((t, a) => t + (+a.tarif || 0), 0);
  const caBorne = valide.reduce((t, a) => t + (+a.borne || 0), 0);
  const encaisse = valide.reduce((t, a) => t + (+a.acompte || 0), 0);
  const declare = rows.reduce((t, a) => t + (+a.declare || 0), 0);
  const attenteSum = attente.reduce((t, a) => t + (+a.tarif || 0), 0);
  const parMois = Array.from({ length: 12 }, (_, i) => valide.filter(a => (+((a.adate || "0000-00").slice(5, 7)) - 1) === i).reduce((t, a) => t + (+a.tarif || 0), 0));
  const maxMois = Math.max(1, ...parMois);
  const chart = `<div class="muted" style="font-size:.8rem;margin-top:1.2rem"><b style="color:var(--ink)">Chiffre d'affaires valide mois par mois  ${an}</b></div>
    <div style="display:flex;align-items:flex-end;gap:6px;height:170px;margin-top:.5rem">${parMois.map((v, i) => `
      <div style="flex:1;text-align:center" title="${v} "><div style="font-size:.7rem;font-weight:700;color:var(--muted);height:1.2rem">${v ? v.toLocaleString("fr-FR") : ""}</div>
      <div style="background:linear-gradient(180deg,var(--acc),var(--acc2));border-radius:6px 6px 0 0;min-height:3px;height:${Math.round(v / maxMois * 120)}px"></div>
      <div class="muted" style="font-size:.72rem;margin-top:3px">${MOIS_COURTS[i]}</div></div>`).join("")}</div>`;
  const parAnnee = ans.map(yy => {
    const rr = all.filter(a => (a.adate || "").startsWith(yy));
    const vv = rr.filter(estValide);
    return { yy, n: vv.length, ca: vv.reduce((t, a) => t + (+a.tarif || 0), 0), att: rr.length - vv.length };
  });
  const chartAnnees = (() => {
    const W = 640, H = 220, top = 30, bot = 38, pad = 12;
    const nY = Math.max(parAnnee.length, 1);
    const slot = (W - pad * 2) / nY;
    const maxCa = Math.max(1, ...parAnnee.map(a => a.ca));
    const maxN = Math.max(1, ...parAnnee.map(a => a.n));
    const bh = H - top - bot;
    let bars = "", pts = [], labels = "";
    parAnnee.forEach((a, i) => {
      const cx = pad + slot * i + slot / 2;
      const h = Math.max(2, Math.round(a.ca / maxCa * bh));
      const y = top + bh - h;
      bars += `<rect x="${(cx - slot * .28).toFixed(1)}" y="${y}" width="${(slot * .56).toFixed(1)}" height="${h}" rx="4" fill="var(--acc,#c9a35c)"></rect>`;
      const ly = y - 6 < top + 12 ? y + 14 : y - 6;
      bars += `<text x="${cx}" y="${ly}" text-anchor="middle" font-size="10.5" font-weight="700" fill="${ly === y - 6 ? "var(--ink,#241f1a)" : "#fffbe9"}">${a.ca >= 1000 ? (a.ca / 1000).toLocaleString("fr-FR", { maximumFractionDigits: 1 }) + " k€" : Math.round(a.ca) + " €"}</text>`;
      const ny = top + bh - (a.n ? Math.max(4, a.n / maxN * bh) : 0);
      pts.push([cx, ny]);
      labels += `<text x="${cx}" y="${H - 12}" text-anchor="middle" font-size="11" fill="#8a7f70">${a.yy}</text>`;
    });
    const line = pts.map(q => `${q[0].toFixed(1)},${q[1].toFixed(1)}`).join(" ");
    const dots = pts.map((q, i) => `<circle cx="${q[0].toFixed(1)}" cy="${q[1].toFixed(1)}" r="4.5" fill="#241f1a"></circle><text x="${q[0].toFixed(1)}" y="${(q[1] - 10).toFixed(1)}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#241f1a">${parAnnee[i].n}</text>`).join("");
    return `<div class="muted" style="font-size:.8rem;margin-top:1.4rem"><b style="color:var(--ink)">Évolution du chiffre d'affaires (barres dorées) et du nombre de prestations (ligne)</b></div>
    <svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto;display:block;margin-top:.4rem" role="img" aria-label="Évolution annuelle du chiffre d'affaires et du nombre de prestations">
      ${bars}<polyline points="${line}" fill="none" stroke="#241f1a" stroke-width="2" stroke-dasharray="4 3"></polyline>${dots}${labels}
    </svg>`;
  })();
    const tile = (big, lab, col) => `<div class="card center" style="margin:0;padding:.9rem"><div style="font-size:1.6rem;font-weight:800;color:${col || "var(--ink)"}">${big}</div><span class="muted">${lab}</span></div>`;
  const pillA = (a) => estValide(a) ? `<span class="pill ok">Validé</span>` : `<span class="pill">En attente</span>`;
  const table = `<div class="card" style="overflow-x:auto">
    <table>
      <tr><th>Date</th><th>Couple / client</th><th>Lieu</th><th>Notes</th><th>Statut</th><th style="text-align:right">Tarif</th><th style="text-align:right">Acompte</th><th style="text-align:right">Borne</th><th style="text-align:right">Reste dû</th><th></th></tr>
      ${rows.length ? rows.map(a => `<tr>
        <td style="white-space:nowrap">${a.adate ? new Date(a.adate + "T12:00:00").toLocaleDateString("fr-FR", { day: "2-digit", month: "short", year: "numeric" }) : "—"}</td>
        <td><b>${esc(a.client || "—")}</b>${a.event_id ? ` <a class="muted" style="font-size:.78rem" href="/admin/event/${a.event_id}">→ galerie</a>` : ""}</td>
        <td>${esc(a.lieu || "—")}</td>
        <td class="muted" style="font-size:.82rem;max-width:260px">${esc((a.notes || "").slice(0, 80))}</td>
        <td>${pillA(a)}${a.source === "auto" ? ` <span class="muted" style="font-size:.7rem">auto</span>` : ""}</td>
        <td style="text-align:right"><b>${money(+a.tarif || 0)}</b></td>
        <td style="text-align:right">${money(+a.acompte || 0)}</td>
        <td style="text-align:right">${+a.borne ? money(+a.borne) : "—"}</td>
        <td style="text-align:right">${estValide(a) ? money(Math.max(0, (+a.tarif || 0) - (+a.acompte || 0))) : "—"}</td>
        <td style="white-space:nowrap;text-align:right"><a class="btn ghost small" href="/admin/agenda/${a.id}">Modifier</a> <form style="display:inline" method="post" action="/admin/agenda/${a.id}/delete" onsubmit="return confirm('Supprimer ce mariage de l\'agenda ?')"><button class="btn ghost small">✕</button></form></td>
      </tr>`).join("") : `<tr><td colspan="10" class="muted center">Aucun mariage en ${an} — ajoute-en un ci-dessous, ou accepte un devis + saisis l'acompte sur la fiche du mariage.</td></tr>`}
      ${rows.length ? `<tr style="border-top:2px solid var(--acc2)"><td colspan="5"><b>${an}</b> — ${valide.length} mariage(s) validé(s)${attente.length ? `, ${attente.length} en attente` : ""}</td><td style="text-align:right"><b>${money(ca)}</b>${caBorne ? `<br><span class="muted" style="font-size:.78rem">dont bornes ${money(caBorne)}</span>` : ""}</td><td style="text-align:right">${money(encaisse)}</td><td></td><td style="text-align:right"><b>${money(valide.reduce((t, a) => t + Math.max(0, (+a.tarif || 0) - (+a.acompte || 0)), 0))}</b></td><td></td></tr>` : ""}
    </table></div>`;
  return layout("Chiffre d'affaires", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:1100px">
  ${msg && msg !== an ? `<p class="card" style="border-left:4px solid var(--acc2);margin:0 0 1rem">${esc(msg)}</p>` : ""}
  <div style="display:flex;gap:.5rem;flex-wrap:wrap;margin-bottom:1.2rem">
    ${ans.map(yy => `<a class="btn ${yy === an ? "" : "ghost"} small" href="/admin/ca/${yy}">${yy}</a>`).join("")}
  </div>
  <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.7rem">
    ${tile(money(ca + caBorne), `chiffre d'affaires ${an}`, "var(--acc2)")}
    ${tile(String(valide.length), "mariage(s) validé(s)")}
    ${tile(valide.length ? money(Math.round((ca + caBorne) / valide.length)) : "—", "panier moyen")}
    ${tile(money(encaisse), "acomptes encaissés")}
    ${tile(money(Math.max(0, ca - encaisse)), "restant à encaisser", ca - encaisse > 0 ? "var(--acc2)" : undefined)}
    ${tile(attente.length ? attente.length + " · " + money(attenteSum) : "0", "en attente de validation", attente.length ? "var(--acc2)" : undefined)}
    ${declare ? tile(money(declare), "déclaré à ce jour") : ""}
  </div>
  ${chart}${chartAnnees}
  <div style="display:flex;gap:.8rem;flex-wrap:wrap;align-items:flex-end;margin:1.4rem 0 .6rem">
    <b style="flex:1;min-width:180px">Ajouter un mariage à l'agenda ${an}</b>
  </div>
  <form method="post" action="/admin/agenda/new" class="card">
    <input type="hidden" name="an" value="${an}">
    <div class="row">
      <div><label>Date du mariage</label><input name="adate" type="date"></div>
      <div><label>Couple / client *</label><input name="client" required placeholder="Prénom & Prénom"></div>
      <div><label>Lieu</label><input name="lieu"></div>
    </div>
    <div class="row">
      <div><label>Tarif (€)</label><input name="tarif" type="number" min="0" step="0.01" value="0"></div>
      <div><label>Acompte (€)</label><input name="acompte" type="number" min="0" step="0.01" value="0"></div>
      <div><label>Borne (€)</label><input name="borne" type="number" min="0" step="0.01" value="0"></div>
      <div><label>Statut</label><input name="statut" placeholder="Devis envoyé, acompte reçu…" value="Devis envoyé"></div>
    </div>
    <div><label>Notes</label><input name="notes" placeholder="Formule, options, contacts…"></div>
    <p style="margin-top:.8rem"><button class="btn">Ajouter</button></p>
  </form>
  <div style="margin-top:1.6rem">
    <b style="font-size:.85rem;letter-spacing:.08em;text-transform:uppercase;color:var(--acc2)">Agenda ${an}</b>
    ${table}
  </div>
  <div class="card" style="margin-top:1.6rem">
    <b>Toutes les années</b>
    <table style="margin-top:.5rem"><tr><th>Année</th><th style="text-align:right">Mariages validés</th><th style="text-align:right">Chiffre d'affaires</th><th style="text-align:right">En attente</th><th></th></tr>
    ${parAnnee.map(p => `<tr${p.yy === an ? ' style="background:rgba(201,151,28,.07)"' : ""}><td><a href="/admin/ca/${p.yy}"><b>${p.yy}</b></a></td><td style="text-align:right">${p.n}</td><td style="text-align:right"><b>${money(p.ca)}</b></td><td style="text-align:right">${p.att}</td><td></td></tr>`).join("")}</table>
  </div>
</div>`, { nav: ADMIN_NAV, logout: true });
}

async function adminContacts(msg) {
  const leads = (await DB.prepare(`SELECT * FROM leads ORDER BY id DESC`).all()).results;
  const quotes = (await DB.prepare(`SELECT id, client_name, client_email, client_phone, event_date, venue, status, created FROM quotes ORDER BY id DESC`).all()).results;
  const parMail = new Map();
  const put = (c) => { const k = (c.email || c.name || "").toLowerCase().trim(); if (!k) return; const old = parMail.get(k); if (!old || (c.created || "") > (old.created || "")) parMail.set(k, Object.assign(old || {}, c)); else parMail.set(k, Object.assign(c, old, { created: old.created })); };
  for (const q of quotes) put({ name: q.client_name, email: q.client_email, phone: q.client_phone, ev: q.event_date, place: q.venue, status: q.status, origine: `Devis #${q.id}`, created: q.created, link: `/admin/devis/${q.id}/edit` });
  for (const l of leads) put({ name: l.name, email: l.email, phone: l.phone, ev: l.ev_date, place: l.place, status: l.status, origine: "Demande du site", created: l.created, link: l.devis_id ? `/admin/devis/${l.devis_id}/edit` : "/admin/demandes", msg: l.msg });
  const list = [...parMail.values()].sort((a, b) => (b.created || "").localeCompare(a.created || ""));
  const pillC = (s) => {
    const low = String(s || "").toLowerCase();
    const ok = low.includes("accept") || low.includes("sign") || low.includes("valid") || low.includes("archive");
    return `<span class="pill${ok ? " ok" : ""}">${esc(s || "—")}</span>`;
  };
  return layout("Contacts", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:1100px">
  <p><a href="/admin">← Tableau de bord</a></p>
  <div class="card" style="border-left:4px solid var(--acc2)">
    <b>Le carnet d'adresses se remplit tout seul</b>
    <div class="muted">Chaque demande du site, chaque devis et chaque client creates automatically a card here. You can relance, devis, retrouver les coordonnees — rien a saisir deux fois.</div>
  </div>
  <div class="row" style="margin-top:1rem"><input id="q" placeholder="Filtrer — un nom, un mail, une ville…" style="width:100%"></div>
  <div class="card" style="overflow-x:auto;margin-top:1rem">
    <table id="ctab">
      <tr><th>Nom</th><th>Contact</th><th>Événement prévu</th><th>Origine</th><th>Statut</th><th></th></tr>
      ${list.length ? list.map(c => `<tr>
        <td><b>${esc(c.name || "—")}</b>${c.place ? `<br><span class="muted" style="font-size:.8rem">${esc(c.place)}</span>` : ""}</td>
        <td style="font-size:.86rem">${c.email ? `<a href="mailto:${esc(c.email)}">${esc(c.email)}</a>` : ""}${c.phone ? `<br><a href="tel:${esc(String(c.phone).replace(/[^0-9+]/g, ""))}">${esc(c.phone)}</a>` : ""}</td>
        <td style="white-space:nowrap">${c.ev || "—"}</td>
        <td class="muted" style="font-size:.82rem">${esc(c.origine || "")}</td>
        <td>${pillC(c.status)}</td>
        <td style="text-align:right">${c.link ? `<a class="btn ghost small" href="${c.link}">Ouvrir</a>` : ""} ${c.phone ? `<a class="btn ghost small" href="https://wa.me/${String(c.phone || "").replace(/[^0-9]/g, "").replace(/^0/, "33")}" target="_blank" rel="noopener">WhatsApp</a>` : ""}</td>
      </tr>`).join("") : `<tr><td colspan="6" class="muted center">Aucun contact pour l'instant.</td></tr>`}
    </table>
  </div>
</div>
<script>
document.getElementById('q').addEventListener('input',function(){var v=this.value.toLowerCase().trim();
document.querySelectorAll('#ctab tr').forEach(function(tr,i){if(!i)return;tr.style.display=!v||tr.textContent.toLowerCase().includes(v)?'':'none';});});
</script>`, { nav: ADMIN_NAV, logout: true });
}

/* ---- Relances automatiques des devis envoyes (J+4 puis J+12) ---- */
async function relancerDevis(dryRun) {
  const rows = (await DB.prepare(`SELECT q.*, (SELECT COUNT(*) FROM contracts c WHERE c.quote_id = q.id AND c.signed_at IS NOT NULL) AS signe FROM quotes q WHERE lower(q.status) LIKE '%envoy%' AND signe = 0 AND (q.relance1 IS NULL OR q.relance2 IS NULL) AND julianday('now') - julianday(q.created) >= 4 AND julianday('now') - julianday(q.created) <= 60 ORDER BY q.id DESC LIMIT 60`).all()).results;
  const EMAIL = ENV && ENV.EMAIL;
  const domA = "pa" + "creation";
  const rapport = [];
  for (const q of rows) {
    const ageJ = (Date.now() - new Date(String(q.created || "").replace(" ", "T") + "Z").getTime()) / 86400000;
    const prenom = String(q.client_name || q.client_email || "vous").split(/[@\s._-]/)[0];
    const ref = quoteRef(q);
    let etape = 0, sujet = "", texte = "";
    if (!q.relance1 && ageJ >= 4) {
      etape = 1;
      sujet = "Votre devis " + ref + " — puis-je vous aider ?";
      texte = "Bonjour " + prenom + ",\n\nJe reviens vers vous à propos du devis " + ref + " que je vous ai fait parvenir : il a peut-être été noyé dans le flot de vos mails.\n\nJe reste disponible par retour de mail ou au 06 72 51 52 68 pour en parler, ajuster une prestation ou répondre à vos questions.\n\nBien cordialement,\nPaul — P.A. Création\nPhotographe mariage & drone · www." + domA + ".fr";
    } else if (q.relance1 && !q.relance2 && ageJ >= 12) {
      etape = 2;
      sujet = "Votre devis " + ref + " — je garde votre date ?";
      texte = "Bonjour " + prenom + ",\n\nDernier petit message au sujet de votre devis " + ref + ". Les belles dates se remplissent vite et j'aimerais réserver la vôtre en priorité.\n\nSi votre projet a évolué entre-temps, on remanie le devis ensemble, sans aucune gêne. Et si vous avez finalement fait un autre choix, un simple mot suffit — je n'en voudrai à personne.\n\nÀ très vite je l'espère,\nPaul — P.A. Création\n06 72 51 52 68 · www." + domA + ".fr";
    }
    if (!etape) continue;
    const item = { id: q.id, ref, email: q.client_email, age: Math.round(ageJ), etape, envoye: false };
    if (!dryRun && EMAIL && q.client_email && !/exemple\./i.test(q.client_email)) {
      try {
        await EMAIL.send({ to: q.client_email, from: "contact@" + domA + ".fr", subject: sujet, text: texte });
        await DB.prepare(`UPDATE quotes SET relance${etape} = datetime('now') WHERE id = ?`).bind(q.id).run();
        item.envoye = true;
      } catch (e) { item.erreur = String(e.message || e).slice(0, 120); }
    }
    rapport.push(item);
  }
  return rapport;
}

/* ================= Réseaux sociaux (admin) ================= */
const RESEAUX = { instagram: "Instagram", facebook: "Facebook", deux: "Instagram + Facebook" };
function isoParis(d) { return new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Paris" }).format(d || new Date()); }
function pil(annee, mois, jour) { return annee + "-" + String(mois).padStart(2, "0") + "-" + String(jour).padStart(2, "0"); }
function reseauxCalendrier(y, mo, parJour) {
  const jours = ["L", "M", "M", "J", "V", "S", "D"];
  const head = "<tr>" + jours.map(n => `<th style="width:14.28%;text-align:center;font-size:.68rem">${n}</th>`).join("") + "</tr>";
  const nbJours = new Date(Date.UTC(y, mo + 1, 0)).getUTCDate();
  const decal = (new Date(Date.UTC(y, mo, 1)).getUTCDay() + 6) % 7;
  const aujourdhui = isoParis();
  const cells = [];
  for (let i = 0; i < decal; i++) cells.push(`<td></td>`);
  for (let dd = 1; dd <= nbJours; dd++) {
    const cle = pil(y, mo + 1, dd);
    const liste = (parJour[cle] || []).map(p => {
      const style = p.statut === "publie" ? "background:#e7f4ea;color:#1d6b34"
        : (p.statut === "brouillon" ? "background:#efe9e0;color:#7a6f60"
        : (cle <= aujourdhui ? "background:#fdece7;color:#b3402e;font-weight:700" : "background:#f4efe6"));
      const nom = (RESEAUX[p.reseau] || p.reseau).replace("Instagram + Facebook", "IG+FB");
      return `<a href="/admin/reseaux/${p.id}" style="display:block;border-radius:6px;padding:.08rem .3rem;margin:.12rem 0;font-size:.62rem;text-decoration:none;${style}"><b>${esc(nom)}</b> ${esc((p.caption || "sans texte").slice(0, 22))}</a>`;
    }).join("");
    cells.push(`<td style="vertical-align:top;border-top:1px solid rgba(0,0,0,.08);height:74px${cle === aujourdhui ? ";background:#faf1df" : ""}"><b style="font-size:.72rem;opacity:.55">${dd}</b>${liste}</td>`);
  }
  while (cells.length % 7) cells.push(`<td></td>`);
  let lignes = "";
  for (let i = 0; i < cells.length; i += 7) lignes += "<tr>" + cells.slice(i, i + 7).join("") + "</tr>";
  return `<table style="width:100%;border-collapse:collapse;table-layout:fixed;margin-top:.6rem"><thead>${head}</thead><tbody>${lignes}</tbody></table>`;
}
async function adminReseaux(url) {
  const maintenant = new Date();
  let y = maintenant.getFullYear(), mo = maintenant.getMonth();
  const mp = url.searchParams.get("mois");
  if (mp && /^\d{4}-\d{2}$/.test(mp)) { y = +mp.slice(0, 4); mo = +mp.slice(5, 7) - 1; }
  const aujourdhui = isoParis();
  const posts = (await DB.prepare(`SELECT * FROM social_posts ORDER BY planned_at, id`).all()).results;
  const parJour = {};
  for (const p of posts) { const j = String(p.planned_at || "").slice(0, 10); (parJour[j] = parJour[j] || []).push(p); }
  const aPublier = posts.filter(p => p.statut === "programme" && String(p.planned_at || "").slice(0, 10) <= aujourdhui);
  const aVenir = posts.filter(p => p.statut === "programme" && String(p.planned_at || "").slice(0, 10) > aujourdhui);
  const brouillons = posts.filter(p => p.statut === "brouillon");
  const publies = posts.filter(p => p.statut === "publie").slice(-10).reverse();
  const lib = new Intl.DateTimeFormat("fr-FR", { month: "long", year: "numeric", timeZone: "Europe/Paris" }).format(new Date(Date.UTC(y, mo, 2)));
  const li = p => {
    const t = esc((p.caption || "(sans texte)").slice(0, 60).replace(/\n/g, " "));
    const quand = p.planned_at ? esc(String(p.planned_at).replace("T", " ").slice(0, 16)) : "—";
    return `<tr><td><a href="/admin/reseaux/${p.id}">${t}</a></td><td>${esc(RESEAUX[p.reseau] || p.reseau)}</td><td style="white-space:nowrap">${quand}</td></tr>`;
  };
  const moisPrec = new Date(Date.UTC(y, mo - 1, 1)).toISOString().slice(0, 7);
  const moisSuiv = new Date(Date.UTC(y, mo + 1, 1)).toISOString().slice(0, 7);
  const moisCour = pil(y, mo + 1, 1).slice(0, 7);
  const corps = `
<div style="display:flex;gap:1rem;flex-wrap:wrap;align-items:flex-start">
  <div class="card" style="flex:2 1 480px;min-width:320px">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem">
      <h2 style="margin:0;text-transform:capitalize">${lib}</h2>
      <div style="display:flex;gap:.4rem;flex-wrap:wrap">
        <a class="btn ghost small" href="/admin/reseaux?mois=${moisPrec}">←</a>
        <a class="btn ghost small" href="/admin/reseaux?mois=${moisCour}">aujourd'hui</a>
        <a class="btn ghost small" href="/admin/reseaux?mois=${moisSuiv}">→</a>
        <a class="btn small" href="/admin/reseaux/nouveau">Programmer une publication</a>
        <a class="btn ghost small" href="https://business.facebook.com" target="_blank" rel="noopener">Meta Business Suite ↗</a>
      </div>
    </div>
    ${reseauxCalendrier(y, mo, parJour)}
  </div>
  <div style="flex:1 1 300px;min-width:280px">
    <div class="card"><h3 style="margin-top:0">À publier</h3>
      ${aPublier.length ? `<table style="width:100%">${aPublier.map(li).join("")}</table>` : `<p class="muted">Rien à publier aujourd'hui.</p>`}
    </div>
    <div class="card"><h3 style="margin-top:0">À venir (${aVenir.length})</h3>
      ${aVenir.length ? `<table style="width:100%">${aVenir.slice(0, 8).map(li).join("")}</table>` : `<p class="muted">Aucune publication programmée.</p>`}
    </div>
    <div class="card"><h3 style="margin-top:0">Brouillons (${brouillons.length})</h3>
      ${brouillons.length ? `<table style="width:100%">${brouillons.slice(0, 8).map(li).join("")}</table>` : `<p class="muted">Aucun brouillon.</p>`}
    </div>
    <div class="card"><h3 style="margin-top:0">Dernières publiées</h3>
      ${publies.length ? `<table style="width:100%">${publies.map(li).join("")}</table>` : `<p class="muted">Aucune publication marquée comme publiée.</p>`}
    </div>
  </div>
</div>
<p class="muted">La publication automatique sur Instagram ou Facebook demande la connexion de ton compte professionnel Meta — on l'activera le jour où tu le veux. En attendant, chaque publication préparée te donne le texte prêt à copier et les photos prêtes à télécharger, au bon moment.</p>`;
  return layout("Réseaux sociaux", corps, { nav: ADMIN_NAV, logout: true });
}
async function adminReseauForm(q) {
  const id = +q.get("id") || 0;
  const p = id ? await DB.prepare(`SELECT * FROM social_posts WHERE id=?`).bind(id).first() : null;
  const choisis = new Set(String((p && p.photos) || "").split(","));
  const photos = (await DB.prepare(`SELECT id, album FROM site_photos WHERE visible=1 ORDER BY id DESC LIMIT 500`).all()).results;
  const grille = photos.map(ph => {
    const on = choisis.has(String(ph.id));
    return `<label class="selph" style="display:inline-block;position:relative;margin:.15rem;cursor:pointer"><input type="checkbox" class="pick" value="${ph.id}" ${on ? "checked" : ""} style="position:absolute;top:.25rem;left:.25rem;z-index:2;width:auto"><img src="/site-photo/${ph.id}" alt="${esc(ph.album || "")}" style="width:86px;height:86px;object-fit:cover;border-radius:8px;display:block;border:3px solid ${on ? "#c9a35c" : "transparent"}"></label>`;
  }).join("");
  const quandVal = p && p.planned_at ? String(p.planned_at).slice(0, 16) : "";
  const corps = `
<a class="btn ghost small" href="/admin/reseaux">← Retour au calendrier</a>
<div class="card" style="max-width:820px;margin-top:.8rem">
  <form method="post" action="/admin/reseaux/nouveau">
    <input type="hidden" name="id" value="${id || ""}">
    <input type="hidden" name="photos" id="photoschamps" value="">
    <div class="row">
      <div><label>Réseau</label><select name="reseau">
        <option value="instagram" ${p && p.reseau === "instagram" ? "selected" : ""}>Instagram</option>
        <option value="facebook" ${p && p.reseau === "facebook" ? "selected" : ""}>Facebook</option>
        <option value="deux" ${p && p.reseau === "deux" ? "selected" : ""}>Instagram + Facebook</option>
      </select></div>
      <div><label>Date et heure de publication</label><input type="datetime-local" name="quand" value="${quandVal}"></div>
    </div>
    <p id="conseil" class="muted" style="font-size:.85rem"></p>
    <label>Texte de la publication</label>
    <textarea name="caption" rows="6" style="width:100%" placeholder="Le texte que tu copieras dans Instagram...">${esc((p && p.caption) || "")}</textarea>
    <label>Hashtags (facultatif)</label>
    <input name="hashtags" style="width:100%" value="${esc((p && p.hashtags) || "")}" placeholder="#photographemariage #pasdecalais">
    <p style="margin:1rem 0 .3rem"><b>Photos (${photos.length})</b>
      <input id="filtrephoto" placeholder="filtrer par séance..." style="margin-left:.5rem">
      <span class="muted" id="comptph"></span></p>
    <div id="photogrille">${grille}</div>
    <p style="margin-top:1rem;display:flex;gap:.6rem;flex-wrap:wrap">
      <button class="btn" name="enregistrer" value="programme">Programmer</button>
      <button class="btn ghost" name="enregistrer" value="brouillon">Enregistrer en brouillon</button>
    </p>
  </form>
</div>
<script>
(function(){
  var f = document.getElementById('filtrephoto');
  var g = document.getElementById('photogrille');
  f.addEventListener('input', function(){
    var v = f.value.toLowerCase().trim();
    g.querySelectorAll('label.selph').forEach(function(l){
      var album = l.querySelector('img').alt || '';
      l.style.display = (!v || album.toLowerCase().indexOf(v) >= 0) ? '' : 'none';
    });
  });
  var champ = document.getElementById('photoschamps');
  function sync(){
    var ids = [];
    g.querySelectorAll('input.pick:checked').forEach(function(c){ ids.push(c.value); });
    champ.value = ids.join(',');
    document.getElementById('comptph').textContent = ' — ' + ids.length + ' photo(s) choisie(s) (10 max)';
    g.querySelectorAll('label.selph').forEach(function(l){
      var c = l.querySelector('input.pick');
      l.querySelector('img').style.borderColor = c.checked ? '#c9a35c' : 'transparent';
    });
  }
  g.addEventListener('change', sync);
  sync();
  function meilleurCreneau(reseau){
    var h = new Date();
    for (var off = 0; off < 21; off++) {
      var d = new Date(h.getTime() + off * 86400000);
      var j = d.getDay();
      var creneaux = [];
      if (reseau === 'instagram') { if (j === 2 || j === 3 || j === 4) creneaux = ['12:15', '18:30']; if (j === 0) creneaux = ['10:30']; }
      else if (reseau === 'facebook') { if (j >= 2 && j <= 5) creneaux = ['10:00', '15:00']; }
      else { if (j === 2 || j === 3 || j === 4) creneaux = ['18:30']; }
      for (var c = 0; c < creneaux.length; c++) {
        var pp = creneaux[c].split(':');
        var slot = new Date(d.getFullYear(), d.getMonth(), d.getDate(), +pp[0], +pp[1]);
        if (slot - h > 2 * 3600000) return slot;
      }
    }
    return null;
  }
  function pad(n){ return (n < 10 ? '0' : '') + n; }
  function fmtDT(d){ return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes()); }
  function fmtFR(d){ return d.toLocaleDateString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long' }) + ' à ' + d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }); }
  var sel = document.querySelector('select[name=reseau]');
  var quand = document.querySelector('input[name=quand]');
  var box = document.getElementById('conseil');
  function conseil(){
    var s = meilleurCreneau(sel.value);
    if (!s) { box.innerHTML = ''; return; }
    if (!quand.value) quand.value = fmtDT(s);
    box.innerHTML = 'Meilleur créneau pour ce réseau : <b style="text-transform:capitalize">' + fmtFR(s) + '</b> <button type="button" class="btn ghost small" id="prendre">Le prendre</button>';
    document.getElementById('prendre').onclick = function(){ quand.value = fmtDT(s); box.innerHTML = 'Créneau conseillé réservé : <b style="text-transform:capitalize">' + fmtFR(s) + '</b>'; };
  }
  sel.addEventListener('change', conseil);
  conseil();
})();
</script>`;
  return layout(p ? "Modifier la publication" : "Programmer une publication", corps, { nav: ADMIN_NAV, logout: true });
}
async function adminReseauDetail(id, url) {
  const p = await DB.prepare(`SELECT * FROM social_posts WHERE id=?`).bind(id).first();
  if (!p) return redirect("/admin/reseaux");
  const ids = String(p.photos || "").split(",").filter(s => /^\d+$/.test(s));
  const texte = [p.caption || "", "", p.hashtags || ""].join("\n").trim();
  const conf = metaConf();
  const mta = await metaComptes();
  const errQ = url && url.searchParams.get("err");
  const sentQ = url && url.searchParams.get("sent");
  const msg = errQ ? `<div class="card" style="border-left:4px solid #b3402e;margin-bottom:.8rem">` + errQ + `</div>` : sentQ ? `<div class="card" style="border-left:4px solid #1d6b34;margin-bottom:.8rem">Publication envoyée avec succès.</div>` : "";
  const boutonEnvoi = (conf.id && (mta.ig_id || mta.page_id) && p.statut !== "publie") ? `<form method="post" action="/admin/reseaux/${p.id}/envoyer" style="display:inline"><button class="btn small">Publier maintenant</button></form>` : "";
  const statutPill = p.statut === "publie"
    ? `<span class="pill ok">publiée</span> le ${esc(String(p.published_at || "").slice(0, 16))}`
    : p.statut === "brouillon" ? `<span class="pill">brouillon</span>`
    : `<span class="pill">programmée</span> le ${esc(String(p.planned_at || "").replace("T", " ").slice(0, 16))}`;
  const corps = `
<a class="btn ghost small" href="/admin/reseaux">← Calendrier</a>${msg}
<div style="display:flex;gap:1rem;flex-wrap:wrap;align-items:flex-start;margin-top:.8rem">
<div class="card" style="flex:1 1 420px;min-width:300px">
  <h3 style="margin-top:0">${esc(RESEAUX[p.reseau] || p.reseau)}</h3>
  <p>${statutPill}</p>
  <label>Texte à copier</label>
  <textarea id="textepub" rows="9" style="width:100%">${esc(texte)}</textarea>
  <p style="display:flex;gap:.6rem;flex-wrap:wrap;margin-top:.8rem">
    <button class="btn small" id="copier">Copier le texte</button>
    ${boutonEnvoi}
    ${p.statut !== "publie" ? `<form method="post" action="/admin/reseaux/${p.id}/publie" style="display:inline"><button class="btn small">Marquer comme publiée</button></form>` : ""}
    <a class="btn ghost small" href="/admin/reseaux/nouveau?id=${p.id}">Modifier</a>
    <form method="post" action="/admin/reseaux/${p.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer cette publication ?')"><button class="btn small danger">Supprimer</button></form>
  </p>
</div>
<div class="card" style="flex:1 1 420px;min-width:300px">
  <h3 style="margin-top:0">Photos (${ids.length})</h3>
  <p class="muted" style="font-size:.82rem">Touche une photo pour l'ouvrir en grand, puis enregistre-la sur ton téléphone avant de publier.</p>
  <div style="display:flex;flex-wrap:wrap;gap:.4rem">
    ${ids.map(i => `<a href="/site-photo/${i}" target="_blank" rel="noopener"><img src="/site-photo/${i}" style="width:120px;height:120px;object-fit:cover;border-radius:8px;display:block" alt=""></a>`).join("")}
  </div>
</div>
</div>
<script>
document.getElementById('copier').addEventListener('click', function(){
  var t = document.getElementById('textepub');
  var b = this;
  function fini(){ b.textContent = 'Copié !'; setTimeout(function(){ b.textContent = 'Copier le texte'; }, 2000); }
  if (navigator.clipboard) navigator.clipboard.writeText(t.value).then(fini, function(){ t.select(); document.execCommand('copy'); fini(); });
  else { t.select(); document.execCommand('copy'); fini(); }
});
</script>`;
  return layout("Publication", corps, { nav: ADMIN_NAV, logout: true });
}

/* ----- Branchement Meta (Instagram / Facebook) ----- */
const META_API = "https://graph.facebook.com/v21.0";
const META_SCOPES = "pages_show_list,pages_manage_posts,pages_read_engagement,instagram_basic,instagram_content_publish,business_management";
async function metaComptes() {
  const row = await DB.prepare(`SELECT v FROM site_kv WHERE k='meta'`).first();
  try { return JSON.parse((row && row.v) || "{}"); } catch { return {}; }
}
function metaConf() { return { id: (ENV && ENV.META_APP_ID) || "", sec: (ENV && ENV.META_APP_SECRET) || "" }; }
async function adminMetaBrancher(url) {
  const conf = metaConf();
  const cb = url.origin + "/admin/reseaux/oauth/callback";
  const m = await metaComptes();
  let corps;
  if (m.ig_id || m.page_id) {
    corps = `<div class="card" style="max-width:640px"><h3 style="margin-top:0">Comptes branchés</h3>
<p>${m.page_name ? `<b>Facebook&nbsp;:</b> ${esc(m.page_name)}<br>` : ""}${m.ig_id ? `<b>Instagram&nbsp;:</b> @${esc(m.ig_username || m.ig_id)}` : `<b>Instagram&nbsp;:</b> aucun compte professionnel détecté sur cette Page — relie ton compte Instagram à la Page dans Instagram (Paramètres > Accounts centrés) puis re-connexionne.`}</p>
<p class="muted">Tu peux révoquer cet accès à tout moment, soit ici, soit dans Facebook &gt; Paramètres &gt; Applications et sites web.</p>
<form method="post" action="/admin/reseaux/debrancher" onsubmit="return confirm('Débrancher ces comptes ?')"><button class="btn ghost small">Débrancher</button></form></div>`;
  } else if (!conf.id || !conf.sec) {
    corps = `<div class="card" style="max-width:640px"><h3 style="margin-top:0">Le branchement n'est pas encore armé</h3>
<p>Pour publier automatiquement, Meta exige une petite « application » gratuite à ton nom (5 minutes, tout se passe sur les pages officielles de Facebook). Donne-moi ensuite ses deux identifiants (App ID et App secret) et cette page affichera le bouton officiel de connexion.</p>
<p>À déclarer dans l'application comme adresse de redirection&nbsp;:<br><code style="font-size:.85rem">${esc(cb)}</code></p></div>`;
  } else {
    const lien = `${META_API.replace("graph", "www")}/dialog/oauth?client_id=${encodeURIComponent(conf.id)}&redirect_uri=${encodeURIComponent(cb)}&scope=${encodeURIComponent(META_SCOPES)}&state=pa`;
    corps = `<div class="card" style="max-width:640px"><h3 style="margin-top:0">Connecter Instagram et Facebook</h3>
<p>Le bouton ouvre la fenêtre officielle de Facebook&nbsp;: tu te connectes chez eux, jamais ici. Tu verras la liste des autorisations demandées (publier sur ta Page et ton compte Instagram professionnel). Le jeton obtenu reste dans ta console et tu peux le révoquer quand tu veux.</p>
<p><a class="btn" href="${lien}">Connexion à Facebook</a></p></div>`;
  }
  return layout("Brancher les réseaux", corps, { nav: ADMIN_NAV, logout: true });
}
async function metaCallback(url) {
  const conf = metaConf();
  const cb = url.origin + "/admin/reseaux/oauth/callback";
  const code = url.searchParams.get("code");
  if (!code || !conf.id || !conf.sec) return redirect("/admin/reseaux/brancher");
  const j = await fetch(`${META_API}/oauth/access_token?client_id=${encodeURIComponent(conf.id)}&client_secret=${encodeURIComponent(conf.sec)}&redirect_uri=${encodeURIComponent(cb)}&code=${encodeURIComponent(code)}`).then(r => r.json());
  if (!j.access_token) return html(layout("Branchement", `<div class="card" style="max-width:640px">Facebook a refusé&nbsp;: ${esc(JSON.stringify(j).slice(0, 300))}<p><a class="btn small" href="/admin/reseaux/brancher">Recommencer</a></p></div>`, { nav: ADMIN_NAV, logout: true }));
  const long = await fetch(`${META_API}/oauth/access_token?grant_type=fb_exchange_token&client_id=${encodeURIComponent(conf.id)}&client_secret=${encodeURIComponent(conf.sec)}&fb_exchange_token=${encodeURIComponent(j.access_token)}`).then(r => r.json());
  const token = long.access_token || j.access_token;
  const accounts = await fetch(`${META_API}/me/accounts?access_token=${encodeURIComponent(token)}`).then(r => r.json());
  const page = (accounts.data || [])[0] || null;
  const meta = { token, page_id: page ? String(page.id) : "", page_name: page ? page.name : "", page_token: page ? page.access_token : "" };
  if (meta.page_id) {
    const ig = await fetch(`${META_API}/${meta.page_id}?fields=instagram_business_account%7Bid,username%7D&access_token=${encodeURIComponent(meta.page_token || token)}`).then(r => r.json());
    if (ig.instagram_business_account) {
      meta.ig_id = String(ig.instagram_business_account.id);
      meta.ig_username = ig.instagram_business_account.username || "";
    }
  }
  await DB.prepare(`INSERT INTO site_kv (k, v) VALUES ('meta', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).bind(JSON.stringify(meta)).run();
  return redirect("/admin/reseaux/brancher");
}
async function metaEnvoyer(p, origin) {
  const m = await metaComptes();
  const ids = String(p.photos || "").split(",").filter(s => /^\d+$/.test(s));
  if (!ids.length) return "Aucune photo sur cette publication.";
  const texte = [p.caption || "", "", p.hashtags || ""].join("\n").trim();
  const erreurs = [];
  if (["instagram", "deux"].includes(p.reseau)) {
    if (!m.ig_id) erreurs.push("Instagram n'est pas branché (ou pas de compte pro sur la Page).");
    else try {
      const lien = i => encodeURIComponent(origin + "/site-photo/" + i);
      let fin;
      if (ids.length === 1) {
        const cont = await fetch(`${META_API}/${m.ig_id}/media?image_url=${lien(ids[0])}&caption=${encodeURIComponent(texte)}&access_token=${m.token}`).then(r => r.json());
        if (!cont.id) throw new Error(JSON.stringify(cont).slice(0, 200));
        fin = await fetch(`${META_API}/${m.ig_id}/media_publish?creation_id=${cont.id}&access_token=${m.token}`).then(r => r.json());
      } else {
        const enfants = [];
        for (const i of ids) {
          const c = await fetch(`${META_API}/${m.ig_id}/media?image_url=${lien(i)}&is_carousel_item=true&access_token=${m.token}`).then(r => r.json());
          if (!c.id) throw new Error(JSON.stringify(c).slice(0, 200));
          enfants.push(c.id);
        }
        const cont = await fetch(`${META_API}/${m.ig_id}/media?media_type=CAROUSEL&children=${enfants.join(",")}&caption=${encodeURIComponent(texte)}&access_token=${m.token}`).then(r => r.json());
        if (!cont.id) throw new Error(JSON.stringify(cont).slice(0, 200));
        fin = await fetch(`${META_API}/${m.ig_id}/media_publish?creation_id=${cont.id}&access_token=${m.token}`).then(r => r.json());
      }
      if (!fin.id) erreurs.push("Instagram&nbsp;: " + JSON.stringify(fin).slice(0, 160));
    } catch (e) { erreurs.push("Instagram&nbsp;: " + String(e.message || e).slice(0, 160)); }
  }
  if (["facebook", "deux"].includes(p.reseau)) {
    if (!m.page_id || !m.page_token) erreurs.push("La Page Facebook n'est pas branchée.");
    else try {
      for (let n = 0; n < Math.min(ids.length, 4); n++) {
        const r = await fetch(`${META_API}/${m.page_id}/photos?url=${encodeURIComponent(origin + "/site-photo/" + ids[n])}&access_token=${m.page_token}${n === 0 ? "&caption=" + encodeURIComponent(texte) : ""}`).then(x => x.json());
        if (!r.id && !r.post_id) { erreurs.push("Facebook&nbsp;: " + JSON.stringify(r).slice(0, 160)); break; }
      }
    } catch (e) { erreurs.push("Facebook&nbsp;: " + String(e.message || e).slice(0, 120)); }
  }
  return erreurs.join(" — ");
}

/* ================= Devis & Factures (admin) ================= */
const ADMIN_NAV = `<a class="btn ghost small" href="/admin">Accueil</a> <a class="btn ghost small" href="/admin/ca">Chiffre d'affaires</a> <a class="btn ghost small" href="/admin/settings">Paiements</a> <a class="btn ghost small" href="/admin/visio">Visio</a> <a class="btn ghost small" href="/admin/contacts">Contacts</a> <a class="btn ghost small" href="/admin/demandes">Demandes</a> <a class="btn ghost small" href="/admin/devis">Devis</a> <a class="btn ghost small" href="/admin/factures">Factures</a> <a class="btn ghost small" href="/admin/users">Utilisateurs</a> <a class="btn ghost small" href="/admin/reseaux">Réseaux</a> <a class="btn ghost small" href="/admin/site">Site</a> <a class="btn ghost small" href="/admin/account">Mon compte</a>`;

function quoteRef(x) { return `DEV-${(x.created || "").slice(0, 4)}-${String(x.id).padStart(3, "0")}`; }
function conRow(x) {
  const lien = `<a class="doclink" href="/doc/c/${x.id}">Contrat #${x.id}</a>`;
  if (x.signed_at) return lien + ` <span class="pill pub">signé ✓</span>`;
  const url = ORIGIN + "/sign/" + x.token;
  return lien + ` <a href="/sign/${esc(x.token)}">lien de signature</a> (${url})`;
}
function invoiceRef(x) { return `FAC-${(x.created || "").slice(0, 4)}-${String(x.id).padStart(3, "0")}`; }

function builderHtml(items) {
  const opts = CATALOG.map(g => `<optgroup label="${esc(g.g)}">${g.items.map(it => `<option value="${esc(it.l)}" data-p="${it.p}">${esc(it.l.slice(0, 70))} — ${money(it.p)}</option>`).join("")}</optgroup>`).join("");
  return `
  <label>Ajouter une ligne</label>
  <div class="row">
    <div><select id="catSel">${opts}<option value="__free__">— ligne personnalisée —</option></select></div>
    <div style="max-width:170px"><button type="button" class="btn ghost" id="addLine">Ajouter</button></div>
  </div>
  <table class="qtab" style="margin-top:.6rem"><thead><tr><th>Prestation</th><th style="width:64px">Qté</th><th style="width:110px">P.U. (€)</th><th style="width:100px"></th></tr></thead><tbody id="itab"></tbody></table>
  <p style="text-align:right;font-weight:700;font-size:1.05rem;margin-top:.4rem">Total : <span id="itot">0 €</span></p>
  <input type="hidden" name="items" id="itemsJson">
  <script>
  (function(){
    var rows = ${JSON.stringify(items || [])};
    var tb = document.getElementById('itab');
    function money(n){ return (Math.round(n*100)/100).toLocaleString('fr-FR') + ' €'; }
    function render(){
      tb.innerHTML = '';
      rows.forEach(function(r,i){
        var tr = document.createElement('tr'); tr.className='itemrow';
        tr.innerHTML = '<td><input value="'+r.l.replace(/"/g,'&quot;')+'" data-i="'+i+'" data-f="l"></td>'
          + '<td><input type="number" min="1" max="999" value="'+r.q+'" data-i="'+i+'" data-f="q"></td>'
          + '<td><input type="number" min="0" step="0.01" value="'+r.p+'" data-i="'+i+'" data-f="p"></td>'
          + '<td style="text-align:center"><button type="button" data-del="'+i+'" style="border:0;background:none;color:#b3402e;font-weight:700;cursor:pointer;font-size:1.05rem">✕</button></td>';
        tb.appendChild(tr);
      });
      var t = 0; rows.forEach(function(r){ t += r.q * r.p; });
      document.getElementById('itot').textContent = money(t);
      tb.dataset.sum = t;
      tb.dataset.rows = rows.length;
      try { document.dispatchEvent(new Event('pabuilder')); } catch (e) { }
    }
    window.__paSetRows = function (r) { rows = r; render(); };
    window.__paGetRows = function () { return rows; };
    tb.addEventListener('input', function(e){ var i=e.target.dataset.i, f=e.target.dataset.f; if(i===undefined)return; rows[i][f] = f==='l' ? e.target.value : (+e.target.value||0); var t=0; rows.forEach(function(r){t+=r.q*r.p;}); document.getElementById('itot').textContent = money(t); tb.dataset.sum = t; try { document.dispatchEvent(new Event('pabuilder')); } catch (e) { } });
    tb.addEventListener('click', function(e){ var d=e.target.dataset.del; if(d!==undefined){ rows.splice(+d,1); render(); } });
    document.getElementById('addLine').onclick = function(){
      var s = document.getElementById('catSel');
      if (s.value === '__free__') rows.push({l:'', q:1, p:0});
      else { var o = s.options[s.selectedIndex]; rows.push({l:o.value, q:1, p:+o.dataset.p||0}); }
      render();
    };
    var form = tb.closest('form');
    form.addEventListener('submit', function(){
      var clean = rows.filter(function(r){ return String(r.l||'').trim(); });
      document.getElementById('itemsJson').value = JSON.stringify(clean.map(function(r){return {l:String(r.l).slice(0,300),q:Math.max(1,+r.q||1),p:Math.max(0,+r.p||0)}}));
    });
    render();
  })();
  </script>`;
}

async function adminLeads() {
  const rows = (await DB.prepare(`SELECT l.*, q.status AS devis_status FROM leads l LEFT JOIN quotes q ON q.id = l.devis_id ORDER BY CASE l.status WHEN 'nouveau' THEN 0 WHEN 'rappel' THEN 1 WHEN 'devis' THEN 2 WHEN 'client' THEN 3 ELSE 4 END, l.id DESC LIMIT 300`).all()).results;
  const table = rows.length ? rows.map(l => {
    const digits = String(l.phone || "").replace(/[^+\d]/g, "");
    const waN = digits.startsWith("0") ? "33" + digits.slice(1) : digits;
    const waTxt = encodeURIComponent("Bonjour " + String(l.name || "").split(" ")[0] + ", c'est Paul de P.A. Création, suite à votre demande de devis !");
    return `<tr>
    <td class="doclink"><b>${esc((l.created || "").slice(0, 10))}</b>${l.devis_id ? `<br><a href="/doc/q/${l.devis_id}">devis #${l.devis_id}</a>` : ""}</td>
    <td><b>${esc(l.name || "—")}</b><br><span class="muted">${esc(l.email || "")}${l.phone ? " · " + esc(l.phone) : ""}</span></td>
    <td style="max-width:340px"><span class="muted">${l.ev_date ? "Mariage le <b>" + esc(l.ev_date) + "</b> · " : ""}${esc(l.place || "")}</span><br>${esc((l.msg || "").slice(0, 220))}${(l.msg || "").length > 220 ? "…" : ""}</td>
    <td style="white-space:nowrap">
      ${digits ? `<a class="btn small ghost" href="tel:${esc(digits)}">Appeler</a> ` : ""}
      ${waN ? `<a class="btn small ghost" target="_blank" rel="noopener" href="https://wa.me/${esc(waN)}?text=${waTxt}">WhatsApp</a> ` : ""}
      <form method="post" action="/admin/lead/${l.id}/status" style="display:inline-flex;gap:.3rem;margin-top:.3rem"><select name="status" style="width:auto;padding:.2rem .4rem;font-size:.75rem" onchange="this.form.submit()">${["nouveau", "rappel", "devis", "client", "perdu"].map(v => `<option ${v === l.status ? "selected" : ""}>${v}</option>`).join("")}</select></form>
    </td>
    <td style="text-align:right">${l.devis_id ? "" : `<a class="btn small" href="/admin/devis/nouveau?lead=${l.id}">Créer le devis</a>`}</td></tr>`;
  }).join("") : `<tr><td colspan="5" class="muted">Aucune demande reçue pour l'instant. Elles arrivent automatiquement du formulaire « Devis » du site.</td></tr>`;
  return layout("Demandes du site", `
<div class="wrap" style="padding:1.6rem 1rem 3rem">
  <h2>Demandes de devis reçues du site</h2>
  <div class="card"><table>
    <thead><tr><th>Reçue</th><th>Contact</th><th>Demande</th><th>Suivi</th><th></th></tr></thead><tbody>${table}</tbody></table>
    <p class="muted" style="margin-bottom:0">« Créer le devis » ouvre un devis déjà rempli avec ses coordonnées et la date du mariage ; le devis une fois créé, la demande passe en « devis » automatiquement.</p>
  </div>
</div>`, { nav: ADMIN_NAV, logout: true });
}

async function adminQuotes(q) {
  const rows = (await DB.prepare(`SELECT * FROM quotes ORDER BY id DESC LIMIT 200`).all()).results;
  const table = rows.length ? rows.map(x => `<tr>
    <td class="doclink"><b>${quoteRef(x)}</b><br><span class="muted">${esc((x.created || "").slice(0, 10))}</span></td>
    <td><b>${esc(x.client_name || "—")}</b>${x.client_email ? `<br><span class="muted">${esc(x.client_email)}</span>` : ""}</td>
    <td>${x.event_id ? `<a href="/admin/event/${x.event_id}">Événement #${x.event_id}</a>` : `<span class="muted">non relié</span>`}</td>
    <td style="white-space:nowrap"><b>${money(x.total || itemsTotal(parseItems(x.items)))}</b>${+x.remise > 0 ? ` <span class="muted" style="font-size:.78rem">remise ${String(+x.remise).replace(".", ",")} %</span>` : ""}</td>
    <td>${pillStatus(x.status)}</td>
    <td class="rowacts" style="text-align:right">
      <a class="btn small ghost" href="/doc/q/${x.id}">Ouvrir</a>
      <a class="btn small" href="/admin/devis/${x.id}/edit">Modifier</a>
      ${x.signed_at ? "" : `<a class="btn small" href="/doc/q/${x.id}">Envoyer pour signature</a>`}
      <a class="btn small ghost" href="/admin/devis/nouveau?copy=${x.id}" title="Établir un second devis pour ce client">Nouveau devis pour ce client</a>
      ${x.status !== "signé" ? `<a class="btn small" href="/admin/devis/${x.id}/contrat">Contrat</a>` : ""}
      <form method="post" action="/admin/devis/${x.id}/to-facture" style="display:inline"><button class="btn small ghost">Facture</button></form>
      <form method="post" action="/admin/devis/${x.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer ce devis ?')"><button class="btn small danger">✕</button></form>
    </td></tr>`).join("") : `<tr><td colspan="6" class="muted">Aucun devis — cliquez « Nouveau devis ».</td></tr>`;
  return layout("Devis", `
<div class="wrap" style="padding:1.6rem 1rem 3rem">
  <div style="display:flex;align-items:center;gap:1rem;flex-wrap:wrap"><h2 style="margin:0">Devis</h2>
    <form method="post" action="/admin/devis/nouveau" style="margin:0"><button class="btn" type="submit" style="background:#0d0d0f;color:#e9c96b;border:0;padding:12px 26px;font-weight:700;font-size:.98rem">+ Nouveau devis</button></form><span style="flex:1"></span></div>
  <div class="card" style="margin-top:1rem"><table>
    <thead><tr><th>Réf.</th><th>Client</th><th>Dossier</th><th>Total</th><th>État</th><th></th></tr></thead><tbody>${table}</tbody></table>
    <p class="muted" style="margin-bottom:0">Un devis se modifie à tout moment — même signé : la modification efface la signature et le client redonne son accord.</p>
    <p class="muted" style="margin-bottom:0">Astuce : « Contrat » génère le lien de signature en ligne que vous envoyez au client (WhatsApp ou e-mail) ; une fois signé, l'étape « Contrat signé » se coche toute seule dans son espace.</p>
  </div>
</div>`, { nav: ADMIN_NAV, logout: true });
}

async function adminQuoteForm(q, src) {
  const events = (await DB.prepare(`SELECT id, couple FROM events ORDER BY id DESC`).all()).results;
  const clientUsers = (await DB.prepare(`SELECT id, email, name, first_name, last_name FROM users WHERE role='client' ORDER BY id DESC LIMIT 400`).all()).results;
  const editId = src ? src.id : 0;
  let prefill = { items: [], client_name: "", client_email: "", client_phone: "", client_email2: "", client_phone2: "", event_date: "", venue: "", event_id: "", notes: "", remise: "", address: "", first1: "", name1: "", first2: "", name2: "" };
  let leadId = "";
  if (src) {
    prefill = { items: parseItems(src.items), client_name: src.client_name || "", client_email: src.client_email || "", client_phone: src.client_phone || "", client_email2: src.client_email2 || "", client_phone2: src.client_phone2 || "", event_date: src.event_date || "", venue: src.venue || "", event_id: src.event_id || "", notes: src.notes || "", remise: +src.remise || "", address: src.address || "", first1: src.first1 || "", name1: src.name1 || "", first2: src.first2 || "", name2: src.name2 || "" };
  } else if (q && q.get("copy")) {
    const cp = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(+q.get("copy")).first();
    if (cp) prefill = { items: parseItems(cp.items), client_name: cp.client_name || "", address: cp.address || "", first1: cp.first1 || "", name1: cp.name1 || "", first2: cp.first2 || "", name2: cp.name2 || "", client_email: cp.client_email || "", client_phone: cp.client_phone || "", client_email2: cp.client_email2 || "", client_phone2: cp.client_phone2 || "", event_date: cp.event_date || "", venue: cp.venue || "", event_id: cp.event_id || "", notes: cp.notes || "", remise: +cp.remise || "" };
  }
  if (q && q.get("e")) prefill.event_id = q.get("e");
  if (!src && q && q.get("lead")) {
    const ld = await DB.prepare(`SELECT * FROM leads WHERE id=?`).bind(+q.get("lead")).first();
    if (ld) {
      leadId = ld.id;
      prefill.client_name = prefill.client_name || ld.name || "";
      prefill.client_email = prefill.client_email || ld.email || "";
      prefill.client_phone = prefill.client_phone || ld.phone || "";
      prefill.event_date = prefill.event_date || ld.ev_date || "";
      prefill.venue = prefill.venue || ld.place || "";
      prefill.address = prefill.address || ld.address || "";
      prefill.first1 = prefill.first1 || ld.first1 || "";
      prefill.name1 = prefill.name1 || ld.name1 || "";
      prefill.first2 = prefill.first2 || ld.first2 || "";
      prefill.name2 = prefill.name2 || ld.name2 || "";
      if (!prefill.notes && ld.msg) prefill.notes = "Demande du site : " + ld.msg;
    }
  }
  const kmLine = CATALOG[1].items[4].l;
  const kmPre = (prefill.items.find(x => x.l === kmLine) || {}).q || "";
  prefill.items = prefill.items.filter(x => x.l !== kmLine);
  const evSel = `<select name="event_id"><option value="">— pas encore de dossier galerie —</option>${events.map(e => `<option value="${e.id}" ${String(prefill.event_id) === String(e.id) ? "selected" : ""}>${esc(e.couple)}</option>`).join("")}</select>`;
  const expert = (prefill.items || []).length > 0;
  const it0 = String((prefill.items || [])[0] ? (prefill.items[0].l || "") : "");
  const exFormule = it0.startsWith("Formule GOLD") ? "gold" : it0.startsWith("Formule Classique") ? "classique" : "";
  const CK = (n, t, p) => `<label style="display:flex;gap:.5rem;align-items:center;font-weight:500;margin:.35rem 0"><input type="checkbox" name="${n}" value="1" style="width:auto">${t} <span class="muted">+ ${money(p)}</span></label>`;
  const O = CATALOG[1].items;
  return layout(editId ? "Modifier le devis" : "Nouveau devis", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:900px">
  <p><a href="/admin/devis">← Tous les devis</a></p>
  <div class="card"><h3>${editId ? `Modifier le devis ${quoteRef(src)}` : "Nouveau devis"}</h3>
    ${src && src.signed_at ? `<div style="background:#fbeeec;border:1px solid #b3402e;border-radius:8px;padding:.6rem .9rem;margin-bottom:.6rem">Ce devis a déjà été signé par « ${esc(src.signed_name)} ». <b>Le modifier effacera sa signature</b> — le client devra redonner son accord (la copie signée archivée reste dans le dossier).</div>` : ""}
    <p class="muted" style="margin-top:0">Remplissez les cases, cochez la formule et les options — le devis se construit tout seul. Une formule cochée remplit les lignes : <b>ensuite, les prix que tu changes dans les lignes ont toujours la priorité</b> (geste commercial), ils ne seront jamais écrasés.</p>
    <form method="post" action="${editId ? `/admin/devis/${editId}/edit` : "/admin/devis/new"}">
      <div class="row">
        <input type="hidden" name="client_name" value="${esc(prefill.client_name)}">
        <div style="flex:1 1 260px"><label>Rattacher à un compte client (optionnel)</label><select name="link_user"><option value="">— ne pas rattacher —</option>${clientUsers.map((u) => { const nb = ((u.first_name || "") + " " + (u.last_name || "")).trim() || u.name || ""; return `<option value="${u.id}"${prefill.client_email && u.email === prefill.client_email ? " selected" : ""}>${esc((nb ? nb + " — " : "") + u.email)}</option>`; }).join("")}</select></div>
        <div><label>Prénom 1</label><input name="prenom1" value="${esc(prefill.first1 || "")}"></div>
        <div><label>Nom 1</label><input name="nom1" value="${esc(prefill.name1 || "")}"></div>
        <div><label>Prénom 2</label><input name="prenom2" value="${esc(prefill.first2 || "")}"></div>
        <div><label>Nom 2</label><input name="nom2" value="${esc(prefill.name2 || "")}"></div>
        <div><label>1ᵉʳ e-mail</label><input name="client_email" type="email" value="${esc(prefill.client_email)}"></div>
        <div><label>2ᵉ e-mail</label><input name="client_email2" type="email" value="${esc(prefill.client_email2 || "")}"></div>
      </div>
      <div class="row">
        <div><label>1ᵉʳ téléphone</label><input name="client_phone" value="${esc(prefill.client_phone)}"></div>
        <div><label>2ᵉ téléphone</label><input name="client_phone2" value="${esc(prefill.client_phone2 || "")}"></div>
        <div><label>Dossier galerie associé (facultatif)</label>${evSel}</div>
      </div>
      <div class="row">
        <div><label>Date du mariage / prestation</label><input name="event_date" type="date" value="${esc(prefill.event_date)}"></div>
        <div style="flex:1 1 100%"><label>Lieu</label><input name="venue" value="${esc(prefill.venue)}" placeholder="Château de Tilques"></div>
        <div style="flex:1 1 100%"><label>Adresse des clients</label><input name="address" autocomplete="off" data-addr="1" value="${esc(prefill.address || "")}" placeholder="Commencez à taper : 12 rue des Lilas…"></div>
        <div><label>Supplément kilométrique (km au-delà des 50 km offerts)</label><input name="km" id="kmF" type="number" min="0" max="2000" step="1" value="${kmPre}" placeholder="0"></div>
        <div><label>Remise (%) (facultatif)</label><input name="remise" id="remF" type="number" min="0" max="90" step="1" value="${prefill.remise === "" ? "" : prefill.remise}" placeholder="0"></div>
      </div>
      <hr style="border:0;border-top:1px solid var(--line);margin:1.2rem 0">
      <label style="margin-top:0">Votre formule</label>
      <div class="row" style="margin-bottom:.6rem">
        <div><label style="display:flex;gap:.5rem;align-items:center;font-weight:500"><input type="radio" name="express" value="classique" style="width:auto" ${expert ? (exFormule === "classique" ? "checked" : "") : "checked"}> Classique <span class="muted">995 €</span></label></div>
        <div><label style="display:flex;gap:.5rem;align-items:center;font-weight:500"><input type="radio" name="express" value="gold" style="width:auto" ${exFormule === "gold" ? "checked" : ""}> GOLD <span class="muted">1 495 €</span></label></div>
        <div><label style="display:flex;gap:.5rem;align-items:center;font-weight:500"><input type="radio" name="express" value="" style="width:auto" ${expert ? "checked" : ""}> Je détaille moi-même (ci-dessous)</label></div>
      </div>
      <div class="muted" style="font-size:.78rem;margin:0 0 8px;line-height:1.55"><b>Classique 995  ac :</b> préparatifs et mairie, cérémonie, couple et groupe, cocktail, tirages ' galerie HD en ligne avec album privé ' 50 km offerts.
      <br/><b>GOLD 1 495  ac :</b> tout le Classique + la soirée jusqu'à la pièce des mariés + la série drone offerte.</div>
      <label>Options</label>
      <div class="row">
        <div>${CK("opt_borne", "Borne photo — 400 tirages (avec La Box à Souvenirs)", O[0].p)}${CK("opt_bornes", "Borne photo seule", O[1].p)}${CK("opt_seance", "Séance photo de couple (1 h)", O[2].p)}</div>
        <div>${CK("opt_hsup", "Heure supplémentaire le jour J", O[3].p)}</div>
      </div>
      <div class="card" style="margin:0 0 10px"><div class="muted" style="margin-bottom:6px">Texte du devis (aperçu en direct)</div><pre id="liveTexte" style="white-space:pre-wrap;font-family:inherit;font-size:.82rem;margin:0">—</pre></div>
      <details ${expert ? "open" : ""} style="margin:1.1rem 0">
        <summary style="cursor:pointer;font-weight:600">Ajuster les lignes manuellement</summary>
        <div style="margin-top:.8rem">${builderHtml(prefill.items)}</div>
      </details>
      ${leadId ? `<input type="hidden" name="lead" value="${leadId}">` : ""}
      <label>Notes affichées sur le devis (facultatif)</label><textarea name="notes" rows="2">${esc(prefill.notes || "")}</textarea>
      ${editId ? "" : `<p style="margin-top:.9rem"><label style="display:flex;gap:.5rem;align-items:center;font-weight:600"><input type="checkbox" name="make_contrat" value="1" style="width:auto"> Générer aussi le contrat et son lien de signature (tout se fait seul)</label></p>`}
      <p style="margin-top:1rem">${editId ? `<button class="btn" name="save" value="keep">Enregistrer les modifications</button>` : `<button class="btn" name="save" value="envoyé">Créer le devis</button>
      <button class="btn ghost" name="save" value="brouillon">Enregistrer en brouillon</button>`}</p>
    </form>
    <div class="livetest"><span class="muted">${editId ? "Nouveau total" : "Total à valider"}</span><b id="liveTot">—</b><span class="muted" id="liveRem"></span><span class="muted" style="margin-left:12px">Acompte 20 % :</span><b id="liveAcompte">—</b></div>
  </div>
</div>
<script>
document.addEventListener("submit", function (ev) {
  var f = ev.target;
  if (!f || !f.elements || f.elements.client_name === undefined || f.elements.prenom1 === undefined) return;
  var cn = f.elements.client_name.value.trim();
  var p1 = f.elements.prenom1.value.trim();
  var p2 = f.elements.prenom2 ? f.elements.prenom2.value.trim() : "";
  if (!cn && !p1 && !p2) { ev.preventDefault(); if (window.toast) toast("Indiquez au moins un prénom"); f.elements.prenom1.focus(); }
});
</script>
<script>
(function () {
  var F = document.querySelector('form[action*="devis"]');
  var FORMS = ${JSON.stringify({ classique: CATALOG[0].items[0], gold: CATALOG[0].items[1] })};
  var OP = ${JSON.stringify(CATALOG[1].items.map(x => x.p))};
  var OPTS = ${JSON.stringify(CATALOG[1].items.slice(0, 4))};
  var OPT = ["opt_borne", "opt_bornes", "opt_seance", "opt_hsup"];
  function mny(n) { return (Math.round(n * 100) / 100).toLocaleString('fr-FR', { minimumFractionDigits: 0, maximumFractionDigits: 2 }) + ' €'; }
  function tbEl() { return F.querySelector('#itab'); }
  function manualRows() { var tb = tbEl(); return tb && +tb.dataset.rows > 0; }
  function upd() {
    if (!F) return;
    var rem = Math.min(90, Math.max(0, +F.remise.value || 0));
    var sub = 0, ex = F.express ? F.express.value : "";
    var tb = tbEl();
    if (manualRows()) { sub += +(tb.dataset.sum || 0); }
    else if (ex) { sub += FORMS[ex].p || 0; OPT.forEach(function (n, i) { if (F[n] && F[n].checked) sub += OP[i]; }); }
    var km = Math.max(0, Math.min(2000, +F.km.value || 0)); if (km) sub += km * OP[4];
    var fin = Math.round(sub * (1 - rem / 100) * 100) / 100;
    document.getElementById('liveTot').textContent = mny(fin);
    document.getElementById('liveRem').textContent = rem > 0 ? ("remise " + rem + " % — soit −" + mny(Math.round((sub - fin) * 100) / 100)) : "";
    var ac = document.getElementById('liveAcompte'); if (ac) ac.textContent = mny(Math.round(fin * 0.2));
    var px = document.getElementById('liveTexte');
    if (px) {
      var rl = [];
      if (manualRows() && window.__paGetRows) { __paGetRows().forEach(function (r) { if (r.l) rl.push(r.l); }); }
      else if (ex) { rl.push(FORMS[ex].l); OPT.forEach(function (n, i) { if (F[n] && F[n].checked) rl.push(OPTS[i].l); }); }
      if (km) rl.push('Supplément kilométrique (au-delà de 50 km offerts)');
      px.textContent = 'PRESTATIONS :' + String.fromCharCode(10) + rl.map(function (x) { return '  - ' + x; }).join(String.fromCharCode(10)) + String.fromCharCode(10) + 'Total : ' + mny(fin) + String.fromCharCode(10) + 'Acompte à la signature (20 %) : ' + mny(Math.round(fin * 0.2));
    }
  }
  try { upd(); } catch (e) { }
  // cliquer une formule remplit les lignes avec le catalogue : ensuite les prix SAISIS restent les vrais
  if (F && F.express) Array.prototype.forEach.call(F.express, function (r) {
    r.addEventListener('change', function () {
      if (!r.value || !window.__paSetRows) return;
      var rows = [{ l: FORMS[r.value].l, q: 1, p: FORMS[r.value].p }];
      OPT.forEach(function (n, i) { if (F[n] && F[n].checked) rows.push({ l: OPTS[i].l, q: 1, p: OPTS[i].p }); });
      __paSetRows(rows);
      var d = F.querySelector('details'); if (d) d.open = true;
    });
  });
  OPT.forEach(function (n) { if (F[n]) F[n].addEventListener('change', function () {
    if (!F.express || !F.express.value || !window.__paSetRows || !manualRows()) return;
    var keep = __paGetRows().filter(function (x) { return !OPTS.some(function (o) { return o.l === x.l; }); });
    OPT.forEach(function (k, i) { if (F[k] && F[k].checked && !keep.some(function (x) { return x.l === OPTS[i].l; })) keep.push({ l: OPTS[i].l, q: 1, p: OPTS[i].p }); });
    __paSetRows(keep);
  }); });
  F.addEventListener('input', upd); F.addEventListener('change', upd);
  document.addEventListener('pabuilder', upd);
  upd();
})();
</script>`, { nav: ADMIN_NAV, logout: true });
}

/* ================= Editeur du site vitrine (admin uniquement) ================= */
async function adminSite(msg) {
  const newsRow = await DB.prepare(`SELECT v FROM site_kv WHERE k='news'`).first();
  let news = { fr: "", en: "" };
  try { news = Object.assign(news, JSON.parse(newsRow.v || "{}")); } catch { }
  const sps = await DB.prepare(`SELECT id, key, caption, album, created FROM site_photos ORDER BY id DESC LIMIT 400`).all().then(r => r.results);
  const albums = [...new Set(sps.map(p => p.album).filter(Boolean))];
  return layout("Site — éditeur", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:900px">
  <p><a href="/admin">← Tableau de bord</a></p>
  <p><a class="btn small" href="/admin/site/selection">Trier les photos affichées sur le site (un clic = retirer / remettre)</a></p>
  <div class="card">
    <h3>Bandeau d'actualité du site</h3>
    ${msg ? `<p style="color:var(--acc2);font-weight:700;margin-top:0">${esc(msg)}</p>` : ""}
    <p class="muted" style="margin-top:0">Ce texte s'affiche tout en haut du site pacreation.fr, en dessous du menu — français et anglais. Laisse vide pour ne rien afficher.</p>
    <form method="post" action="/admin/site/news">
      <label>Texte français</label><input name="fr" maxlength="140" value="${esc(news.fr)}" placeholder="Nouveau : dates 2027 ouvertes — réservez votre séance d'engagement offerte">
      <label>Texte anglais</label><input name="en" maxlength="140" value="${esc(news.en)}" placeholder="Now booking 2027 weddings">
      <p style="margin-top:.9rem"><button class="btn">Publier le bandeau</button></p>
    </form>
  </div>
  <div class="card">
    <h3>Portfolio — tes séances et prestations sur le site</h3>
    <p class="muted" style="margin-top:0">Donne un nom (ex : « Mariage au château de Tilques »), ajoute la photo : elle part aussitôt dans le fil défilant de l'accueil et sur toutes les pages du site qui affichent des photos. Ajoute tes photos une par une ou d'un coup — les plus récentes en premier.</p>
    <form id="spform" enctype="multipart/form-data" style="display:flex;gap:.6rem;flex-wrap:wrap;align-items:flex-end">
      <div style="flex:1;min-width:200px"><label>Photo (JPEG/WebP, 4 Mo max)</label><input id="spfile" type="file" accept="image/*" multiple></div>
      <div style="flex:1;min-width:200px"><label>Nom de la séance / prestation</label><input id="spalb" maxlength="80" list="alblist" placeholder="Mariage au château de Tilques"><datalist id="alblist">${albums.map(a => `<option value="${esc(a)}"></option>`).join("")}</datalist></div>
      <div style="flex:1;min-width:150px"><label>Légende (facultative)</label><input id="spcap" maxlength="80" placeholder="ex : sortie de mairie"></div>
      <div><button type="button" class="btn" id="spbtn">Publier sur le site</button></div>
    </form>
    ${sps.length ? `<table style="margin-top:1rem"><tr><th>Fichier</th><th>Photo</th><th>Séance / prestation</th><th>Légende</th><th>Ajoutée le</th><th></th></tr>${sps.map(p => `<tr><td style="font-size:.78rem" class="muted">${esc(String(p.key || "").split("/").pop().replace(/^[^-]+-/, ""))}</td><td><a href="/site-photo/${p.id}" target="_blank" rel="noopener">voir</a></td><td><b>${esc(p.album || "—")}</b></td><td>${esc(p.caption || "—")}</td><td>${esc((p.created || "").slice(0, 16))}</td><td style="text-align:right"><form method="post" action="/admin/site/photos/${p.id}/delete" style="display:inline" onsubmit="return confirm('Retirer cette photo du site ?')"><button class="btn danger small">Retirer</button></form></td></tr>`).join("")}</table>` : `<p class="muted">Aucune photo de portfolio pour l'instant — le site garde sa sélection d'origine.</p>`}
  </div>
  <p class="muted">Import automatique depuis Instagram : possible dès que ton compte Instagram sera relié à un compte professionnel Meta — on le configurera ensemble quand tu voudras. En attendant, cet onglet fait le travail en 30 secondes par photo.</p>
</div>
<script>
document.getElementById('spbtn').onclick=async()=>{
  const f=document.getElementById('spfile');if(!f.files.length){toast('Choisis d\\'abord une ou plusieurs photos');return}
  const alb=document.getElementById('spalb').value||'';const cap=document.getElementById('spcap').value||'';
  let ok=0;
  for(let i=0;i<f.files.length;i++){
    const fd=new FormData();fd.append('file',f.files[i]);fd.append('caption',cap);fd.append('album',alb);
    const r=await fetch('/admin/site/photos/add',{method:'POST',body:fd});
    if(r.ok)ok++;else{toast(await r.text());break}
  }
  if(ok){toast(ok+' photo(s) publiée(s) sur le site — le fil défilant est à jour');setTimeout(()=>location.reload(),1000);}
};
</script>`, { nav: ADMIN_NAV, logout: true });
}

async function adminContratForm(devisId) {
  const x = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(+devisId).first();
  if (!x) return redirect("/admin/devis");
  const items = parseItems(x.items);
  const total = itemsTotal(items);
  return layout("Contrat à générer", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:760px">
  <p><a href="/admin/devis">← Tous les devis</a></p>
  <div class="card"><h3>Contrat — ${esc(x.client_name || "")}</h3>
    <p class="muted" style="margin-top:0">Le contrat reprend votre modèle complet (11 articles). Il sera pré-rempli avec le devis ${quoteRef(x)} — total ${money(total)}. Remplissez ce qui est connu ; le client signera en ligne à la suite.</p>
    <form method="post" action="/admin/devis/${x.id}/contrat">
      <div class="row">
        <div><label>Clients (noms) *</label><input name="client_name" required value="${esc(x.client_name || "")}"></div>
        <div><label>Téléphone</label><input name="phone" value="${esc(x.client_phone || "")}"></div>
      </div>
      <label>Demeurants (adresse des clients)</label><input name="address" autocomplete="off" data-addr="1" value="${esc(x.address || "")}" placeholder="Commencez à taper : 12 rue des Lilas…">
      <div class="row">
        <div><label>Date du mariage</label><input name="event_date" type="date" value="${esc(x.event_date || "")}"></div>
        <div><label>Lieu / ville</label><input name="venue" value="${esc(x.venue || "")}"></div>
      </div>
      <div class="row">
        <div><label>Durée (heures)</label><input name="duree" placeholder="9" value=""></div>
        <div><label>Heure de début</label><input name="start_t" placeholder="14:00"></div>
        <div><label>Heure de fin</label><input name="end_t" placeholder="23:30"></div>
      </div>
      <div class="row">
        <div><label>Acompte (%)</label><input name="acompte_pct" type="number" min="0" max="100" value="20"></div>
        <div><label>Solde à régler au plus tard le</label><input name="balance_due" type="date"></div>
      </div>
      <p style="margin-top:1rem"><button class="btn">Générer le contrat et son lien de signature</button></p>
    </form>
  </div>
</div>`, { nav: ADMIN_NAV, logout: true });
}

async function adminInvoices() {
  const attente = (await DB.prepare(`SELECT id, couple FROM events WHERE facture_demandee IS NOT NULL ORDER BY facture_demandee`).all()).results;
  const rows = (await DB.prepare(`SELECT * FROM invoices ORDER BY id DESC LIMIT 200`).all()).results;
  const table = rows.length ? rows.map(x => `<tr>
    <td class="doclink"><b>${invoiceRef(x)}</b><br><span class="muted">${esc((x.created || "").slice(0, 10))}</span></td>
    <td><b>${esc(x.client_name || "—")}</b></td>
    <td>${x.event_id ? `<a href="/admin/event/${x.event_id}">Événement #${x.event_id}</a>` : `<span class="muted">non relié</span>`}</td>
    <td style="white-space:nowrap"><b>${money(itemsTotal(parseItems(x.items)))}</b></td>
    <td>${pillStatus(x.status)}
      <form method="post" action="/admin/factures/${x.id}/status" style="display:inline-flex;gap:.3rem;margin-left:.3rem"><select name="status" style="width:auto;padding:.15rem .4rem;font-size:.75rem" onchange="this.form.submit()">${["brouillon", "envoyée", "acompte", "payée"].map(v => `<option ${v === x.status ? "selected" : ""}>${v}</option>`).join("")}</select></form></td>
    <td style="text-align:right;white-space:nowrap"><a class="btn small ghost" href="/doc/f/${x.id}">Ouvrir</a>
      <form method="post" action="/admin/factures/${x.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer cette facture ?')"><button class="btn small danger">✕</button></form></td></tr>`).join("") : `<tr><td colspan="6" class="muted">Aucune facture. Le plus simple : ouvrez un devis et cliquez « Convertir en facture ».</td></tr>`;
  return layout("Factures", `
<div class="wrap" style="padding:1.6rem 1rem 3rem">
  ${attente.length ? `<div class="card" style="border-left:4px solid #b3402e;display:flex;align-items:center;gap:1rem;flex-wrap:wrap;margin-bottom:1rem"><b>${attente.length} client${attente.length > 1 ? "s" : ""} ont demandé la création de leur facture</b>${attente.map(x => ` <a class="btn small" href="/admin/event/${x.id}">${esc(x.couple)}</a>`).join("")} <span class="muted">— émettez la facture (devis « Convertir en facture » ou facture libre) et la demande se range toute seule.</span></div>` : ""}
  <div style="display:flex;align-items:center;gap:1rem;flex-wrap:wrap"><h2 style="margin:0;flex:1">Factures</h2>
    <form method="post" action="/admin/factures/nouveau" style="margin:0"><button class="btn">+ Facture libre</button></form></div>
  <div class="card" style="margin-top:1rem"><table>
    <thead><tr><th>Réf.</th><th>Client</th><th>Dossier</th><th>Total</th><th>État</th><th></th></tr></thead><tbody>${table}</tbody></table>
    <p class="muted" style="margin-bottom:0">Marquer « acompte reçu » coche automatiquement l'étape correspondante dans l'espace du client.</p>
  </div>
</div>`, { nav: ADMIN_NAV, logout: true });
}

async function adminInvoiceForm(q) {
  const events = (await DB.prepare(`SELECT id, couple FROM events ORDER BY id DESC`).all()).results;
  let prefill = { items: [], client_name: "", client_email: "", event_date: "", venue: "", event_id: "" };
  if (q && q.get("e")) {
    prefill.event_id = q.get("e");
    const ev = await DB.prepare(`SELECT * FROM events WHERE id=?`).bind(+q.get("e")).first();
    if (ev) { prefill.client_name = ev.couple; prefill.event_date = ev.wedding_date || ""; }
  }
  const evSel = `<select name="event_id"><option value="">— pas relié —</option>${events.map(e => `<option value="${e.id}" ${String(prefill.event_id) === String(e.id) ? "selected" : ""}>${esc(e.couple)}</option>`).join("")}</select>`;
  return layout("Nouvelle facture", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:900px">
  <p><a href="/admin/factures">← Toutes les factures</a></p>
  <div class="card"><h3>Nouvelle facture libre</h3>
    <p class="muted" style="margin-top:0">Pour facturer depuis un devis : ouvrez le devis → « Convertir en facture ».</p>
    <form method="post" action="/admin/factures/new">
      <div class="row">
        <div><label>Nom du client *</label><input name="client_name" required value="${esc(prefill.client_name)}"></div>
        <div><label>E-mail</label><input name="client_email" type="email" value="${esc(prefill.client_email)}"></div>
      </div>
      <div class="row">
        <div><label>Date prestation</label><input name="event_date" type="date" value="${esc(prefill.event_date)}"></div>
        <div><label>Lieu</label><input name="venue" value="${esc(prefill.venue)}"></div>
        <div><label>Dossier associé</label>${evSel}</div>
      </div>
      <hr style="border:0;border-top:1px solid var(--line);margin:1.2rem 0">
      ${builderHtml(prefill.items)}
      <p style="margin-top:1rem"><button class="btn">Enregistrer la facture</button></p>
    </form>
  </div>
</div>`, { nav: ADMIN_NAV, logout: true });
}

async function adminEvent(id, q) {
  const e = await DB.prepare(`SELECT * FROM events WHERE id=?`).bind(id).first();
  if (!e) return redirect("/admin");
  const photos = await env_Photos(id);
  const clients = await DB.prepare(`SELECT id,email,name,invited FROM users WHERE role='client' AND event_id=?`).bind(id).all();
  const nAlbum = await DB.prepare(`SELECT COUNT(*) n FROM selections WHERE event_id=? AND category='album'`).bind(id).first();
  const nTir = await DB.prepare(`SELECT COUNT(*) n FROM selections WHERE event_id=? AND category='tirages'`).bind(id).first();
  const nPreview = photos.filter(p => p.preview_key).length;
  const nOriginal = photos.filter(p => p.original_key).length;
  let prep = { horaires: "", invites: "", contact: "", contact_tel: "", other: "" };
  try { prep = Object.assign(prep, JSON.parse(e.prep_json || "{}")); } catch { }
  const notes = await DB.prepare(`SELECT id, body, created FROM event_notes WHERE event_id=? ORDER BY id DESC`).bind(id).all().then(r => r.results);
  const quotesEv = (await DB.prepare(`SELECT * FROM quotes WHERE event_id=? ORDER BY id DESC`).bind(id).all()).results;
  const invEv = (await DB.prepare(`SELECT * FROM invoices WHERE event_id=? ORDER BY id DESC`).bind(id).all()).results;
  const conEv = (await DB.prepare(`SELECT * FROM contracts WHERE event_id=? ORDER BY id DESC`).bind(id).all()).results;
  const stepsEv = (await DB.prepare(`SELECT k,done FROM steps WHERE event_id=?`).bind(id).all()).results;
  const avisEv = (await DB.prepare(`SELECT r.*, u.email FROM reviews r LEFT JOIN users u ON u.id=r.user_id WHERE r.event_id=? ORDER BY r.id DESC`).bind(id).all()).results;
  const filesEv = (await DB.prepare(`SELECT * FROM event_files WHERE event_id=? ORDER BY id DESC`).bind(id).all()).results;
  const invUser = q && q.get("invite") ? await DB.prepare(`SELECT email, invite_token FROM users WHERE id=? AND invited=1 AND invite_token IS NOT NULL`).bind(+q.get("invite")).first() : null;

  const code = e.guest_code || rnd(6).toUpperCase();
  const cellHtml = p => `<div class="pcell" data-id="${p.id}" data-cat="${esc(p.categorie || "")}"><label class="pch"><input type="checkbox"></label>${p.preview_key ? `<form method="post" action="/admin/event/${id}/cover" class="covform"><button name="photoId" value="${p.id}" class="covflag${e.cover_photo_id === p.id ? " on" : ""}" title="${e.cover_photo_id === p.id ? "Photo de couverture actuelle — cliquer pour l'enlever" : "Choisir cette photo comme couverture"}">UNE</button></form>` : ""}${p.preview_key ? `<img loading="lazy" src="/p/${p.id}/preview" alt="">` : `<div style="aspect-ratio:3/2;display:flex;align-items:center;justify-content:center;font-size:.7rem;line-height:1.3" class="muted">aperçu à envoyer</div>`}</div>`;
  const customCats = (await DB.prepare(`SELECT name FROM photo_cats WHERE event_id=? ORDER BY id`).bind(id).all()).results.map(r => r.name);
  const catModels = (await DB.prepare(`SELECT id, name, cats FROM cat_models ORDER BY name`).all()).results.map(mm => { let n = 0; try { n = JSON.parse(mm.cats || "[]").length; } catch { } return { id: mm.id, name: mm.name, n }; });
  const allCats = PHOTO_CATS.concat(customCats.filter(c => PHOTO_CATS.indexOf(c) === -1));
  const catList = allCats.slice();
  photos.forEach(p => { const c = p.categorie; if (c && catList.indexOf(c) === -1) catList.push(c); });
  catList.push("");
  const pmanHtml = catList.map(c => {
    const ps = photos.filter(p => (p.categorie || "") === c).slice(0, 400);
    if (!ps.length) return "";
    return `<div class="psec"><div class="pcathead">${esc(c || "À classer")} <span class="muted" style="font-weight:400">${ps.length}</span></div><div class="pman">${ps.map(cellHtml).join("")}</div></div>`;
  }).join("");
  return layout(e.couple, `
<div class="wrap" style="padding:1.6rem 1rem 3rem">
  <p><a href="/admin">← Tous les événements</a></p>
  <div style="display:flex;align-items:baseline;gap:.8rem;flex-wrap:wrap;margin:.2rem 0 1rem">
    <h2 style="margin:0;font-size:1.5rem">${esc(e.couple)}</h2>
    <span class="muted">${photos.length} photo(s)</span>
    ${e.published ? `<span class="pill pub">En ligne</span>` : `<span class="pill draft">Brouillon</span>`}
  </div>
  <div class="tabs" id="tabs">
    <button data-t="photos">Photos</button>
    <button data-t="reglages">Réglages</button>
    <button data-t="publication">Publication</button>
    <button data-t="clients">Clients &amp; sélections</button>
    <button data-t="documents">Documents</button>
    <button data-t="prep">Préparation</button>
  </div>
  <div class="tabpanel" data-panel="reglages">
  <div class="card">
    <h3>Réglages — ${esc(e.couple)}</h3>
    <form method="post" action="/admin/event/${id}/save">
      <div class="row">
        <div><label>Noms du couple</label><input placeholder="Prénom & Prénom — les deux prénoms s'affichent chez les mariés" name="couple" value="${esc(e.couple)}" required></div>
        <div><label>Date</label><input name="wedding_date" type="date" value="${esc(e.wedding_date || "")}"></div>
      </div>
      <div class="row">
        <div><label>Quota sélection « Album » (0 = désactivé)</label><input name="quota_album" type="number" min="0" value="${e.quota_album}"></div>
        <div><label>Quota sélection « Tirages » (0 = désactivé)</label><input name="quota_tirages" type="number" min="0" value="${e.quota_tirages}"></div>
        <div><label>Acompte encaissé (€)</label><input name="acompte" type="number" min="0" step="0.01" value="${e.acompte || 0}"><span class="muted" style="font-size:.78rem">Devis accepté + acompte &gt; 0 = le mariage entre tout seul dans le chiffre d'affaires de son année</span></div>
      </div>
      <div><label>Message de bienvenue (visible des clients et invités — vide = aucun)</label>
        <textarea name="welcome" rows="3" style="width:100%" placeholder="Ex : Merci pour votre confiance ! Prenez le temps de parcourir ces photos, cochez vos préférées pour l'album et les tirages…">${esc(e.welcome || "")}</textarea></div>
      <div class="row">
        <div><label>Code invités (= accès rapide communiqué aux mariés)</label><input name="guest_code" value="${esc(code)}" style="text-transform:uppercase;letter-spacing:.2em;font-weight:700"></div>
        <div><label>Invités peuvent télécharger ?</label>
          <select name="guest_download"><option value="1" ${e.guest_download ? "selected" : ""}>Oui</option><option value="0" ${!e.guest_download ? "selected" : ""}>Non (consultation seule)</option></select></div>
        <div><label>Clients peuvent télécharger leur sélection ?</label>
          <select name="client_download"><option value="1" ${e.client_download ? "selected" : ""}>Oui</option><option value="0" ${!e.client_download ? "selected" : ""}>Non</option></select></div>
        <div><label>Événement actif</label>
          <select name="active"><option value="1" ${e.active ? "selected" : ""}>Oui</option><option value="0" ${!e.active ? "selected" : ""}>Non (masqué)</option></select></div>
      </div>
      <p style="margin-top:.9rem"><button class="btn">Enregistrer</button>
      <a class="btn ghost" href="/admin/event/${id}/reset-code">Régénérer le code</a>
      <button class="btn danger" formaction="/admin/event/${id}/delete" onclick="return confirm('Supprimer cet événement, ses photos et sélections ? (les fichiers R2 se suppriment via Cyberduck)')">Supprimer</button></p>
    </form>
  </div>
  </div>

  <div class="tabpanel" data-panel="publication">
  <div class="card">
    <h3>Publication ${e.published ? `<span class="pill pub">En ligne</span>` : `<span class="pill draft">Brouillon — invisible pour les clients</span>`}</h3>
    ${q && q.get("err") === "cover" ? `<p style="color:#b3402e;font-weight:600">Il faut d'abord choisir une photo de couverture (cliquez sur l'une des vignettes ci-dessous).</p>` : ""}
    ${q && q.get("published") ? `<p style="color:#2c6e35;font-weight:600">Galerie publiée ✓ Vous pouvez partager le lien ci-dessous.</p>` : ""}
    <p class="muted" style="margin-top:0">Choisissez la <b>photo de couverture</b> (elle habille le haut de la galerie) :</p>
    ${nPreview ? `<div class="covergrid">${photos.filter(p => p.preview_key).slice(0, 60).map(p => `<form method="post" action="/admin/event/${id}/cover"><button name="photoId" value="${p.id}" class="${e.cover_photo_id === p.id ? "on" : ""}" title="Choisir cette photo"><img src="/p/${p.id}/preview" alt=""></button></form>`).join("")}</div>` : `<p class="muted">Aucun aperçu envoyé pour l'instant — envoyez d'abord les aperçus, puis choisissez la couverture.</p>`}
    <p style="margin-top:1rem">
      ${e.published ? `<form method="post" action="/admin/event/${id}/unpublish" style="display:inline"><button class="btn ghost">Retirer de la publication</button></form>` : `<form method="post" action="/admin/event/${id}/publish" style="display:inline"><button class="btn">Publier la galerie</button></form> <span class="muted">(couverture obligatoire)</span>`}
    </p>
    ${e.published ? `
    <div style="margin-top:1rem;background:#fbf4e4;border:1px solid var(--acc);border-radius:10px;padding:1rem">
      <b>À transmettre aux clients :</b>
      <p style="margin:.5rem 0">Adresse : <code>${ORIGIN}/</code> <button class="btn ghost small" onclick="navigator.clipboard.writeText('${ORIGIN}/');toast('Adresse copiée')">Copier</button>
      ${e.guest_code ? ` · Code d'accès : <b style="letter-spacing:.15em">${esc(e.guest_code)}</b> <button class="btn ghost small" onclick="navigator.clipboard.writeText('${esc(e.guest_code)}');toast('Code copié')">Copier</button>` : ""}</p>
      ${e.guest_code ? `<a class="btn small" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent("Bonjour ! Votre galerie photo privée est en ligne : " + ORIGIN + "/ (code daccès : " + e.guest_code + ")")}">Envoyer par WhatsApp</a>` : ""}
    </div>` : ""}
  </div>
  </div>

  <div class="tabpanel" data-panel="photos">
  <div class="card">
    <h3>Photos (${nPreview} aperçus / ${nOriginal} originaux) — classement par étapes de la journée</h3>
    <p class="muted" style="margin-top:0"><b>Comment classer :</b> tracez un <b>rectangle avec la souris</b> sur les photos pour les sélectionner (bordure dorée), puis <b>glissez-les sur une étape</b> ci-dessous — ou sélectionnez au clic, puis menu « déplacer vers ». Tout est enregistré immédiatement, <b>brouillon compris</b> (rien à publier pour sauvegarder).</p>
    <div style="display:flex;gap:.4rem;flex-wrap:wrap;margin:.6rem 0;align-items:center">
      ${allCats.map(c => `<button type="button" class="chip-cat" data-cat="${esc(c)}" title="Cliquer = classer la sélection ici · ou glisser-déposer les photos dessus">${esc(c)} <span class="cc">${photos.filter(p => (p.categorie || "") === c).length}</span>${customCats.indexOf(c) !== -1 ? `<span class="ccx" data-n="${esc(c)}" title="Supprimer cette catégorie perso">✕</span>` : ""}</button>`).join("")}
      <button type="button" class="chip-cat" data-cat="" title="Retirer la catégorie">— Sans catégorie <span class="cc">${photos.filter(p => !p.categorie).length}</span></button>
      <span style="display:inline-flex;gap:.3rem;align-items:center;margin-left:.4rem"><input id="newcat" maxlength="30" placeholder="Nouvelle catégorie (ex : Feu d'artifice)" style="padding:.4rem .6rem;border:1.5px solid var(--line);border-radius:999px;font:inherit;font-size:.78rem;width:230px"><button type="button" class="btn small" id="addcatbtn">+ Créer</button></span>
      <span style="display:inline-flex;gap:.3rem;align-items:center;margin-left:.6rem;flex-wrap:wrap">
        <button type="button" class="btn small ghost" id="savemodelbtn" title="Enregistrer les catégories perso de ce mariage comme modèle réutilisable" ${customCats.length ? "" : "disabled"}>Enregistrer comme modèle</button>
        <select id="modelsel" style="padding:.4rem .5rem;border:1.5px solid var(--line);border-radius:999px;font:inherit;font-size:.78rem;max-width:230px">
          <option value="">— modèle enregistré —</option>
          ${catModels.map(mm => `<option value="${mm.id}">${esc(mm.name)} (${mm.n} catégories)</option>`).join("")}
        </select>
        <button type="button" class="btn small ghost" id="applymodelbtn">Appliquer</button>
        <button type="button" class="btn small ghost" id="delmodelbtn" title="Supprimer le modèle sélectionné">supprimer le modèle</button>
      </span>
    </div>
    <div class="selbar" id="selbar" style="display:none">
      <b><span id="selcount">0</span> photo(s) sélectionnée(s)</b>
      <label><input type="checkbox" id="selall"> tout sélectionner</label>
      <span>déplacer vers :</span>
      <select id="selcatsel"><option value="">— choisir une étape —</option>${allCats.map(c => `<option>${esc(c)}</option>`).join("")}</select>
      <button type="button" class="btn small" id="selgo">Appliquer</button>
    </div>
    <div class="pmanwrap" id="pman">${pmanHtml}</div>
    ${photos.length > 400 ? `<p class="muted">Affichage limité à 400 photos par étape — les autres restent classables par menu.</p>` : ""}
    <script>
    (function () {
      var grid = document.getElementById('pman'); if (!grid) return;
      var sel = {}, selbar = document.getElementById('selbar'), cnt = document.getElementById('selcount'), n = 0;
      function count() { n = 0; for (var k in sel) n++; return n; }
      function refresh() {
        var cells = grid.querySelectorAll('.pcell');
        for (var i = 0; i < cells.length; i++) {
          var on = !!sel[cells[i].dataset.id];
          cells[i].classList.toggle('sel', on);
          cells[i].querySelector('input').checked = on;
          cells[i].setAttribute('draggable', on ? 'true' : 'false');
        }
        cnt.textContent = count();
        selbar.style.display = count() ? 'flex' : 'none';
        var chipsC = document.querySelectorAll('.chip-cat');
        for (var ci = 0; ci < chipsC.length; ci++) {
          var cc = chipsC[ci].dataset.cat, k = 0;
          for (var cj = 0; cj < cells.length; cj++) if (cells[cj].dataset.cat === cc) k++;
          var s = chipsC[ci].querySelector('.cc');
          if (s) s.textContent = k;
        }
      }
      function toggle(id) { sel[id] ? delete sel[id] : sel[id] = 1; refresh(); }
      grid.addEventListener('click', function (e) { if (e.target.closest('.covform')) return; var c = e.target.closest('.pcell'); if (c) toggle(c.dataset.id); });
      var ms = null;
      grid.addEventListener('mousedown', function (e) {
        if (e.button !== 0) return;
        if (e.target.closest('.covform')) return; /* le flag couverture doit rester cliquable */
        var c = e.target.closest('.pcell');
        if (c && sel[c.dataset.id]) return; /* laisser partir le drag natif des sélectionnées */
        e.preventDefault();
        ms = { x: e.clientX, y: e.clientY, div: document.createElement('div') };
        ms.div.className = 'marquee'; document.body.appendChild(ms.div);
      });
      window.addEventListener('mousemove', function (e) {
        if (!ms) return;
        var x = Math.min(e.clientX, ms.x), y = Math.min(e.clientY, ms.y), w = Math.abs(e.clientX - ms.x), h = Math.abs(e.clientY - ms.y);
        ms.div.style.cssText = 'left:' + x + 'px;top:' + y + 'px;width:' + w + 'px;height:' + h + 'px';
        if (w + h < 12) return; /* simple clic, pas de rectangle */
        var cells = grid.querySelectorAll('.pcell');
        for (var i = 0; i < cells.length; i++) {
          var r = cells[i].getBoundingClientRect();
          if (!(r.right < x || r.left > x + w || r.bottom < y || r.top > y + h)) sel[cells[i].dataset.id] = 1;
        }
        refresh();
      });
      window.addEventListener('mouseup', function () { if (ms) { ms.div.remove(); ms = null; } });
      function moveTo(cat) {
        var ids = Object.keys(sel); if (!ids.length) { toast('Sélectionnez d\\'abord des photos'); return; }
        post('/admin/event/${id}/categorize', { ids: ids.map(Number), cat: cat }).then(function (r) {
          for (var i = 0; i < ids.length; i++) {
            var c = grid.querySelector('[data-id="' + ids[i] + '"]');
            if (c) { c.dataset.cat = cat || ''; }
          }
          toast(r.n + ' photo(s) classée(s) « ' + (cat || 'sans catégorie') + ' » — enregistré pour de bon');
          setTimeout(function () { location.reload(); }, 800); /* la page se recharge : les photos apparaissent sous leur catégorie, et y restent pour toujours */
        }).catch(function (e) { toast(e.message); });
      }
      var chips = document.querySelectorAll('.chip-cat');
      for (var i = 0; i < chips.length; i++) (function (ch) {
        ch.addEventListener('click', function () { moveTo(ch.dataset.cat); });
        ch.addEventListener('dragover', function (e) { e.preventDefault(); ch.classList.add('dragover'); });
        ch.addEventListener('dragleave', function () { ch.classList.remove('dragover'); });
        ch.addEventListener('drop', function (e) { e.preventDefault(); ch.classList.remove('dragover'); moveTo(ch.dataset.cat); });
      })(chips[i]);
      var ccx = document.querySelectorAll('.ccx');
      for (var xi = 0; xi < ccx.length; xi++) (function (x) {
        x.addEventListener('click', function (e) {
          e.stopPropagation();
          if (!confirm('Supprimer la catégorie « ' + x.dataset.n + ' » ? Les photos retourneront en « Sans catégorie ».')) return;
          post('/admin/event/${id}/cats/del', { name: x.dataset.n }).then(function () { location.reload(); }).catch(function (er) { toast(er.message); });
        });
      })(ccx[xi]);
      var ab = document.getElementById('addcatbtn');
      var sm = document.getElementById('savemodelbtn');
      if (sm) sm.onclick = function () {
        var nom = prompt("Nom du modèle (ex : Classique mariage) :");
        if (!nom) return;
        post('/admin/catmodels/save', { name: nom, cats: JSON.stringify(${JSON.stringify(customCats)}) }).then(function () { toast("Modèle enregistré"); location.reload(); }).catch(function (er) { toast(er.message); });
      };
      var am = document.getElementById('applymodelbtn');
      if (am) am.onclick = function () {
        var v = document.getElementById('modelsel').value;
        if (!v) { toast("Choisissez un modèle dans la liste"); return; }
        post('/admin/catmodels/' + v + '/apply', { event_id: ${id} }).then(function () { toast("Catégories ajoutées à ce mariage"); location.reload(); }).catch(function (er) { toast(er.message); });
      };
      var dm = document.getElementById('delmodelbtn');
      if (dm) dm.onclick = function () {
        var v = document.getElementById('modelsel').value;
        if (!v) { toast("Choisissez un modèle dans la liste"); return; }
        if (!confirm("Supprimer ce modèle ?")) return;
        post('/admin/catmodels/' + v + '/delete', {}).then(function () { toast("Modèle supprimé"); location.reload(); }).catch(function (er) { toast(er.message); });
      };
      function addCat() {
        var inp = document.getElementById('newcat'); var v = (inp.value || '').trim();
        if (!v) { toast('Tapez d\\'abord un nom de catégorie'); return; }
        post('/admin/event/${id}/cats', { name: v }).then(function () { location.reload(); }).catch(function (er) { toast(er.message); });
      }
      if (ab) ab.onclick = addCat;
      var ncIn = document.getElementById('newcat');
      if (ncIn) ncIn.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); addCat(); } });
      document.getElementById('selgo').onclick = function () { moveTo(document.getElementById('selcatsel').value); };
      document.getElementById('selall').onchange = function (e) {
        var cells = grid.querySelectorAll('.pcell:visible');
        var all = grid.querySelectorAll('.pcell');
        if (e.target.checked) for (var i = 0; i < all.length; i++) if (all[i].style.display !== 'none') sel[all[i].dataset.id] = 1; else sel = {};
        refresh();
      };
    })();
    </script>
    <form id="upform" enctype="multipart/form-data">
      <div class="row">
        <div><label>1 — Photos à envoyer</label>
          <p style="margin:0" class="muted">Originaux en qualité maximale — c'est la seule option, et la bonne pour vos clients.</p></div>
        <div><label>2 — Sélectionne les photos (PC ou téléphone)</label>
          <input id="upfiles" type="file" name="files" multiple accept="image/*" style="display:none">
          <p style="margin:0"><label for="upfiles" class="btn ghost" id="uppick" style="cursor:pointer;display:inline-block">Choisir des photos sur cet appareil</label></p>
          <p class="muted" id="upcount" style="margin:.5rem 0 0">Aucune photo sélectionnée pour l'instant.</p>
        </div>
      </div>
      <p class="muted">Aperçus et originaux se reconnaissent automatiquement entre eux par leur nom de fichier (même nom, extension au choix).</p>
      <p><button type="button" class="btn" id="upbtn">3 — Publier dans la galerie</button> <span id="upmsg" class="muted"></span></p>
      <div class="bar" id="upbar"><i></i></div>
    </form>
  </div>
  </div>

  <div class="tabpanel" data-panel="clients">
  <div class="card">
    <h3>Comptes clients (${clients.results.length})</h3>
    ${invUser ? `<div style="background:#eef3fa;border:1px solid var(--blue);border-radius:10px;padding:1rem;margin-bottom:.8rem"><b>Lien d'activation créé pour ${esc(invUser.email)} — le client choisira lui-même son mot de passe :</b>
      <p style="margin:.5rem 0;word-break:break-all"><code>${esc(ORIGIN)}/activer/${esc(invUser.invite_token)}</code> <button class="btn ghost small" onclick="navigator.clipboard.writeText('${esc(ORIGIN)}/activer/${esc(invUser.invite_token)}');toast('Lien copié')">Copier</button></p>
      <a class="btn small" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent("Bonjour ! Voici votre accès personnel à votre dossier photo (choisissez vous-même votre mot de passe) : " + ORIGIN + "/activer/" + invUser.invite_token)}">Envoyer par WhatsApp</a> <a class="btn small ghost" href="${inviteMailLink(ORIGIN + "/activer/" + invUser.invite_token)}">Envoyer par e-mail</a></div>` : ""}
    ${clients.results.length ? `<table><tr><th>E-mail</th><th>Prénoms affichés («&nbsp;Bonjour…&nbsp;»)</th><th></th></tr>${clients.results.map(c => `<tr><td>${esc(c.email)}${c.invited ? ` <span class="pill draft">invitation envoyée</span>` : ""}</td><td><form method="post" action="/admin/client/${c.id}/rename" style="display:flex;gap:.4rem;align-items:center"><input name="name" value="${esc(c.name || "")}" placeholder="Jeanne & Rémi" style="max-width:190px"><button class="btn ghost small">OK</button></form></td><td style="text-align:right;white-space:nowrap"><form method="post" action="/admin/client/${c.id}/reset" style="display:inline" onsubmit="return confirm('Nouveau mot de passe pour ${esc(c.email)} ?')"><button class="btn ghost small">Nouveau mot de passe</button></form> <form method="post" action="/admin/client/${c.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer ce compte et ses selections ?')"><button class="btn danger small">Supprimer</button></form></td></tr>`).join("")}</table>` : `<p class="muted">Aucun compte client pour cet événement.</p>`}
    <form method="post" action="/admin/client/new">
      <input type="hidden" name="event_id" value="${id}">
      <div class="row">
        <div><label>E-mail du client *</label><input name="email" type="email" required></div>
        <div><label>Prénom</label><input name="first" placeholder="Jeanne"></div>
        <div><label>Nom</label><input name="last" placeholder="Dupont"></div>
        <div><label>Mot de passe provisoire (laisser vide = lien d'activation)</label><input name="pass" minlength="6" placeholder="vide = le client choisit lui-même"></div>
        <div><label>Prénom 2 (optionnel)</label><input name="first2"></div>
        <div><label>Nom 2 (optionnel)</label><input name="last2"></div>
        <div><label>Adresse (optionnelle)</label><input name="adresse"></div>
      </div>
      <p style="margin-top:.9rem"><button class="btn">Créer le compte</button> <span class="muted">Sans mot de passe, un lien d'activation est généré : le client renseigne son e-mail et choisit son mot de passe. Le compte est rattaché à ce dossier — donc à cette galerie.</span></p>
    </form>
  </div>

  <div class="card">
    <h3>Sélections des clients</h3>
    <p>Album : <b>${nAlbum.n}</b> · Tirages : <b>${nTir.n}</b>
      &nbsp; <a class="btn small ghost" href="/export/${id}.csv">Exporter CSV</a>
      ${photos.some(p => p.original_key) ? `<a class="btn small" href="/zip?which=all&event=${id}">ZIP tous les originaux</a>` : ""}
    </p>
  </div>

  <div class="card"><h3>Avancement de la prestation</h3>
    <p class="muted" style="margin-top:0">Ces étapes s'affichent en frise dans l'espace du client. Signer le contrat ou encaisser l'acompte coche l'étape automatiquement ; publier la galerie aussi.</p>
    ${STEP_DEFS.map(([k, label]) => { const st = stepsEv.find(x => x.k === k); const on = st && st.done; return `<form method="post" action="/admin/event/${id}/step" style="display:inline-block;margin:.2rem .4rem .2rem 0"><input type="hidden" name="k" value="${k}"><input type="hidden" name="done" value="${on ? 0 : 1}"><button class="btn small ${on ? "" : "ghost"}">${on ? "✓ " : ""}${esc(label)}</button></form>`; }).join("")}
  </div>

  <div class="card"><h3>Devis, contrat &amp; factures de ce dossier</h3>
    <p>${quotesEv.length ? quotesEv.map(x => `<a class="doclink" href="/doc/q/${x.id}">${quoteRef(x)}</a> ${pillStatus(x.status)}`).join(" &nbsp;·&nbsp; ") : `<span class="muted">Aucun devis rattaché.</span>`}</p>
    ${conEv.length ? `<p>${conEv.map(conRow).join(" &nbsp;·&nbsp; ")}</p>` : ""}
    <p>${invEv.length ? invEv.map(x => `<a class="doclink" href="/doc/f/${x.id}">${invoiceRef(x)}</a> ${pillStatus(x.status)}`).join(" &nbsp;·&nbsp; ") : `<span class="muted">Aucune facture rattachée.</span>`}</p>
    <p style="margin-bottom:0"><a class="btn small" href="/admin/devis/nouveau?e=${id}">Créer un devis pour ce dossier</a> <a class="btn small ghost" href="/admin/factures/nouveau?e=${id}">Facture libre</a></p>
  </div>

  <div class="card"><h3>Avis déposés par les clients</h3>
    ${avisEv.length ? `<table><thead><tr><th>Note</th><th>Avis</th><th>Par</th><th>Le</th></tr></thead><tbody>${avisEv.map(r => `<tr><td><b>${"★".repeat(r.stars)}${"☆".repeat(5 - r.stars)}</b></td><td>${esc(r.text || "")}</td><td>${esc(r.email || "—")}</td><td class="muted">${esc((r.created || "").slice(0, 10))}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">Aucun avis pour l'instant. Le client voit le bouton « Déposer mon avis » dès que la galerie est publiée.</p>`}
  </div>
  </div>

  <div class="tabpanel" data-panel="prep" hidden>
  <div class="card">
    <h3>Préparer le mariage</h3>
    <p class="muted" style="margin-top:0">Tes notes de préparation — visibles uniquement par toi, jamais par les clients. Les horaires à confirmer selon la prestation choisie, le nombre d'invités, qui contacter sur place.</p>
    <form method="post" action="/admin/event/${id}/prep">
      <label>Horaires de la journée (selon la prestation)</label>
      <textarea name="horaires" rows="5" placeholder="13h30 préparatifs mariée (chambre nord)&#10;15h00 préparatifs marié&#10;16h30 cérémonie laïque&#10;18h30 cocktail — fin 23h30 soirée">${esc(prep.horaires || "")}</textarea>
      <div class="row">
        <div><label>Nombre d'invités</label><input name="invites" type="number" min="0" max="2000" value="${esc(String(prep.invites || ""))}" placeholder="120"></div>
        <div><label>Personne à contacter sur place</label><input name="contact" value="${esc(prep.contact || "")}" placeholder="Témoine — Sophie"></div>
        <div><label>Téléphone du contact</label><input name="contact_tel" value="${esc(prep.contact_tel || "")}" placeholder="06 xx xx xx xx"></div>
      </div>
      <label>Autres précisions (accès, parking, réunion, repas fournisseurs…)</label>
      <textarea name="other" rows="3">${esc(prep.other || "")}</textarea>
      <p style="margin-top:.9rem"><button class="btn">Enregistrer la fiche</button></p>
    </form>
  </div>
  <div class="card">
    <h3>Notes libres</h3>
    <form method="post" action="/admin/event/${id}/notes" style="display:flex;gap:.6rem;flex-wrap:wrap;align-items:flex-end">
      <div style="flex:1;min-width:220px"><label>Ajouter une note (un paragraphe, une ligne par note)</label><input name="body" maxlength="600" required placeholder="Prévoir rallonge électrique pour la borne — vérifier avec le château"></div>
      <div><button class="btn">Ajouter</button></div>
    </form>
    ${notes.length ? `<ul style="margin:.9rem 0 0;padding-left:1.2rem">${notes.map(nt => `<li style="margin:.4rem 0">${esc(nt.body)} <span class="muted" style="font-size:.75rem">${esc((nt.created || "").slice(0, 16))}</span> <form method="post" action="/admin/event/${id}/notes/${nt.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer cette note ?')"><button class="btn ghost small">✕</button></form></li>`).join("")}</ul>` : `<p class="muted" style="margin-bottom:0">Aucune note pour ce dossier.</p>`}
  </div>
  </div>

  <div class="tabpanel" data-panel="documents" hidden>
  ${q && q.get("err") === "taille" ? `<div class="card" style="border-left:4px solid #b3402e">Fichier trop volumineux — 25 Mo maximum. Compressez le PDF (export « taille réduite ») ou envoyez-le en plusieurs fichiers.</div>` : ""}
  ${q && q.get("err") === "vide" ? `<div class="card" style="border-left:4px solid #b3402e">Aucun fichier reçu — choisissez le fichier dans la case puis relancez l'envoi.</div>` : ""}
  <div class="card">
    <h3>Ajouter un document au dossier</h3>
    <p class="muted" style="margin-top:0">Depuis votre ordinateur ou votre téléphone : PDF, image, Word, zip… Cochez « visible » pour que le document apparaisse aussi dans l'espace du client.</p>
    <form method="post" action="/admin/event/${id}/files" enctype="multipart/form-data">
      <div class="row">
        <div><label>Fichier *</label><input type="file" name="fichier" required></div>
        <div><label>Titre affiché (facultatif)</label><input name="label" placeholder="Ex : Plan du château.pdf"></div>
        <div style="flex:0 0 auto;min-width:150px"><label>&nbsp;</label><label style="display:flex;gap:.5rem;align-items:center;font-weight:500"><input type="checkbox" name="visible" value="1" checked style="width:auto"> Visible du client</label></div>
      </div>
      <p style="margin-top:.9rem"><button class="btn">Ajouter au dossier</button> <span class="muted">25 Mo maximum par fichier.</span></p>
    </form>
  </div>
  <div class="card">
    <h3>Documents du dossier (${filesEv.length})</h3>
    ${filesEv.length ? `<table><thead><tr><th>Document</th><th>Taille</th><th>Ajouté le</th><th>Client</th><th></th></tr></thead><tbody>
      ${filesEv.map(x => `<tr>
        <td><a href="/docu/${x.id}" target="_blank" rel="noopener">${esc(x.name)}</a></td>
        <td class="muted">${fmtSize(x.size)}</td>
        <td class="muted">${esc((x.created || "").slice(0, 10))}</td>
        <td>${x.visible ? `<form method="post" action="/admin/file/${x.id}/visible" style="display:inline"><button class="btn small ghost" title="Cliquer pour cacher">Visible</button></form>` : `<form method="post" action="/admin/file/${x.id}/visible" style="display:inline"><button class="btn small ghost" title="Cliquer pour rendre visible">Caché</button></form>`}</td>
        <td style="text-align:right"><form method="post" action="/admin/file/${x.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer ce document du dossier ?')"><button class="btn small danger">Supprimer</button></form></td>
      </tr>`).join("")}</tbody></table>` : `<p class="muted">Aucun document pour l'instant — ajoutez un contrat signé scanné, un plan de salle, un dossier de repérage…</p>`}
  </div>
  </div>
</div>
<script>
(function () {
  var tabs = document.querySelectorAll('#tabs button'), panels = document.querySelectorAll('.tabpanel');
  function show(t) {
    for (var i = 0; i < tabs.length; i++) tabs[i].classList.toggle('on', tabs[i].dataset.t === t);
    for (var j = 0; j < panels.length; j++) panels[j].hidden = panels[j].dataset.panel !== t;
    try { localStorage.setItem('tab-${id}', t); } catch (e) { }
  }
  var saved = 'photos';
  try { saved = localStorage.getItem('tab-${id}') || 'photos'; } catch (e) { }
  var qp = new URLSearchParams(location.search).get('tab'); if (qp) saved = qp;
  if (!document.querySelector('[data-panel="' + saved + '"]')) saved = 'photos';
  for (var i = 0; i < tabs.length; i++) (function (b) { b.onclick = function () { show(b.dataset.t); }; })(tabs[i]);
  show(saved);
})();
</script>
<script>
(function(){
  const inp=document.getElementById('upfiles'),cnt=document.getElementById('upcount');
  inp.addEventListener('change',function(){
    const n=inp.files.length;
    let mo=0;for(let i=0;i<n;i++)mo+=inp.files[i].size;
    cnt.textContent=n?(n+(n>1?' photos prêtes à envoyer':' photo prête à envoyer')+' — '+(mo>1048576?(mo/1048576).toFixed(1)+' Mo':Math.max(1,Math.round(mo/1024))+' Ko')+' au total. Clique sur « Publier dans la galerie ».'):'Aucune photo sélectionnée pour l\'instant.';
    document.getElementById('upmsg').textContent='';
  });
  document.getElementById('upbtn').onclick=async()=>{
    const files=inp.files;
    if(!files.length){toast('Aucune photo sélectionnée — utilise d\\'abord le bouton « Choisir des photos sur cet appareil »');document.getElementById('uppick').scrollIntoView({behavior:'smooth',block:'center'});return}
    const fd=new FormData();fd.append('kind','original');
    for(const f of files)fd.append('files',f);
    const xhr=new XMLHttpRequest();
    document.getElementById('upmsg').textContent='Envoi en cours… ne quitte pas la page';
    document.getElementById('upbar').style.display='block';
    xhr.upload.onprogress=e=>{if(e.lengthComputable)document.querySelector('#upbar i').style.width=(100*e.loaded/e.total)+'%'};
    xhr.onload=()=>{
      if(xhr.status===200){document.getElementById('upmsg').textContent=xhr.responseText+' — rechargement de la galerie…';setTimeout(()=>location.reload(),1300);}
      else{document.getElementById('upmsg').textContent='Envoi échoué ('+xhr.status+') — réessaie ou préviens le support.'}
      inp.value='';
    };
    xhr.open('POST','/admin/upload/${id}');xhr.send(fd);
  };
})();
</script>`, { nav: ADMIN_NAV, logout: true });
}

/* ================= ZIP (format STORE, sans compression — les photos le sont déjà) ================= */

const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(u8) { let c = 0xFFFFFFFF; for (let i = 0; i < u8.length; i++) c = CRC_TABLE[(c ^ u8[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }

function u16(n) { return new Uint8Array([n & 255, (n >> 8) & 255]); }
function u32(n) { return new Uint8Array([n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255]); }
const cat = (arr) => { const total = arr.reduce((a, b) => a + b.length, 0); const out = new Uint8Array(total); let o = 0; for (const a of arr) { out.set(a, o); o += a.length; } return out; };

function zipHeaders(name, crc, size) {
  const n = enc.encode(name);
  const local = cat([u32(0x04034b50), u16(20), u16(0), u16(0), u16(0), u16(0), u32(crc), u32(size), u32(size), u16(n.length), u16(0), n]);
  const central = cat([u32(0x02014b50), u16(20), u16(20), u16(0), u16(0), u16(0), u16(0), u32(crc), u32(size), u32(size), u16(n.length), u16(0), u16(0), u16(0), u16(0), u32(0), u32(0), n]);
  return { local, central };
}

async function zipResponse(entries, zipName) {
  const stream = new ReadableStream({
    async start(ctrl) {
      const centralParts = [];
      let offset = 0;
      for (const { name, bytes } of entries) {
        const c = crc32(bytes);
        const { local, central } = zipHeaders(name, c, bytes.length);
        ctrl.enqueue(local); ctrl.enqueue(bytes);
        centralParts.push(central); offset += local.length + bytes.length;
      }
      const centralAll = cat(centralParts);
      const eocd = cat([u32(0x06054b50), u16(0), u16(0), u16(centralParts.length), u16(centralParts.length), u32(centralAll.length), u32(offset), u16(0)]);
      ctrl.enqueue(centralAll); ctrl.enqueue(eocd);
      ctrl.close();
    },
  });
  return new Response(stream, { headers: { "Content-Type": "application/zip", "Content-Disposition": `attachment; filename="${zipName}"` } });
}

/* ================= Handler ================= */

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => { bindEnv(env); await ensureDb(env); await relancerDevis(false); })());
  },
  async fetch(req, env, ctx) {
    bindEnv(env);
    await ensureDb(env);
    const url = new URL(req.url);
    ORIGIN = url.origin;
    const path = url.pathname;
    const isPost = req.method === "POST";
    const s = await session(req, env);

    /* ---- Cookies de session : lecture du corps des formulaires ---- */
    async function formFields() {
      const fd = await req.formData();
      const o = {};
      for (const [k, v] of fd.entries()) if (!(v instanceof File)) o[k] = v;
      return o;
    }

    try {
      /* ---------- Authentification ---------- */
      if (path === "/login" && isPost) {
        const f = await formFields();
        const em0 = String(f.email || "").toLowerCase().trim();
        const u0 = em0 ? await DB.prepare(`SELECT invited FROM users WHERE lower(email)=? OR lower(COALESCE(email2,''))=?`).bind(em0, em0).first() : null;
        if (u0 && u0.invited) return html(portalPage("Je viens de créer votre compte : il n'a pas encore de mot de passe. Utilisez le lien d'activation que je vous ai envoyé (il commence par « /activer/ ») pour choisir vous-même votre mot de passe."), 401);
        const u = await login(env, f.email, f.pass);
        if (!u) return html(portalPage("E-mail ou mot de passe incorrect."), 401);
        const token = await signToken(env, { u: u.id, r: u.role });
        return redirect(u.role === "admin" ? "/admin" : "/espace", cookieHeader(token));
      }
      if (path === "/logout" && isPost) return redirect("/", cookieHeader("", 0));
      if (path === "/legal") return html(legalPage());
      if (path === "/guest" && isPost) {
        const f = await formFields();
        const code = String(f.code || "").trim().toUpperCase();
        const ev = code ? await DB.prepare(`SELECT * FROM events WHERE guest_code=? AND active=1`).bind(code).first() : null;
        if (!ev) return html(loginPage("Code invalide ou galerie fermée."), 401);
        return redirect("/galerie", cookieHeader(await signToken(env, { g: ev.id })));
      }

      /* ---------- Demandes de devis entrantes (formulaire du site) ---------- */
      if (path === "/demande" && isPost) {
        let f;
        try { f = await formFields(); } catch { f = {}; }
        const CORSH = { "Access-Control-Allow-Origin": "*", "Content-Type": "application/json" };
        if (String(f.hp || "").length) return new Response(JSON.stringify({ ok: true }), { headers: CORSH }); // piège à robots
        const p1 = String(f.prenom1 || "").trim().slice(0, 60);
        const n1 = String(f.nom1 || "").trim().slice(0, 60);
        const p2 = String(f.prenom2 || "").trim().slice(0, 60);
        const n2 = String(f.nom2 || "").trim().slice(0, 60);
        const adr = String(f.adresse || "").trim().slice(0, 200);
        if (String(f.v || "") === "2" && (!p1 || !n1 || !p2 || !n2 || !adr)) return new Response(JSON.stringify({ ok: false, error: "les prénoms, les noms et l'adresse sont obligatoires" }), { status: 400, headers: CORSH });
        const nom = (p1 || p2) ? ((p1 + " " + (n1 || "") + " & " + p2 + " " + (n2 || "")).replace(/\s+/g, " ").trim().slice(0, 120)) : String(f.noms || f.name || "").trim().slice(0, 120);
        const mail = String(f.email || "").toLowerCase().trim().slice(0, 120);
        const tel = String(f.tel || f.phone || "").trim().slice(0, 30);
        if (!nom || (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(mail) && tel.length < 6)) return new Response(JSON.stringify({ ok: false, error: "champs insuffisants" }), { status: 400, headers: CORSH });
        const ip = req.headers.get("cf-connecting-ip") || "";
        const recent = await DB.prepare(`SELECT id FROM leads WHERE ip=? AND created > datetime('now','-2 minutes')`).bind(ip).first();
        if (recent) return new Response(JSON.stringify({ ok: true, duplicate: true }), { headers: CORSH });
        const dDate = String(f.date || "").slice(0, 10) || null;
        const dLieu = String(f.lieu || f.place || "").slice(0, 120) || null;
        const dMsg = String(f.message || f.msg || "").slice(0, 2000) || null;
        const ins = await DB.prepare(`INSERT INTO leads (name, email, phone, ev_date, place, msg, ip, first1, name1, first2, name2, address) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
          .bind(nom, /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(mail) ? mail : null, tel || null, dDate, dLieu, dMsg, ip, p1 || null, n1 || null, p2 || null, n2 || null, adr || null).run();
        /* alerte e-mail immediate au photographe — la demande est toujours enregistre, le mail ne remplace rien */
        try {
          const EMAIL = ENV && ENV.EMAIL;
          if (EMAIL) {
            const lignes = [
              "Nouvelle demande de devis recue sur pacreation.fr",
              "",
              "Couple : " + nom,
              "Adresse : " + (adr || ""),
              "Telephone : " + (tel || "—"),
              "E-mail : " + (mail || "—"),
              "Date du mariage : " + (dDate || "—"),
              "Lieu : " + (dLieu || "—"),
              "",
              "Message :",
              dMsg || "(vide)",
              "",
              "A traiter ici : https://galerie." + "pa" + "creation" + ".fr/admin/demandes (demande #" + (ins.meta && ins.meta.last_row_id ? ins.meta.last_row_id : "?") + ")",
            ].join("\n");
            await EMAIL.send({ to: "contact." + "pa" + "creation" + "@gmail.com", from: "contact@" + "pa" + "creation" + ".fr", subject: "Nouvelle demande de devis — " + nom, text: lignes });
          }
        } catch { /* l'email ne doit jamais faire echouer l'enregistrement */ }
        return new Response(JSON.stringify({ ok: true }), { headers: CORSH });
      }

      let m;
      /* ---------- Inscription & espace client ---------- */
      if (path === "/register" && !isPost) return html(registerPage());
      if (path === "/register" && isPost) {
        const f = await formFields();
        if (f.pass !== f.confirm) return html(registerPage("Les deux mots de passe diffèrent."), 400);
        if (String(f.pass).length < 8) return html(registerPage("Mot de passe trop court (8 caractères minimum)."), 400);
        const email = String(f.email).toLowerCase().trim();
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return html(registerPage("Cette adresse e-mail semble invalide."), 400);
        const as2 = await DB.prepare(`SELECT id FROM users WHERE lower(COALESCE(email2,''))=?`).bind(email).first();
        if (as2) return html(registerPage("Cet e-mail est déjà rattaché au compte de votre moitié — utilisez plutôt la connexion."), 400);
        const salt = rnd(16);
        let linked = await DB.prepare(`SELECT event_id FROM quotes WHERE (lower(client_email)=? OR lower(COALESCE(client_email2,''))=?) AND event_id IS NOT NULL ORDER BY id DESC LIMIT 1`).bind(email, email).first();
        if (!linked) linked = await DB.prepare(`SELECT event_id FROM contracts WHERE lower(client_email)=? AND event_id IS NOT NULL ORDER BY id DESC LIMIT 1`).bind(email).first();
        if (!linked) linked = await DB.prepare(`SELECT event_id FROM invoices WHERE lower(client_email)=? AND event_id IS NOT NULL ORDER BY id DESC LIMIT 1`).bind(email).first();
        try {
          const r = await DB.prepare(`INSERT INTO users (email, pass_salt, pass_hash, role, event_id, name) VALUES (?,?,?,'client',?,?)`)
            .bind(email, salt, await pbkdf2(f.pass, salt), linked ? linked.event_id : null, String(f.name || "").trim() || null).run();
          const token = await signToken(env, { u: r.meta.last_row_id, r: "client" });
          return redirect("/espace", cookieHeader(token));
        } catch { return html(registerPage("Un compte existe déjà avec cet e-mail — connectez-vous plutôt."), 400); }
      }
      m = path.match(/^\/activer\/([A-Za-z0-9_-]{12,40})$/);
      if (m) {
        const actPage = (msg) => layout("Activez votre accès", `
<section class="hero-login"><div class="card" style="max-width:460px">
  <h1>Activez votre accès</h1>
  <p class="muted">${msg || "Votre photographe a créé votre compte. Confirmez votre e-mail et choisissez vous-même votre mot de passe — rien n'est pré-rempli, seul vous le connaissez."}</p>
  <form method="post">
    <label>Votre e-mail *</label><input name="email" type="email" required autocomplete="email">
    <label>Mot de passe (8 caractères minimum) *</label><input name="pass" type="password" minlength="8" required autocomplete="new-password">
    <label>Confirmer le mot de passe *</label><input name="confirm" type="password" minlength="8" required autocomplete="new-password">
    <p style="margin-top:1rem"><button class="btn" style="width:100%">Activer mon accès</button></p>
  </form>
  <p class="center" style="margin:.8rem 0 0;font-size:.88rem">Lien reçu par erreur ? <a href="/">Se connecter</a></p>
</div></section>`, { nav: "" });
        const u = await DB.prepare(`SELECT * FROM users WHERE invited=1 AND invite_token=?`).bind(m[1]).first();
        if (!u) return html(actPage("Ce lien n'est plus valide (déjà activé ou expiré). Demandez-moi un nouveau lien, ou connectez-vous si votre compte est déjà actif."), 404);
        if (isPost) {
          const f = await formFields();
          if (String(f.pass || "").length < 8) return html(actPage("Mot de passe trop court (8 caractères minimum)."), 400);
          if (f.pass !== f.confirm) return html(actPage("Les deux mots de passe diffèrent."), 400);
          const em = String(f.email || "").toLowerCase().trim();
          if (em !== String(u.email).toLowerCase() && em !== String(u.email2 || "").toLowerCase()) return html(actPage("Cet e-mail ne correspond pas à l'invitation — utilisez l'adresse que j'ai enregistrée pour vous."), 400);
          const salt = rnd(16);
          await DB.prepare(`UPDATE users SET pass_salt=?, pass_hash=?, invited=0, invite_token=NULL WHERE id=?`).bind(salt, await pbkdf2(f.pass, salt), u.id).run();
          const token = await signToken(env, { u: u.id, r: "client" });
          return redirect("/espace", cookieHeader(token));
        }
        return html(actPage());
      }
      if (path === "/espace") {
        if (!s || s.role !== "client") return redirect("/");
        return html(await espacePage(s));
      }
      m = path.match(/^\/espace\/devis\/(\d+)\/accepter$/);
      if (m && isPost) {
        if (!s || s.role !== "client") return redirect("/");
        const q = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(+m[1]).first();
        if (!q || (String(q.client_email || "").toLowerCase() !== s.user.email.toLowerCase() && !(s.event && q.event_id === s.event.id))) return redirect("/espace");
        await DB.prepare(`UPDATE quotes SET status='accepté' WHERE id=?`).bind(q.id).run();
        await setStep(DB, q.event_id, "devis", 1);
        await ensureContractForQuote(Object.assign({}, q, { status: "accepté", total: q.total || itemsTotal(parseItems(q.items)) }));
        return redirect("/espace");
      }
      if (path === "/tutoriel") {
        if (!s || s.role !== "client") return redirect("/");
        const ev = s.event;
        const wa = (t) => `https://wa.me/${WHATS}?text=${encodeURIComponent("Bonjour Paul, c'est " + (s.user.name || s.user.email) + ". " + t)}`;
        return html(layout("Tutoriel — votre espace", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:760px">
  <div class="card">
    <h2 style="margin-top:0">Comment fonctionne votre espace</h2>
    <p class="muted" style="margin-top:0">Le même petit guide que celui affiché à votre première connexion — réaffichez-le quand vous voulez depuis l'onglet « Tutoriel » du menu.</p>
    ${tutoSteps()}
    ${ev && ev.guest_code ? `<p class="muted" style="margin-bottom:.4rem"><b>Pour vos invités</b> : lien <b>${esc((ORIGIN || "") + "/")}</b> avec le code <b>${esc(ev.guest_code)}</b> — tout est aussi dans votre espace, prêt à copier.</p>` : ""}
    <p style="margin-bottom:0">Une question qui n'est pas là ? <a target="_blank" rel="noopener" href="${wa("Une question sur mon espace client :")}" >répondez-moi sur WhatsApp</a> — je vous guide.</p>
  </div>
  <p><a href="/espace">← Retour à mon espace</a> · <a href="/galerie">Ma galerie</a></p>
</div>`, { nav: `<a class="btn ghost small" href="/galerie">Ma galerie</a> <a class="btn ghost small" href="/espace#docs">Mes documents</a><a class="subcat" href="/espace#devis">Devis</a><a class="subcat" href="/espace#contrat">Contrat</a><a class="subcat" href="/espace#facture">Facture</a><a class="subcat" href="/espace#pieces">Documents du dossier</a>`, logout: true, who: esc(s.user.name || s.user.email), avatar: `<span class="avatar" title="${esc(s.user.name || s.user.email)}">${esc(initialsOf(s.user))}</span>` }));
      }
      if (path === "/espace/coordonnees" && isPost) {
        if (!s || s.role !== "client") return redirect("/");
        const f = await formFields();
        let e2 = String(f.email2 || "").toLowerCase().trim() || null;
        if (e2 && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e2)) e2 = null;
        if (e2 && e2 === String(s.user.email).toLowerCase()) e2 = null;
        if (e2) { const clash = await DB.prepare(`SELECT id FROM users WHERE (lower(email)=? OR lower(COALESCE(email2,''))=?) AND id<>?`).bind(e2, e2, s.user.id).first(); if (clash) e2 = null; }
        await DB.prepare(`UPDATE users SET email2=?, phone=?, phone2=? WHERE id=? AND role='client'`)
          .bind(e2, String(f.phone || "").slice(0, 30) || null, String(f.phone2 || "").slice(0, 30) || null, s.user.id).run();
        return redirect("/espace");
      }
      if (path === "/espace/demande-facture" && isPost) {
        if (!s || s.role !== "client" || !s.event) return redirect("/espace");
        const hasFact = await DB.prepare(`SELECT id FROM invoices WHERE event_id=? OR lower(client_email)=? LIMIT 1`).bind(s.event.id, s.user.email.toLowerCase()).first();
        if (hasFact) return redirect("/espace");
        await DB.prepare(`UPDATE events SET facture_demandee=datetime('now') WHERE id=? AND facture_demandee IS NULL`).bind(s.event.id).run();
        return redirect("/espace");
      }
      if (path === "/espace/avis" && isPost) {
        if (!s || s.role !== "client" || !s.event) return redirect("/espace");
        const f = await formFields();
        const stars = Math.min(5, Math.max(1, parseInt(String(f.stars)) || 5));
        await DB.prepare(`INSERT INTO reviews (event_id, user_id, stars, text) VALUES (?,?,?,?)`).bind(s.event.id, s.user.id, stars, String(f.text || "").slice(0, 2000)).run();
        await setStep(DB, s.event.id, "avis", 1);
        return redirect("/espace");
      }

      /* ---------- Documents (devis / facture / contrat) ---------- */
      m = path.match(/^\/doc\/(q|f|c)\/(\d+)$/);
      if (m) {
        if (!s) return redirect("/");
        const id = +m[2];
        const mine = (x) => s.role === "admin" || (s.event && x && x.event_id === s.event.id) || docMatchesUser(x, s.user);
        if (m[1] === "q") {
          const x = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(id).first(); if (!x) return redirect("/admin/devis"); if (!mine(x)) return redirect("/espace");
          const con = s.role === "admin" ? await DB.prepare(`SELECT id FROM contracts WHERE quote_id=? ORDER BY id DESC LIMIT 1`).bind(id).first() : null;
          let accLink = "";
          if (s.role === "admin" && (x.client_email || x.client_email2)) {
            const inv = await DB.prepare(`SELECT invited, invite_token FROM users WHERE invited=1 AND invite_token IS NOT NULL AND (lower(email)=? OR lower(COALESCE(email2,''))=? OR lower(email)=? OR lower(COALESCE(email2,''))=?) LIMIT 1`)
              .bind(x.client_email || "§", x.client_email || "§", x.client_email2 || "§", x.client_email2 || "§").first();
            if (inv && inv.invite_token) accLink = ORIGIN + "/activer/" + inv.invite_token;
          }
          return html(docQuotePage(x, s.role === "admin", con ? con.id : 0, accLink));
        }
        if (m[1] === "f") { const v = await DB.prepare(`SELECT * FROM invoices WHERE id=?`).bind(id).first(); if (!v) return redirect("/admin/factures"); if (!mine(v)) return redirect("/espace"); return html(docInvoicePage(v, s.role === "admin")); }
        const c = await DB.prepare(`SELECT * FROM contracts WHERE id=?`).bind(id).first(); if (!c) return redirect("/admin/devis"); if (!mine(c)) return redirect("/espace"); return html(docContractPage(c, false, s.role === "admin"));
      }
      m = path.match(/^\/docu\/(\d+)$/);
      if (m) {
        if (!s) return redirect("/");
        const x = await DB.prepare(`SELECT * FROM event_files WHERE id=?`).bind(+m[1]).first();
        if (!x) return html(layout("Document", `<div class="wrap" style="padding:3rem"><div class="card center">Ce document n'existe plus.</div></div>`), 404);
        if (s.role === "admin") { /* ok */ }
        else if (s.role === "client" && s.event && x.event_id === s.event.id && x.visible) { /* ok */ }
        else return redirect(s.role === "client" ? "/espace" : "/");
        const obj = await BUCKET.get(x.key);
        if (!obj) return html(layout("Document", `<div class="wrap" style="padding:3rem"><div class="card center">Ce document n'est plus disponible — demandez-le-moi.</div></div>`), 404);
        const ctype = (obj.httpMetadata && obj.httpMetadata.contentType) || x.ctype || "application/octet-stream";
        // les fichiers susceptibles d'exécuter du script (HTML, SVG, XHTML, XML) sont forcés en téléchargement,
        // jamais affichés dans notre domaine ; tout le reste (PDF, images, zips, bureautique) s'ouvre normalement.
        const risky = /text\/html|application\/(xhtml|xml|svg)\+xml|text\/xml/i.test(ctype);
        return new Response(obj.body, {
          headers: {
            "Content-Type": ctype,
            "Content-Disposition": `${risky ? "attachment" : "inline"}; filename*=UTF-8''${encodeURIComponent(x.name)}`,
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "sandbox",
          },
        });
      }
      /* ---------- Paiement acompte (Stripe) + demande d'IBAN + rendez-vous visio ---------- */
      const getSetting = async (k, def) => { const r = await DB.prepare(`SELECT v FROM settings WHERE k=?`).bind(k).first(); return (r && r.v) || def || ""; };
      m = path.match(/^\/payer\/([A-Za-z0-9_-]{6,40})$/);
      if (m && !isPost) {
        const q = await DB.prepare(`SELECT * FROM quotes WHERE token=?`).bind(m[1]).first();
        if (!q) return redirect("/");
        if (!q.signed_at) return redirect(`/signq/${q.token}`);
        if (+q.paid_amount > 0) return html(layout("Acompte réglé", `<div class="wrap" style="padding:3rem"><div class="card center" style="max-width:540px;margin:0 auto"><h2>Acompte déjà réglé ✓</h2><p class="muted">Merci ! Tout est en règle pour votre grand jour.</p><p><a class="btn" href="/espace">Voir mon espace</a></p></div></div>`));
        const ac = Math.round((q.total || 0) * 0.2);
        const SK = await getSetting("stripe", "");
        const ref = `DEV-${(q.created || "").slice(0, 4)}-${String(q.id).padStart(3, "0")}`;
        const ribTxt = await getSetting("rib", "");
        const ibanForm = ribTxt ? `<div style="margin:1rem 0 0;background:#eef3fa;border:1px solid var(--blue);border-radius:10px;padding:.9rem 1rem;text-align:left"><b>Par virement</b><pre id="ribtxt" style="white-space:pre-wrap;font-family:inherit;font-size:.85rem;margin:.5rem 0">${esc(ribTxt)}</pre><button class="btn small ghost" onclick="navigator.clipboard.writeText(document.getElementById('ribtxt').textContent);toast('Coordonnées copiées')">Copier les coordonnées</button></div>` : `<form method="post" action="/acompte-iban/${esc(q.token)}" style="margin:1rem 0 0"><button class="btn ghost" type="submit">Demander les coordonnées pour un virement</button></form>`;
        if (!SK || !(SK.startsWith("sk_") || SK.startsWith("rk_"))) return html(layout("Paiement", `<div class="wrap" style="padding:3rem"><div class="card center" style="max-width:560px;margin:0 auto"><h2>Payer l'acompte (${money(ac)})</h2><p class="muted">Le paiement par carte sera activé sous peu par votre photographe. En attendant, un virement fonctionne très bien :</p>${ibanForm}</div></div>`));
        const params = new URLSearchParams();
        params.set("mode", "payment");
        params.set("line_items[0][quantity]", "1");
        params.set("line_items[0][price_data][currency]", "eur");
        params.set("line_items[0][price_data][unit_amount]", String(Math.round(ac * 100)));
        params.set("line_items[0][price_data][product_data][name]", "Acompte 20% — devis " + ref + " PA Création");
        params.set("success_url", ORIGIN + "/paiement-ok/" + q.token + "?checkout_session={CHECKOUT_SESSION_ID}");
        params.set("cancel_url", ORIGIN + "/payer/" + q.token + "?annule=1");
        if (q.client_email) params.set("customer_email", q.client_email);
        params.set("metadata[quote_id]", String(q.id));
        try {
          const resp = await fetch("https://api.stripe.com/v1/checkout/sessions", { method: "POST", headers: { Authorization: "Bearer " + SK, "Content-Type": "application/x-www-form-urlencoded" }, body: params.toString() });
          const js = await resp.json();
          if (resp.ok && js.url) return redirect(js.url);
        } catch (e) { }
        return html(layout("Paiement", `<div class="wrap" style="padding:3rem"><div class="card center" style="max-width:560px;margin:0 auto"><h2>Le paiement en ligne n'a pas répondu</h2><p class="muted">Pas de panique — réessayez dans un instant, ou demandez les coordonnées pour un virement :</p>${ibanForm}<p><a class="btn ghost" href="/payer/${esc(q.token)}">Réessayer le paiement par carte</a></p></div></div>`));
      }
      m = path.match(/^\/paiement-ok\/([A-Za-z0-9_-]{6,40})$/);
      if (m && !isPost) {
        const q = await DB.prepare(`SELECT * FROM quotes WHERE token=?`).bind(m[1]).first();
        if (!q) return redirect("/");
        const SK = await getSetting("stripe", "");
        const sid = url.searchParams.get("checkout_session") || "";
        let paid = false, montant = 0;
        if (sid && SK) { try { const r = await fetch("https://api.stripe.com/v1/checkout/sessions/" + encodeURIComponent(sid), { headers: { Authorization: "Bearer " + SK } }); const j = await r.json(); if (j && j.payment_status === "paid") { paid = true; montant = (j.amount_total || 0) / 100; } } catch (e) { } }
        if (paid && !(+q.paid_amount > 0)) {
          await DB.prepare(`UPDATE quotes SET paid_amount=?, paid_at=datetime('now') WHERE id=?`).bind(montant, q.id).run();
          await setStep(DB, q.event_id, "acompte", 1);
          try {
            const EM = env.EMAIL; const from = "contact@" + "pa" + "creation" + ".fr";
            if (EM && q.client_email) await EM.send({ to: q.client_email, from, subject: "Acompte bien reçu — merci !", text: "Bonjour " + (q.client_name || "") + ",\n\nJ'ai bien reçu votre acompte de " + montant.toFixed(2).replace(".", ",") + " €. Votre date est définitivement réservée. Tout le détail reste dans votre espace client.\n\nÀ très vite,\nPaul — PA Création" });
            if (EM) await EM.send({ to: "contact.pacreation@gmail.com", from, subject: "Acompte payé par carte — " + (q.client_name || q.id), text: "Paiement Stripe de " + montant.toFixed(2) + " — devis " + q.id + " (" + (q.client_name || "") + ") " + url.origin });
          } catch (e) { }
        }
        return html(layout("Paiement", `<div class="wrap" style="padding:3rem"><div class="card center" style="max-width:560px;margin:0 auto">${paid ? `<h2>Paiement confirmé ✓</h2><p>Votre acompte est bien reçu : votre date est définitivement réservée. Une confirmation part dans votre boîte e-mail.</p>` : `<h2>Retour de paiement</h2><p class="muted">${url.searchParams.get("annule") ? "Le paiement a été annulé — vous pouvez recommencer quand vous voulez." : "Paiement en cours de confirmation par votre banque."}</p><p><a class="btn" href="/payer/${esc(q.token)}">Recommencer le paiement</a></p>`}<p style="margin-top:1rem"><a class="btn ghost" href="/espace">Voir mon espace</a></p></div></div>`));
      }
      m = path.match(/^\/acompte-iban\/([A-Za-z0-9_-]{6,40})$/);
      if (m && isPost) {
        const q = await DB.prepare(`SELECT * FROM quotes WHERE token=?`).bind(m[1]).first();
        if (!q) return redirect("/");
        const rib = await getSetting("rib", "");
        try {
          const EM = env.EMAIL; const from = "contact@" + "pa" + "creation" + ".fr";
          if (EM && rib && q.client_email) await EM.send({ to: q.client_email, from, subject: "Mes coordonnées bancaires pour le virement", text: "Bonjour " + (q.client_name || "") + ",\n\nVoici mes coordonnées pour régler l'acompte par virement :\n\n" + rib + "\n\nMerci d'indiquer votre nom en référence. Je confirme la réception dès réception (48 h environ).\n\nPaul — PA Création" });
          if (EM) await EM.send({ to: "contact.pacreation@gmail.com", from, subject: (rib ? "IBAN envoyé — " : "Demande d'IBAN — ") + (q.client_name || q.id), text: (rib ? "Coordonnées envoyées automatiquement à " + q.client_email : "Le client demande vos coordonnées bancaires mais aucun IBAN n'est enregistré dans Admin → Paiements.") + "\nDevis #" + q.id });
        } catch (e) { }
        return html(layout("Coordonnées", `<div class="wrap" style="padding:3rem"><div class="card center" style="max-width:540px;margin:0 auto"><h2>${rib ? "C'est envoyé !" : "Demande transmise"}</h2><p class="muted">${rib ? "Les coordonnées bancaires partent dans votre boîte e-mail (vérifiez les indésirables)." : "Votre photographe va vous transmettre ses coordonnées bancaires très vite."}</p><p><a class="btn ghost" href="/payer/${esc(q.token)}">Retour au paiement</a></p></div></div>`));
      }
      m = path.match(/^\/rdv\/([A-Za-z0-9_-]{6,40})$/);
      if (m) {
        const q = await DB.prepare(`SELECT * FROM quotes WHERE token=?`).bind(m[1]).first();
        if (!q) return html(layout("Rendez-vous", `<div class="wrap center" style="padding:3rem"><p>Ce lien de rendez-vous n'est plus valide — demandez-en un nouveau à votre photographe.</p></div>`));
        const joursS = (await getSetting("jours", "1,2,3,4,5,6")).split(",").map(x => +x.trim()).filter(x => x >= 1 && x <= 7);
        const heures = (await getSetting("heures", "18:00,18:30,19:00")).split(",").map(x => x.trim()).filter(x => /^\d{1,2}:\d{2}$/.test(x));
        const busy = (await DB.prepare(`SELECT slot FROM rdvs WHERE quote_id=? AND status IN ('demandé','confirmé')`).bind(q.id).all()).results.map(r => r.slot);
        const FMT = new Intl.DateTimeFormat("fr-FR", { weekday: "long", day: "numeric", month: "long" });
        const slots = [];
        for (let d = 1; d <= 14; d++) {
          const dt = new Date(Date.now() + d * 86400000);
          const wd = ((dt.getDay() + 6) % 7) + 1;
          if (!joursS.includes(wd)) continue;
          const iso = dt.getFullYear() + "-" + String(dt.getMonth() + 1).padStart(2, "0") + "-" + String(dt.getDate()).padStart(2, "0");
          heures.forEach(h => { const val = iso + " " + h; if (!busy.includes(val)) slots.push({ val, label: FMT.format(dt) + " à " + h }); });
        }
        if (isPost) {
          const f = await formFields();
          const chosen = slots.find(s => s.val === String(f.slot || ""));
          if (!chosen) return redirect(`/rdv/${q.token}`);
          const key = rnd(16);
          const r = await DB.prepare(`INSERT INTO rdvs (quote_id, client_email, client_name, slot, status, token, key) VALUES (?,?,?,?,?,?,?)`)
            .bind(q.id, q.client_email || null, q.client_name || null, chosen.val, "demandé", rnd(10), key).run();
          try {
            const EM = env.EMAIL; const from = "contact@" + "pa" + "creation" + ".fr";
            if (EM) await EM.send({ to: "contact.pacreation@gmail.com", from, subject: "Créneau visio demandé — " + (q.client_name || q.id), text: (q.client_name || "Un client") + " choisit le créneau " + chosen.label + " (devis #" + q.id + ", " + (q.client_email || "") + ").\n\nValider : " + url.origin + "/rdv-admin/valider/" + r.meta.last_row_id + "/" + key + "\nRefuser : " + url.origin + "/rdv-admin/refuser/" + r.meta.last_row_id + "/" + key });
          } catch (e) { }
          return html(layout("Rendez-vous", `<div class="wrap" style="padding:3rem"><div class="card center" style="max-width:560px;margin:0 auto"><h2>Créneau demandé ✓</h2><p><b>${chosen.label}</b></p><p class="muted">Votre photographe confirme ce créneau en général dans la journée — vous recevrez alors un e-mail avec le lien de l'appel vidéo (rien à installer).</p><p><a class="btn ghost" href="/rdv/${esc(q.token)}">Changer de créneau</a></p></div></div>`));
        }
        return html(layout("Choisir un créneau", `<div class="wrap" style="padding:2.5rem 1rem;max-width:640px"><div class="card"><h2 style="margin-top:0">Choisissez votre créneau d'appel vidéo</h2>
<p class="muted">15 minutes pour tout expliquer : votre journée, vos envies, le devis. Depuis votre téléphone ou votre ordinateur, rien à installer.</p>
${slots.length ? `<form method="post">${slots.map((s, ix) => `<label style="display:flex;gap:.6rem;align-items:center;padding:.55rem .4rem;border-bottom:1px solid #eee"><input type="radio" name="slot" value="${esc(s.val)}" ${ix === 0 ? "checked" : ""} style="width:auto">${s.label}</label>`).join("")}<p style="margin-top:1rem"><button class="btn" style="background:#0d0d0f;color:#e9c96b;border:0" type="submit">Demander ce créneau</button></p></form>` : `<p class="muted">Aucun créneau libre pour l'instant — écrivez à votre photographe sur WhatsApp, il vous en proposera un.</p>`}
</div></div>`));
      }
      m = path.match(/^\/rdv-admin\/(valider|refuser)\/(\d+)\/([A-Za-z0-9_-]{6,40})$/);
      if (m && !isPost) {
        const r = await DB.prepare(`SELECT * FROM rdvs WHERE id=? AND key=?`).bind(+m[2], m[3]).first();
        if (!r) return html(layout("Rendez-vous", `<div class="wrap center" style="padding:3rem"><p>Lien inconnu ou expiré.</p></div>`));
        const EM = env.EMAIL; const from = "contact@" + "pa" + "creation" + ".fr";
        const meet = await getSetting("meet", "https://meet.google.com");
        if (m[1] === "valider") {
          await DB.prepare(`UPDATE rdvs SET status='confirmé' WHERE id=?`).bind(r.id).run();
          const [dpart, hpart] = String(r.slot).split(" ");
          const [Y, Mo, D] = dpart.split("-"); const [H, Mi] = hpart.split(":");
          const endMi = String(+H * 60 + +Mi + 30); const EH = String(Math.floor(+endMi / 60)).padStart(2, "0"); const EMi = String(+endMi % 60).padStart(2, "0");
          const ics = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//PA Creation//RDV//FR", "BEGIN:VEVENT", "UID:rdv-" + r.id + "@pacreation.fr", "DTSTAMP:" + new Date().toISOString().replace(/[-:]/g, "").split(".")[0] + "Z", "DTSTART:" + Y + Mo + D + "T" + H.replace(":", "") + Mi + "00", "DTEND:" + Y + Mo + D + "T" + EH + EMi + "00", "SUMMARY:Rendez-vous visio PA Creation — " + (r.client_name || "client"), "DESCRIPTION:Appel video (15 min) avec Paul. Lien : " + meet, "LOCATION:" + meet, "END:VEVENT", "END:VCALENDAR"].join("\r\n");
          try {
            if (EM && r.client_email) await EM.send({ to: r.client_email, from, subject: "Votre rendez-vous est confirmé", text: "Bonjour " + (r.client_name || "") + ",\n\nVotre rendez-vous visio est confirmé : " + r.slot + " (heure de Paris).\n\nPensez à cliquer sur « Joindre » juste au-dessus une fois sur notre serveur, ou sur le lien : " + meet + "\n\nAu plaisir d'échanger avec vous !\nPaul — PA Création", attachments: [{ content: ics, filename: "rendez-vous-visio.ics", contentType: "text/calendar; method=PUBLISH", disposition: "attachment" }] });
            if (EM) await EM.send({ to: "contact.paccreation@gmail.com", from, subject: "RDV confirmé dans votre agenda : " + r.slot, text: "Rendez-vous avec " + (r.client_name || "client") + " — " + r.slot + ".\nLien visio : " + meet + "\n\nLe fichier joint bloque le créneau dans votre agenda.", attachments: [{ content: ics, filename: "rendez-vous-visio.ics", contentType: "text/calendar; method=PUBLISH", disposition: "attachment" }] });
          } catch (e) { }
          return html(layout("Rendez-vous", `<div class="wrap center" style="padding:3rem"><div class="card" style="max-width:520px;margin:0 auto"><h2>Créneau validé ✓</h2><p class="muted">${esc(r.slot)} — e-mails envoyés (avec le fichier à ajouter à votre agenda) et le lien visio.</p></div></div>`));
        }
        await DB.prepare(`UPDATE rdvs SET status='refusé' WHERE id=?`).bind(r.id).run();
        try { if (EM && r.client_email) await EM.send({ to: r.client_email, from, subject: "Ce créneau n'est pas disponible", text: "Bonjour " + (r.client_name || "") + ",\n\nCe créneau ne me convient finalement pas — merci d'en choisir un autre ici : " + url.origin + "/rdv/" + ((await DB.prepare(`SELECT token FROM quotes WHERE id=?`).bind(r.quote_id).first()) || {}).token + "\n\nÀ bientôt,\nPaul" }); } catch (e) { }
        return html(layout("Rendez-vous", `<div class="wrap center" style="padding:3rem"><p>Créneau refusé — le client sera invité à en choisir un autre.</p></div>`));
      }
      m = path.match(/^\/signq\/([A-Za-z0-9_-]{6,40})$/);
      if (m) {
        const q = await DB.prepare(`SELECT * FROM quotes WHERE token=?`).bind(m[1]).first();
        if (!q) return html(layout("Devis", `<div class="wrap" style="padding:3rem"><div class="card center">Ce lien de signature n'existe plus — demandez-moi un nouveau lien.</div></div>`), 404);
        if (q.signed_at) return html(docQuotePage(q, false));
        if (q.status === "brouillon") return html(layout("Devis", `<div class="wrap" style="padding:3rem"><div class="card center">Ce devis n'est pas encore envoyé — je vais vous le transmettre.</div></div>`), 403);
        const items = parseItems(q.items);
        if (!isPost) {
          return html(layout("Devis à signer", `${docHead("Devis à signer", `DEV-${(q.created || "").slice(0, 4)}-${String(q.id).padStart(3, "0")}`, (q.created || "").slice(0, 10))}
          ${docClientBlock(q.client_name, q.client_email, q.client_phone, q.event_date, q.venue, q.client_email2, q.client_phone2)}
          ${docItemsTable(items)}
          ${(+q.remise || 0) > 0 ? `<p style="text-align:right;margin:.3rem 0;color:#7a5a1e">Remise accordée : <b>${String(+q.remise).replace(".", ",")} %</b></p>` : ""}
          <p class="tot">Total : ${money(q.total || itemsTotal(items))}</p>
          ${q.notes ? `<p style="white-space:pre-wrap">${esc(q.notes)}</p>` : ""}
          <p class="muted">Devis gratuit et sans engagement, valable 30 jours.</p>
          <p class="legal">${DOC_LEGAL}</p></div>
          <div class="wrap"><form method="post" action="/signq/${esc(q.token)}" style="max-width:640px;margin:0 auto 2rem" class="card"><h3>Signature du devis</h3><p class="muted" style="margin-top:0">En application de l'article 1366 du Code civil, la saisie de votre nom accompagnée de la case à cocher vaut signature électronique.</p><label>Je soussigné(e), nom complet *</label><input name="signed_name" required placeholder="Prénom et nom"><p style="margin-top:.7rem"><label style="display:flex;gap:.5rem;align-items:flex-start;font-weight:500"><input type="checkbox" name="accept" value="1" required style="width:auto;margin-top:.25rem"> J'ai lu ce devis et je l'accepte (« Bon pour accord »).</label></p><p style="margin-top:.9rem"><button class="btn">Signer le devis</button></p></form></div>`));
        }
        const f = await formFields();
        if (!f.accept || !String(f.signed_name).trim()) return redirect(`/signq/${m[1]}`);
        await DB.prepare(`UPDATE quotes SET status='signé', signed_name=?, signed_at=datetime('now') WHERE id=?`).bind(String(f.signed_name).trim().slice(0, 120), q.id).run();
        await setStep(DB, q.event_id, "devis", 1);
        const q2 = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(q.id).first();
        const key = await archiveSignedDoc("q", q2, docQuotePage(q2, false));
        if (key) await DB.prepare(`UPDATE quotes SET signed_key=? WHERE id=?`).bind(key, q.id).run();
        await ensureContractForQuote(q2);
        const cNext = await DB.prepare(`SELECT * FROM contracts WHERE quote_id=? ORDER BY id DESC LIMIT 1`).bind(q.id).first();
        const SET2 = {}; (await DB.prepare(`SELECT k, v FROM settings`).all()).results.forEach(r => { SET2[r.k] = r.v; });
        const acPay = Math.round((q2.total || 0) * 0.2);
        return html(layout("Devis signé", `<div class="wrap" style="padding:2.5rem 1rem"><div class="card" style="max-width:660px;margin:0 auto">
<h2 style="margin-top:0">Devis signé ✓</h2>
<p>Merci ! Votre photographe est prévenu instantanément et réserve votre date. La copie signée est rangée dans votre espace client, onglet « Vos documents ».</p>
<h3 style="margin-bottom:.3rem">Il ne reste plus qu'une formalité : l'acompte</h3>
<p class="muted" style="margin-top:0">Pour réserver définitivement la date : <b style="color:var(--ink)">${money(acPay)}</b> (20 % du devis). Le solde se règle comme indiqué au contrat.</p>
${SET2.stripe ? `<p style="margin:.8rem 0 0"><a class="btn" style="background:#0d0d0f;color:#e9c96b;border:0" href="/payer/${esc(q2.token)}">Payer l'acompte de ${money(acPay)} par carte bancaire</a> <span class="muted" style="font-size:.8rem">Paiement sécurisé — Visa, Mastercard, American Express.</span></p>` : `<p style="margin:.8rem 0 0"><b>Par carte bancaire :</b> le paiement en ligne arrive très bientôt — votre photographe vous confirmera le moyen de règlement.</p>`}
${SET2.rib ? `<div style="margin:.8rem 0 0;background:#eef3fa;border:1px solid var(--blue);border-radius:10px;padding:.9rem 1rem"><b>Ou par virement</b><pre id="ribtxt" style="white-space:pre-wrap;font-family:inherit;font-size:.85rem;margin:.5rem 0">${esc(SET2.rib)}</pre><button class="btn small ghost" onclick="navigator.clipboard.writeText(document.getElementById('ribtxt').textContent);toast('Coordonnées copiées')">Copier les coordonnées</button></div>` : ""}
${cNext && !cNext.signed_at ? `<p style="margin:1.1rem 0 0"><a class="btn" style="background:#0d0d0f;color:#e9c96b;border:0" href="/sign/${esc(cNext.token)}">Signer votre contrat maintenant</a> <span class="muted" style="font-size:.8rem">2 minutes, tout est expliqué dans le document.</span></p>` : ""}
<p style="margin:1.2rem 0 0"><a class="btn ghost" href="/tutoriel">Découvrir le fonctionnement de votre espace (2 minutes)</a></p>
<p style="margin:1rem 0 0"><a class="btn" href="/espace">Voir mon espace</a> <a class="btn ghost" href="/">Retour au portail</a></p>
</div></div>`));
      }
      m = path.match(/^\/archive\/(q|c)\/(\d+)$/);
      if (m) {
        if (!s) return redirect("/");
        const id = +m[2];
        const x = await DB.prepare(m[1] === "q" ? `SELECT * FROM quotes WHERE id=?` : `SELECT * FROM contracts WHERE id=?`).bind(id).first();
        if (!x || !x.signed_key) return redirect(m[1] === "q" ? `/doc/q/${id}` : `/doc/c/${id}`);
        if (s.role !== "admin" && !((s.event && x.event_id === s.event.id) || docMatchesUser(x, s.user))) return redirect("/espace");
        const obj = await BUCKET.get(x.signed_key);
        if (!obj) return redirect(m[1] === "q" ? `/doc/q/${id}` : `/doc/c/${id}`);
        return new Response(obj.body, { headers: { "Content-Type": "text/html; charset=utf-8" } });
      }
      m = path.match(/^\/sign\/([A-Za-z0-9_-]{6,40})$/);
      if (m) {
        const c = await DB.prepare(`SELECT * FROM contracts WHERE token=?`).bind(m[1]).first();
        if (!c) return html(layout("Contrat", `<div class="wrap" style="padding:3rem"><div class="card center">Ce lien de signature n'existe plus — demandez-moi un nouveau lien.</div></div>`), 404);
        if (c.signed_at) return html(docContractPage(c, false));
        if (!isPost) return html(docContractPage(c, true));
        const f = await formFields();
        if (!f.accept || !String(f.signed_name).trim()) return redirect(`/sign/${m[1]}`);
        await DB.prepare(`UPDATE contracts SET signed_name=?, signed_at=datetime('now') WHERE id=?`).bind(String(f.signed_name).trim().slice(0, 120), c.id).run();
        if (c.quote_id) await DB.prepare(`UPDATE quotes SET status='signé', signed_name=?, signed_at=datetime('now') WHERE id=?`).bind(String(f.signed_name).trim().slice(0, 120), c.quote_id).run();
        await setStep(DB, c.event_id, "devis", 1);
        await setStep(DB, c.event_id, "contrat", 1);
        const c2 = await DB.prepare(`SELECT * FROM contracts WHERE id=?`).bind(c.id).first();
        const key = await archiveSignedDoc("c", c2, docContractPage(c2, false, false));
        if (key) await DB.prepare(`UPDATE contracts SET signed_key=? WHERE id=?`).bind(key, c.id).run();
        if (c.quote_id) { const q2 = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(c.quote_id).first(); if (q2 && !q2.signed_key) { const k2 = await archiveSignedDoc("q", q2, docQuotePage(q2, false)); if (k2) await DB.prepare(`UPDATE quotes SET signed_key=? WHERE id=?`).bind(k2, q2.id).run(); } }
        return html(layout("Contrat signé", `<div class="wrap" style="padding:3rem"><div class="card center" style="max-width:520px;margin:0 auto"><h2>Contrat signé ✓</h2><p>Merci ! Votre photographe est prévenu instantanément. Vous retrouverez ce contrat signé dans votre espace client.</p><p><a class="btn" href="/">Retour au portail</a></p></div></div>`));
      }

      /* ---------- Galerie ---------- */
      if (path === "/") {
        if (!s) return html(portalPage());
        if (s.role === "admin") return redirect("/admin");
        if (s.role === "client") return redirect("/espace");
        return new Response(await galleryPage(s, "guest"), { headers: { "Content-Type": "text/html; charset=utf-8" } });
      }
      if (path === "/galerie") {
        if (!s || s.role === "admin") return redirect("/");
        if (!s.event) return new Response(layout("Galerie", `<div class="wrap" style="padding:3rem"><div class="card center">Aucune galerie active pour votre compte — contactez-moi.</div></div>`), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        return new Response(await galleryPage(s, s.role === "guest" ? "guest" : "client"), { headers: { "Content-Type": "text/html; charset=utf-8" } });
      }

      /* ---------- Médias (contrôle d'accès strict) ---------- */
      m = path.match(/^\/p\/(\d+)\/(preview|download)$/);
      if (m) {
        if (!s) return redirect("/");
        const p = await DB.prepare(`SELECT * FROM photos WHERE id=?`).bind(+m[1]).first();
        if (!p) return json({ error: "introuvable" }, 404);
        const ev = await DB.prepare(`SELECT * FROM events WHERE id=? AND active=1`).bind(p.event_id).first();
        if (!ev) return json({ error: "fermé" }, 403);
        let key = null;
        if (m[2] === "preview") key = p.preview_key;
        else if (s.role === "admin") key = p.original_key || p.preview_key;
        else if (s.role === "guest") { if (s.event.id === p.event_id && ev.guest_download) key = p.original_key || p.preview_key; }
        else if (s.role === "client") {
          const sel = await DB.prepare(`SELECT 1 x FROM selections WHERE user_id=? AND photo_id=?`).bind(s.user.id, p.id).first();
          if (sel && ev.client_download) key = p.original_key || p.preview_key;
        }
        if (!key) return json({ error: "accès refusé" }, 403);
        const obj = await BUCKET.get(key);
        if (!obj) return json({ error: "fichier manquant" }, 404);
        const name = key.split("/").pop();
        return new Response(obj.body, { headers: {
          "Content-Type": obj.httpMetadata?.contentType || "image/jpeg",
          "Content-Disposition": (m[2] === "download" ? `attachment; filename="${encodeURIComponent(name)}"` : "inline"),
          "Cache-Control": "private, max-age=3600",
        } });
      }

      /* ---------- Sélection client ---------- */
      if (path === "/api/pick" && isPost) {
        if (!s || s.role !== "client") return json({ error: "non autorisé" }, 403);
        const d = await req.json();
        const ev = s.event;
        if (!ev || (d.category !== "album" && d.category !== "tirages")) return json({ error: "hors service" }, 400);
        const quota = d.category === "album" ? ev.quota_album : ev.quota_tirages;
        const p = await DB.prepare(`SELECT * FROM photos WHERE id=? AND event_id=?`).bind(d.photoId, ev.id).first();
        if (!p) return json({ error: "photo inconnue" }, 404);
        const cur = await DB.prepare(`SELECT id FROM selections WHERE user_id=? AND event_id=? AND category=? AND photo_id=?`).bind(s.user.id, ev.id, d.category, p.id).first();
        if (cur) {
          await DB.prepare(`DELETE FROM selections WHERE id=?`).bind(cur.id).run();
        } else {
          const n = await DB.prepare(`SELECT COUNT(*) n FROM selections WHERE user_id=? AND event_id=? AND category=?`).bind(s.user.id, ev.id, d.category).first();
          if (quota > 0 && n.n >= quota) return json({ error: `Limite atteinte : ${quota} photo${quota > 1 ? "s" : ""} maximum pour cette catégorie. Décochez-en une d'abord.` }, 409);
          await DB.prepare(`INSERT INTO selections (event_id, user_id, photo_id, category) VALUES (?,?,?,?)`).bind(ev.id, s.user.id, p.id, d.category).run();
        }
        const cA = await DB.prepare(`SELECT COUNT(*) n FROM selections WHERE user_id=? AND event_id=? AND category='album'`).bind(s.user.id, ev.id).first();
        const cT = await DB.prepare(`SELECT COUNT(*) n FROM selections WHERE user_id=? AND event_id=? AND category='tirages'`).bind(s.user.id, ev.id).first();
        return json({ ok: true, album: { count: cA.n, max: ev.quota_album }, tirages: { count: cT.n, max: ev.quota_tirages } });
      }

      /* ---------- Favoris (cœur) ---------- */
      if (path === "/api/fav" && isPost) {
        if (!s || s.role !== "client") return json({ error: "non autorisé" }, 403);
        const d = await req.json();
        const ev = s.event;
        if (!ev) return json({ error: "hors service" }, 400);
        const p = await DB.prepare(`SELECT id FROM photos WHERE id=? AND event_id=?`).bind(d.photoId, ev.id).first();
        if (!p) return json({ error: "photo inconnue" }, 404);
        const cur = await DB.prepare(`SELECT id FROM favorites WHERE user_id=? AND photo_id=?`).bind(s.user.id, p.id).first();
        let on = false;
        if (cur) await DB.prepare(`DELETE FROM favorites WHERE id=?`).bind(cur.id).run();
        else { await DB.prepare(`INSERT INTO favorites (event_id, user_id, photo_id) VALUES (?,?,?)`).bind(ev.id, s.user.id, p.id).run(); on = true; }
        const c = await DB.prepare(`SELECT COUNT(*) n FROM favorites WHERE user_id=? AND event_id=?`).bind(s.user.id, ev.id).first();
        return json({ ok: true, on, count: c.n });
      }

      /* ---------- ZIP ---------- */
      if (path === "/zip") {
        if (!s) return redirect("/");
        const which = url.searchParams.get("which");
        let ev = null, list = [];
        if (s.role === "admin") {
          ev = await DB.prepare(`SELECT * FROM events WHERE id=?`).bind(+(url.searchParams.get("event") || s.event?.id || 0)).first();
          if (!ev) return json({ error: "événement manquant" }, 400);
          if (which === "all") list = await DB.prepare(`SELECT * FROM photos WHERE event_id=? AND original_key IS NOT NULL ORDER BY base`).bind(ev.id).all().then(r => r.results);
        } else if (s.role === "guest") {
          ev = s.event;
          if (!ev || !ev.guest_download) return json({ error: "accès refusé" }, 403);
          if (which === "cat") list = await DB.prepare(`SELECT * FROM photos WHERE event_id=? AND categorie=? ORDER BY base`).bind(ev.id, url.searchParams.get("cat") || "").all().then(r => r.results);
          else list = await DB.prepare(`SELECT * FROM photos WHERE event_id=? ORDER BY base`).bind(ev.id).all().then(r => r.results);
        } else if (s.role === "client") {
          ev = s.event;
          if (!ev || !ev.client_download) return json({ error: "accès refusé" }, 403);
          if (which === "all") list = await DB.prepare(`SELECT * FROM photos WHERE event_id=? AND (original_key IS NOT NULL OR preview_key IS NOT NULL) ORDER BY base`).bind(ev.id).all().then(r => r.results);
          else if (which === "fav") list = await DB.prepare(`SELECT p.* FROM favorites f JOIN photos p ON p.id=f.photo_id WHERE f.user_id=? AND f.event_id=? ORDER BY p.base`).bind(s.user.id, ev.id).all().then(r => r.results);
          else if (which === "cat") list = await DB.prepare(`SELECT * FROM photos WHERE event_id=? AND categorie=? ORDER BY base`).bind(ev.id, url.searchParams.get("cat") || "").all().then(r => r.results);
          else list = await DB.prepare(`SELECT p.* FROM selections s JOIN photos p ON p.id=s.photo_id WHERE s.user_id=? AND s.event_id=? ORDER BY p.base`).bind(s.user.id, ev.id).all().then(r => r.results);
        }
        if (!list.length) return json({ error: "rien à télécharger — sélectionnez d'abord des photos (cœur ou sélection)" }, 404);
        const totalBytes = list.reduce((a, p) => a + (p.original_key ? (p.size_original || 0) : (p.size_preview || 0)), 0);
        if (totalBytes > 115 * 1024 * 1024) return json({ error: "Archive trop volumineuse pour un seul envoi — téléchargez par catégorie, ou photo par photo." }, 413);
        const entries = [];
        for (const p of list) {
          let key = s.role === "guest" ? (ev.guest_download && p.original_key ? p.original_key : p.preview_key) : (p.original_key || p.preview_key);
          if (!key) continue;
          const obj = await BUCKET.get(key);
          if (obj) entries.push({ name: key.split("/").pop(), bytes: await obj.arrayBuffer().then(b => new Uint8Array(b)) });
        }
        if (!entries.length) return json({ error: "fichiers manquants" }, 404);
        const suf = which === "selection" ? "_selection" : which === "fav" ? "_favoris" : which === "cat" ? "_" + String(url.searchParams.get("cat") || "categorie").replace(/[^\w-]+/g, "_") : "";
        const zipName = `${(ev.couple || "galerie").replace(/[^\w.-]+/g, "_")}${suf}.zip`;
        return zipResponse(entries, zipName);
      }

      /* ---------- Export CSV (admin) ---------- */
      m = path.match(/^\/export\/(\d+)\.csv$/);
      if (m) {
        if (!s || s.role !== "admin") return json({ error: "non autorisé" }, 403);
        const rows = await DB.prepare(`SELECT c.email, s.category, p.base FROM selections s JOIN photos p ON p.id=s.photo_id JOIN users c ON c.id=s.user_id WHERE s.event_id=? ORDER BY s.category, p.base`).bind(+m[1]).all();
        const csv = "categorie,fichier,client\n" + rows.results.map(r => `${r.category},${r.base},${r.email}`).join("\n");
        return new Response(csv + "\n", { headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="selections_${m[1]}.csv"` } });
      }

      /* ---------- Contenu public lu par le site vitrine (pacreation.fr) ---------- */
      m = path.match(/^\/site\/photos\.json$/);
      if (m) {
        const rows = await DB.prepare(`SELECT id, caption, album FROM site_photos WHERE visible=1 ORDER BY RANDOM() LIMIT 18`).all().then(r => r.results);
        return new Response(JSON.stringify({ photos: rows.map(r => ({ u: new URL(`/site-photo/${r.id}`, req.url).toString(), c: r.caption || (r.album || "") })) }),
          { headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=120" } });
      }
      if (path === "/site/portfolio.json") {
        const rows = await DB.prepare(`SELECT id, album FROM site_photos WHERE visible=1 ORDER BY RANDOM()`).all().then(r => r.results);
        return new Response(JSON.stringify({ photos: rows.map(r => ({ u: new URL(`/site-photo/${r.id}`, req.url).toString(), a: r.album || "" })) }),
          { headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=120" } });
      }
      if (path === "/visit.gif") {
        try {
          const aj = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Paris" }).format(new Date());
          await DB.prepare(`INSERT INTO stats_day (d, hits) VALUES (?, 1) ON CONFLICT(d) DO UPDATE SET hits = hits + 1`).bind(aj).run();
        } catch { }
        const gif = Uint8Array.from(atob("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"), c => c.charCodeAt(0));
        return new Response(gif, { headers: { "Content-Type": "image/gif", "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" } });
      }
      m = path.match(/^\/site\/news\.json$/);
      if (m) {
        const row = await DB.prepare(`SELECT v FROM site_kv WHERE k='news'`).first();
        let n = { fr: "", en: "" }; try { n = Object.assign(n, JSON.parse(row.v || "{}")); } catch { }
        return new Response(JSON.stringify(n), { headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=60" } });
      }
      m = path.match(/^\/site-photo\/(\d+)$/);
      if (m) {
        const sp = await DB.prepare(`SELECT key FROM site_photos WHERE id=?`).bind(+m[1]).first();
        if (!sp) return new Response("Photo inconnue", { status: 404 });
        const obj = await BUCKET.get(sp.key);
        if (!obj) return new Response("Photo absente", { status: 404 });
        return new Response(obj.body, { headers: { "Content-Type": (obj.httpMetadata && obj.httpMetadata.contentType) || "image/jpeg", "Cache-Control": "public, max-age=86400", "Access-Control-Allow-Origin": "*", "X-Content-Type-Options": "nosniff" } });
      }

      /* ---------- Admin ---------- */
      if (path.startsWith("/admin")) {
        if (!s || s.role !== "admin") return redirect("/");
        if (path === "/admin" || path === "/admin/") return new Response(await adminHome(), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        if (path === "/admin/visio") {
          const rlist = (await DB.prepare(`SELECT r.*, q.token qtok FROM rdvs r LEFT JOIN quotes q ON q.id=r.quote_id ORDER BY r.id DESC LIMIT 100`).all()).results;
          const joursL = await DB.prepare(`SELECT v FROM settings WHERE k='jours'`).first();
          const heuresL = await DB.prepare(`SELECT v FROM settings WHERE k='heures'`).first();
          const pillR = (st) => st === "confirmé" ? `<span class="pill pub">confirmé</span>` : st === "refusé" ? `<span class="pill draft">refusé</span>` : `<span class="pill pub" style="background:#fbf4e4;color:#7a5a1e">en attente</span>`;
          return html(layout("Rendez-vous visio", `<div class="wrap" style="padding:1.6rem 1rem;max-width:980px">
<h2 style="margin-top:0">Rendez-vous visio</h2>
<p class="muted">Disponibilités actuelles : ${esc((joursL && joursL.v) || "1,2,3,4,5,6")} (1=lundi … 7=dimanche) à ${esc((heuresL && heuresL.v) || "18:00,18:30,19:00")} — à modifier dans <a href="/admin/settings">Paiements & visio</a>. · Votre lien d'agenda Google :
<a href="https://calendar.app.google/XYJCUEDrZc8wtRsq9" target="_blank" rel="noopener">calendar.app.google</a></p>
<div class="card"><table><thead><tr><th>Créneau</th><th>Client</th><th>État</th><th>Demandé le</th><th></th></tr></thead><tbody>
${rlist.length ? rlist.map(r => `<tr><td><b>${esc(r.slot)}</b></td><td>${esc(r.client_name || "—")}${r.client_email ? `<br><span class="muted">${esc(r.client_email)}</span>` : ""}</td><td>${pillR(r.status)}</td><td class="muted">${esc((r.created || "").slice(0, 16))}</td>
<td style="text-align:right;white-space:nowrap">${r.status === "demandé" ? `<a class="btn small" href="/rdv-admin/valider/${r.id}/${esc(r.key)}">Valider</a> <a class="btn small ghost" href="/rdv-admin/refuser/${r.id}/${esc(r.key)}">Refuser</a> ` : ""}<a class="btn small ghost" href="/rdv/${esc(r.qtok || "")}">Voir le lien client</a></td></tr>`).join("") : `<tr><td colspan="5" class="muted">Aucune demande pour l'instant. Depuis un devis, bouton « Créneau visio » pour envoyer le lien de choix de créneau au client.</td></tr>`}
</tbody></table></div></div>`, { nav: ADMIN_NAV, logout: true }));
        }
        if (path === "/admin/settings") {
          if (isPost) {
            const fs2 = await formFields();
            await DB.prepare(`INSERT INTO settings (k, v) VALUES ('rib', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).bind(String(fs2.rib || "").slice(0, 2000)).run();
            await DB.prepare(`INSERT INTO settings (k, v) VALUES ('carte', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).bind(fs2.carte ? "1" : "").run();
            await DB.prepare(`INSERT INTO settings (k, v) VALUES ('stripe', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).bind(String(fs2.stripe_secret || "").trim().slice(0, 120)).run();
            await DB.prepare(`INSERT INTO settings (k, v) VALUES ('meet', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).bind(String(fs2.meet || "").trim().slice(0, 200)).run();
            await DB.prepare(`INSERT INTO settings (k, v) VALUES ('jours', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).bind(String(fs2.jours || "1,2,3,4,5,6").trim().slice(0, 40)).run();
            await DB.prepare(`INSERT INTO settings (k, v) VALUES ('heures', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`).bind(String(fs2.heures || "18:00,18:30,19:00").trim().slice(0, 80)).run();
            return redirect("/admin/settings");
          }
          const SET0 = {}; (await DB.prepare(`SELECT k, v FROM settings`).all()).results.forEach(r => { SET0[r.k] = r.v; });
          return html(layout("Moyens de paiement", `<div class="wrap" style="padding:1.6rem 1rem;max-width:760px">
<h2 style="margin-top:0">Moyens de paiement</h2>
<p class="muted">Ces informations s'affichent aux clients juste après la signature de leur devis, dans la page « régler l'acompte ».</p>
<form method="post" class="card"><label>Coordonnées de virement (IBAN + titulaire, telles qu'affichées aux clients)</label>
<textarea name="rib" rows="5" placeholder="IBAN : FR76 ....&#10;Titulaire : PA Création — Paul Antoine">${esc(SET0.rib || "")}</textarea>
<label style="margin-top:.9rem">Clé secrète Stripe (sk_live_... ou sk_test_... — active le paiement par carte)</label>
<input name="stripe_secret" type="password" value="${esc(SET0.stripe || "")}" placeholder="sk_live_..."/>
<h3 style="margin:1.4rem 0 .3rem">Rendez-vous visio</h3>
<label>Lien de visio permanent (Google Meet : « Nouvelle réunion → Obtenir un lien à partager », collez-le ici)</label>
<input name="meet" value="${esc(SET0.meet || "")}" placeholder="https://meet.google.com/abc-defg-hij"/>
<div class="row">
  <div><label>Jours disponibles (1=lundi … 7=dimanche)</label><input name="jours" value="${esc(SET0.jours || "1,2,3,4,5,6")}"/></div>
  <div><label>Créneaux proposés</label><input name="heures" value="${esc(SET0.heures || "18:00,18:30,19:00")}"/></div>
</div>
<p style="margin:1rem 0 0"><button class="btn">Enregistrer</button></p></form></div>`, { nav: ADMIN_NAV, logout: true }));
        }
        m = path.match(/^\/admin\/ca(?:\/(\d{4}))?$/);
        if (m) return new Response(await adminCA(m[1]), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        if (path === "/admin/contacts") return new Response(await adminContacts(), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        if (path === "/admin/catmodels/save" && isPost) {
          const d2 = await req.json();
          const nm = String(d2.name || "").trim().slice(0, 40);
          let cs = Array.isArray(d2.cats) ? d2.cats : [];
          if (!Array.isArray(d2.cats)) { try { cs = JSON.parse(String(d2.cats || "[]")); } catch { } }
          cs = cs.filter(c => typeof c === "string" && c.trim()).map(c => c.trim().slice(0, 30)).slice(0, 12);
          if (!nm || !cs.length) return new Response("Nom ou catégories manquants", { status: 400 });
          await DB.prepare(`INSERT INTO cat_models (name, cats) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET cats=excluded.cats`).bind(nm, JSON.stringify(cs)).run();
          return json({ ok: true });
        }
        m = path.match(/^\/admin\/catmodels\/(\d+)\/apply$/);
        if (m && isPost) {
          const d2 = await req.json();
          const evId = +d2.event_id;
          const mo = await DB.prepare(`SELECT * FROM cat_models WHERE id=?`).bind(+m[1]).first();
          if (!mo || !evId) return json({ error: "Introuvable" }, 404);
          let cs = []; try { cs = JSON.parse(mo.cats || "[]"); } catch { }
          for (const c of cs) {
            const low = String(c).toLowerCase();
            const ex = await DB.prepare(`SELECT id FROM photo_cats WHERE event_id=? AND lower(name)=?`).bind(evId, low).first();
            if (!ex) await DB.prepare(`INSERT INTO photo_cats (event_id, name) VALUES (?,?)`).bind(evId, String(c)).run();
          }
          return json({ ok: true });
        }
        m = path.match(/^\/admin\/catmodels\/(\d+)\/delete$/);
        if (m && isPost) { await DB.prepare(`DELETE FROM cat_models WHERE id=?`).bind(+m[1]).run(); return json({ ok: true }); }
        if (path === "/admin/relances-test") return new Response(JSON.stringify(await relancerDevis(true), null, 1), { headers: { "Content-Type": "application/json" } });
        if (path === "/admin/reseaux") return html(await adminReseaux(url));
        if (path === "/admin/reseaux/nouveau") {
          if (isPost) {
            const f = await formFields();
            const ids = String(f.photos || "").split(",").filter(s => /^\d+$/.test(s)).slice(0, 10);
            const reseau = ["instagram", "facebook", "deux"].includes(f.reseau) ? f.reseau : "instagram";
            const caption = String(f.caption || "").slice(0, 2200);
            const hashtags = String(f.hashtags || "").slice(0, 300);
            const planned = String(f.quand || "").slice(0, 16);
            const statut = f.enregistrer === "brouillon" ? "brouillon" : "programme";
            if (+f.id) {
              await DB.prepare(`UPDATE social_posts SET reseau=?,caption=?,hashtags=?,planned_at=?,statut=?,photos=? WHERE id=?`).bind(reseau, caption, hashtags, planned, statut, ids.join(","), +f.id).run();
              return redirect("/admin/reseaux/" + f.id);
            }
            const r = await DB.prepare(`INSERT INTO social_posts (reseau,caption,hashtags,planned_at,statut,photos) VALUES (?,?,?,?,?,?)`).bind(reseau, caption, hashtags, planned, statut, ids.join(",")).run();
            return redirect("/admin/reseaux/" + r.meta.last_row_id);
          }
          return html(await adminReseauForm(url.searchParams));
        }
        m = path.match(/^\/admin\/reseaux\/(\d+)\/publie$/);
        if (m && isPost) { await DB.prepare(`UPDATE social_posts SET statut='publie', published_at=datetime('now') WHERE id=?`).bind(+m[1]).run(); return redirect("/admin/reseaux"); }
        m = path.match(/^\/admin\/reseaux\/(\d+)\/delete$/);
        if (m && isPost) { await DB.prepare(`DELETE FROM social_posts WHERE id=?`).bind(+m[1]).run(); return redirect("/admin/reseaux"); }
        m = path.match(/^\/admin\/reseaux\/(\d+)$/);
        if (m && !isPost) return html(await adminReseauDetail(+m[1]));
        if (path === "/admin/reseaux/brancher") return html(await adminMetaBrancher(url));
        if (path === "/admin/reseaux/oauth/callback") return await metaCallback(url);
        if (path === "/admin/reseaux/debrancher" && isPost) { await DB.prepare(`DELETE FROM site_kv WHERE k='meta'`).run(); return redirect("/admin/reseaux/brancher"); }
        m = path.match(/^\/admin\/reseaux\/(\d+)\/envoyer$/);
        if (m && isPost) {
          const pub = await DB.prepare(`SELECT * FROM social_posts WHERE id=?`).bind(+m[1]).first();
          if (!pub) return redirect("/admin/reseaux");
          const err = await metaEnvoyer(pub, url.origin);
          if (err) return redirect("/admin/reseaux/" + pub.id + "?err=" + encodeURIComponent(err.slice(0, 160)));
          await DB.prepare(`UPDATE social_posts SET statut='publie', published_at=datetime('now') WHERE id=?`).bind(pub.id).run();
          return redirect("/admin/reseaux/" + pub.id + "?sent=1");
        }
        if (path === "/admin/site/selection") return html(await adminSelection(new URL(req.url).searchParams));
        m = path.match(/^\/admin\/site\/photos\/(\d+)\/visible$/);
        if (m && isPost) {
          const f = await formFields();
          await DB.prepare(`UPDATE site_photos SET visible=? WHERE id=?`).bind(+f.visible ? 1 : 0, +m[1]).run();
          return json({ ok: true });
        }
        if (path === "/admin/testmail") {
          try {
            const E = ENV && ENV.EMAIL;
            if (!E) return new Response("binding EMAIL absent — renvoyer le deploiment", { status: 500 });
            await E.send({ to: "contact." + "pa" + "creation" + "@gmail.com", from: "contact@" + "pa" + "creation" + ".fr", subject: "Test alerte P.A. Galerie", text: "Ceci est un mail de test de l'application galerie." });
            return new Response("OK — mail envoye");
          } catch (e) {
            return new Response("ERREUR: " + (e && (e.message || String(e))), { status: 500 });
          }
        }
        if (path === "/admin/leads/import" && isPost) {
          const d = await req.json();
          const rows = Array.isArray(d.rows) ? d.rows.slice(0, 500) : [];
          let n = 0;
          for (const r of rows) {
            const nom = String(r.name || "").slice(0, 120);
            const mail = String(r.email || "").toLowerCase().trim().slice(0, 120);
            if (!nom && !mail) continue;
            const ex = mail ? await DB.prepare(`SELECT id FROM leads WHERE lower(email)=?`).bind(mail).first() : null;
            if (ex) continue;
            await DB.prepare(`INSERT INTO leads (name, email, phone, ev_date, place, msg, status, created) VALUES (?,?,?,?,?,?,?,?)`)
              .bind(nom || null, mail || null, String(r.phone || "").slice(0, 30) || null, String(r.ev || "").slice(0, 10) || null,
                String(r.place || "").slice(0, 120) || null, String(r.msg || "").slice(0, 2000) || null,
                String(r.status || "archive").slice(0, 20), String(r.created || "").slice(0, 19) || null).run();
            n++;
          }
          return json({ ok: true, inserted: n });
        }
        if (path === "/admin/agenda/new" && isPost) {
          const f = await formFields();
          if (!f.client) return redirect("/admin/ca");
          let adate = String(f.adate || "").trim();
          if (!adate && /^\d{4}$/.test(String(f.an || ""))) adate = f.an + "-06-15";
          await DB.prepare(`INSERT INTO agenda (adate, client, lieu, notes, tarif, acompte, borne, statut) VALUES (?,?,?,?,?,?,?,?)`)
            .bind(adate || null, String(f.client).slice(0, 80), String(f.lieu || "").slice(0, 80), String(f.notes || "").slice(0, 300),
              +f.tarif || 0, +f.acompte || 0, +f.borne || 0, String(f.statut || "").slice(0, 60) || "Devis envoyé").run();
          return redirect("/admin/ca/" + (String(f.adate || "").slice(0, 4) || String(f.an || "")));
        }
        m = path.match(/^\/admin\/agenda\/(\d+)$/);
        if (m && !isPost) {
          const ag = await DB.prepare(`SELECT * FROM agenda WHERE id=?`).bind(+m[1]).first();
          if (!ag) return redirect("/admin/ca");
          return html(layout("Modifier le mariage", `
<div class="wrap" style="padding:1.6rem 1rem 3rem;max-width:760px">
  <p><a href="/admin/ca/${(ag.adate || "").slice(0, 4) || ""}">← Retour à l'agenda</a></p>
  <div class="card">
    <h3>${esc(ag.client || "Mariage")} — ${esc(ag.adate || "")}</h3>
    <form method="post" action="/admin/agenda/${ag.id}">
      <div class="row">
        <div><label>Date</label><input name="adate" type="date" value="${esc(ag.adate || "")}"></div>
        <div><label>Couple / client</label><input name="client" value="${esc(ag.client || "")}" required></div>
        <div><label>Lieu</label><input name="lieu" value="${esc(ag.lieu || "")}"></div>
      </div>
      <div class="row">
        <div><label>Tarif (€)</label><input name="tarif" type="number" min="0" step="0.01" value="${ag.tarif || 0}"></div>
        <div><label>Acompte (€)</label><input name="acompte" type="number" min="0" step="0.01" value="${ag.acompte || 0}"></div>
        <div><label>Borne (€)</label><input name="borne" type="number" min="0" step="0.01" value="${ag.borne || 0}"></div>
      </div>
      <div class="row">
        <div><label>Statut</label><input name="statut" value="${esc(ag.statut || "")}" placeholder="Validé, acompte reçu…"></div>
        <div><label>Déclaré (€)</label><input name="declare" type="number" min="0" step="0.01" value="${ag.declare || 0}"></div>
      </div>
      <div><label>Notes</label><textarea name="notes" rows="3" style="width:100%">${esc(ag.notes || "")}</textarea></div>
      <p class="muted" style="font-size:.8rem">Un mariage qui vient tout seul de la galerie (mention « auto ») garde son lien avec la galerie : le tarif suit le devis accepté, l'acompte suit la fiche du mariage. Tu peux quand même ajuster le statut, la borne et les notes ici.</p>
      <p style="margin-top:.8rem"><button class="btn">Enregistrer</button></p>
    </form>
  </div>
</div>`, { nav: ADMIN_NAV, logout: true }));
        }
        m = path.match(/^\/admin\/agenda\/(\d+)$/);
        if (m && isPost) {
          const f = await formFields();
          const oldAg = await DB.prepare(`SELECT adate FROM agenda WHERE id=?`).bind(+m[1]).first();
          await DB.prepare(`UPDATE agenda SET adate=?, client=?, lieu=?, notes=?, tarif=?, acompte=?, borne=?, statut=?, declare=? WHERE id=?`)
            .bind(String(f.adate || "").trim() || null, String(f.client || "").slice(0, 80), String(f.lieu || "").slice(0, 80), String(f.notes || "").slice(0, 500),
              +f.tarif || 0, +f.acompte || 0, +f.borne || 0, String(f.statut || "").slice(0, 60), +f.declare || 0, +m[1]).run();
          const anBack = String(f.adate || "").trim().slice(0, 4) || String((oldAg && oldAg.adate) || "").slice(0, 4);
          return redirect(anBack ? "/admin/ca/" + anBack : "/admin/ca");
        }
        m = path.match(/^\/admin\/agenda\/(\d+)\/delete$/);
        if (m && isPost) {
          const delAg = await DB.prepare(`SELECT adate FROM agenda WHERE id=?`).bind(+m[1]).first();
          await DB.prepare(`DELETE FROM agenda WHERE id=?`).bind(+m[1]).run();
          const delAn = String((delAg && delAg.adate) || "").slice(0, 4);
          return redirect(delAn ? "/admin/ca/" + delAn : "/admin/ca");
        }
        if (path === "/admin/users") {
          const np = url.searchParams.get("np");
          const nm = url.searchParams.get("email");
          let msg = np ? `Nouveau mot de passe pour <b>${esc(nm || "")}</b> : <code style="font-size:1.05rem;background:#f3ead9;padding:.2rem .6rem;border-radius:6px"><b>${esc(np)}</b></code> — communiquez-le au client, puis retournez sur « Utilisateurs » pour ne plus l'afficher.` : null;
          if (!msg && url.searchParams.get("err") === "email") msg = "Un compte existe déjà avec cet e-mail — utilisez « Relier au dossier » ou « Nouveau mot de passe » sur sa ligne pour le gérer.";
          const invUser = url.searchParams.get("invite") ? await DB.prepare(`SELECT email, invite_token FROM users WHERE id=? AND invited=1 AND invite_token IS NOT NULL`).bind(+url.searchParams.get("invite")).first() : null;
          return new Response(await adminUsers(msg, invUser), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        }
        if (path === "/admin/account") return new Response(await adminAccount(url.searchParams.get("ok") ? "Mot de passe mis à jour ✓" : null, s.user.id), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        if (path === "/admin/account/change" && isPost) {
          const f = await formFields();
          if (f.next !== f.confirm) return html(loginPage("Le nouveau mot de passe et la confirmation diffèrent."), 400);
          if (String(f.next).length < 8) return html(loginPage("Mot de passe trop court (8 caractères minimum)."), 400);
          const u = await DB.prepare(`SELECT * FROM users WHERE id=?`).bind(s.user.id).first();
          if (!u || (await pbkdf2(f.current, u.pass_salt)) !== u.pass_hash) return html(loginPage("Mot de passe actuel incorrect."), 403);
          const salt = rnd(16);
          await DB.prepare(`UPDATE users SET pass_salt=?, pass_hash=? WHERE id=?`).bind(salt, await pbkdf2(f.next, salt), s.user.id).run();
          return redirect("/admin/account?ok");
        }
        m = path.match(/^\/admin\/client\/(\d+)\/reset$/);
        if (m && isPost) {
          const c = await DB.prepare(`SELECT email FROM users WHERE id=? AND role='client'`).bind(+m[1]).first();
          if (!c) return redirect("/admin/users");
          const newpw = rnd(10);
          const salt2 = rnd(16);
          await DB.prepare(`UPDATE users SET pass_salt=?, pass_hash=? WHERE id=?`).bind(salt2, await pbkdf2(newpw, salt2), +m[1]).run();
          return redirect(`/admin/users?np=${encodeURIComponent(newpw)}&email=${encodeURIComponent(c.email)}`);
        }
        m = path.match(/^\/admin\/event\/(\d+)$/);
        if (m) return new Response(await adminEvent(+m[1], url.searchParams), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        m = path.match(/^\/admin\/event\/(\d+)\/cover$/);
        if (m && isPost) {
          const f = await formFields();
          const cur = await DB.prepare(`SELECT cover_photo_id FROM events WHERE id=?`).bind(+m[1]).first();
          const pid = +f.photoId || null;
          // re-cliquer sur la couverture en cours l'enleve ; en choisir une autre deplace le flag jaune
          await DB.prepare(`UPDATE events SET cover_photo_id=? WHERE id=?`).bind(cur && cur.cover_photo_id === pid ? null : pid, +m[1]).run();
          return redirect(`/admin/event/${m[1]}`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/publish$/);
        if (m && isPost) {
          const ev = await DB.prepare(`SELECT cover_photo_id FROM events WHERE id=?`).bind(+m[1]).first();
          if (!ev) return redirect("/admin");
          if (!ev.cover_photo_id) return redirect(`/admin/event/${m[1]}?err=cover`);
          await DB.prepare(`UPDATE events SET published=1 WHERE id=?`).bind(+m[1]).run();
          await setStep(DB, +m[1], "galerie", 1);
          return redirect(`/admin/event/${m[1]}?published`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/unpublish$/);
        if (m && isPost) {
          await DB.prepare(`UPDATE events SET published=0 WHERE id=?`).bind(+m[1]).run();
          await setStep(DB, +m[1], "galerie", 0);
          return redirect(`/admin/event/${m[1]}`);
        }
        m = path.match(/^\/admin\/gallery\/(\d+)$/);
        if (m) {
          const ev = await DB.prepare(`SELECT * FROM events WHERE id=?`).bind(+m[1]).first();
          if (!ev) return redirect("/admin");
          return new Response(await galleryPage({ event: ev }, "admin-preview"), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        }
        if (path === "/admin/event/new" && isPost) {
          const f = await formFields();
          const r = await DB.prepare(`INSERT INTO events (couple, wedding_date) VALUES (?,?)`).bind(f.couple, f.wedding_date || null).run();
          return redirect(`/admin/event/${r.meta.last_row_id}`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/save$/);
        if (m && isPost) {
          const f = await formFields();
          await DB.prepare(`UPDATE events SET couple=?, wedding_date=?, quota_album=?, quota_tirages=?, acompte=?, guest_code=NULLIF(?,''), guest_download=?, client_download=?, active=?, welcome=NULLIF(?,'') WHERE id=?`)
            .bind(f.couple, f.wedding_date || null, +f.quota_album || 0, +f.quota_tirages || 0, +f.acompte || 0, String(f.guest_code || "").trim().toUpperCase(), +f.guest_download, +f.client_download, +f.active, String(f.welcome || "").trim(), +m[1]).run();
          return redirect(`/admin/event/${m[1]}?saved`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/reset-code$/);
        if (m) {
          await DB.prepare(`UPDATE events SET guest_code=? WHERE id=?`).bind(rnd(6).toUpperCase(), +m[1]).run();
          return redirect(`/admin/event/${m[1]}`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/delete$/);
        if (m && isPost) {
          const id = +m[1];
          const keys = (await DB.prepare(`SELECT preview_key, original_key FROM photos WHERE event_id=?`).bind(id).all()).results;
          for (const k of keys) { if (k.preview_key) await BUCKET.delete(k.preview_key); if (k.original_key) await BUCKET.delete(k.original_key); }
          await DB.batch([DB.prepare(`DELETE FROM selections WHERE event_id=?`).bind(id), DB.prepare(`DELETE FROM photos WHERE event_id=?`).bind(id), DB.prepare(`DELETE FROM users WHERE role='client' AND event_id=?`).bind(id), DB.prepare(`DELETE FROM events WHERE id=?`).bind(id)]);
          return redirect("/admin");
        }
        m = path.match(/^\/admin\/upload\/(\d+)$/);
        if (m && isPost) {
          const evId = +m[1];
          const fd = await req.formData();
          const kind = "original";
          const files = fd.getAll("files").filter(f => f instanceof File);
          const garde = await gardeFouStockage(BUCKET, files.reduce((a, f) => a + f.size, 0));
          if (garde) return new Response(garde, { status: 507 });
          let done = 0;
          for (const f of files) {
            const base = f.name.replace(/\.[^.]+$/, "").trim();
            if (!base) continue;
            const key = `events/${evId}/${kind}/${encodeURIComponent(base)}--${rnd(6)}${(f.name.match(/\.[^.]+$/) || [".jpg"])[0]}`;
            await BUCKET.put(key, f.stream(), { httpMetadata: { contentType: f.type || "image/jpeg" } });
            const col = kind === "preview" ? "preview_key" : "original_key";
            const scol = kind === "preview" ? "size_preview" : "size_original";
            await DB.prepare(`INSERT INTO photos (event_id, base, ${col}, ${scol}) VALUES (?,?,?,?)
              ON CONFLICT(event_id, base) DO UPDATE SET ${col}=excluded.${col}, ${scol}=excluded.${scol}`)
              .bind(evId, base, key, f.size).run();
            done++;
          }
          return new Response(`${done} photo(s) envoyée(s).`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/cats$/);
        if (m && isPost) {
          const d2 = await req.json();
          const name = String(d2.name || "").trim().replace(/\s+/g, " ").slice(0, 40);
          if (!name) return json({ error: "Le nom de la catégorie est vide" }, 400);
          const low = name.toLowerCase();
          if (PHOTO_CATS.some(c => c.toLowerCase() === low)) return json({ error: "Cette catégorie existe déjà" }, 400);
          const ex = await DB.prepare(`SELECT id FROM photo_cats WHERE event_id=? AND lower(name)=?`).bind(+m[1], low).first();
          if (!ex) await DB.prepare(`INSERT INTO photo_cats (event_id, name) VALUES (?,?)`).bind(+m[1], name).run();
          return json({ ok: true });
        }
        m = path.match(/^\/admin\/event\/(\d+)\/cats\/del$/);
        if (m && isPost) {
          const d2 = await req.json();
          await DB.prepare(`DELETE FROM photo_cats WHERE event_id=? AND lower(name)=?`).bind(+m[1], String(d2.name || "").toLowerCase()).run();
          return json({ ok: true });
        }
        m = path.match(/^\/admin\/event\/(\d+)\/categorize$/);
        if (m && isPost) {
          const d2 = await req.json();
          const ids = (Array.isArray(d2.ids) ? d2.ids.map(Number).filter(Boolean) : []).slice(0, 800);
          const cat = String(d2.cat || "").trim().slice(0, 40) || null;
          const stmt = DB.prepare(`UPDATE photos SET categorie=? WHERE event_id=? AND id=?`);
          await DB.batch(ids.map(id => stmt.bind(cat, +m[1], id)));
          return new Response(JSON.stringify({ ok: true, n: ids.length }), { headers: { "Content-Type": "application/json" } });
        }
        if (path === "/admin/client/new" && isPost) {
          const f = await formFields();
          const em = String(f.email || "").toLowerCase().trim();
          const evId = +f.event_id || null;
          const back = evId ? `/admin/event/${evId}` : "/admin/users";
          if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) return redirect(`${back}?err=email`);
          const fname = String(f.first || "").trim().slice(0, 60);
          const lname = String(f.last || "").trim().slice(0, 60);
          const disp = [fname, lname].filter(Boolean).join(" ") || String(f.name || "").trim().slice(0, 120);
          if (f.pass) {
            const salt = rnd(16);
            try {
              await DB.prepare(`INSERT INTO users (email, pass_salt, pass_hash, role, event_id, name, first_name, last_name) VALUES (?,?,?,'client',?,?,?,?)`)
                .bind(em, salt, await pbkdf2(f.pass, salt), evId, disp || null, fname || null, lname || null).run();
            } catch { return redirect(`${back}?err=email`); }
            try { await DB.prepare(`UPDATE users SET first2=?, last2=?, address=? WHERE lower(email)=?`).bind(String(f.first2 || "").trim().slice(0, 60) || null, String(f.last2 || "").trim().slice(0, 60) || null, String(f.adresse || "").trim().slice(0, 200) || null, em).run(); } catch { }
            return redirect(back);
          }
          const inv = await inviteClient(em, disp, evId, null, fname, lname);
          try { await DB.prepare(`UPDATE users SET first2=?, last2=?, address=? WHERE lower(email)=?`).bind(String(f.first2 || "").trim().slice(0, 60) || null, String(f.last2 || "").trim().slice(0, 60) || null, String(f.adresse || "").trim().slice(0, 200) || null, em).run(); } catch { }
          if (inv && inv.exists) return redirect(`${back}?err=email`);
          if (inv && inv.token) { const uu = await DB.prepare(`SELECT id FROM users WHERE email=? AND invited=1`).bind(em).first(); return redirect(`${back}?invite=${uu ? uu.id : ""}`); }
          return redirect(back);
        }
        m = path.match(/^\/admin\/client\/(\d+)\/delete$/);
        if (m && isPost) {
          const c = await DB.prepare(`SELECT event_id FROM users WHERE id=? AND role='client'`).bind(+m[1]).first();
          await DB.batch([DB.prepare(`DELETE FROM selections WHERE user_id=?`).bind(+m[1]), DB.prepare(`DELETE FROM users WHERE id=?`).bind(+m[1])]);
          return redirect(c ? `/admin/event/${c.event_id}` : "/admin");
        }
        m = path.match(/^\/admin\/client\/(\d+)\/rename$/);
        if (m && isPost) {
          const f = await formFields();
          await DB.prepare(`UPDATE users SET name=? WHERE id=? AND role='client'`).bind(String(f.name || "").trim(), +m[1]).run();
          const c = await DB.prepare(`SELECT event_id FROM users WHERE id=?`).bind(+m[1]).first();
          return redirect(c && c.event_id ? `/admin/event/${c.event_id}?saved` : "/admin/users");
        }

        /* ---- Demandes du site ---- */
        if (path === "/admin/demandes") return html(await adminLeads());
        m = path.match(/^\/admin\/lead\/(\d+)\/status$/);
        if (m && isPost) {
          const f = await formFields();
          const st = ["nouveau", "rappel", "devis", "client", "perdu"].includes(f.status) ? f.status : "nouveau";
          await DB.prepare(`UPDATE leads SET status=? WHERE id=?`).bind(st, +m[1]).run();
          return redirect("/admin/demandes");
        }

        /* ---- Devis ---- */
        if (path === "/admin/devis") return html(await adminQuotes());
        if (path === "/admin/devis/nouveau") return html(await adminQuoteForm(url.searchParams));
        if (path === "/admin/devis/new" && isPost) {
          const f = await formFields();
          const items = expressItems(f);
          const remise = remiseFrom(f);
          const total = applyRemise(itemsTotal(items), remise);
          const em1 = String(f.client_email || "").toLowerCase().trim() || null;
          const em2 = String(f.client_email2 || "").toLowerCase().trim() || null;
          const p1q = String(f.prenom1 || "").trim().slice(0, 60);
          const n1q = String(f.nom1 || "").trim().slice(0, 60);
          const p2q = String(f.prenom2 || "").trim().slice(0, 60);
          const n2q = String(f.nom2 || "").trim().slice(0, 60);
          const nomFinal = (p1q || p2q) ? ((p1q + " " + n1q + " & " + p2q + " " + n2q).replace(/\s+/g, " ").trim().slice(0, 120)) : String(f.client_name || "").trim().slice(0, 120);
          let evId = f.event_id ? +f.event_id : null;
          if (!evId && (em1 || em2)) {
            const owner = await DB.prepare(`SELECT event_id FROM users WHERE role='client' AND event_id IS NOT NULL AND (lower(email)=? OR lower(COALESCE(email2,''))=? OR lower(email)=? OR lower(COALESCE(email2,''))=?) LIMIT 1`)
              .bind(em1 || "§", em1 || "§", em2 || "§", em2 || "§").first();
            if (owner) evId = owner.event_id;
          }
          const r = await DB.prepare(`INSERT INTO quotes (event_id, client_name, client_email, client_phone, client_email2, client_phone2, event_date, venue, items, total, status, notes, token, remise, address, first1, name1, first2, name2) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
            .bind(evId, nomFinal, em1, String(f.client_phone || "").slice(0, 30) || null, em2, String(f.client_phone2 || "").slice(0, 30) || null, f.event_date || null, String(f.venue || "").slice(0, 120) || null, JSON.stringify(items), total, f.save === "envoyé" ? "envoyé" : "brouillon", String(f.notes || "").slice(0, 1200) || null, rnd(12), remise, String(f.address || "").slice(0, 200) || null, p1q || null, n1q || null, p2q || null, n2q || null).run();
          const qid = r.meta.last_row_id;
          if (f.link_user) { const cu = await DB.prepare(`SELECT email, event_id FROM users WHERE id=? AND role='client'`).bind(+f.link_user).first(); if (cu) await DB.prepare(`UPDATE quotes SET client_email=?, event_id=COALESCE(event_id,?) WHERE id=?`).bind(cu.email, cu.event_id || null, qid).run(); }
          if (evId && f.save === "envoyé") await setStep(DB, evId, "devis", 1);
          if (f.lead) await DB.prepare(`UPDATE leads SET devis_id=?, status='devis' WHERE id=?`).bind(qid, +f.lead).run();
          if (em1) await inviteClient(em1, nomFinal, evId, em2);
          if (em1 && (p1q || p2q)) { try { await DB.prepare(`UPDATE users SET first_name=COALESCE(first_name,?), last_name=COALESCE(last_name,?), first2=COALESCE(first2,?), last2=COALESCE(last2,?), address=COALESCE(address,?) WHERE lower(email)=?`).bind(p1q || null, n1q || null, p2q || null, n2q || null, String(f.address || "").trim().slice(0, 200) || null, em1).run(); } catch { } }
          if (f.make_contrat) {
            const c = await DB.prepare(`INSERT INTO contracts (quote_id, event_id, client_name, client_email, phone, address, event_date, venue, acompte_pct, items, total, token) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
              .bind(qid, evId, nomFinal, em1, String(f.client_phone || "").slice(0, 30) || null, String(f.address || "").slice(0, 200) || null, f.event_date || null, String(f.venue || "").slice(0, 120) || null, 20, JSON.stringify(items), total, rnd(12)).run();
            await DB.prepare(`UPDATE quotes SET status='contrat' WHERE id=?`).bind(qid).run();
            return redirect(`/doc/c/${c.meta.last_row_id}`);
          }
          return redirect(`/doc/q/${qid}`);
        }
        m = path.match(/^\/admin\/devis\/(\d+)\/edit$/);
        if (m) {
          const x = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(+m[1]).first();
          if (!x) return redirect("/admin/devis");
          if (isPost) {
            const f = await formFields();
            const items = expressItems(f);
            const remise = remiseFrom(f);
            const total = applyRemise(itemsTotal(items), remise);
            const em1 = String(f.client_email || "").toLowerCase().trim() || null;
            const em2 = String(f.client_email2 || "").toLowerCase().trim() || null;
            let evId = f.event_id ? +f.event_id : x.event_id;
            if (!evId && (em1 || em2)) {
              const owner = await DB.prepare(`SELECT event_id FROM users WHERE role='client' AND event_id IS NOT NULL AND (lower(email)=? OR lower(COALESCE(email2,''))=?) LIMIT 1`)
                .bind(em1 || "§", em1 || "§").first();
              if (owner) evId = owner.event_id;
            }
            const wasSigned = !!x.signed_at;
            const p1q = String(f.prenom1 || "").trim().slice(0, 60);
            const n1q = String(f.nom1 || "").trim().slice(0, 60);
            const p2q = String(f.prenom2 || "").trim().slice(0, 60);
            const n2q = String(f.nom2 || "").trim().slice(0, 60);
            const nomFinal = (p1q || p2q) ? ((p1q + " " + n1q + " & " + p2q + " " + n2q).replace(/\s+/g, " ").trim().slice(0, 120)) : String(f.client_name || "").trim().slice(0, 120);
            await DB.prepare(`UPDATE quotes SET client_name=?, client_email=?, client_phone=?, client_email2=?, client_phone2=?, event_date=?, venue=?, items=?, total=?, remise=?, notes=?, event_id=?, address=?, first1=?, name1=?, first2=?, name2=?${wasSigned ? `, status='envoyé', signed_name=NULL, signed_at=NULL` : ""} WHERE id=?`)
              .bind(nomFinal, em1, String(f.client_phone || "").slice(0, 30) || null, em2, String(f.client_phone2 || "").slice(0, 30) || null, f.event_date || null, String(f.venue || "").slice(0, 120) || null, JSON.stringify(items), total, remise, String(f.notes || "").slice(0, 1200) || null, evId, String(f.address || "").slice(0, 200) || null, p1q || null, n1q || null, p2q || null, n2q || null, x.id).run();
            if (f.link_user) { const cu = await DB.prepare(`SELECT email, event_id FROM users WHERE id=? AND role='client'`).bind(+f.link_user).first(); if (cu) await DB.prepare(`UPDATE quotes SET client_email=?, event_id=COALESCE(event_id,?) WHERE id=?`).bind(cu.email, cu.event_id || null, x.id).run(); }
            // le contrat lié (non signé) suit le devis en direct
            await DB.prepare(`UPDATE contracts SET items=?, total=?, client_name=?, event_date=?, venue=? WHERE quote_id=? AND signed_at IS NULL`)
              .bind(JSON.stringify(items), total, nomFinal, f.event_date || null, String(f.venue || "").slice(0, 120) || null, x.id).run();
            if (em1) await inviteClient(em1, nomFinal, evId, em2);
            if (em1 && (p1q || p2q)) { try { await DB.prepare(`UPDATE users SET first_name=COALESCE(?, first_name), last_name=COALESCE(?, last_name), first2=COALESCE(?, first2), last2=COALESCE(?, last2), address=COALESCE(?, address) WHERE lower(email)=?`).bind(p1q || null, n1q || null, p2q || null, n2q || null, String(f.address || "").trim().slice(0, 200) || null, em1).run(); } catch { } }
            return redirect(`/admin/devis/${x.id}/edit?ok=1`);
          }
          let page = await adminQuoteForm(url.searchParams, x);
          if (url.searchParams.get("ok")) page = page.replace("</body>", "<scr" + "ipt>addEventListener(\"load\",function(){toast(\"Modifications enregistrées\")});</scr" + "ipt></body>");
          return html(page);
        }
        m = path.match(/^\/admin\/devis\/(\d+)\/status$/);
        if (m && isPost) {
          const f = await formFields();
          const st = ["brouillon", "envoyé", "accepté", "contrat", "signé", "refusé"].includes(f.status) ? f.status : "brouillon";
          const qq = await DB.prepare(`SELECT event_id FROM quotes WHERE id=?`).bind(+m[1]).first();
          await DB.prepare(`UPDATE quotes SET status=? WHERE id=?`).bind(st, +m[1]).run();
          if (st === "accepté" && qq) await setStep(DB, qq.event_id, "devis", 1);
          return redirect(`/doc/q/${m[1]}`);
        }
        m = path.match(/^\/admin\/devis\/(\d+)\/contrat$/);
        if (m) {
          if (isPost) {
            const f = await formFields();
            const x = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(+m[1]).first();
            if (!x) return redirect("/admin/devis");
            const tok = rnd(12);
            const r = await DB.prepare(`INSERT INTO contracts (quote_id, event_id, client_name, client_email, phone, address, event_date, venue, duree, start_t, end_t, acompte_pct, balance_due, items, total, token) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
              .bind(x.id, x.event_id, String(f.client_name).trim().slice(0, 120), x.client_email, String(f.phone || "").slice(0, 30) || null, String(f.address || "").slice(0, 200) || null, f.event_date || null, String(f.venue || "").slice(0, 120) || null, String(f.duree || "").slice(0, 20) || null, String(f.start_t || "").slice(0, 10) || null, String(f.end_t || "").slice(0, 10) || null, Math.min(100, Math.max(0, +f.acompte_pct || 20)), f.balance_due || null, x.items, x.total, tok).run();
            await DB.prepare(`UPDATE quotes SET status='contrat' WHERE id=?`).bind(x.id).run();
            return redirect(`/doc/c/${r.meta.last_row_id}`);
          }
          return html(await adminContratForm(m[1]));
        }
        m = path.match(/^\/admin\/devis\/(\d+)\/to-contrat$/);
        if (m && isPost) {
          const x = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(+m[1]).first();
          if (!x) return redirect("/admin/devis");
          const r = await DB.prepare(`INSERT INTO contracts (quote_id, event_id, client_name, client_email, event_date, venue, items, total, token, acompte_pct) VALUES (?,?,?,?,?,?,?,?,?,20)`)
            .bind(x.id, x.event_id, x.client_name, x.client_email, x.event_date, x.venue, x.items, x.total, rnd(12)).run();
          await DB.prepare(`UPDATE quotes SET status='contrat' WHERE id=?`).bind(x.id).run();
          return redirect(`/doc/c/${r.meta.last_row_id}`);
        }
        m = path.match(/^\/admin\/devis\/(\d+)\/to-facture$/);
        if (m && isPost) {
          const x = await DB.prepare(`SELECT * FROM quotes WHERE id=?`).bind(+m[1]).first();
          if (!x) return redirect("/admin/devis");
          const r = await DB.prepare(`INSERT INTO invoices (event_id, client_name, client_email, event_date, venue, items, total) VALUES (?,?,?,?,?,?,?)`)
            .bind(x.event_id, x.client_name, x.client_email, x.event_date, x.venue, x.items, x.total).run();
          if (x.event_id) await DB.prepare(`UPDATE events SET facture_demandee=NULL WHERE id=?`).bind(x.event_id).run();
          return redirect(`/doc/f/${r.meta.last_row_id}`);
        }
        m = path.match(/^\/admin\/devis\/(\d+)\/delete$/);
        if (m && isPost) { await DB.prepare(`DELETE FROM quotes WHERE id=?`).bind(+m[1]).run(); return redirect("/admin/devis"); }

        /* ---- Factures ---- */
        if (path === "/admin/factures") return html(await adminInvoices());
        if (path === "/admin/factures/nouveau") return html(await adminInvoiceForm(url.searchParams));
        if (path === "/admin/factures/new" && isPost) {
          const f = await formFields();
          const items = parseItems(f.items);
          const r = await DB.prepare(`INSERT INTO invoices (event_id, client_name, client_email, event_date, venue, items, total) VALUES (?,?,?,?,?,?,?)`)
            .bind(f.event_id ? +f.event_id : null, String(f.client_name).trim().slice(0, 120), String(f.client_email || "").toLowerCase().trim() || null, f.event_date || null, String(f.venue || "").slice(0, 120) || null, JSON.stringify(items), itemsTotal(items)).run();
          if (f.event_id) await DB.prepare(`UPDATE events SET facture_demandee=NULL WHERE id=?`).bind(+f.event_id).run();
          return redirect(`/doc/f/${r.meta.last_row_id}`);
        }
        m = path.match(/^\/admin\/factures\/(\d+)\/status$/);
        if (m && isPost) {
          const f = await formFields();
          const st = ["brouillon", "envoyée", "acompte", "payée"].includes(f.status) ? f.status : "brouillon";
          const v = await DB.prepare(`SELECT event_id FROM invoices WHERE id=?`).bind(+m[1]).first();
          await DB.prepare(`UPDATE invoices SET status=? WHERE id=?`).bind(st, +m[1]).run();
          if (v && v.event_id && (st === "acompte" || st === "payée")) await setStep(DB, v.event_id, "acompte", 1);
          return redirect(`/doc/f/${m[1]}`);
        }
        m = path.match(/^\/admin\/factures\/(\d+)\/delete$/);
        if (m && isPost) { await DB.prepare(`DELETE FROM invoices WHERE id=?`).bind(+m[1]).run(); return redirect("/admin/factures"); }

        m = path.match(/^\/admin\/client\/(\d+)\/attach$/);
        if (m && isPost) {
          const f = await formFields();
          await DB.prepare(`UPDATE users SET event_id=? WHERE id=? AND role='client'`).bind(+f.event_id || null, +m[1]).run();
          return redirect("/admin/users");
        }
        m = path.match(/^\/admin\/client\/(\d+)\/contact$/);
        if (m && isPost) {
          const f = await formFields();
          let e2 = String(f.email2 || "").toLowerCase().trim() || null;
          if (e2 && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e2)) e2 = null;
          if (e2) { const clash = await DB.prepare(`SELECT id FROM users WHERE (lower(email)=? OR lower(COALESCE(email2,''))=?) AND id<>?`).bind(e2, e2, +m[1]).first(); if (clash) e2 = null; }
          await DB.prepare(`UPDATE users SET email2=?, phone=?, phone2=?, first_name=?, last_name=?, first2=?, last2=?, address=? WHERE id=? AND role='client'`)
            .bind(e2, String(f.phone || "").slice(0, 30) || null, String(f.phone2 || "").slice(0, 30) || null, String(f.f1 || "").trim().slice(0, 60) || null, String(f.n1 || "").trim().slice(0, 60) || null, String(f.f2 || "").trim().slice(0, 60) || null, String(f.n2 || "").trim().slice(0, 60) || null, String(f.addr || "").trim().slice(0, 200) || null, +m[1]).run();
          return redirect("/admin/users");
        }

        /* ---- Documents du dossier (PDF, images, tout fichier) ---- */
        if (path === "/admin/site" && !isPost) return html(await adminSite(url.searchParams.get("ok") ? "Enregistré — le site est à jour en quelques secondes." : ""));
        if (path === "/admin/site/news" && isPost) {
          const f = await formFields();
          await DB.prepare(`INSERT INTO site_kv (k, v) VALUES ('news', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`)
            .bind(JSON.stringify({ fr: String(f.fr || "").slice(0, 140), en: String(f.en || "").slice(0, 140) })).run();
          return redirect("/admin/site?ok=1");
        }
        if (path === "/admin/site/photos/add" && isPost) {
          const fd = await req.formData();
          const file = fd.get("file"); const caption = String(fd.get("caption") || "").slice(0, 80);
          const album = String(fd.get("album") || "").trim().replace(/\s+/g, " ").slice(0, 80);
          if (!file || !file.size) return new Response("Aucun fichier", { status: 400 });
          if (file.size > 5 * 1024 * 1024) return new Response("Photo trop volumineuse (5 Mo max)", { status: 400 });
          const garde = await gardeFouStockage(BUCKET, file.size);
          if (garde) return new Response(garde, { status: 507 });
          const ctype = String(file.type || "");
          if (!/^image\/(jpeg|jpg|png|webp)$/i.test(ctype)) return new Response("Format non accepté — utilisez JPEG, PNG ou WebP", { status: 400 });
          const safe = (String(file.name || "photo").replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 40) || "photo");
          const key = `site/photos/${rnd(8)}-${safe}`;
          await BUCKET.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: ctype, cacheControl: "public, max-age=31536000" } });
          await DB.prepare(`INSERT INTO site_photos (key, caption, album) VALUES (?,?,?)`).bind(key, caption || null, album || null).run();
          return new Response("Photo ajoutée au site");
        }
        m = path.match(/^\/admin\/site\/photos\/(\d+)\/delete$/);
        if (m && isPost) {
          const sp = await DB.prepare(`SELECT key FROM site_photos WHERE id=?`).bind(+m[1]).first();
          if (sp) { try { await BUCKET.delete(sp.key); } catch { } await DB.prepare(`DELETE FROM site_photos WHERE id=?`).bind(+m[1]).run(); }
          return redirect("/admin/site");
        }
        m = path.match(/^\/admin\/event\/(\d+)\/prep$/);
        if (m && isPost) {
          const f = await formFields();
          await DB.prepare(`UPDATE events SET prep_json=? WHERE id=?`).bind(JSON.stringify({
            horaires: String(f.horaires || "").slice(0, 4000), invites: String(f.invites || "").slice(0, 8),
            contact: String(f.contact || "").slice(0, 120), contact_tel: String(f.contact_tel || "").slice(0, 30),
            other: String(f.other || "").slice(0, 2000),
          }), +m[1]).run();
          return redirect(`/admin/event/${m[1]}?tab=prep`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/notes$/);
        if (m && isPost) {
          const f = await formFields();
          const body = String(f.body || "").trim().slice(0, 600);
          if (body) await DB.prepare(`INSERT INTO event_notes (event_id, body) VALUES (?,?)`).bind(+m[1], body).run();
          return redirect(`/admin/event/${m[1]}?tab=prep`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/notes\/(\d+)\/delete$/);
        if (m && isPost) {
          await DB.prepare(`DELETE FROM event_notes WHERE id=? AND event_id=?`).bind(+m[2], +m[1]).run();
          return redirect(`/admin/event/${m[1]}?tab=prep`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/files$/);
        if (m && isPost) {
          const fd = await req.formData();
          const file = fd.get("fichier");
          const isFile = file && typeof file === "object" && typeof file.arrayBuffer === "function";
          if (!isFile || !file.size) return redirect(`/admin/event/${m[1]}?tab=documents&err=vide`);
          if (file.size > 25 * 1024 * 1024) return redirect(`/admin/event/${m[1]}?tab=documents&err=taille`);
          const raw = await file.arrayBuffer();
          const original = String(file.name || "document").replace(/[/\\\r\n\t]/g, " ").trim().slice(0, 100) || "document";
          const shown = String(fd.get("label") || original).trim().slice(0, 120) || original;
          const safeKey = original.replace(/[^A-Za-z0-9._ -]/g, "").replace(/\s+/g, "-").slice(0, 60) || "document";
          const key = `dossiers/evenement-${+m[1]}/pieces/${rnd(6)}-${safeKey}`;
          await BUCKET.put(key, raw, { httpMetadata: { contentType: file.type || "application/octet-stream", contentDisposition: `inline; filename*=UTF-8''${encodeURIComponent(original)}` } });
          await DB.prepare(`INSERT INTO event_files (event_id, name, key, size, ctype, visible) VALUES (?,?,?,?,?,?)`)
            .bind(+m[1], shown, key, file.size, file.type || "application/octet-stream", fd.get("visible") ? 1 : 0).run();
          return redirect(`/admin/event/${m[1]}?tab=documents`);
        }
        m = path.match(/^\/admin\/file\/(\d+)\/visible$/);
        if (m && isPost) {
          await DB.prepare(`UPDATE event_files SET visible = 1 - visible WHERE id=?`).bind(+m[1]).run();
          const w = await DB.prepare(`SELECT event_id FROM event_files WHERE id=?`).bind(+m[1]).first();
          return redirect(`/admin/event/${w ? w.event_id : ""}?tab=documents`);
        }
        m = path.match(/^\/admin\/file\/(\d+)\/delete$/);
        if (m && isPost) {
          const w = await DB.prepare(`SELECT * FROM event_files WHERE id=?`).bind(+m[1]).first();
          if (w) { try { await BUCKET.delete(w.key); } catch { } await DB.prepare(`DELETE FROM event_files WHERE id=?`).bind(w.id).run(); return redirect(`/admin/event/${w.event_id}?tab=documents`); }
          return redirect("/admin");
        }

        /* ---- Étapes d'avancement ---- */
        m = path.match(/^\/admin\/event\/(\d+)\/step$/);
        if (m && isPost) {
          const f = await formFields();
          if (STEP_DEFS.some(d => d[0] === f.k)) await setStep(DB, +m[1], f.k, +f.done === 1);
          return redirect(`/admin/event/${m[1]}`);
        }
      }

      return redirect("/");
    } catch (e) {
      return json({ error: String(e && e.message || e) }, 500);
    }
  },
};
