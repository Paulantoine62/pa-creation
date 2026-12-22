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
];

let dbReady = false;
async function ensureDb(env) {
  if (dbReady) return;
  await env.DB.batch(INIT_SQL.map(sql => env.DB.prepare(sql)));
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN welcome TEXT`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN cover_photo_id INTEGER`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE events ADD COLUMN published INTEGER DEFAULT 0`).run(); } catch { }
  try { await env.DB.prepare(`ALTER TABLE photos ADD COLUMN categorie TEXT`).run(); } catch { }
  const admin = await env.DB.prepare(`SELECT id FROM users WHERE role='admin' LIMIT 1`).first();
  if (!admin && env.ADMIN_EMAIL && env.ADMIN_INIT_PASSWORD) {
    const salt = rnd(16);
    await env.DB.prepare(`INSERT INTO users (email, pass_salt, pass_hash, role) VALUES (?, ?, ?, 'admin')`)
      .bind(env.ADMIN_EMAIL, salt, await pbkdf2(env.ADMIN_INIT_PASSWORD, salt)).run();
  }
  dbReady = true;
}

async function login(env, email, password) {
  const u = await env.DB.prepare(`SELECT * FROM users WHERE lower(email)=?`).bind(String(email).toLowerCase().trim()).first();
  if (!u) return null;
  return (await pbkdf2(password, u.pass_salt)) === u.pass_hash ? u : null;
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

function layout(title, body, opts = {}) {
  return `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} — P.A. Galerie</title>
<meta name="robots" content="noindex">
<link rel="icon" type="image/png" href="https://www.pacreation.fr/assets/img/logo-diaphragme.png">
<style>
:root{--bg:#faf6f0;--ink:#231c16;--muted:#6f675e;--acc:#c9a24b;--acc2:#a9843c;--line:#e5dccf;--card:#fff;--blue:#3d6a8f;--r:12px;--sh:0 8px 24px rgba(38,34,30,.08)}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"Segoe UI",Roboto,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.55;font-size:15.5px}
a{color:var(--acc2)}h1,h2,h3{font-family:Georgia,serif;margin:.2em 0 .5em}
.wrap{max-width:1200px;margin:0 auto;padding:0 1rem}
header.top{background:rgba(250,246,240,.95);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20}
header.top .wrap{display:flex;align-items:center;gap:1rem;min-height:60px;flex-wrap:wrap}
.brand{display:flex;gap:.6rem;align-items:center;font-family:Georgia,serif;font-weight:700;font-size:1.1rem;color:var(--ink);text-decoration:none}
.brand img{width:36px;height:36px;border-radius:50%}
.spacer{flex:1}
.btn{display:inline-block;border:0;cursor:pointer;font:inherit;font-weight:700;padding:.6rem 1.15rem;border-radius:4px;background:var(--acc);color:#fff;text-decoration:none;text-transform:uppercase;letter-spacing:.12em;font-size:.8rem;transition:.2s}
.btn:hover{background:var(--ink)}
.btn.ghost{background:transparent;border:1.5px solid var(--ink);color:var(--ink)}
.btn.ghost:hover{background:var(--ink);color:#fff}
.btn.small{padding:.38rem .75rem;font-size:.72rem}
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
.pcat{position:absolute;bottom:6px;left:6px;background:rgba(35,28,22,.72);color:#fff;font-size:.66rem;padding:.1rem .5rem;border-radius:999px;letter-spacing:.04em;line-height:1.5}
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
#pop{position:fixed;inset:0;background:rgba(35,28,22,.58);z-index:70;display:flex;align-items:center;justify-content:center;padding:1rem}
#pop .box{background:#fff;max-width:440px;width:100%;border-radius:14px;padding:1.7rem 1.5rem;text-align:center;box-shadow:0 24px 60px rgba(0,0,0,.35)}
#pop h2{font-size:1.35rem;margin:0 0 .5rem}
#pop .obj{display:inline-block;background:#fbf4e4;border:1px solid var(--acc);color:#7a5a1e;border-radius:999px;padding:.4rem 1rem;font-weight:700;margin:.4rem .15rem}
.cover-hero{position:relative;border-radius:var(--r);overflow:hidden;margin-bottom:1.2rem;box-shadow:var(--sh)}
.cover-hero img{width:100%;max-height:340px;object-fit:cover;display:block}
.cover-hero .legende{position:absolute;left:0;right:0;bottom:0;padding:2.2rem 1.3rem .9rem;background:linear-gradient(transparent,rgba(20,16,12,.82));color:#fff;font-family:Georgia,serif;font-size:1.55rem;letter-spacing:.02em}
.covergrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(104px,1fr));gap:.5rem;max-height:280px;overflow:auto;padding:.2rem}
.covergrid form{margin:0}
.covergrid button{padding:0;border:2px solid transparent;border-radius:8px;overflow:hidden;cursor:pointer;background:none;line-height:0;width:100%}
.covergrid button:hover{border-color:var(--line)}
.covergrid .on{border-color:var(--acc);box-shadow:0 0 0 2px #fff inset}
.covergrid img{width:100%;aspect-ratio:3/2;object-fit:cover;display:block}
.pill{display:inline-block;border-radius:999px;padding:.14rem .8rem;font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.08em}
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
label{font-weight:600;font-size:.88rem;display:block;margin:.7rem 0 .25rem}
.row{display:flex;gap:.8rem;flex-wrap:wrap;align-items:end}
.row>*{flex:1;min-width:150px}
table{width:100%;border-collapse:collapse;font-size:.92rem}
td,th{padding:.5rem .6rem;border-bottom:1px solid var(--line);text-align:left}
.muted{color:var(--muted);font-size:.9rem}
.center{text-align:center}
.hero-login{min-height:72vh;display:flex;align-items:center;background:#201b16 url("https://www.pacreation.fr/assets/img/hero.webp") center/cover;position:relative}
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
</style></head><body>
<header class="top"><div class="wrap">
<a class="brand" href="/"><img src="https://www.pacreation.fr/assets/img/logo-diaphragme.png" alt="">P.A. Galerie</a>
<span class="spacer"></span>${opts.nav || `<span class="muted">${esc(opts.who || "")}</span>`}${opts.logout ? `<form method="post" action="/logout" style="margin:0"><button class="btn ghost small" formmethod="post">Déconnexion</button></form>` : ""}
</div></header>
${body}
<footer style="border-top:1px solid var(--line);padding:1rem;text-align:center;font-size:.8rem" class="muted"><a href="/legal">Mentions légales &amp; confidentialité</a> · SSL · Hébergement UE</footer>
<div id="toast"></div>
<script>
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');clearTimeout(t._x);t._x=setTimeout(()=>t.classList.remove('show'),2600)}
async function post(url,data){const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'fetch'},body:JSON.stringify(data)});const j=await r.json().catch(()=>({ok:r.ok}));if(!r.ok)throw new Error(j.error||'Erreur');return j}
</script>
</body></html>`;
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
  <p class="muted" style="margin-top:1rem">Besoin d'aide ? <a href="mailto:contact.pacreation@gmail.com">contact.pacreation@gmail.com</a></p>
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
    E-mail : <a href="mailto:contact.pacreation@gmail.com">contact.pacreation@gmail.com</a> · Tél / WhatsApp : 06 72 51 52 68 · SIRET : 909 041 378 00011.</p>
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
    <p>Vos droits (accès, rectification, effacement, opposition) : écrivez à <a href="mailto:contact.pacreation@gmail.com">contact.pacreation@gmail.com</a> — réponse sous 30 jours. Réclamation possible auprès de la CNIL (cnil.fr).</p>
  </div>
  <p><a href="/">← Retour à la connexion</a></p>
</div>`, { who: "Informations légales" });
}

/* ---------- Galerie (client ou invité) ---------- */

async function galleryPage(s, mode) {
  const ev = s.event;
  const photos = await env_Photos(ev.id);
  const isAdmin = mode === "admin-preview";
  let selAlbum = new Set(), selTir = new Set();
  if (mode === "client") {
    const rows = await DB.prepare(`SELECT photo_id, category FROM selections WHERE user_id=? AND event_id=?`).bind(s.user.id, ev.id).all();
    for (const r of rows.results) (r.category === "album" ? selAlbum : selTir).add(r.photo_id);
  }
  const canDL = mode === "guest" ? !!ev.guest_download : !!ev.client_download;
  const quotasOn = mode === "client" && (ev.quota_album > 0 || ev.quota_tirages > 0);
  const cover = ev.cover_photo_id ? photos.find(p => p.id === ev.cover_photo_id && p.preview_key) : null;

  if (mode !== "admin-preview" && !ev.published) {
    return layout("Galerie en préparation", `
<div class="wrap" style="padding:3rem 1rem">
  <div class="card center" style="max-width:520px;margin:0 auto">
    <h2>Votre galerie est en cours de préparation</h2>
    <p class="muted">Paul trie et retouche encore les plus belles images de votre journée.<br>Vous recevrez le lien définitif dès la publication — c'est pour très bientôt&nbsp;!</p>
    <p style="margin-top:1.2rem">${mode === "guest" ? '<a class="btn ghost" href="/">Retour</a>' : '<form method="post" action="/logout" style="display:inline"><button class="btn ghost">Se déconnecter</button></form>'}</p>
  </div>
</div>`, { who: ev.couple, logout: mode === "client" });
  }

  const cellOf = p => {
    const inA = selAlbum.has(p.id), inT = selTir.has(p.id);
    let tools = "";
    if (mode === "client" && p.preview_key) {
      const btns = [];
      if (ev.quota_album > 0) btns.push(`<button class="${inA ? "on-album" : ""}" onclick="pick(${p.id},'album',this)">${inA ? "✓ Album" : "Album"}</button>`);
      if (ev.quota_tirages > 0) btns.push(`<button class="${inT ? "on-tirages" : ""}" onclick="pick(${p.id},'tirages',this)">${inT ? "✓ Tirages" : "Tirages"}</button>`);
      if (btns.length) tools = `<div class="tick">${btns.join("")}</div>`;
    }
    const dl = canDL && (mode === "admin-preview" || inA || inT || mode === "guest") ?
      `<a class="btn small" style="position:absolute;bottom:8px;right:8px" href="/p/${p.id}/download">Télécharger</a>` : "";
    return `<div class="cell" data-id="${p.id}">
      ${p.preview_key ? `<img loading="lazy" src="/p/${p.id}/preview" alt="Photo ${esc(p.base)}">` : `<div style="aspect-ratio:3/2;display:flex;align-items:center;justify-content:center" class="muted">aperçu à envoyer</div>`}
      ${tools}${dl}</div>`;
  };
  const anyCat = photos.some(p => p.categorie);
  let sectionsHtml;
  if (anyCat) {
    const cats = [];
    PHOTO_CATS.forEach(c => { if (photos.some(p => (p.categorie || "") === c)) cats.push(c); });
    photos.forEach(p => { const c = p.categorie; if (c && cats.indexOf(c) === -1) cats.push(c); });
    sectionsHtml = cats.map(c => `<h3 class="secat">${esc(c)}</h3><div class="grid">${photos.filter(p => (p.categorie || "") === c).map(cellOf).join("")}</div>`).join("");
    const nc = photos.filter(p => !p.categorie);
    if (nc.length) sectionsHtml += `<h3 class="secat">À classer</h3><div class="grid">${nc.map(cellOf).join("")}</div>`;
  } else {
    sectionsHtml = `<div class="grid">${photos.map(cellOf).join("")}</div>`;
  }

  const quotaBar = quotasOn ? `
    <div class="counters">
      ${ev.quota_album ? `<span class="badge" id="c-album">Album : ${selAlbum.size} / ${ev.quota_album}</span>` : ""}
      ${ev.quota_tirages ? `<span class="badge blue" id="c-tirages">Tirages : ${selTir.size} / ${ev.quota_tirages}</span>` : ""}
      ${canDL ? `<a class="btn small" href="/zip?which=selection">Télécharger ma sélection</a>` : ""}
    </div>` : (canDL && mode === "guest" ? `<a class="btn" href="/zip?which=all">Tout télécharger (ZIP)</a>` : "");

  return layout(ev.couple, `
<div class="wrap" style="padding-top:1.6rem;padding-bottom:3rem">
  ${cover ? `<div class="cover-hero"><img src="/p/${cover.id}/preview" alt=""><div class="legende">${esc(ev.couple)}${ev.wedding_date ? ` <span style="opacity:.75;font-size:.75em">· ${esc(ev.wedding_date)}</span>` : ""}</div></div>` : ""}
  <div class="card" style="display:flex;gap:1rem;flex-wrap:wrap;align-items:center;justify-content:space-between">
    <div><h2 style="margin:0">${esc(ev.couple)}${ev.wedding_date ? ` · ${esc(ev.wedding_date)}` : ""}</h2>
    <p class="muted" style="margin:.2rem 0 0">${mode === "guest" ? `Bienvenue sur la galerie de ${esc(ev.couple)} — merci de ne pas partager le code.` : `Bonjour ${esc((s.user && s.user.name) || ev.couple)} — choisissez vos photos, la sélection est enregistrée automatiquement.`}</p></div>
    ${quotaBar}
  </div>
  ${ev.welcome ? `<div class="welcome">${esc(ev.welcome)}</div>` : ""}
  ${mode === "client" && (ev.quota_album > 0 || ev.quota_tirages > 0) ? `
  <div id="pop"><div class="box">
    <h2>Bonjour ${esc((s.user && s.user.name) || ev.couple)}</h2>
    <p>Le plus beau moment est arrivé&nbsp;: <b>choisissez vos photos préférées&nbsp;!</b></p>
    <p>${ev.quota_album > 0 ? `<span class="obj">${ev.quota_album} photos pour l'album</span>` : ""}${ev.quota_tirages > 0 ? `<span class="obj">${ev.quota_tirages} pour les tirages</span>` : ""}</p>
    <p class="muted">Touchez les boutons «&nbsp;Album&nbsp;» / «&nbsp;Tirages&nbsp;» directement sur les photos — tout est enregistré automatiquement, vous pouvez revenir quand vous voulez.</p>
    <p style="margin:1rem 0 0"><button class="btn" id="popok">C'est parti&nbsp;!</button></p>
  </div></div>
  <script>(function(){var p=document.getElementById('pop');if(!p)return;try{if(localStorage.getItem('pop-${ev.id}')==='1')p.remove()}catch(e){}var b=document.getElementById('popok');if(b)b.onclick=function(){p.remove();try{localStorage.setItem('pop-${ev.id}','1')}catch(e){}}})();</script>` : ""}
  ${photos.length ? `<div id="grid">${sectionsHtml}</div>` : `<div class="card center muted">Les photos arrivent bientôt — à très vite !</div>`}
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
</script>` : ""}`);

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
  const cards = events.results.map(e => `
    <div class="card">
      <div style="display:flex;gap:.8rem;flex-wrap:wrap;align-items:center;justify-content:space-between">
        <div>
          <h3 style="margin:0">${esc(e.couple)} ${e.published ? `<span class="pill pub">En ligne</span>` : `<span class="pill draft">Brouillon</span>`} ${e.active ? "" : `<span class="muted">(inactif)</span>`}</h3>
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
  <div class="card">
    <h3>Nouvel événement</h3>
    <form method="post" action="/admin/event/new">
      <div class="row">
        <div><label>Noms du couple *</label><input name="couple" required placeholder="Jeanne & Rémi"></div>
        <div><label>Date du mariage</label><input name="wedding_date" type="date"></div>
      </div>
      <p style="margin-top:.9rem"><button class="btn">Créer l'événement</button></p>
    </form>
  </div>
  ${cards || `<div class="card center muted">Aucun événement pour l'instant.</div>`}
</div>`, { nav: `<a class="btn ghost small" href="/admin">Événements</a> <a class="btn ghost small" href="/admin/users">Utilisateurs</a> <a class="btn ghost small" href="/admin/account">Mon compte</a>`, logout: true });
}

async function adminUsers(msg) {
  const users = await DB.prepare(`SELECT u.id, u.email, u.role, u.name, e.couple FROM users u LEFT JOIN events e ON e.id = u.event_id ORDER BY CASE u.role WHEN 'admin' THEN 0 ELSE 1 END, u.email`).all();
  const rows = users.results.map(u => `
    <tr>
      <td><b>${esc(u.email)}</b>${u.name ? ` <span class="muted">(${esc(u.name)})</span>` : ""}</td>
      <td>${u.role === "admin" ? '<span class="badge">photographe</span>' : `<span class="badge blue">client</span> <span class="muted">${esc(u.couple || "—")}</span>`}</td>
      <td style="text-align:right;white-space:nowrap">
        ${u.role === "client" ? `
          <form method="post" action="/admin/client/${u.id}/reset" style="display:inline" onsubmit="return confirm('R\u00e9initialiser le mot de passe de ${esc(u.email)} ?')">
            <button class="btn small ghost">Nouveau mot de passe</button></form>
          <form method="post" action="/admin/client/${u.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer ce compte et ses selections ?')">
            <button class="btn small danger">Supprimer</button></form>` : `<span class="muted">—</span>`}
      </td>
    </tr>`).join("");
  return layout("Utilisateurs", `
<div class="wrap" style="padding:1.6rem 1rem 3rem">
  ${msg ? `<div class="card" style="border-left:4px solid var(--acc)">${msg}</div>` : ""}
  <div class="card">
    <h3>Tous les comptes</h3>
    <p class="muted" style="margin-top:0">Les clients se connectent avec cet e-mail + mot de passe. « Nouveau mot de passe » en genere un neuf que vous communiquez au client.</p>
    <table>
      <thead><tr><th>Compte</th><th>Rôle</th><th></th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>
  <p><a class="btn" href="/admin">← Retour aux événements</a></p>
</div>`, { nav: `<a class="btn ghost small" href="/admin">Événements</a> <a class="btn ghost small" href="/admin/users">Utilisateurs</a> <a class="btn ghost small" href="/admin/account">Mon compte</a>`, logout: true });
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
</div>`, { nav: `<a class="btn ghost small" href="/admin">Événements</a> <a class="btn ghost small" href="/admin/users">Utilisateurs</a> <a class="btn ghost small" href="/admin/account">Mon compte</a>`, logout: true });
}

async function adminEvent(id, q) {
  const e = await DB.prepare(`SELECT * FROM events WHERE id=?`).bind(id).first();
  if (!e) return redirect("/admin");
  const photos = await env_Photos(id);
  const clients = await DB.prepare(`SELECT id,email,name FROM users WHERE role='client' AND event_id=?`).bind(id).all();
  const nAlbum = await DB.prepare(`SELECT COUNT(*) n FROM selections WHERE event_id=? AND category='album'`).bind(id).first();
  const nTir = await DB.prepare(`SELECT COUNT(*) n FROM selections WHERE event_id=? AND category='tirages'`).bind(id).first();
  const nPreview = photos.filter(p => p.preview_key).length;
  const nOriginal = photos.filter(p => p.original_key).length;

  const code = e.guest_code || rnd(6).toUpperCase();
  const cellHtml = p => `<div class="pcell" data-id="${p.id}" data-cat="${esc(p.categorie || "")}"><label class="pch"><input type="checkbox"></label>${p.preview_key ? `<img loading="lazy" src="/p/${p.id}/preview" alt="">` : `<div style="aspect-ratio:3/2;display:flex;align-items:center;justify-content:center;font-size:.7rem;line-height:1.3" class="muted">aperçu à envoyer</div>`}<span class="pcat">${esc(p.categorie || "—")}</span></div>`;
  const catList = PHOTO_CATS.slice();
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
  </div>
  <div class="tabpanel" data-panel="reglages">
  <div class="card">
    <h3>Réglages — ${esc(e.couple)}</h3>
    <form method="post" action="/admin/event/${id}/save">
      <div class="row">
        <div><label>Noms du couple</label><input name="couple" value="${esc(e.couple)}" required></div>
        <div><label>Date</label><input name="wedding_date" type="date" value="${esc(e.wedding_date || "")}"></div>
      </div>
      <div class="row">
        <div><label>Quota sélection « Album » (0 = désactivé)</label><input name="quota_album" type="number" min="0" value="${e.quota_album}"></div>
        <div><label>Quota sélection « Tirages » (0 = désactivé)</label><input name="quota_tirages" type="number" min="0" value="${e.quota_tirages}"></div>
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
    <div style="display:flex;gap:.4rem;flex-wrap:wrap;margin:.6rem 0">
      ${PHOTO_CATS.map(c => `<button type="button" class="chip-cat" data-cat="${esc(c)}" title="Cliquer = classer la sélection ici · ou glisser-déposer les photos dessus">${esc(c)} <span class="cc">${photos.filter(p => (p.categorie || "") === c).length}</span></button>`).join("")}
      <button type="button" class="chip-cat" data-cat="" title="Retirer la catégorie">— Sans catégorie <span class="cc">${photos.filter(p => !p.categorie).length}</span></button>
    </div>
    <div class="selbar" id="selbar" style="display:none">
      <b><span id="selcount">0</span> photo(s) sélectionnée(s)</b>
      <label><input type="checkbox" id="selall"> tout sélectionner</label>
      <span>déplacer vers :</span>
      <select id="selcatsel"><option value="">— choisir une étape —</option>${PHOTO_CATS.map(c => `<option>${esc(c)}</option>`).join("")}</select>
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
      grid.addEventListener('click', function (e) { var c = e.target.closest('.pcell'); if (c) toggle(c.dataset.id); });
      var ms = null;
      grid.addEventListener('mousedown', function (e) {
        if (e.button !== 0) return;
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
            if (c) { c.dataset.cat = cat; c.querySelector('.pcat').textContent = cat || '—'; }
          }
          toast(r.n + ' photo(s) classée(s) « ' + (cat || 'sans catégorie') + ' »');
        }).catch(function (e) { toast(e.message); });
      }
      var chips = document.querySelectorAll('.chip-cat');
      for (var i = 0; i < chips.length; i++) (function (ch) {
        ch.addEventListener('click', function () { moveTo(ch.dataset.cat); });
        ch.addEventListener('dragover', function (e) { e.preventDefault(); ch.classList.add('dragover'); });
        ch.addEventListener('dragleave', function () { ch.classList.remove('dragover'); });
        ch.addEventListener('drop', function (e) { e.preventDefault(); ch.classList.remove('dragover'); moveTo(ch.dataset.cat); });
      })(chips[i]);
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
        <div><label>Type d'envoi</label>
          <select name="kind" id="upkind">
            <option value="preview">Aperçus (fichiers légers, affichés dans la galerie — WebP/JPEG ≈ 200-400 Ko conseillés)</option>
            <option value="original">Originaux (téléchargeables — fichiers complets)</option>
          </select></div>
        <div><label>Fichiers (sélection multiple)</label><input id="upfiles" type="file" name="files" multiple accept="image/*"></div>
      </div>
      <p class="muted">Aperçus et originaux sont appariés automatiquement par nom de fichier (même nom, extension au choix).</p>
      <p><button type="button" class="btn" id="upbtn">Envoyer</button> <span id="upmsg" class="muted"></span></p>
      <div class="bar" id="upbar"><i></i></div>
    </form>
  </div>
  </div>

  <div class="tabpanel" data-panel="clients">
  <div class="card">
    <h3>Comptes clients (${clients.results.length})</h3>
    ${clients.results.length ? `<table><tr><th>E-mail</th><th>Prénoms affichés («&nbsp;Bonjour…&nbsp;»)</th><th></th></tr>${clients.results.map(c => `<tr><td>${esc(c.email)}</td><td><form method="post" action="/admin/client/${c.id}/rename" style="display:flex;gap:.4rem;align-items:center"><input name="name" value="${esc(c.name || "")}" placeholder="Jeanne & Rémi" style="max-width:190px"><button class="btn ghost small">OK</button></form></td><td style="text-align:right;white-space:nowrap"><form method="post" action="/admin/client/${c.id}/reset" style="display:inline" onsubmit="return confirm('Nouveau mot de passe pour ${esc(c.email)} ?')"><button class="btn ghost small">Nouveau mot de passe</button></form> <form method="post" action="/admin/client/${c.id}/delete" style="display:inline" onsubmit="return confirm('Supprimer ce compte et ses selections ?')"><button class="btn danger small">Supprimer</button></form></td></tr>`).join("")}</table>` : `<p class="muted">Aucun compte client pour cet événement.</p>`}
    <form method="post" action="/admin/client/new">
      <input type="hidden" name="event_id" value="${id}">
      <div class="row">
        <div><label>E-mail du client *</label><input name="email" type="email" required></div>
        <div><label>Nom (facultatif)</label><input name="name"></div>
        <div><label>Mot de passe provisoire *</label><input name="pass" required minlength="6" value="${rnd(8)}"></div>
      </div>
      <p style="margin-top:.9rem"><button class="btn">Créer le compte</button> <span class="muted">Communiquez e-mail + mot de passe aux mariés.</span></p>
    </form>
  </div>

  <div class="card">
    <h3>Sélections des clients</h3>
    <p>Album : <b>${nAlbum.n}</b> · Tirages : <b>${nTir.n}</b>
      &nbsp; <a class="btn small ghost" href="/export/${id}.csv">Exporter CSV</a>
      ${photos.some(p => p.original_key) ? `<a class="btn small" href="/zip?which=all&event=${id}">ZIP tous les originaux</a>` : ""}
    </p>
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
  if (!document.querySelector('[data-panel="' + saved + '"]')) saved = 'photos';
  for (var i = 0; i < tabs.length; i++) (function (b) { b.onclick = function () { show(b.dataset.t); }; })(tabs[i]);
  show(saved);
})();
</script>
<script>
document.getElementById('upbtn').onclick=async()=>{
  const files=document.getElementById('upfiles').files;
  if(!files.length){toast('Choisissez des fichiers');return}
  const fd=new FormData();fd.append('kind',document.getElementById('upkind').value);
  for(const f of files)fd.append('files',f);
  const xhr=new XMLHttpRequest();
  document.getElementById('upbar').style.display='block';
  xhr.upload.onprogress=e=>{if(e.lengthComputable)document.querySelector('#upbar i').style.width=(100*e.loaded/e.total)+'%'};
  xhr.onload=()=>{document.getElementById('upmsg').textContent=xhr.status===200?xhr.responseText:'Erreur '+xhr.status;document.getElementById('upfiles').value=''};
  xhr.open('POST','/admin/upload/${id}');xhr.send(fd);
};
</script>`, { nav: `<a class="btn ghost small" href="/admin">Événements</a> <a class="btn ghost small" href="/admin/users">Utilisateurs</a> <a class="btn ghost small" href="/admin/account">Mon compte</a>`, logout: true });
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
        const u = await login(env, f.email, f.pass);
        if (!u) return html(loginPage("E-mail ou mot de passe incorrect."), 401);
        const token = await signToken(env, { u: u.id, r: u.role });
        return redirect(u.role === "admin" ? "/admin" : "/galerie", cookieHeader(token));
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

      /* ---------- Galerie ---------- */
      if (path === "/") {
        if (!s) return html(loginPage());
        if (s.role === "admin") return redirect("/admin");
        return new Response(await galleryPage(s, s.role === "guest" ? "guest" : "client"), { headers: { "Content-Type": "text/html; charset=utf-8" } });
      }
      if (path === "/galerie") {
        if (!s || s.role === "admin") return redirect("/");
        if (!s.event) return new Response(layout("Galerie", `<div class="wrap" style="padding:3rem"><div class="card center">Aucune galerie active pour votre compte — contactez votre photographe.</div></div>`), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        return new Response(await galleryPage(s, s.role === "guest" ? "guest" : "client"), { headers: { "Content-Type": "text/html; charset=utf-8" } });
      }

      /* ---------- Médias (contrôle d'accès strict) ---------- */
      let m = path.match(/^\/p\/(\d+)\/(preview|download)$/);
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
          list = await DB.prepare(`SELECT * FROM photos WHERE event_id=? ORDER BY base`).bind(ev.id).all().then(r => r.results);
        } else if (s.role === "client") {
          ev = s.event;
          if (!ev || !ev.client_download) return json({ error: "accès refusé" }, 403);
          list = await DB.prepare(`SELECT p.* FROM selections s JOIN photos p ON p.id=s.photo_id WHERE s.user_id=? AND s.event_id=? ORDER BY p.base`).bind(s.user.id, ev.id).all().then(r => r.results);
        }
        if (!list.length) return json({ error: "rien à télécharger" }, 404);
        const entries = [];
        for (const p of list) {
          let key = s.role === "guest" ? (ev.guest_download && p.original_key ? p.original_key : p.preview_key) : (p.original_key || p.preview_key);
          if (s.role === "client") key = p.original_key || p.preview_key;
          if (!key) continue;
          const obj = await BUCKET.get(key);
          if (obj) entries.push({ name: key.split("/").pop(), bytes: await obj.arrayBuffer().then(b => new Uint8Array(b)) });
        }
        if (!entries.length) return json({ error: "fichiers manquants" }, 404);
        const zipName = `${(ev.couple || "galerie").replace(/[^\w.-]+/g, "_")}${which === "selection" ? "_selection" : ""}.zip`;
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

      /* ---------- Admin ---------- */
      if (path.startsWith("/admin")) {
        if (!s || s.role !== "admin") return redirect("/");
        if (path === "/admin" || path === "/admin/") return new Response(await adminHome(), { headers: { "Content-Type": "text/html; charset=utf-8" } });
        if (path === "/admin/users") {
          const np = url.searchParams.get("np");
          const nm = url.searchParams.get("email");
          const msg = np ? `Nouveau mot de passe pour <b>${esc(nm || "")}</b> : <code style="font-size:1.05rem;background:#f3ead9;padding:.2rem .6rem;border-radius:6px"><b>${esc(np)}</b></code> — communiquez-le au client, puis retournez sur « Utilisateurs » pour ne plus l'afficher.` : null;
          return new Response(await adminUsers(msg), { headers: { "Content-Type": "text/html; charset=utf-8" } });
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
          await DB.prepare(`UPDATE events SET cover_photo_id=? WHERE id=?`).bind(+f.photoId || null, +m[1]).run();
          return redirect(`/admin/event/${m[1]}`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/publish$/);
        if (m && isPost) {
          const ev = await DB.prepare(`SELECT cover_photo_id FROM events WHERE id=?`).bind(+m[1]).first();
          if (!ev) return redirect("/admin");
          if (!ev.cover_photo_id) return redirect(`/admin/event/${m[1]}?err=cover`);
          await DB.prepare(`UPDATE events SET published=1 WHERE id=?`).bind(+m[1]).run();
          return redirect(`/admin/event/${m[1]}?published`);
        }
        m = path.match(/^\/admin\/event\/(\d+)\/unpublish$/);
        if (m && isPost) {
          await DB.prepare(`UPDATE events SET published=0 WHERE id=?`).bind(+m[1]).run();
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
          await DB.prepare(`UPDATE events SET couple=?, wedding_date=?, quota_album=?, quota_tirages=?, guest_code=NULLIF(?,''), guest_download=?, client_download=?, active=?, welcome=NULLIF(?,'') WHERE id=?`)
            .bind(f.couple, f.wedding_date || null, +f.quota_album || 0, +f.quota_tirages || 0, String(f.guest_code || "").trim().toUpperCase(), +f.guest_download, +f.client_download, +f.active, String(f.welcome || "").trim(), +m[1]).run();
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
          const kind = fd.get("kind") === "original" ? "original" : "preview";
          const files = fd.getAll("files").filter(f => f instanceof File);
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
          const salt = rnd(16);
          try {
            await DB.prepare(`INSERT INTO users (email, pass_salt, pass_hash, role, event_id, name) VALUES (?,?,?,?,?,'client')`)
              .bind(String(f.email).toLowerCase().trim(), salt, await pbkdf2(f.pass, salt), +f.event_id, f.name || null).run();
          } catch { return html(loginPage("Cet e-mail a déjà un compte (connectez-vous plutôt à partir de /admin pour le gérer)."), 400); }
          return redirect(`/admin/event/${f.event_id}`);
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
      }

      return redirect("/");
    } catch (e) {
      return json({ error: String(e && e.message || e) }, 500);
    }
  },
};
