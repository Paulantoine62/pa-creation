-- P.A. Galerie — schéma D1 (créé automatiquement au premier lancement,
-- ce fichier sert de référence et pour l'application manuelle via wrangler)

CREATE TABLE IF NOT EXISTS users (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  email     TEXT UNIQUE NOT NULL,
  pass_salt TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  role      TEXT NOT NULL CHECK (role IN ('admin','client')),
  event_id  INTEGER,                -- NULL pour le photographe
  name      TEXT,
  created   TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS events (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  couple         TEXT NOT NULL,     -- ex. "Jeanne & Rémi"
  wedding_date   TEXT,              -- "2026-07-04"
  quota_album    INTEGER DEFAULT 0, -- 0 = pas de sélection album
  quota_tirages  INTEGER DEFAULT 0, -- 0 = pas de sélection tirages
  guest_code     TEXT,              -- code invités (majuscules) ; vide = invités désactivés
  guest_download INTEGER DEFAULT 1, -- 1 = les invités peuvent télécharger
  client_download INTEGER DEFAULT 1,-- 1 = les clients peuvent télécharger leur sélection
  active         INTEGER DEFAULT 1,
  created        TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS photos (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id     INTEGER NOT NULL,
  base         TEXT NOT NULL,       -- nom de fichier sans extension (sert à apparier aperçu/original)
  preview_key  TEXT,                -- clé R2 de l'aperçu (léger, affiché dans la grille)
  original_key TEXT,                -- clé R2 de l'original (téléchargement)
  size_preview INTEGER DEFAULT 0,
  size_original INTEGER DEFAULT 0,
  uploaded     TEXT DEFAULT (datetime('now')),
  UNIQUE (event_id, base)
);

CREATE TABLE IF NOT EXISTS selections (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id   INTEGER NOT NULL,
  user_id    INTEGER NOT NULL,
  photo_id   INTEGER NOT NULL,
  category   TEXT NOT NULL CHECK (category IN ('album','tirages')),
  created    TEXT DEFAULT (datetime('now')),
  UNIQUE (event_id, user_id, category, photo_id)
);
