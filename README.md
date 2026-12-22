# P.A. Création — site vitrine + galerie client

| Dossier | C'est quoi | Publication |
|---|---|---|
| `site/` | Site vitrine statique (HTML/CSS/JS pur) | GitHub Pages, automatique à chaque push (`deploy-site.yml`) |
| `galerie-cloudflare/` | Portail galerie privé (comptes clients, quotas de sélection, codes invités) | Cloudflare Workers, automatique à chaque push (`deploy-galerie.yml`) |

Mises à jour du site : modifier les fichiers de `site/`, pousser — c'est en ligne en ~30 s.
Documentation détaillée : `site/README.md` et `galerie-cloudflare/README.md`.
