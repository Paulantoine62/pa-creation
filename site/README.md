# Site vitrine P.A. Création

Site 100 % statique (HTML5 + CSS3 + JS pur), aucune dépendance, aucune requête réseau externe.
Ouvrir `index.html` dans un navigateur pour le tester immédiatement.

## Pages
| Fichier | Page |
|---|---|
| `index.html` | Accueil (héros, sélection photos, témoignages, galerie, borne photo) |
| `a-propos.html` | Qui suis-je ? (+ section drone) |
| `realisations.html` | Galerie masonry avec visionneuse (clic, ←/→, Échap) |
| `temoignages.html` | Tous les avis des mariés (repris fidèlement de l'ancien site) |
| `tarifs.html` | Prestations + formulaire de devis (comme l'ancien site : pas de prix affichés, devis gratuit sur-mesure) |
| `borne-photo.html` | P.A. Création X La Box à Souvenirs |

L'onglet **« Espace client »** du menu pointe vers le portail galerie privé
(`https://galerie.pacreation.fr/`) — l'application à déployer se trouve dans le dossier
voisin `../galerie-cloudflare/` (guide d'installation pas à pas inclus).

## Réglages déjà effectués
1. **E-mail** : `contact.pacreation@gmail.com` — dans `assets/js/main.js` (`CONTACT_EMAIL`)
   et dans tous les pieds de page (le formulaire ouvre la messagerie du visiteur pré-remplie).
2. **Galerie client** — l'URL `https://pa-creation.square.site/` est en place
   (menu, héros, bandeau, pieds de page). Si l'URL change, rechercher-remplacer dans les 6 `.html`.
3. **Nom de domaine** — `canonical`, Open Graph, `sitemap.xml` et `robots.txt`
   pointent vers `https://www.pacreation.fr/`.
4. **SEO local** — ciblage « Nord (59) / Hauts-de-France » + « English spoken » dans les
   titres, descriptions, JSON-LD (`areaServed`, `knowsLanguage`) et la FAQ de `tarifs.html`.

## Performances / SEO déjà en place
- Photos converties en **WebP** optimisé (≈ 14 Mo pour les 67 images ; original ≈ 34 Mo) ;
  héros allégé (`hero.webp`, 212 Ko) préchargé.
- `width`/`height` sur toutes les images (pas de décalage à l'affichage), `loading="lazy"`
  partout sauf le héros.
- `<title>` + meta description + Open Graph + Twitter Card par page, `lang="fr"`,
  données structurées JSON-LD (Photographer), alt descriptifs en français.
- Responsive (menu burger sous 960 px), accessibilité : navigation clavier de la
  visionneuse, `prefers-reduced-motion` respecté, labels de formulaire.

## Mise en ligne (domaine pacreation.fr)
Copiez le contenu du dossier `site/` tel quel à la racine du domaine (OVH, Netlify,
Cloudflare Pages, GitHub Pages… : un simple hébergement statique suffit, pas de PHP/Node).
Attention : les fichiers et noms sont insensibles à la casse sur la plupart des hébergeurs
Windows, mais **sensibles sous Linux** — laissez les noms de fichiers tels quels.

## Contenu repris de l'ancien site
Textes de l'accueil, de « Qui suis-je ? », des témoignages et de la page Borne Photo,
structure du formulaire de devis (prénoms, téléphone, e-mail, date, lieu, mot),
et les 67 photos uniques de la sauvegarde locale. Comme sur l'ancien site, **aucun prix
n'est affiché** : la page Tarifs renvoie vers la demande de devis gratuit.
