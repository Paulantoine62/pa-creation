# P.A. Galerie — votre galerie client privée (Cloudflare)

Portail complet pour vos mariés, invité·es et vous-même. **Gratuit** dans les limites
de l'offre Cloudflare (10 Go de stockage R2, 100 000 requêtes/jour, pas de frais de
sortie sur R2).

| Qui | Accès | Ce qu'il peut faire |
|---|---|---|
| **Vous (photographe)** | e-mail + mot de passe | Créer les événements, fixer les quotas (album / tirages), envoyer les photos, créer les comptes clients, générer les codes invités, consulter/exporter les sélections (CSV), tout télécharger (ZIP) |
| **Les mariés** | e-mail + mot de passe | Voir leur galerie, sélectionner leurs photos dans la limite que vous fixez (ex. 30 pour l'album, 5 pour les tirages), télécharger leur sélection |
| **Les invités** | simple code (ex. `K7F3QM`) | Voir la galerie ; téléchargement activable/désactivable par événement |

Tout est **paramétrable à chaque événement** : quotas, code invités (régénérable),
autorisations de téléchargement, activer/masquer la galerie.
Les mots de passe sont hachés (PBKDF2), les sessions signées, et **les quotas comme les
accès aux fichiers sont vérifiés côté serveur** — impossible de tricher en bidouillant le navigateur.

---

## 1. Installation (une seule fois, ~30 min)

### Ce qu'il vous faut
1. Un compte **Cloudflare gratuit** : https://dash.cloudflare.com/sign-up
2. **Node.js LTS** (pour l'outil `wrangler`) : https://nodejs.org → installer, puis ouvrir *PowerShell*.

### Pas à pas (dans PowerShell)
```powershell
cd "C:\Users\p.antoine\Downloads\PA creation site\galerie-cloudflare"

npm install -g wrangler          # 1. outil de déploiement
wrangler login                   # 2. ouvre le navigateur, autoriser

wrangler r2 bucket create pa-galerie          # 3. stockage des photos
wrangler d1 create pa-galerie-db              # 4. base de données
#   → copier le "database_id" affiché dans wrangler.toml (remplacez REMPLACER_APRES_CREATION)

wrangler secret put SESSION_SECRET            # 5. collez une longue phrase aléatoire
wrangler secret put ADMIN_INIT_PASSWORD       # 6. mot de passe initial du compte photographe

wrangler deploy                    # 7. première mise en ligne
```

La base de données se crée **toute seule** au premier lancement, et votre compte
photographe (`contact.pacreation@gmail.com` + le mot de passe de l'étape 6) est créé
automatiquement. Connectez-vous et **changez vite fait ce mot de passe initial** en
créant vos usages (pour l'instant : pour le changer, mettez un nouveau
`ADMIN_INIT_PASSWORD` puis supprimez la ligne admin via l'option « Supprimer le compte »
d'un compte client — ou dites-le-moi, j'ajouterai un bouton « changer mon mot de passe »).

### Votre adresse galerie.pacreation.fr
Par défaut vous obtenez `pa-galerie.<souhaite>.workers.dev`. Pour votre propre adresse :
1. Domaine `pacreation.fr` chez Cloudflare : *Websites → Add a domain* ; si votre
   registrar est OVH/others, il vous donnera 2 **serveurs DNS** à coller chez lui
   (propagation ~1 h).
2. *Workers & Pages → pa-galerie → Settings → Domains & Routes → Add → Custom domain* :
   `galerie.pacreation.fr`. HTTPS automatique.
3. Le site vitrine pointe déjà vers `https://galerie.pacreation.fr/` (onglet
   « Espace client »). Tant que ce domaine n'existe pas, remplacez-le partout ou
   utilisez l'URL `workers.dev`.

## 2. Votre quotidien avec

1. **Onglet Galerie → créer l'événement** (noms + date).
2. **Réglages** : quotas (ex. Album = 30, Tirages = 5 ; 0 = catégorie masquée),
   code invités (généré automatiquement, bouton pour le régénérer), téléchargements invités/clients.
3. **Envoyer les photos** — deux envois :
   - *Aperçus* : fichiers **légers** (WebP ≈ 200-400 Ko — c'est exactement le format
     déjà optimisé dans `site/assets/img`, même recette). C'est ce que les gens parcourent.
   - *Originaux* : vos fichiers complets, appariés **automatiquement par nom de fichier**
     (envoyez `PA108340.webp` en aperçu + `PA108340.jpg` en original = même photo).
   - ⚠️ Par tranches de **~80 Mo max** par envoi (limite Cloudflare par requête) :
     sélectionnez 50-100 fichiers à la fois plutôt que les 800 d'un coup.
4. **Créer le compte des mariés** (e-mail + mot de passe provisoire généré) → communiquez-leur.
5. **Donnez le code invités** sur le faire-part de remerciement / message de groupe.
6. Quand leur sélection est faite : **Exporter CSV** (ou ouvrez simplement la page —
   compteurs en direct) → vous imprimez l'album/les tirages → bouton **ZIP** pour
   récupérer tous les originaux.

Pour une sauvegarde de tout le stockage R2 (miroir sur votre PC) : Cyberduck
(https://cyberduck.io) → connexion « Cloudflare R2 (S3) » → clé API créée dans le
tableau de bord R2 → *Settings → R2 API Tokens*.

## 3. Limites et bonnes pratiques
- **10 Go gratuits** sur R2 : gardez les originaux archivés sur disque dur chez vous ;
  R2 peut héberger les aperçus de plusieurs années de mariages.
- **100 000 requêtes/jour** gratuites : très large pour des galeries de mariage.
- Pas d'envoi d'e-mails automatique (Cloudflare gratuit) : vous transmettez vous-même
  identifiants et codes (SMS, carte de remerciement, e-mail).
- Oubli de mot de passe client : régénérez-le (supprimer/recréer le compte) — dites-le-moi
  si vous voulez un bouton « nouveau mot de passe ».
- Le portail est `noindex` (les robots des moteurs ne le voient pas) — vos vitrines
  restent seules dans Google.

## 4. Fichiers du dossier
| Fichier | Rôle |
|---|---|
| `worker.js` | Toute l'application (pages + API + contrôle d'accès + ZIP) |
| `schema.sql` | Structure de la base (créée automatiquement, sert de référence) |
| `wrangler.toml` | Configuration Cloudflare — pensez à coller le `database_id` |
