# Journal des modifications - NetShot (Go)

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). La version Python a son
propre journal dans le dépôt [Netshot](https://github.com/Wr1ghtShade/Netshot).

## [1.2.34] - 2026-12-18

### Ajouté
- **Administration WordPress** : sur tout service où WordPress est détecté (sauf profil furtif ;
  rythmé en discret), 4 requêtes au plus :
  - `/wp-admin/` : « redirige vers la connexion » (302 vers `wp-login.php`), « accessible »,
    « protégé par authentification HTTP » (401) ou « bloqué (403/404/410) » ;
  - `wp-login.php` : formulaire de connexion exposé (`name="log"` / `user_login`) ;
  - `xmlrpc.php` : `system.listMethods` en POST ; « actif », et « (system.multicall) » quand cette
    méthode, qui démultiplie la force brute, est disponible ;
  - `/wp-json/wp/v2/users` : comptes (slugs, souvent les identifiants) listés par l'API REST
    (50 au plus).
- Résultat : ligne `[wordpress] https://x/ : /wp-admin/ redirige vers la connexion ;
  wp-login.php exposé ; xmlrpc.php actif (system.multicall) ; 2 compte(s) listé(s)…` dans le
  journal, ligne « WordPress : … » sur la carte du service, champ `wordpress` du JSON, et dans le
  « Top risques » / DefectDojo (gravité moyenne) : « Connexion à l'administration WordPress
  exposée », « XML-RPC WordPress actif (force brute démultipliée par system.multicall) »,
  « Comptes WordPress listés par l'API REST (N) : … ».
- README : vérifications WordPress.

Vérifié sur un site WordPress de test (redirection /wp-admin/, wp-login.php, xmlrpc.php avec
multicall, 2 comptes REST) : mêmes résultats et mêmes findings DefectDojo en Go et en Python.

Fichiers : `recon.go` (`WPChecks`, `rawRequest`, `wpChecks`), `scan.go` (`Result.WordPress`), `webinfo.go` (`cardExtras`), `risks.go`, README, CHANGELOG.

## [1.2.33] - 2026-12-18

### Ajouté
- **Version de WordPress même quand la balise `generator` est masquée** :
  - sans requête : `?ver=` des fichiers du cœur présents dans la page (`block-library/style`,
    `wp-emoji-release`, `wp-embed`, `dashicons`, `comment-reply`, `admin-bar`) ; le `?ver=` de
    jQuery & co. n'est pas pris ;
  - sinon 2 requêtes au plus : flux RSS `/feed/` (`<generator>…?v=x.y.z</generator>`) puis
    `/wp-links-opml.php` ; rythmées par le profil discret, jamais en furtif. Journal :
    `[wordpress] https://x/ : version 6.7.1 (feed/)`.
- **Extensions et thème WordPress** dans les technologies (rapport, Excel, `technologies.csv`) :
  « Extension WordPress contact-form-7 5.9.8 », « Thème WordPress astra 4.8.3 », lus dans les
  chemins `/wp-content/plugins|themes/<nom>/…?ver=` de la page. Un `?ver=` égal à celui de
  WordPress n'est pas attribué à l'extension (fichier chargé sans version propre).
- **CVE des extensions et thèmes via NVD** : leur nom de produit NVD est cherché dans le
  dictionnaire CPE (logiciel cible « wordpress » ; nom exact, puis recherche par mot-clé :
  `elementor` → `elementor:elementor_website_builder`), puis leurs CVE comme pour les autres
  technologies (plages de versions vérifiées). 20 extensions / thèmes au plus par scan ; ceux que
  NVD ne connaît pas sont signalés (« inconnu de NVD (WPScan est plus complet…) »).
- README : détection WordPress.

Vérifié : site WordPress de test (balise generator masquée) → WordPress 6.7.1 par le flux RSS,
contact-form-7 5.9.8 et astra 4.8.3 ; résultats identiques en Go et en Python. Recherche NVD des
extensions testée sur des réponses simulées (NVD n'est pas joignable depuis l'environnement de
développement).

Fichiers : `webinfo.go` (`wordpressDetails`, `wpCPE`, `lookupTechCVEs`), `recon.go` (`wpVersionProbe`), `scan.go`, `webinfo_test.go` (`TestWordPressDetails`), README, CHANGELOG.

## [1.2.32] - 2026-12-18

### Ajouté
- **Un user agent au hasard par service** (`-ua-random`, case « Un UA au hasard par service (au
  lieu d'une capture par UA) » sous la liste des UA) : avec plusieurs UA cochés, chaque service
  reçoit un seul UA tiré au hasard, utilisé pour toutes ses requêtes (page, robots/sitemap,
  fichiers sensibles, dossiers, sonde WAF). Sans l'option, le comportement ne change pas (une
  capture par UA, utile pour comparer les réponses selon l'UA).
  - Moins de requêtes (une capture par service au lieu de N) et une empreinte variée.
  - Le journal et le rapport indiquent l'UA tiré pour chaque service ; l'en-tête du journal
    affiche « 1 UA au hasard parmi N » et le compteur de l'interface « N sélectionnés, 1 au
    hasard par service ».
  - Sans effet en profils discret et furtif, qui utilisent un seul UA (Chrome Windows).
- README : option `-ua-random`.

Fichiers : `scan.go` (`Options.UARandom`, `svcUAs`), `report.go` (`showUA`), `main.go`, `gui.go`, `gui.html`, README, CHANGELOG.

## [1.2.31] - 2026-12-16

### Corrigé
- **Nombre de CVE par version faux** : toutes les versions d'un produit recevaient la même liste
  (Apache httpd 2.4.25 à 2.4.72 : 164 CVE chacune ; PHP 8.4.27 et 8.5.13 : 457). Le paramètre
  `virtualMatchString` de NVD ignore les plages de versions des critères CPE
  (`versionStartIncluding`, `versionEndExcluding`…) : toute CVE « Apache httpd avant 2.4.59 »
  était comptée pour 2.4.72. NetShot télécharge maintenant les CVE du produit avec leurs
  configurations et vérifie lui-même, pour chaque version trouvée, que :
  - le critère est marqué vulnérable et porte sur le même éditeur:produit ;
  - une version exacte du critère est égale à la version trouvée (comparaison numérique :
    2.4.9 < 2.4.25), sans mise à jour particulière (`rc1`, `beta`…) ;
  - une plage (`*`) contient la version (bornes incluses / exclues) ; `*` sans borne = toutes les
    versions ; les nœuds `negate` sont ignorés.
- **Une seule requête NVD par produit** (et non par version) : les 7 versions d'Apache de ton
  scan coûtent une requête au lieu de sept (sans clé NVD : ~7 s par produit). Le journal annonce
  « N version(s) de M produit(s) à chercher dans NVD ».
- Conséquence : totaux CVE, KEV, EPSS, « Top risques » et export DefectDojo par technologie
  deviennent propres à chaque version (les CVE par IP de Shodan InternetDB ne changent pas).
- README : description de la recherche NVD.

Fichiers : `webinfo.go` (`nvdMatch`, `versionCmp`, `cpeAffects`, `nvdProduct`, `nvdCVEs`, `lookupTechCVEs`), `webinfo_test.go` (`TestCPEAffects`), README, CHANGELOG.

## [1.2.30] - 2026-12-16

### Corrigé
- **Captures blanches des applications JavaScript** (Angular, Vue, React : Bitwarden, n8n,
  Portainer, NocoDB, Open WebUI…) alors que le site s'affiche dans un navigateur : la capture
  était prise 0,8 s après l'événement `load`, quand l'application n'est encore qu'une coquille
  vide. Après le chargement, NetShot attend maintenant que la page affiche du contenu (au moins
  15 caractères de texte, ou au moins 2 images / champs / boutons visibles), au plus
  « Attente du rendu » secondes, puis laisse finir les requêtes et le dernier affichage
  (calme réseau ≤ 1,5 s en Python, 0,8 s en Go).
  - Si rien n'apparaît, une seconde attente (API lente derrière la page) ; si la page reste
    vide, elle est marquée **« page blanche (à vérifier à la main) »** : étiquette `blank` dans le
    journal, le rapport et les exports, et ligne `[blanc] url : page toujours vide après 12 s …`.
  - Les pages déjà affichées au chargement ne prennent pas plus de temps qu'avant.
  - Banc d'essai (page qui s'affiche 2,5 s après `load`) : capture blanche avant, page complète
    maintenant (3 s) ; page qui reste vide : marquée blanche.

### Ajouté
- `-render-wait S` (6 par défaut ; `0` = ancien comportement, 0,8 s fixes) et le champ
  « Attente du rendu (s) » dans Réglages avancés (résumé « rendu 6 s »).
- Go : le délai d'une capture couvre maintenant chargement (`-page-timeout`) + 2 × attente du
  rendu + 10 s ; seul le chargement est limité par `-page-timeout`, comme en Python.
- README : option `-render-wait`.

Fichiers : `scan.go` (`renderedJS`, `waitRender`, `capture`, `Options.RenderWait`, `Result.Blank`), `main.go`, `gui.go`, `gui.html`, `webinfo.go`, README, CHANGELOG.

## [1.2.29] - 2026-12-11

### Modifié
- Titre de la fenêtre en anglais : « NetShot x.y.z - Exposure Surface Assessment » (au lieu de
  « audit de surface d'exposition »).

Fichiers : `gui.html`, CHANGELOG.

## [1.2.28] - 2026-12-11

### Modifié
- Titre de la fenêtre de l'interface : « NetShot x.y.z - captures réseau » devient
  « NetShot x.y.z - audit de surface d'exposition » (l'outil fait bien plus que des captures :
  DNS, TLS, CVE, réputation, cloud, découverte, fichiers sensibles…).

Fichiers : `gui.html` (onglet du navigateur), CHANGELOG.

## [1.2.27] - 2026-12-08

### Ajouté
- **Journal : début et fin de chaque test actif long**, par service web :
  - `[fichiers] https://x/ : test de 71 fichiers sensibles en cours, environ 4 min au rythme du
    profil` puis `[fichiers] https://x/ : terminé, 71 testé(s), 2 trouvé(s) en 4 min` ;
  - idem `[dossiers]` pour les ~95 dossiers courants (`-dirs`) ;
  - l'estimation n'apparaît qu'en profil discret ou furtif ; « interrompu » si « Arrêter » ;
  - `[pivot] lecture des certificats de N nom(s) (1 connexion chacun, 1 min au plus)…` et
    `[pivot] crt.sh O=… : recherche des domaines certifiés au même nom…` avant les étapes de pivot.

Fichiers : `scan.go` (`activeStart`, `activeEnd`), `discover.go`, CHANGELOG.

## [1.2.26] - 2026-12-08

### Ajouté
- **Horodatage de chaque ligne du journal** de l'interface (`HH:MM:SS`, en gris), copié avec le
  journal.

### Corrigé
- **Scan qui reste bloqué quand le réseau ne répond pas** (« pas de réponse en 60 s (réseau
  filtré ?), empreinte incomplète » puis plus rien) : après le délai de l'empreinte cloud, d'autres
  attentes n'avaient pas de limite. Chaque étape a maintenant un temps imparti ; ce qui ne répond
  pas est ignoré et le scan enchaîne (contextes à délai (`context.WithTimeout`)) :
  - noms DNS des tenants (domaines, IdP, SharePoint) : 20 s ;
  - lecture des certificats (pivot) : 60 s (+ la pause par connexion en profils discret/furtif),
    puis résolution des noms trouvés : 20 s ;
  - crt.sh par organisation : 60 s au total ;
  - CNAME des noms scannés en fin de scan : 60 s.
  Le journal dit ce qui a été ignoré (« … sans réponse en 60 s : ignorés, on continue »).
- **Profil discret très lent au démarrage** (3 vérifications en 3 min au lieu de ~100 en 4 min) :
  la lecture des certificats tournait en arrière-plan avec 32 connexions qui réservaient chacune
  une place dans le rythme partagé, devant les captures. Sans `-add-discovered`, la lecture des
  certificats et crt.sh passent désormais **après les captures**, et seulement sur les noms qui ont
  répondu en https (moins de connexions). Seule l'empreinte cloud (qui ne touche pas les cibles)
  tourne encore en arrière-plan.
- L'estimation de durée des profils discret / furtif précise qu'elle ne compte que les tests de
  ports, pas le chargement des pages des services ouverts.

Fichiers : `gui.html` (`log`), `cloud.go`, `discover.go` (`pivotBudget`, `certPivot`, `orgPivot`), `scan.go`, CHANGELOG.

## [1.2.25] - 2026-12-08

### Modifié
- **Les captures démarrent tout de suite** : l'empreinte cloud et SaaS (jusqu'à 60 s) et le pivot
  (certificats, crt.sh par organisation, RDAP) passaient avant la première capture. Comme leurs
  découvertes ne sont plus ajoutées au scan par défaut (1.2.19), elles tournent maintenant en
  arrière-plan pendant les captures ; le scan les attend à la fin des captures, avant
  l'enrichissement et les rapports (« [découverte] fin de l'empreinte cloud et du pivot… »).
  - Avec « Ajouter les découvertes au scan » / `-add-discovered`, elles passent toujours avant,
    puisqu'elles ajoutent des cibles.
  - Banc d'essai (empreinte cloud ralentie à 20 s) : première capture à 2 s au lieu de 22 s.
  - Une erreur inattendue de la découverte est consignée et le scan continue.

Fichiers : `scan.go` (`Run` : fermeture `discovery`, goroutine et canal `background`), CHANGELOG.

## [1.2.24] - 2026-12-08

### Ajouté
- **Profils de scan** : `-profile standard|discret|furtif` en ligne de commande, liste
  « Profil de scan » dans l'interface (à la place de l'interrupteur « Mode furtif »), avec une
  ligne d'aide par profil.
  - **Discret (nouveau)** : garde tous les tests, actifs compris (dossiers, fichiers sensibles,
    sonde WAF, bannières, analyse TLS, UDP, parité IPv6, lecture des certificats), mais :
    1 vérification à la fois ; pause aléatoire avant **chaque** connexion à une cible (2 à 5 s par
    défaut) ; hôtes, ports, dossiers et fichiers dans un ordre aléatoire ; un seul User-Agent
    (Chrome Windows). Le journal annonce les tests actifs conservés et le nombre de requêtes par
    service web avec la durée estimée.
  - **Furtif** : comportement inchangé (tests actifs coupés) ; `-stealth` reste un alias.
  - `-stealth-delay` règle la pause des deux profils ; vide = 2-5 (discret) ou 3-8 (furtif).
    Dans l'interface, la pause suit le défaut du profil tant qu'on ne l'a pas modifiée.
- **Rythme partagé des connexions** (`pace`) : chaque connexion vers une cible réserve le créneau
  suivant, séparé du précédent d'une pause tirée au hasard, quel que soit le fil ou le test (ports,
  pages, robots/sitemap, bannières, dossiers, fichiers, sonde WAF, poignées de main TLS, sondes UDP,
  parité IPv6, certificats). « Arrêter » coupe les pauses. Éteint en profil standard et remis à
  zéro en fin de scan : les outils indépendants (onglet Certificats…) ne sont jamais ralentis.

### Modifié
- Profil furtif : l'écart entre deux pages est désormais tiré au hasard dans la plage (au lieu
  d'au moins la pause maximale), comme pour les ports.
- robots.txt / sitemap.xml et la lecture des bannières passent aussi par le limiteur de débit
  (`-d` en profil standard).
- README : section « Profils de scan » (tableau comparatif) et options `-profile`, `-stealth`,
  `-stealth-delay`.

Vérifié : interface (capture), scan de démonstration en profil discret avec fichiers, sonde WAF
et analyse TLS (14 connexions TLS rythmées, note A+), profils furtif et standard inchangés.

Fichiers : `pace.go` (nouveau), `stealth.go` (`applyDiscreet`, `parseProfileDelay`, `profileNames`), `scan.go` (`Options.Profile`, `rateLimiter`, travailleurs), `tlsscan.go`, `discover.go`, `main.go`, `gui.go`, `gui.html`, `stealth_test.go` (`TestDiscreetProfile`, `TestPacer`), README, CHANGELOG.

## [1.2.23] - 2026-12-08

### Corrigé
- Rien à corriger côté arrêt : les travailleurs Go testent déjà `ctx.Err()` avant chaque port
  (version alignée sur la correction Python de « Arrêter »).

### Modifié
- **Dossier de sortie par défaut de l'interface renommé `screenshots` → `projets-netshot`**
  (à la racine du projet en Python, à côté de l'exe en Go). Les scans existants restent dans
  `screenshots` ; `.gitignore` ignore les deux noms. Le défaut de la ligne de commande
  (`-o`, `screenshots_<date>`) ne change pas.

Fichiers : `gui.go`, `.gitignore`, README, CHANGELOG.

## [1.2.22] - 2026-12-02

### Modifié
- **Captures rangées dans un sous-dossier `captures/`** : le dossier du scan ne garde à la racine que
  `report.html`, les CSV, `results.json`, `results.xlsx` et `defectdojo.json`. Les captures des
  services et des dossiers (`*_dir_*.png`) vont dans `captures/`, créé au début du scan.
- La colonne « Fichier » (CSV, Excel, `results.json`) donne le chemin relatif `captures/<nom>.png` :
  les liens et images du rapport HTML restent valides si l'on déplace le dossier du scan entier.
- Les scans déjà faits ne sont pas déplacés.
- Interface : la vignette de la dernière capture encode le chemin segment par segment
  (`files/captures/<nom>.png`).

Fichiers : `scan.go` (constante `capturesDir`), `gui.html`, README, CHANGELOG.

## [1.2.21] - 2026-12-02

### Corrigé
- **Criminal IP : le scan s'arrêtait sur `AttributeError: 'dict' object has no attribute 'lower'`**
  sans écrire le rapport HTML ni les exports. L'API renvoie parfois `domain_score` sous forme
  d'objet (`{"score": "Low", "score_num": 1, ...}`) et non de texte. Les champs du rapport de domaine
  et de l'analyse d'IP sont maintenant lus de façon tolérante : `domain_score` en texte, nombre,
  objet ou liste ; `url_phishing_prob`, `abuse_record*` en nombre, texte (« 72 % ») ou objet ;
  `domain_type` en texte, liste ou liste d'objets ; `score`, `issues`, `summary`, `classification`
  ignorés s'ils n'ont pas la forme attendue.
- En Go, le même cas ne plantait pas mais faisait échouer le décodage JSON : l'analyse Criminal IP
  du domaine était perdue (« json: cannot unmarshal object… »). Ajout de `cipNum`, `cipScore` lit
  objets et listes, `cipTypes` lit les listes d'objets ; test `TestCriminalIPLooseFields`.

Fichiers : `criminalip.go`, `criminalip_test.go`, CHANGELOG.

## [1.2.20] - 2026-11-18

### Ajouté
- **Export DefectDojo** : chaque scan écrit `defectdojo.json` au format « Generic Findings
  Import » (champs vérifiés contre la liste des champs acceptés par le parseur de DefectDojo,
  `dojo/tools/generic/json_parser.py`) :
  - une finding par CVE et par IP (Shodan InternetDB) et par CVE et technologie (NVD), avec la
    CVE, le lien NVD, KEV / CVSS / EPSS dans la description, le composant et sa version ;
    gravité : Critical (KEV ou CVSS ≥ 9), High (CVSS ≥ 7 ou EPSS ≥ 50 %), Medium (CVSS ≥ 4 ou sans
    score), Low ;
  - une finding par constat du « Top risques » (hors CVE), avec la section du rapport en
    `vuln_id_from_tool` et en étiquette ;
  - une finding par fichier exposé de gravité moyenne ou info ;
  - endpoints renseignés (URL, nom, IP ; IPv6 entre crochets) ; titre limité à 500 caractères ;
  - `unique_id_from_tool` stable d'un scan à l'autre et identique entre NetShot Go et Python,
    pour que la réimportation ferme ce qui a été corrigé.
- README : import par l'interface et par l'API (`import-scan`, `reimport-scan`).

Fichiers : `defectdojo.go` (nouveau), `defectdojo_test.go` (nouveau), `scan.go`, README, CHANGELOG.

## [1.2.19] - 2026-11-18

### Modifié
- **Plus aucun ajout automatique au scan par défaut** : une découverte n'est pas un périmètre.
  Les noms trouvés par l'empreinte cloud (autres domaines du tenant, fournisseur d'identité, pages
  SharePoint) et par les certificats sont **listés** dans le rapport (« Découvert(s), non
  scanné(s) », « Non scannés, à ajouter aux cibles s'ils sont dans le périmètre », avec la ligne de
  cibles à copier), dans `cloud.csv` / `discovery.csv` (type « découverte ») et dans
  `results.json` (`candidates`, `candidate`). Le journal le rappelle :
  « [découverte] N cible(s) découverte(s), non scannées … ».
- **`-add-discovered`** (et l'interrupteur « Ajouter les découvertes au scan », désactivé par
  défaut, dans Analyse passive) rétablit l'ajout, avec les mêmes garde-fous qu'avant (noms qui
  résolvent, exclusions, pages SaaS sur le 443 seulement et sans sondes actives).
- `-no-cloud-targets` est devenu sans effet (accepté pour les anciens scripts).

Vérifié : scan de démonstration avec une découverte simulée, listée sans être scannée par défaut,
scannée avec `-add-discovered`.

Fichiers : `scan.go`, `cloud.go`, `discover.go`, `main.go`, `gui.go`, `gui.html`, README, CHANGELOG.

## [1.2.18] - 2026-11-18

### Corrigé
- **Sortie de périmètre par crt.sh** : un scan d'une IP du réseau interne lisait son certificat
  (O=CENTRALE LILLE INSTITUT), cherchait ce nom dans crt.sh et **ajoutait au scan** les domaines
  trouvés, dont le site public hébergé chez un tiers (hébergement mutualisé) : le scan basculait
  sur une cible hors du périmètre demandé. Les domaines trouvés par nom d'organisation sont
  maintenant **listés dans le rapport, jamais scannés** (« à ajouter aux cibles s'il est dans le
  périmètre »). Seuls les noms des certificats qui appartiennent aux domaines déjà scannés sont
  encore ajoutés (aucun pour un scan d'IP seules).
- **Serveur SMTP pris pour un serveur FTP** : la règle générique « 220 » (salut FTP) passait avant
  les règles des serveurs de messagerie ; un Exim répondant « 220-… ESMTP Exim 4.100.1 » était
  affiché « FTP ». Les règles génériques passent désormais en dernier, avec une règle « SMTP »
  (220 + ESMTP / SMTP / mail) avant celle du FTP.
- Test : bannières Exim, SMTP générique et FTP.

Fichiers : `discover.go`, `recon.go`, `stealth_test.go`, README, CHANGELOG.

## [1.2.17] - 2026-11-16

### Modifié
- **Onglet DNS : serveur 1.1.1.1 par défaut** (au lieu des résolveurs du système) et liste des
  résolveurs publics connus, en IPv4 et en IPv6 : Cloudflare (1.1.1.1, 1.0.0.1,
  2606:4700:4700::1111 / ::1001), Google (8.8.8.8, 8.8.4.4, 2001:4860:4860::8888 / ::8844),
  Quad9 filtrant et sans filtrage (9.9.9.9, 149.112.112.112, 9.9.9.10, 2620:fe::fe, 2620:fe::10),
  OpenDNS (208.67.222.222, 208.67.220.220, 2620:119:35::35), AdGuard sans filtrage
  (94.140.14.140, 2a10:50c0::1:ff), FDN (80.67.169.12, 2001:910:800::12), Mullvad (194.242.2.2,
  2a07:e340::2), et « Système » pour les résolveurs de la machine. champ Serveur avec une liste de suggestions (datalist) ; une valeur « 1.1.1.1 (Cloudflare) » collée est aussi acceptée ; toute autre adresse
  reste possible (10.0.0.1, [2001:db8::1]:5353). Les résolveurs filtrants sont signalés : ils
  peuvent masquer la réponse d'un domaine malveillant.
- La ligne de commande garde les résolveurs du système par défaut.

Fichiers : `gui.go`, `gui.html`, `stealth_test.go`, CHANGELOG.

## [1.2.16] - 2026-11-16

### Ajouté
- **Mode furtif** (`-stealth`), pour tester la détection du client (IDS, WAF, SOC) lors d'un
  audit autorisé :
  - 1 vérification à la fois ; pause aléatoire avant chaque connexion TCP (`-stealth-delay`,
    3-8 s par défaut, « 5 » pour une pause fixe), interrompue aussitôt par « Arrêter » ;
  - hôtes et ports testés dans un ordre aléatoire (pas de balayage séquentiel d'un hôte) ;
  - pause entre deux pages au moins égale à la pause maximale ;
  - User-Agent Chrome Windows ordinaire au lieu de celui du navigateur sans interface
    (« HeadlessChrome », vérifié sur un serveur de test), aucun User-Agent de robot ;
  - coupés : dossiers, fichiers sensibles, sonde WAF, UDP, analyse TLS, parité IPv6, lecture des
    certificats des cibles ; le journal liste ce qui a été coupé ;
  - inchangés : les recherches qui ne touchent pas la cible (enrichissement, réputation, empreinte
    cloud, crt.sh, RDAP) ;
  - durée estimée des tests de ports dans le journal ; confirmation demandée au-delà de 2 h.
- Interface : panneau « Mode furtif » au-dessus d'Analyse passive, avec le champ de pause ; les options coupées sont grisées.
- Tests : lecture du délai (plage, valeur fixe, valeurs refusées), tirage dans la plage, options rendues furtives.

Fichiers : `stealth.go` (nouveau), `stealth_test.go` (nouveau), `scan.go`, `main.go`, `gui.go`, `gui.html`, README, CHANGELOG.

## [1.2.15] - 2026-11-16

### Corrigé
- **« Ouvrir le dossier » grisé pendant le scan** : le dossier du scan est créé dès le lancement et
  le bouton est actif tout de suite, pour regarder les captures au fur et à mesure. Il reste actif
  après un scan arrêté. « Ouvrir le rapport » s'active à la fin, quand le rapport est écrit.
- Sous Windows, un dossier est ouvert avec l'Explorateur (au lieu de `url.dll,FileProtocolHandler`,
  qui ignore parfois les dossiers), et tout chemin est rendu absolu avant d'être ouvert.

Fichiers : `gui.go`, `gui.html`, CHANGELOG.

## [1.2.14] - 2026-11-16

### Corrigé
- **Scan bloqué après « [cloud] empreinte cloud et SaaS de … »** : avant le scan, chaque domaine
  était examiné l'un après l'autre (3 types DNS, 6 noms standard suivis de CNAME en CNAME, puis
  3 requêtes Microsoft de 15 s de délai chacune). Sur un réseau filtré (résolveurs lents, Microsoft
  injoignable, proxy), cela pouvait durer plusieurs minutes sans rien écrire au journal. Désormais :
  - tous les domaines et toutes leurs requêtes partent **en parallèle** ;
  - l'ensemble a un **budget de 60 s** : au-delà, le scan démarre quand même et le journal indique
    « pas de réponse en 60 s (réseau filtré ?), empreinte incomplète » pour les domaines en retard ;
  - le journal affiche une ligne **par domaine terminé** (services reconnus, tenant Microsoft) ;
  - délai des requêtes Microsoft ramené de 15 à 10 s ;
  - le bouton « Arrêter » interrompt l'attente aussitôt.
- Test : point d'accès Microsoft qui ne répond jamais, découverte rendue en 2 s (budget de test).

Fichiers : `cloud.go`, `cloud_test.go`, CHANGELOG.

## [1.2.13] - 2026-11-16

Aucune modification côté Go : version alignée sur NetShot Python (boutons d'user agent à leur
largeur naturelle, comme les pastilles de l'interface Go).

## [1.2.12] - 2026-11-16

Aucune modification côté Go : version alignée sur NetShot Python (boutons d'user agent plus
compacts et journal plus haut dans l'interface tkinter ; ceux de l'interface Go sont déjà des
pastilles compactes).

## [1.2.11] - 2026-11-16

### Corrigé
- **crt.sh par organisation** : une grande organisation peut avoir des milliers de domaines
  certifiés ; ils étaient tous résolus un par un avant le scan (plusieurs minutes) et listés dans
  le rapport. 100 domaines nouveaux au plus sont maintenant examinés, résolus en parallèle
  (16 à la fois) et listés ; le journal indique combien ont été laissés de côté.

Les autres corrections de cette version (défilement de la colonne d'options, hauteur du journal,
bouton « Arrêter ») concernent l'interface Python ; l'interface Go défilait déjà et s'arrêtait
déjà avec l'annulation du scan.

Fichiers : `discover.go`, CHANGELOG.

## [1.2.10] - 2026-11-15

### Ajouté
- **Noms des certificats** (`-no-pivot` pour désactiver) : avant le scan, le certificat servi sur
  le port 443 de chaque cible (300 au plus) est lu ; les noms SAN des domaines de l'organisation
  (domaines scannés et domaines du tenant) sont ajoutés au scan s'ils résolvent.
- **crt.sh par organisation** : le nom d'organisation (O=) de ces certificats, hors CDN,
  hébergeurs, clouds et autorités (Cloudflare, Amazon, Google, Microsoft, OVH…), est cherché dans
  crt.sh (`?O=`, certificats non expirés, 3 noms au plus) ; les domaines certifiés au même nom
  sont ajoutés au scan (25 au plus, ceux qui résolvent).
- **Blocs d'IP de l'organisation** : RDAP des IP publiques trouvées (40 au plus, IP cloud
  exclues) ; un bloc est retenu si son nom, son titulaire ou ses remarques contiennent un terme
  de l'organisation (organisation des certificats, marque du tenant, premier label des domaines),
  et s'il n'est pas plus large qu'un /16. Listé avec les IP déjà scannées et la ligne de cibles à
  copier ; **jamais scanné** sans accord du client.
- **Services UDP** (`-udp`, test actif, inactif par défaut) : sur chaque IP cible (256 au plus),
  DNS (requête récursive : résolveur ouvert = gravité haute), NTP, SNMP (découverte SNMPv3 RFC
  3414, aucune communauté essayée ; exposé = moyenne), IKE v1 Main Mode, OpenVPN
  (HARD_RESET_CLIENT_V2), SSDP (M-SEARCH, en-tête SERVER relevé ; exposé = moyenne). Deux essais
  de 2 s par sonde. Non lancé à travers un proxy.
- **Parité IPv4 / IPv6** (`-no-ipv6-parity` pour désactiver) : les ports scannés des noms
  double pile (50 au plus) sont essayés sur leur première IPv4 et leur première IPv6 ; un port
  ouvert seulement en IPv6 est signalé (gravité haute). Sauté, avec une note, si le poste n'a pas
  d'accès IPv6 ou passe par un proxy.
- **Code public GitHub** (clé `github`) : recherche de code de 3 domaines de l'organisation au
  plus, seule puis avec password / secret / token / apikey, 7 s entre deux requêtes ; dépôt,
  fichier et lien relevés, fichiers non téléchargés. Jeton refusé ou limite atteinte : arrêt avec
  une note.
- **Top risques** en tête du rapport : KEV, EPSS ≥ 50 %, fuites LeakIX, fichiers sensibles
  critiques ou élevés, secrets JavaScript, pages de débogage, interfaces d'administration, listes
  de fichiers ouvertes, TLS noté F ou T, prise de contrôle de sous-domaine, réputation critique ou
  haute, UDP risqué, ports IPv6 seuls, code public citant un secret. 10 premiers constats,
  identiques regroupés ; liste complète dans `risks` de `results.json`.
- **API documentées** : `swagger/v1/swagger.json`, `api/swagger.json`, `api/openapi.json`,
  `openapi.yaml`, `swagger.yaml`, `api-docs` ajoutés à `files.txt` (71 fichiers).
- Sorties : sections « Découverte élargie », « Services UDP », « Parité IPv4 / IPv6 », « Code
  public (GitHub) » ; `discovery.csv` ; onglet « Découverte » ; clés `discovery` et `risks` de
  `results.json`. Clé `github` dans l'onglet Clés. interrupteurs « Découverte élargie » et « Parité IPv4 / IPv6 » (Analyse passive), « Services UDP » (Tests actifs) ; options un peu plus serrées pour tenir dans la colonne.
- Tests : paquets UDP (longueurs SNMP BER et IKE), lecture DNS (résolveur ouvert ou non) et SSDP,
  termes d'organisation et organisations ignorées, recherche GitHub (jeton refusé, résultats),
  Top risques et sections ; scan de démonstration avec de faux services DNS et SSDP locaux.

### Modifié
- `-no-cloud-targets` empêche maintenant tout ajout au scan (cloud, certificats, crt.sh).
- L'empreinte cloud expose les domaines de l'organisation (`org_domains`) utilisés par la
  découverte élargie et la recherche GitHub.

Non vérifié en conditions réelles : crt.sh, RDAP et l'API GitHub ne sont pas joignables depuis
l'environnement de développement.

Fichiers : `discover.go` (nouveau), `risks.go` (nouveau), `discover_test.go` (nouveau), `scan.go`, `main.go`, `gui.go`, `gui.html`, `report.go`, `export.go`, `cloud.go`, `keys.go`, `files.txt`, `webinfo_test.go`, README, CHANGELOG.

## [1.2.9] - 2026-11-15

### Corrigé
- **Périmètre des pages SaaS ajoutées par l'empreinte cloud** (`xxx.sharepoint.com`,
  `xxx-my.sharepoint.com`, fournisseur d'identité hébergé chez un tiers) : elles recevaient la
  recherche de dossiers (`-dirs`), de fichiers sensibles (`-files`) et la sonde WAF
  (`-waf-probe`) quand ces options étaient activées, c'est-à-dire des requêtes actives sur
  l'infrastructure de Microsoft ou de l'éditeur. Elles n'ont plus que la capture et l'analyse
  passive.

### Précisé
- Les domaines de l'organisation ajoutés au scan (autres domaines du tenant, fournisseur
  d'identité de l'organisation) passent par tout le scan habituel, dossiers, fichiers sensibles et
  sonde WAF compris quand ces options sont activées (README).

Fichiers : `scan.go`, README, CHANGELOG.

## [1.2.8] - 2026-11-15

### Ajouté
- **Empreinte cloud et SaaS** de l'organisation scannée, passive et sans clé, sur les domaines
  enregistrables des noms scannés (5 au plus, les plus fréquents ; domaines internes `.lan`,
  `.local`, `.corp`… exclus) :
  1. **Tenant Microsoft 365 / Entra ID** : configuration OpenID de `login.microsoftonline.com`
     (ID du tenant, région), `getuserrealm.srf` (authentification gérée ou fédérée, fournisseur
     d'identité et nom de marque), Autodiscover d'Exchange Online `GetFederationInformation`
     (autres domaines du tenant et nom `xxx.onmicrosoft.com`). **Google Workspace** d'après les MX.
  2. **SaaS, PaaS et IaaS** reconnus par ~190 signatures : TXT de vérification, `include:` du SPF,
     MX, NS, et CNAME de chaque nom scanné ainsi que de `autodiscover`, `lyncdiscover`, `sip`,
     `enterpriseregistration`, `enterpriseenrollment` et `www` de chaque domaine.
  3. **IP publiques rattachées** à AWS (`ip-ranges.json`), Azure (Service Tags, lien lu sur la page
     de téléchargement Microsoft), Google Cloud (`cloud.json`) et Cloudflare : fournisseur, service,
     région, plage la plus précise. Plages gardées 7 jours dans le cache utilisateur
     (`netshot/cloud-ranges`), copie périmée utilisée si le téléchargement échoue.
  4. **CNAME orphelins** : le contrôle de prise de contrôle de sous-domaine tourne aussi quand
     l'analyse des pages est désactivée ; ses résultats apparaissent dans l'empreinte (« CNAME
     orphelin », gravité haute).
  5. Section « Empreinte cloud et SaaS » en tête du rapport, `cloud.csv`, onglet « Cloud et SaaS »
     de `results.xlsx`, clé `cloud` de `results.json`.
- **Ajout automatique au scan** de ce qui est découvert, avant le début du scan : les autres
  domaines du tenant (25 au plus, `*.onmicrosoft.com` exclus) et le fournisseur d'identité quand
  il appartient à l'organisation, sur tous les ports demandés ; les pages SaaS du tenant
  (`xxx.sharepoint.com`, `xxx-my.sharepoint.com`, fournisseur d'identité hébergé chez un tiers)
  sur le port 443 seulement. Seuls les noms qui résolvent sont ajoutés ; le fichier d'exclusions
  s'applique ; la barre de progression compte ces cibles.
- Options `-no-cloud` et `-no-cloud-targets` ; interrupteur « Empreinte cloud et SaaS » dans Analyse passive.
- Tests : signatures (TXT, SPF, MX, NS, CNAME), lecture Autodiscover, faux serveur Microsoft
  (tenant fédéré, domaine sans tenant), plage la plus précise, lien des Service Tags (échappé
  JSON ou non), fin d'empreinte (IP, CNAME orphelin, section, lignes CSV).

### Choix
- Aucun nom de bucket S3 ni de compte de stockage Azure n'est deviné : ce serait sonder des
  ressources qui n'appartiennent peut-être pas au client.

Non vérifié en conditions réelles : les services Microsoft et les listes de plages ne sont pas
joignables depuis l'environnement de développement ; formats suivis : documentation publique des
fournisseurs et méthode AADInternals pour Autodiscover.

Fichiers : `cloud.go` (nouveau), `cloud_test.go` (nouveau), `scan.go`, `main.go`, `gui.go`, `gui.html`, `report.go`, `export.go`, README, CHANGELOG.

## [1.2.7] - 2026-11-14

### Ajouté
- **Criminal IP** dans la réputation (clé `criminalip`, compte gratuit : 50 consultations d'IP et
  100 analyses de domaine par mois) :
  - **domaine** : analyse « lite » (`/v1/domain/lite/scan`, suivi de `/progress`, puis `/report`)
    du domaine enregistrable le plus scanné : score du domaine, catégorie (malware, phishing…),
    probabilité de phishing, faux lien https, punycode, IP liées signalées. Le résultat va sur la
    ligne du domaine, créée si le domaine lui-même n'a pas été scanné. Abandon après 3 min.
  - **IP** : `/v1/feature/ip/suspicious-info` sur les IP publiques qui portent le plus de services :
    score entrant et sortant, VPN / Tor / proxy / scanner / Snort, nombre de signalements d'abus.
    Chaque IP a sa propre ligne « Réputation », avec les noms scannés qui y pointent.
  - Plafonds par scan pour ne pas vider le quota : `-criminalip-ips` (5 par défaut) et
    `-criminalip-domains` (1 par défaut), 0 = aucun ; deux champs « Criminal IP : IP » et « Criminal IP : domaines » dans Réglages avancés.
  - Le journal annonce le nombre de domaines et d'IP vérifiés et celles laissées de côté par le
    plafond. Clé refusée (401) ou crédits épuisés (403 / 429) : arrêt immédiat des appels.
  - Jamais d'IP interne ni de nom pointant vers une IP interne envoyé à Criminal IP.
  - Clé `criminalip` ajoutée à l'onglet Clés (lien vers la page du compte où la copier).
- Tests : faux serveur Criminal IP (scores en mot ou en chiffre, classification, plafonds, IP
  internes jamais envoyées, clé refusée).

### Modifié
- Niveaux de réputation : un score Criminal IP « Critical » ou un domaine classé malware / phishing
  donne **critique** ; « Dangerous », un phishing probable à 70 % ou plus ou un faux lien https
  donnent **haute** ; « Moderate » donne **moyenne**. Le niveau retenu est le plus grave des sources.
- Rapport : la section Réputation compte « signalé(s) » (noms et IP) et la colonne devient
  « Nom / IP ». `reputation.csv` gagne les colonnes `criminalip` et `names` ; l'onglet
  « Réputation » de `results.xlsx` gagne « Criminal IP » et « Noms de l'IP ».
- README : ligne Criminal IP dans le tableau des sources de réputation, options `-criminalip-ips`
  et `-criminalip-domains`, nouveaux niveaux.

Non vérifié en conditions réelles : l'API Criminal IP n'est pas joignable depuis l'environnement de
développement ; le format des réponses suit le plugin officiel Criminal IP (Volatility3) et les
intégrations publiques. Premier scan avec la clé : vérifier le journal `[criminalip]`.

Fichiers : `criminalip.go` (nouveau), `criminalip_test.go` (nouveau), `reputation.go`, `scan.go`, `main.go`, `gui.go`, `gui.html`, `keys.go`, `export.go`, README, CHANGELOG.

## [1.2.6] - 2026-11-14

### Retiré
- **Réputation des noms** : VirusTotal et Google Safe Browsing ne sont plus interrogés. La
  vérification repose sur les résolveurs DNS filtrants (Quad9, Cloudflare 1.1.1.2, OpenDNS,
  AdGuard, sans clé) et sur URLhaus (clé `abusech`). Raisons : l'API publique VirusTotal interdit
  l'usage commercial (audits facturés) et ralentissait le scan (15 s entre deux noms, 8 noms max) ;
  Safe Browsing demandait un projet Google Cloud pour peu de gain par rapport à URLhaus.
- Clé `safebrowsing` retirée de l'onglet Clés et de la liste des services acceptant une clé (une
  valeur déjà présente dans `keys.json` est simplement ignorée).
- Colonnes `virustotal`, `vt_malicious` et `safe_browsing` retirées de `reputation.csv` ; colonnes
  « VirusTotal » et « Safe Browsing » retirées de l'onglet « Réputation » de `results.xlsx` ; champs
  correspondants retirés du JSON.

### Modifié
- Niveaux de réputation : **critique** = URL malveillante encore en ligne selon URLhaus ; **haute** =
  bloqué par un résolveur de sécurité ou nom connu d'URLhaus ; **info** = bloqué seulement par
  AdGuard. Le niveau « moyenne » (suspect VirusTotal) n'est plus produit.
- Le journal indique « URLhaus ignoré (pas de clé abusech) » quand la clé manque.
- Libellés mis à jour : case « Réputation des noms » (« Listes de blocage DNS, URLhaus »), aide de
  `-no-reputation`, README.
- La clé `virustotal` reste utilisée par la source de sous-domaines VirusTotal (inchangée, optionnelle).

Fichiers : `reputation.go`, `export.go`, `keys.go`, `main.go`, `scan.go`, `gui.html`, `pagecheck_test.go`, README, CHANGELOG.

## [1.2.5] - 2026-11-14

### Modifié
- **Rapport HTML** : les captures ne s'empilent plus une par ligne. Chaque service (hôte:port)
  devient une vignette, et les vignettes remplissent la largeur de la page en grille (4 par ligne
  en 1440 px, moins sur un écran étroit). Un service capturé avec plusieurs user agents garde une
  ligne entière pour comparer ses captures côte à côte. Toutes les vignettes ont la même hauteur
  (capture en 16:9, recadrée depuis le haut ; clic pour l'image entière). Les filtres, la
  recherche et « masquer les doublons » fonctionnent comme avant.
- **Dossier d'un scan lancé depuis l'interface** : `scan_<domaine>_<date>` au lieu de
  `scan_<date>`, par exemple `scan_guifort.ovh_20261114_095743`. Le domaine est celui que partagent
  tous les noms de la liste (suffixes comme `.co.uk` ou `.gouv.fr` pris en compte). Avec une seule
  cible, c'est la cible elle-même (`scan_10.0.0.0-24_…`, `scan_AS3215_…`). Avec des cibles sans
  domaine commun, le nom reste `scan_<date>`. En ligne de commande, `-o` donne toujours le dossier.
- Captures du README refaites (`docs/netshot-go-scan-v125.png`, `docs/netshot-go-rapport-v125.png`).

### Fichiers
- `cmd/netshot/report.go` (grille des vignettes), `cmd/netshot/gui.go` (`scanFolderName`,
  `scanLabel`, `registrableDomain`), `cmd/netshot/pagecheck_test.go` (test du nom de dossier),
  `cmd/netshot/version.go`, `README.md`, `docs/`.

### Tests
- `go vet`, `go test` (7 cas de nommage du dossier).
- Rapports générés et ouverts dans Chrome headless : 6 services avec 1 user agent (grille), et
  2 services avec 2 user agents (une ligne par service). Scan lancé depuis l'interface : dossier
  `scan_demo.lan_…` créé.

## [1.2.4] - 2026-11-14

### Modifié
- Bas de la fenêtre : le journal et la dernière capture ne sont plus deux onglets. Ils sont
  côte à côte sur une ligne, en deux colonnes égales (journal à gauche, capture à droite), et
  restent visibles en permanence sur tous les onglets sauf Whois. Le point « nouvelle capture »
  disparaît, devenu inutile.
- Fenêtre étroite (moins de 760 px) : les deux panneaux s'empilent ; la zone des cibles garde
  180 px de haut au lieu de se réduire à rien (défaut de la 1.2.1).
- Captures du README refaites (`docs/netshot-go-scan-v124.png`, `docs/netshot-go-rapport-v124.png`).

### Fichiers
- `cmd/netshot/gui.html` (CSS du bas de page, balisage, JavaScript des anciens onglets retiré),
  `cmd/netshot/version.go`, `README.md`, `docs/`.

### Tests
- `go vet`, `go test` ; interface ouverte dans Chrome headless en 1440×900 et 700 px de large,
  onglets Scan et DNS, scan complet de l'intranet de démonstration ; aucune erreur JavaScript.

## [1.2.3] - 2026-11-13

Nouveau logo « radar », choisi parmi les six pistes proposées.

### Modifié
- Logo : carré arrondi en dégradé bleu → cyan, trois cercles de radar, secteur de balayage cyan,
  ligne de balayage et trois points blancs (les services trouvés). Il remplace la fenêtre de
  navigateur et les repères de capture.
- Petites tailles : sous 48 px, traits et points plus épais et cercle intérieur supprimé, pour
  rester lisible dans la barre des tâches et en favicon.
- `tools/mkicon` dessine le radar (toujours sans dépendance) et prend une option
  `-variant python -out <dossier>` qui produit `icon.png` (256 px) et `icon-32.png` (32 px) aux
  couleurs de la version Python (indigo, balayage ambre).
- Fichiers régénérés : `cmd/netshot/icon.png` (favicon de l'interface et logo du rapport),
  `cmd/netshot/rsrc_windows_amd64.syso` (icône de l'exe), `assets/icon.ico` (16 à 256 px).
- Captures du README refaites sur un intranet de démonstration cohérent : deux sites
  (`intranet.demo.lan` avec page de connexion, `wiki.demo.lan`), http redirigé vers https,
  certificat ECDSA P-256 valable un an signé par une autorité interne de confiance, TLS 1.2
  (suites AEAD seulement) et 1.3, PQC, HSTS et en-têtes de sécurité : note A+. Onglet Scan
  après la capture, et capture du rapport HTML du même scan. Fichiers renommés
  (`docs/*-scan-v123.png`, `docs/*-rapport-v123.png`) pour que GitHub ne montre plus l'ancienne image en cache.

### Fichiers
- `tools/mkicon/main.go`, `cmd/netshot/icon.png`, `cmd/netshot/rsrc_windows_amd64.syso`,
  `assets/icon.ico`, `cmd/netshot/version.go`, `README.md`, `docs/netshot-go.png`.

### Tests
- `go vet` ; icônes générées et vérifiées de 16 à 256 px sur fond clair et sombre ; interface
  ouverte dans Chrome headless.
- Non vérifié : l'icône de l'exe dans l'Explorateur Windows (compilation Windows non faite ici).

## [1.2.2] - 2026-11-13

Refonte de l'interface, étape 2 : les autres onglets prennent le style de l'onglet Scan (même
étape que la version Python 1.2.2).

### Modifié
- Titres d'onglet (Domaine, DNS, Whois, Certificats, Leaks, Clés API) avec leur icône au trait.
- Chaque onglet occupe toute la hauteur ; tant qu'il n'y a pas de résultat, un encadré explique ce
  qui s'affichera (Domaine, DNS, Whois, Certificats, Leaks). Fini le grand vide sous le formulaire.
- **Domaine** : sources en boutons à cocher ; une source dont la clé manque est en pointillés,
  avec une icône de clé à la place de l'emoji 🔑.
- **DNS et Whois** : constats en pastilles colorées (orange = point d'attention, vert = bon point,
  gris = neutre) ; les signes ⚠ / ✓ sont remplacés par la couleur.
- **Tableaux** : en-têtes en petites capitales, ligne surlignée au survol.
- **Clés API** : une grille nom / état (« configurée » en vert, « absente ») / champ / lien
  (« obtenir une clé » ou « compte »).
- Les aides ne coupent plus les mots en plein milieu.
- Statut initial de la barre d'action : « Prêt. » (le nombre d'UA est affiché à côté de la liste).
- Capture du README mise à jour.

### Corrigé
- Onglet DNS : erreur JavaScript quand un domaine ne renvoie aucun enregistrement (liste vide
  renvoyée en `null`).

### Fichiers
- `cmd/netshot/gui.html`, `version.go`, `README.md`, `docs/netshot-go.png`.

### Tests
- `go vet`, `go test`.
- Chaque onglet ouvert dans Chrome headless (thème clair et sombre), requête DNS lancée depuis
  l'interface, scan complet sur une page locale ; aucune erreur JavaScript.

## [1.2.1] - 2026-11-13

Refonte de l'interface, étape 1 : en-tête et onglet Scan, d'après la maquette validée (même
organisation que la version Python 1.2.1).

### Modifié

**En-tête**
- Onglets dans une barre segmentée, avec des icônes au trait à la place des emojis ; compteurs en
  pastille (sans parenthèses) sur Scan, Certificats, Leaks et Clés API.
- Bouton « Quitter » discret (contour rouge, plein seulement au survol).
- Sélecteur de thème raccourci (« Auto (Windows) », « Clair »…) avec une icône palette.

**Onglet Scan**
- Colonne de gauche : cibles avec un compteur (entrées et estimation du nombre d'adresses des plages
  CIDR, « + AS » si un AS est présent), aide sous la zone, ports avec préréglages en boutons
  (Défaut, Web étendu, Services non web, Web + services ; le bouton actif suit le contenu du
  champ), user agents en boutons à cocher avec compteur et sélection rapide.
- Colonne de droite, options en groupes avec interrupteurs :
  - **Analyse passive** (bleu) : enrichissement, réputation des noms, certificats TLS, URL sur les
    captures ;
  - **Tests actifs** (orange, badge « requêtes en plus ») : dossiers courants, fichiers sensibles,
    présence d'un WAF, avec le nombre de requêtes par service ;
  - **Réglages avancés** et **Périmètre et proxy** repliés, avec un résumé sur une ligne mis à jour
    en direct.
- Barre d'action toujours visible sous l'onglet : Lancer le scan, Arrêter, progression fine,
  Ouvrir le dossier, Ouvrir le rapport. Avant, elle pouvait sortir de l'écran (1440×900).
- Journal et dernière capture dans un seul panneau à deux onglets, plus compact ; un point signale
  une capture pas encore vue. Les autres onglets n'affichent que le journal, comme avant.

**Réputation des noms**
- Interrupteur séparé de l'enrichissement dans l'interface (champ `reputation` de `/api/start`).
- Nouvelle option `-no-reputation` ; `-no-enrich` coupe toujours les deux.
- Sans enrichissement, les noms sont résolus par le résolveur du système pour écarter ceux qui
  pointent vers une IP interne (aucun appel à un tiers pour ça).

### Fichiers
- `cmd/netshot/gui.html` (CSS, en-tête, onglet Scan, barre d'action, panneau journal / capture,
  JavaScript : compteurs, préréglages, résumés, onglets du bas).
- `cmd/netshot/scan.go` (`Options.Reputation`), `gui.go` (champ `reputation`), `main.go`
  (`-no-reputation`), `reputation.go` (`resolveHosts`), `version.go`, `README.md`.

### Tests
- `go vet`, `go test`.
- Interface ouverte dans Chrome headless (1440×900, 1280×720, thèmes clair, sombre et Terminal),
  aucune erreur JavaScript ; scan lancé depuis l'interface sur une page locale : progression,
  rapport, aperçu de capture et point de nouvelle capture vérifiés.

## [1.2.0] - 2026-11-13

Ajout des contrôles de [web-check](https://web-check.xyz/checks) qui manquaient à NetShot, sans passer
par l'API web-check (encore en développement) : tout est fait localement ou auprès des sources
d'origine. Même fonctionnement que la version Python 1.2.0.

### Ajouté

**Contenu mixte et SRI** (analyse des pages, active par défaut)
- Liste des ressources (`script`, `link`, `img`, `iframe`, `audio`, `video`, `source`, `embed`,
  `track`, `object`) et des formulaires en `http://` sur une page HTTPS, lue dans le DOM de la page
  déjà chargée. Aucune requête de plus.
- Liste des scripts et feuilles de style d'un autre site chargés sans attribut `integrity` (SRI).
- Les deux constats s'ajoutent aux « Constats en-têtes » (`contenu mixte : N ressource(s)…`,
  `SRI absent : N script(s)…`).

**Traqueurs et tiers** (analyse des pages, active par défaut)
- Environ 80 domaines connus classés par catégorie : mesure d'audience, publicité, réseaux sociaux,
  analyse comportementale, gestionnaire de balises, consentement, polices (Google Fonts), vidéo,
  chat, monitoring, anti-robot.
- Liste des hôtes tiers appelés par la page (balises du DOM et Resource Timing), 100 au plus.

**WAF / CDN de protection**
- Détection passive dans les en-têtes et les cookies de chaque page : Cloudflare, Akamai, Imperva /
  Incapsula, Sucuri, F5 BIG-IP ASM, AWS WAF, AWS CloudFront, Azure Front Door, Azure Application
  Gateway, FortiWeb, Barracuda, Citrix NetScaler AppFirewall, ModSecurity, Fastly, DDoS-Guard,
  Wallarm, Reblaze, Radware. Le WAF trouvé s'affiche dans le journal (`WAF …`).
- `-waf-probe` (désactivé par défaut, test **actif**) : une requête normale puis une requête avec une
  chaîne inoffensive qui ressemble à une attaque (`<script>`, `' OR '1'='1`, `../`) dans le paramètre
  `netshot_waf_test`. Un code 400 / 403 / 406 / 418 / 429 / 501 / 503 / 999 différent de la page
  normale, ou une page de blocage reconnue (Cloudflare, Imperva, Akamai, AWS, F5, ModSecurity,
  Sucuri, FortiWeb, Barracuda, NetScaler, Wordfence, NAXSI, Wallarm, DDoS-Guard), donne
  `bloqué (403 au lieu de 200) : <produit>`. Respecte `-d` et le proxy.
- Interface : case « Tester la présence d'un WAF (requête de test) ».

**Réputation des noms** (avec l'enrichissement, `-no-enrich` la coupe)
- Résolveurs DNS filtrants, sans clé : Quad9 (malware / phishing), Cloudflare 1.1.1.2 (malware),
  OpenDNS (phishing), AdGuard DNS (publicité / traqueurs). Un nom qui résout chez 1.1.1.1 (ou
  9.9.9.10) mais que le résolveur filtrant bloque (NXDOMAIN, `0.0.0.0`, `127.0.0.1`, IP de page de
  blocage) est signalé. Si le port 53 sortant est filtré, le journal le dit.
- URLhaus (abuse.ch), nouvelle clé gratuite `abusech` : URL malveillantes connues sur le nom, nombre
  encore en ligne, type de menace, présence dans Spamhaus DBL et SURBL.
- VirusTotal (clé `virustotal` existante) : moteurs qui classent le domaine malveillant ou suspect.
  Limité aux 8 premiers noms, une requête toutes les 15 s (API gratuite : 4 / minute).
- Google Safe Browsing, nouvelle clé gratuite `safebrowsing` : malware, hameçonnage, logiciel
  indésirable sur les URL capturées (une seule requête pour 500 URL).
- Seuls les noms publics partent : un nom qui pointe vers une IP interne n'est jamais envoyé.
- Niveau par nom : critique, haute, moyenne, info (voir README).

**DKIM** (`-dns` et onglet DNS)
- 32 sélecteurs courants interrogés (`google`, `selector1`, `selector2`, `k1`, `s1`, `mailjet`,
  `brevo1`, `protonmail`, `fm1`…), y compris via le CNAME de Microsoft 365.
- Nouveaux constats : `✓ DKIM publié (sélecteur(s) : …)`, `DKIM non trouvé parmi 32 sélecteurs
  courants` (seulement si le domaine a un MX ou un SPF), `Clé DKIM révoquée (p= vide)`.

**Rapport et exports**
- Rapport : section « Réputation » en tête, sections « WAF / CDN de protection », « Contenu mixte et
  SRI » et « Traqueurs et tiers » après les en-têtes de sécurité.
- `results.csv` : nouvelles colonnes `waf`, `waf_probe`, `mixed_content`, `no_sri`, `trackers`,
  `third_party_hosts`.
- `results.json` : nouveaux champs par service (`waf`, `waf_probe`, `mixed_content`, `no_sri`,
  `trackers`, `third_party_hosts`) et nouvelle clé `reputation`.
- `results.xlsx` : nouveaux onglets « WAF, SRI, traqueurs » et « Réputation ».
- Nouveau fichier `reputation.csv`.

### Modifié
- `-no-enrich` coupe aussi la réputation des noms ; la case de l'interface s'appelle « Enrichir les
  IP, les versions et la réputation ».
- `-list-sources` décrit les sources de réputation.
- `detectTech` passe par une nouvelle fonction `detectWith(rules, …)` pour réutiliser le moteur de
  signatures avec les règles WAF, sans état partagé entre les workers.
- Version 1.2.0.

### Fichiers
- Nouveaux : `cmd/netshot/pagecheck.go`, `cmd/netshot/reputation.go`, `cmd/netshot/pagecheck_test.go`.
- Modifiés : `scan.go` (champs `Result`, option `WAFProbe`, appel des contrôles et de la réputation),
  `webinfo.go` (`detectWith`), `dns.go` (DKIM), `report.go`, `export.go`, `keys.go` (`abusech`,
  `safebrowsing`), `main.go` (`-waf-probe`), `gui.go`, `gui.html`, `version.go`, `README.md`.

### Tests
- `go test` : contenu mixte, SRI, traqueurs, WAF passif, DKIM (dont CNAME Microsoft 365 et clé
  révoquée), niveaux de réputation.
- Scan de bout en bout sur une page locale (HTTPS, Chrome headless) avec `-waf-probe` : WAF passif et
  actif, contenu mixte, SRI, traqueurs, sections du rapport, `results.json` et `results.xlsx`.
- Non testé en conditions réelles : les appels à Quad9 / Cloudflare / OpenDNS / AdGuard, URLhaus,
  VirusTotal et Safe Browsing (réseau de l'environnement de développement filtré).

## [1.1.0] - 2026-11-12

Portage des nouveautés de la version Python 1.1.0. Les options gardent la syntaxe Go (un seul
tiret : `-files`, `-proxy`…).

### Ajouté

**Analyse des pages** (active par défaut, `-no-analyze` pour la couper)
- Détection des technologies et de leur version : serveur, langage, CMS, framework, équipements
  (FortiGate, NetScaler, BIG-IP…), lus dans les en-têtes, les cookies, la balise `generator`, les
  scripts et le HTML.
- Recherche des CVE de chaque version dans NVD, classées avec CISA KEV, EPSS et CVSS. Seuls le
  produit et la version sont envoyés. Nouvelle clé optionnelle `nvd` pour aller plus vite.
- Hash du favicon, identique au filtre Shodan `http.favicon.hash`, avec un lien de recherche.
- Repérage des pages sensibles : `index-of` (liste de fichiers), `debug`, `default` (page par
  défaut), `admin`, `login`, `auth-http`.
- Regroupement des captures visuellement identiques (hash calculé en Go sur l'image), avec une case
  pour masquer les doublons. Une page sensible n'est jamais masquée.
- Contrôle des en-têtes de sécurité : HSTS, CSP, anti-clickjacking, `nosniff`, `Referrer-Policy`,
  version divulguée, cookies sans `Secure` / `HttpOnly` / `SameSite`, mot de passe envoyé en HTTP.

**Reconnaissance approfondie**
- `-files` : test d'environ 65 fichiers sensibles (`.env`, `.git/HEAD`, sauvegardes, `phpinfo`,
  `actuator/env`…), signature vérifiée pour écarter les pages 404 personnalisées. Liste intégrée à
  l'exe (`files.txt`) ou `-files-wordlist`.
- `-dirs` : test d'environ 95 dossiers courants et capture de ceux qui affichent une liste de
  fichiers. Liste intégrée (`dirs.txt`) ou `-dirs-wordlist`.
- Analyse du JavaScript chargé par les pages, récupéré dans le navigateur sans requête de plus :
  chemins d'API, URL internes, secrets masqués dans toutes les sorties.
- Lecture de `robots.txt`, `sitemap.xml` et `security.txt`.
- Détection des sous-domaines exposés à une prise de contrôle (CNAME vers un service cloud
  disparu).
- Lecture des bannières des services non web (SSH, FTP, SMTP, POP, IMAP, MySQL, Redis, VNC, RDP).
  La version trouvée part dans la recherche de CVE.
- Rappel des identifiants par défaut connus de chaque technologie trouvée. Rien n'est essayé.
- Préréglages de ports : `-p web`, `-p services`, combinables.

**Périmètre et proxy**
- `-exclude` et `-exclude-file` : les cibles hors périmètre ne sont jamais testées.
- `-proxy` : proxy HTTP (Burp, ZAP), avec mot de passe possible, ou SOCKS5. Le navigateur, les
  favicons, les dossiers et les fichiers passent par le proxy ; avec SOCKS5, le test des ports
  aussi. Edge envoie un peu de trafic Microsoft de fond par le proxy.

**Rapport et exports**
- Barre de filtres dans `report.html` : recherche libre, code HTTP, repère, technologie.
- Nouvelles sections en tête du rapport, comme la version Python.
- `results.xlsx` (un onglet par thème, filtres, en-tête figé) et `results.json`, avec la seule
  bibliothèque standard.
- `technologies.csv` et nouvelles colonnes dans `results.csv`.

**Interface graphique**
- Menu « Préréglages… » pour les ports.
- Cases « Tester les dossiers courants » et « Tester les fichiers sensibles ».
- Champs « Proxy » et « Hors périmètre ».

**Tests**
- Tests unitaires : MurmurHash3 (mêmes valeurs que Python), technologies, préréglages de ports,
  règles de fichiers, exclusions, JavaScript, bannières.

## [1.0.0] - 2026-11-12

Première version publiée sur GitHub.

### Contenu
- Exécutable unique Windows ou Linux, piloté par Edge ou Chrome déjà installé.
- Captures d'écran des services web trouvés sur des IP, plages CIDR, AS ou noms d'hôte, avec
  plusieurs user agents et comparaison des réponses.
- Sources passives de sous-domaines (logs CT, DNS passif, archives) et dictionnaire DNS.
- Outils DNS (comme dig), whois (RDAP et port 43), analyse TLS (comme sslscan), fuites de données
  (LeakCheck).
- Enrichissement des IP : Shodan, LeakIX, CISA KEV, EPSS.
- Interface graphique locale (127.0.0.1), thème clair ou sombre.

### Modifié
- `keys.json` est toujours à côté de l'exe. S'il manque, un modèle vide est créé ; un fichier
  existant n'est jamais écrasé. À l'enregistrement, seuls les champs remplis sont modifiés et
  l'ancien fichier est gardé en `keys.json.bak`.

### Retiré
- Reprise des clés depuis `%APPDATA%\netshot`.
