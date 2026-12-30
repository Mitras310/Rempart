# Rempart — antivirus local et souverain pour Windows 10/11

**Français** · [English](README.md)

> **Votre sécurité d'abord. Votre vie privée, toujours.**

Rempart est un antivirus / EDR **100 % local** : aucune télémétrie, aucun cloud, aucun certificat payant.
Il combine un moteur d'analyse multicouche et sept boucliers temps réel alimentés par la télémétrie du noyau Windows (ETW),
avec une interface claire et complète, de jour comme de nuit.

> **État du projet : pré-version, en cours de test.** Les versions publiées jusqu'ici ne sont pas signées : Windows affichera
> un avertissement à l'installation (voir [Signature du code](#signature-du-code)). Rempart fonctionne en complément de
> Windows Defender, pas à sa place. Interface en français ou en anglais (Paramètres > Interface > Langue), avec des
> signaux sonores discrets quand une menace est bloquée ou qu'une attaque est en cours (désactivables).

**Télécharger :** page [Releases](https://github.com/Mitras310/Rempart/releases). Le plus simple est l'installateur
`Rempart-<version>-Setup.exe` : il voit quelle version est déjà installée et propose d'installer, de mettre à jour, de
réparer ou de désinstaller. Le zip contient `Apercu-sans-installer.cmd` pour voir l'interface avec des données de
démonstration, sans rien installer.

![Tableau de bord de Rempart](docs/captures/tableau-de-bord.webp)

![Rempart pendant une attaque : les bastions touchés passent au rouge](docs/captures/attaque.webp)

![Pare-feu de Rempart](docs/captures/pare-feu.webp)

## Fonctionnalités

| Bouclier | Ce qu'il fait |
|---|---|
| **Protection des fichiers** | Analyse chaque fichier téléchargé, copié, créé ou renommé (tous les disques + clés USB) dès qu'il est entièrement écrit, avant qu'il puisse être ouvert. |
| **Contrôle des processus** | Met en pause chaque programme inconnu au lancement le temps de l'analyser (image + ligne de commande décodée), détecte Word→PowerShell, les faux `svchost.exe`, les tentatives d'arrêt de Rempart, et juge le comportement en cours d'exécution avec **Discernement** (ci-dessous). |
| **Anti-ransomware** | Fichiers leurres invisibles (Documents, Bureau, Images), détection noyau des renommages/suppressions massifs, tempêtes de changements d'extension, blocage de `vssadmin delete shadows` & co. |
| **Anti-espion** | Seul le navigateur propriétaire peut lire ses mots de passe et cookies ; protection des portefeuilles crypto, jetons Discord/Telegram, clés SSH, coffres DPAPI ; blocage du vol de la mémoire de LSASS (type Mimikatz) ; coupure réseau immédiate (anti-exfiltration). |
| **Protection des scripts** | Analyse en mémoire de tout ce qui passe par AMSI (PowerShell, VBScript, JScript, macros VBA, assemblages .NET chargés en mémoire) et des blocs PowerShell désobfusqués. |
| **Pare-feu intelligent** | Qui a le droit de sortir du PC et d'y entrer : modes, droits par programme, règles ordonnées, protections prêtes à l'emploi, listes d'adresses, sites, horaires, volumes (page **Pare-feu**). |
| **Démarrage automatique** | Surveille tout ce qui se lance avec Windows (clés Run, Winlogon, dossier Démarrage, tâches planifiées, services…) et annule les inscriptions malveillantes. |

**Moteur** : 84 règles intégrées (Aho-Corasick ASCII + UTF-16) **+ ~10 800 règles YARA** (interpréteur YARA intégré, sans
bibliothèque externe), analyse PE (empaqueteurs, entropie, importations d'injection, de keylogger, de rançongiciel…), analyse
d'obfuscation des scripts et **dépliage des scripts** (les scripts JScript, VBScript, PowerShell et Batch camouflés sont
dépliés dès leur arrivée — texte découpé, Base64, codes de caractères, fragments de variables — puis jugés sur ce qu'ils
feraient, avec les commandes cachées montrées dans l'alerte), archives ZIP et documents Office (macros, modèles distants, Follina), heuristiques de nom (double
extension, RTLO), marque du Web, et vérification Authenticode hors-ligne (signature intégrée et catalogues Windows).

### Les cerveaux : huit façons d'arriver à une décision

Chacun tourne sur votre PC, sans Internet, et a son interrupteur dans les *Paramètres*. Ils alimentent un seul centre de
décision, qui ouvre un dossier par lancement, regroupe les indices qui disent la même chose, vérifie les alibis, puis
autorise, met en pause ou arrête.

| Cerveau | Ce qu'il fait |
|---|---|
| **Détection par apprentissage automatique** | Juge chaque programme sur sa structure et explique ses raisons. Seul, il ne met en quarantaine que s'il est presque certain. |
| **Lecture des scripts** | Déplie les scripts déguisés (JScript, VBScript, PowerShell, Batch) et exécute les fichiers JavaScript dans un bac à sable fermé, sans Internet ni accès au PC, pour voir ce qu'ils essaient vraiment de faire. |
| **Fil d'attaque** | Relie les étapes d'un programme et de tout ce qu'il lance : reconnaissance, téléchargement, inscription au démarrage, accès aux mots de passe… |
| **Discernement** | Juge ce que les programmes se font entre eux pendant qu'ils tournent (ci-dessous). |
| **Mémoire du PC** | Retient les programmes que vous utilisez tous les jours et ce qui les lance, sur ce PC seulement. Le jamais vu pèse un peu plus, jamais assez pour agir seul. |
| **Vigilance** | Redouble d'attention aux moments à risque (archive téléchargée qu'on ouvre, installateur ou script téléchargé qu'on lance) et garde 7 jours l'origine de chaque fichier déposé. |
| **Gardien du réseau** | Regarde quels programmes inconnus vont sur Internet, à quel rythme ils rappellent et quels serveurs ils joignent. Dans cette version, il observe seulement : il note ce qu'il aurait fait et ne bloque rien de lui-même. |
| **Adaptation** | Règle l'effort de Rempart sur le PC : les sentinelles et les analyses complètes ralentissent pendant un jeu ou un film en plein écran, sur batterie ou quand la mémoire manque. La protection en temps réel et la détection ne changent pas. |

### Discernement : un jugement d'analyste

Pour chaque programme non approuvé (non signé, outil Windows souvent détourné…), Rempart tient un **dossier** :
qui il est (signature, dossier d'origine, ancienneté du fichier), ce qu'il fait pendant qu'il tourne (code exécuté hors de
tout fichier du disque, threads créés dans d'autres programmes, ouverture d'autres programmes avec droits d'écriture, code
malveillant connu en mémoire) et les conséquences (ce que le programme visé lance juste après). Les indices sont combinés
comme des probabilités indépendantes et pondérés par la réputation : un indice faible isolé ne déclenche **jamais** d'action,
seule leur concordance forge la certitude. Rempart met alors en pause ou arrête le programme, nettoie le programme visé, et
explique sa décision en clair (« … Conclusion : injection de code dans un autre programme (certitude 95 %) »).
`Rempart.Service.exe --behavior-audit` montre ce que ce jugement penserait des programmes qui tournent sur le PC, et
`--memsig-check` vérifie que les signatures de charges d'attaque en mémoire ne correspondent à aucun programme légitime.

### Menaces bloquées

La page **Menaces bloquées** liste tout ce que Rempart a bloqué, arrêté, isolé ou mis en pause (30 derniers jours), avec
une fiche par menace : explication en clair, ce que Rempart a observé, état actuel (quarantaine, fichier présent,
approuvé), signature, taille, empreinte. On peut en sélectionner une ou plusieurs et les **débloquer** (restauration de
quarantaine, mise en confiance, réseau rétabli), avec un avertissement renforcé pour les outils de Windows. Le bouton
« Voir sur VirusTotal » ouvre, à la demande, la page de l'empreinte dans le navigateur : Rempart lui-même n'envoie rien.

### Activité en direct : le gestionnaire des tâches de Rempart

Neuf onglets : **Processus** (groupes, arbre ou liste, une quarantaine de colonnes au choix), **Performances**, **Réseau**,
**Fichiers** (qui crée, modifie, renomme, supprime quoi), **Éclairs** (programmes qui n'ont vécu qu'un instant, invisibles dans
le Gestionnaire des tâches), **Services**, **Démarrage** (avec l'avis de Rempart), **Pilotes** et **Journal Rempart**. La liste
des processus vient directement du noyau, et Rempart la compare à d'autres sources pour débusquer un **processus caché**.

La recherche filtre vraiment : `cpu>20`, `mem>1go`, `signe:non`, `editeur:google`, `-signature:microsoft`, `cpu>5 ou reseau>100ko`…
(bouton **?**). Une recherche s'enregistre comme une **vue** (étoile) et se rappelle d'un clic ; colonnes, ordre, largeurs et tri
sont mémorisés. Clic droit ou panneau **Détails** : arrêter, mettre en pause, priorité, bloquer le réseau, analyser, dossier…
**Ctrl** maintenu fige le tableau. Les actions demandent un compte administrateur ; les processus vitaux de Windows et Rempart
sont refusés.

### Pare-feu

Page **Pare-feu** : cinq modes (Normal, Demander, Strict, Réseau local seulement, Hors ligne), chacun permanent ou pour un temps ;
réglages tout prêts ; droits, horaires et volume maximum par jour pour chaque programme ; protections à interrupteur (partage de
fichiers, Bureau à distance, outils Windows détournés…) ; règles lues de haut en bas (programme, éditeur, adresse, réseau, ports,
protocole, sens, horaire, durée) ; listes d'adresses et de sites ; connexions en direct ; connexions refusées et pourquoi ;
consommation par programme ; essai d'une connexion sans la faire ; export / import. Un programme autorisé qui est **remplacé**
par un autre fichier perd son accès. Filtrage par la Windows Filtering Platform en session dynamique : si Rempart s'arrête, tous
les filtres disparaissent. Les sites bloqués occupent une section balisée du fichier `hosts` (retirée à la désinstallation).

### Forteresse : Rempart se protège lui-même

Page **Boucliers → Forteresse**. Le service refuse l'ordre d'arrêt et verrouille ses droits ; son processus refuse l'injection ;
un gardien vérifie toutes les 10 secondes son démarrage, ses réglages, ses fichiers, son pilote et sa surveillance, et répare ce
qui a été touché ; le pilote (VM) verrouille processus, fichiers et registre depuis le noyau. Un **code de protection** facultatif
est demandé avant toute action qui affaiblit Rempart. Une seule porte : la **maintenance** (`Rempart.exe --maintenance`, ouverte
par `install.ps1`, `uninstall.ps1` et `install-driver.ps1`). Secours : le mode sans échec de Windows, où la forteresse s'efface.

### Outils détournés

Rempart comprend ce que font les outils légitimes (Windows ou tiers) d'après leurs arguments : un usage sans raison honnête est
refusé (l'outil seulement, pas le terminal) ; un transfert ordinaire est noté « Sous surveillance », sans fenêtre ni pause.

### Sentinelles : les globules blancs du PC

La page **Sentinelles** déploie des gardiennes qui patrouillent en arrière-plan et examinent les fichiers : nombre et rythme
(modes Hibernation, Homéostasie, Meute, Fièvre, Nocturne ou Personnalisé, avec leur impact annoncé), endroits, types de
fichiers. Inspirées du système immunitaire et des sociétés animales : une menace les attire dans son dossier, un fichier connu
n'est pas relu, une menace isolée est recherchée partout ailleurs, et l'effort s'adapte au PC. Un simple soupçon ne déclenche
jamais d'alerte : il attend dans « À examiner ». Mode d'emploi : [docs/SENTINELLES.md](docs/SENTINELLES.md).

### La citadelle, l'apparence et les notifications

L'accueil est une **citadelle** inspirée des places fortes de Vauban. Chaque bastion est un bouclier : il s'éteint avec son
bouclier et passe à l'orange quand une décision vous attend. Un clic, et la caméra s'en approche pour montrer ce qu'il garde.

**Paramètres > Apparence** : **Jour**, **Nuit** ou **Automatique** (selon le lever et le coucher du soleil), et une couleur
d'accent au choix ; les couleurs d'alerte restent fixes. La **qualité de la citadelle** est choisie selon la puissance du PC
(Haute, Équilibrée ou Légère) et se change au même endroit. Les images sont calculées d'avance : aucun moteur 3D ne tourne
sur le PC, et l'animation s'arrête quand la fenêtre n'est pas au premier plan.

Les **notifications de bureau** sont des cartes aux couleurs de Rempart (en bas à droite, sans voler le focus) : nature de
l'événement, programme, famille de menace, certitude, action effectuée et bouton « Voir le détail ».

### Base de signatures

| Source | Contenu | Accès |
|---|---|---|
| [signature-base](https://github.com/Neo23x0/signature-base) (Florian Roth / Nextron Systems) | ~5 800 règles YARA actives : familles de malwares, outils offensifs, webshells, rançongiciels, APT | public, licence **DRL 1.1** (attribution conservée dans `Signatures\signature-base-LICENCE.txt`) |
| [YARA Forge](https://github.com/YARAHQ/yara-forge) (YARA HQ), paquet « core » | ~5 000 règles YARA actives, réunies à partir de dizaines de dépôts publics de recherche et filtrées pour limiter les fausses alertes | public ; chaque règle garde son auteur et sa licence dans ses métadonnées (`Signatures\yara-forge-LICENCE.txt`) |
| [LOLDrivers](https://www.loldrivers.io) (Magic Sword et contributeurs) | empreintes d'environ 1 900 pilotes noyau vulnérables et 300 malveillants, fichier entier et partie signée | public, Apache-2.0 (`Signatures\loldrivers-LICENCE.txt`) |
| Catalogues [Scoop](https://scoop.sh) (Main et Extras) | ~5 200 empreintes SHA-256 publiées de programmes officiels, seulement pour leur épargner le modèle d'apprentissage ; signatures, règles et comportement s'appliquent toujours | public, Unlicense |
| [Feodo Tracker](https://feodotracker.abuse.ch/) (abuse.ch) | adresses IP de serveurs de commande actifs (bloquées par le pare-feu WFP ; adresses privées toujours ignorées), téléchargées chez abuse.ch quand vous mettez les signatures à jour, jamais livrées avec Rempart | public |
| [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) (Robert J. Joyce et al.) | caractéristiques et étiquettes d'environ 2,9 millions de programmes Windows (aucun programme lui-même), qui ont servi à entraîner le modèle de détection par apprentissage automatique, livré dans Rempart et exécuté sur le PC | public, Apache-2.0 |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) (Sigma HQ et 415 auteurs de règles) | 1 428 règles de détection qu'une ligne de commande suffit à juger ; l'alerte nomme la règle et son auteur | public, licence **DRL 1.1** |
| [LOLBAS](https://lolbas-project.github.io) (projet LOLBAS) | façons publiées de détourner les outils de Windows, qui ont servi à vérifier le catalogue de Rempart | public, GPL-3.0 |
| [HijackLibs](https://hijacklibs.net) (Wietze Beukema et contributeurs) | couples de programmes honnêtes et de bibliothèques que les pirates glissent à côté | public, GPL-3.0 |
| Autorités de certification ([CCADB](https://www.ccadb.org) et 61 listes officielles de révocation) | autorités publiques et environ 50 900 certificats de signature retirés | public |
| [Étude NDSS 2026](https://doi.org/10.5281/zenodo.17666996) sur les certificats de signature détournés | environ 1 900 certificats connus pour avoir signé des malwares | public, MIT |
| [CESNET-CC25](https://zenodo.org/records/16753890) (CESNET), [TQH-C2](https://zenodo.org/records/21523144), [UMUDGA](https://doi.org/10.17632/y8ph45msv8.1) (université de Murcie), [Selvi](https://zenodo.org/records/4643821), [Patsakis et Casino](https://zenodo.org/records/4010620) | trafic enregistré de serveurs d'attaque et noms de sites fabriqués par des malwares, pour régler et vérifier le gardien du réseau | public, CC BY 4.0 (UMUDGA : MIT) |
| [MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch) | empreintes SHA-256 des malwares récents (48 dernières heures, cumulées à chaque mise à jour) | clé gratuite (auth.abuse.ch), facultative |
| [ThreatFox](https://threatfox.abuse.ch/) et [URLhaus](https://urlhaus.abuse.ch/) (abuse.ch) | serveurs qui commandent ou distribuent des malwares, pour que le gardien du réseau les reconnaisse (jamais pour entraîner un modèle) | clé gratuite (auth.abuse.ch), facultative |

* **Aucune connexion automatique** : la base livrée fonctionne hors-ligne ; le réseau n'est utilisé que lorsque vous cliquez
  sur **Paramètres → Mettre à jour les signatures** (ou `Rempart.Service.exe --update-signatures`). Ce sont de simples
  téléchargements : aucune donnée du PC n'est envoyée.
* **Les règles téléchargées sont contrôlées sur votre PC avant d'être adoptées.** Chaque version de Rempart doit passer le
  contrôle des fichiers sains (~55 000 fichiers, `scripts\marge-sains.ps1`) ; les règles publiques téléchargées par
  « Mettre à jour les signatures », elles, ne l'ont pas passé. Rempart essaie donc d'abord le nouveau paquet et l'ancien
  sur les fichiers de ce PC où une règle YARA peut changer un verdict (fichiers non signés hors des dossiers
  d'installation : profils des utilisateurs et ProgramData). Si un fichier n'alerte qu'avec le nouveau paquet, les règles
  nouvelles qui ont réagi sur lui sont mises **en observation** : elles restent actives et peuvent alerter, mais jamais
  mettre en quarantaine à elles seules, jusqu'à votre décision dans **Paramètres → Base de signatures** : faire confiance
  à CE fichier (par son empreinte, pour ces règles seulement ; elles restent actives pour tous les autres) ou le traiter
  comme une menace. Rien ne se décide tout seul, ni au bout d'un délai. Limites : le contrôle couvre les dossiers des
  utilisateurs du disque système et ProgramData, s'arrête après 60 minutes ou 60 000 fichiers (l'écran le dit) et
  utilise la sensibilité réglée à ce moment.
* Les règles YARA sont stockées **chiffrées** (`signature-base.rybin`, `yara-forge.rybin`) : aucun texte de malware en clair sur le disque, ce qui
  évite que d'autres antivirus prennent la base de Rempart pour une menace.
* Interpréteur YARA : chaînes texte (`ascii`, `wide`, `nocase`, `fullword`, `xor`, `base64`, `base64wide`), chaînes hexadécimales
  (jokers, sauts, alternatives) et expressions régulières ; conditions complètes (`and/or/not`, `N of`, `#`, `@`, `at`, `in`,
  `for … of`, `for … in`, `uintXX()`, `filesize`, références de règles…) ; modules `pe` et `hash`, `dotnet.is_dotnet`. Environ
  2 % des règles restent ignorées (203 sur ~11 000 : expressions sans texte fixe, module `math`…).
* Anti-faux positifs : un logiciel signé ne peut pas être mis en quarantaine par YARA seul ; plusieurs règles qui se recoupent
  ne s'additionnent pas (la plus forte + 10 points par règle supplémentaire, 20 au plus).

**Zéro faux positif gênant** : un logiciel signé par un éditeur de confiance n'est jamais mis en quarantaine sur simple
soupçon ; quarantaine chiffrée et restaurable en un clic (avec ajout automatique aux fichiers de confiance) ; exclusions par
dossier, fichier, processus ou empreinte ; mode « surveillance seule » pour valider avant de bloquer.
Version 0.8.1, avec toutes les règles et la sensibilité normale, sur notre PC de développement : **0 fausse alerte** sur
24 485 fichiers de `C:\Program Files`, 12 182 de `C:\Program Files (x86)`, 11 846 de `AppData\Local\Programs` (VS Code,
Cursor…) et 8 544 de `C:\Windows\System32`, après correction des cas trouvés sur ce même PC. La seule alerte était justifiée :
un pilote noyau vulnérable connu (liste LOLDrivers), livré avec un outil de carte graphique. En sensibilité maximale, 30 de ces
fichiers sont notés suspects.

Des programmes absents de notre PC sont une épreuve plus dure : sur 998 programmes récents du catalogue winget, examinés sans
les lancer, chacun avec un modèle qui ne l'avait jamais vu, Rempart en signale encore **66**, dont 18 assez fort pour une quarantaine.
Beaucoup font ce que font aussi des virus, comme changer les réglages de Defender. Sur 1 633 autres, tous d'éditeurs que le
modèle n'avait jamais vus (30 décembre 2026), la 0.8.1 en signale **126**, dont 44 assez fort pour une quarantaine : environ 1
sur 13, pas vérifiés un par un. Attendez-vous à quelques alertes inutiles avec des outils peu connus.

Architecture détaillée : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Prérequis

* Windows 10/11 x64
* SDK .NET 10

## Compiler

> Le script compile depuis une copie des sources dans `%LOCALAPPDATA%\Rempart`. Ainsi, même si les sources sont dans un
> dossier protégé par l'**Accès contrôlé aux dossiers** de Windows Defender (comme `Documents`), aucune protection n'est
> affaiblie.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Publish -SelfTest
```

Résultat : `%LOCALAPPDATA%\Rempart\dist` (service + interface).

## Installer (protection complète)

### Avec l'installateur

`Rempart-<version>-Setup.exe` (français ou anglais) contient la version complète et son empreinte SHA-256, vérifiée avant
toute copie. Il détecte la version installée :

* **rien d'installé** : licence, choix des raccourcis, de l'icône au démarrage de Windows et, si l'Accès contrôlé aux
  dossiers est actif, de l'autorisation des leurres (désactivée par défaut) ;
* **version plus ancienne** : mise à jour en gardant les réglages, la quarantaine et la mémoire immunitaire ;
* **même version** : réparer ou désinstaller ; **version plus récente** : retour en arrière seulement si vous le confirmez.

Rempart se protégeant lui-même, l'arrêt de l'ancienne version passe par sa fenêtre de maintenance : c'est vous qui
acceptez. Si une étape échoue, l'ancienne version est remise en place et redémarrée. L'installateur ajoute aussi Rempart
à **Paramètres > Applications** (désinstallation par `Rempart.Setup.exe`). Journal : `C:\ProgramData\Rempart\Logs\setup-*.log`.

Déploiement par script : `Rempart-<version>-Setup.exe /quiet` (options : `/?`). Codes de sortie : 0 réussi, 1602 annulé
ou refusé, 1603 échec, 1638 version plus récente déjà installée. Sans `/allowcfa`, l'Accès contrôlé aux dossiers n'est
jamais modifié.

### Avec le script

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

Le script demande l'élévation administrateur, copie Rempart dans `C:\Program Files\Rempart`, crée le service `Rempart`
(LocalSystem, démarrage automatique, redémarrage en cas d'échec), propose d'autoriser Rempart dans l'Accès contrôlé aux
dossiers (nécessaire aux leurres), ajoute le raccourci du menu Démarrer et lance l'interface.

Désinstaller : **Paramètres > Applications > Rempart**, ou `C:\Program Files\Rempart\uninstall.ps1` (ajoutez `-Purge`
pour supprimer aussi la quarantaine).

## Essayer sans installer

| Commande | Effet |
|---|---|
| `Rempart.exe --demo` | Interface avec des données de démonstration. |
| `Rempart.Service.exe --selftest` | (1) Auto-test du moteur sur des échantillons inoffensifs générés en mémoire. |
| `Rempart.Service.exe --scan <fichier\|dossier> [--all]` | Analyse en ligne de commande. |
| `Rempart.Service.exe --command-audit` | (1) Juge toutes les commandes réelles de ce PC (programmes, démarrages, services) : contrôle des fausses alertes, lecture seule. |
| `Rempart.Service.exe --safe-dev` | Service en mode console (non élevé : boucliers noyau en mode dégradé, sans leurres). |
| `Rempart.Service.exe --update-signatures [--out <dossier>] [--abusech-key <clé>]` | Télécharge signature-base + Feodo (+ MalwareBazaar avec une clé). Par défaut : `C:\ProgramData\Rempart\Signatures` (admin) ou `%LOCALAPPDATA%\Rempart\signatures`. |
| `Rempart.Service.exe --firewall-check` | (1) (administrateur) Pose de vrais filtres de pare-feu le temps de l'essai et vérifie leur effet. |
| `Rempart.Service.exe --monitor-check` | (1) Mesures du gestionnaire des tâches sur ce PC (lecture seule). |
| `Rempart.Service.exe --yara-stats [--sigdir <dossier>]` | (1) Statistiques de chargement des règles YARA (actives, ignorées et pourquoi, par catégorie). |

(1) Outils pour développeurs : ils sont dans `Rempart.SelfTests.dll`, absent de la version publiée. Compiler
`src/Rempart.SelfTests` pour s'en servir (de même pour `--behavior-audit` et `--memsig-check`).

Pour tester la protection temps réel : **Paramètres → Tester la protection**. Un fichier de test inoffensif est déposé dans
Téléchargements, puis neutralisé en moins d'une seconde.

## Labo de test (machine virtuelle)

`scripts\prepare-lab.ps1` produit dans `E:\RempartLab\to-vm` un paquet pour la VM : Rempart **autonome** (.NET embarqué),
le banc d'essai **Rempart.LabSim** et les scripts `setup-lab.ps1` / `lancer-tests.cmd` / `verifier-parefeu.cmd`.

LabSim joue 13 scénarios **inoffensifs** qui imitent des comportements malveillants et mesure la réaction de Rempart :
fichier test, script piégé (jamais exécuté), archive piégée, double extension, faux `svchost.exe`, PowerShell caché encodé,
code assemblé en mémoire (AMSI), thread distant (`Sleep(0)` seulement), rançongiciel sur 200 documents bidons (avec mesure
des fichiers touchés avant l'arrêt), fichier leurre, lecture de faux coffres de mots de passe, accès à LSASS + faux vidage.
Il refuse de s'exécuter hors d'une machine virtuelle. `Rempart.LabSim.exe bench <dossier>` mesure la détection statique sur
des échantillons que vous fournissez vous-même (dans la VM uniquement, sans réseau).

## Pilote noyau (machine de test uniquement)

`src/Rempart.Driver` contient **rempartdrv.sys**, un minifiltre du système de fichiers écrit en C (WDK) :

| Protection | Mécanisme |
|---|---|
| Blocage **avant** exécution | `PsSetCreateProcessNotifyRoutineEx` : Windows demande le verdict de Rempart pendant la création du processus, avant sa première instruction (délai maximal 4 s, au-delà le programme démarre). |
| Autodéfense | `ObRegisterCallbacks` : personne (sauf le gestionnaire de services) ne peut arrêter, suspendre ou injecter du code dans le service Rempart. |
| Fichiers de Rempart | Refus de toute écriture / suppression dans `C:\Program Files\Rempart` et `C:\ProgramData\Rempart` par un autre processus que le service. |
| Forteresse (protocole 2) | Registre du service et du pilote verrouillé (`CmRegisterCallbackEx`), déchargement et détachement refusés hors maintenance, port réservé à `Program Files\Rempart\Rempart.Service.exe`, interface protégée elle aussi. |

Toutes les protections cessent dès que le service se déconnecte (arrêt normal, mise à jour). Sans pilote, Rempart
fonctionne comme avant (ETW). Compilation : `scripts\build-driver.ps1` (Visual Studio 2026 + composant « Windows Driver
Kit » ; le kit est téléchargé depuis nuget.org avec `-DownloadWdk`), signature avec un **certificat de test** : le pilote
ne se charge qu'en mode `testsigning`, donc **uniquement dans la VM** (`scripts\prepare-lab.ps1` l'ajoute au paquet du
labo, avec `install-driver.ps1` qui refuse de s'exécuter hors d'une machine virtuelle).

## Données (tout reste sur le PC)

`C:\ProgramData\Rempart` : `settings.json`, `exclusions.json`, `Quarantine\` (chiffrée), `Logs\` (journal technique et
journal d'activité JSONL, 14 et 30 jours), `Signatures\` et `Rules\`.

### Enrichir la détection hors-ligne

* **Empreintes** : déposez des fichiers `.txt` / `.csv` dans `Signatures\` (une empreinte SHA-256 par ligne,
  éventuellement `empreinte;nom`, ou un export CSV MalwareBazaar). Rechargés au démarrage du service.
* **Liste noire IP** : `Signatures\ip-blocklist.txt` (une adresse par ligne, `#` pour les commentaires).
* **Règles YARA** : fichiers `.yar` / `.yara` dans `Signatures\` ou `Rules\` (même sous-ensemble YARA que ci-dessus).
  La base livrée est dans `C:\Program Files\Rempart\Signatures` ; une mise à jour l'emporte sur elle (même nom de fichier).
* **Règles personnalisées** : fichiers `.json` dans `Rules\` :

```json
[
  {
    "id": "PERSO.MONOUTIL",
    "name": "Rempart:Custom/MonIndicateur",
    "category": "Trojan",
    "score": 80,
    "targets": "PE, Script",
    "description": "Chaîne caractéristique observée dans une campagne.",
    "groups": [ [ "motif-texte-1", "motif-texte-2" ], [ "hex:4D5A9000" ] ],
    "minMatches": 1
  }
]
```

## Structure

```
src/Rempart.Core      moteur d'analyse, règles, quarantaine, exclusions, protocole IPC (aucune dépendance externe)
src/Rempart.Service   service Windows : boucliers, ETW, WFP, réponse aux menaces, canal de contrôle
src/Rempart.SelfTests auto-tests et mesures pour les développeurs (jamais livrés)
src/Rempart.UI        interface WPF (Rempart.exe)
src/Rempart.Setup     installateur et programme de désinstallation (.NET Framework 4.8, fourni avec Windows)
scripts/              build.ps1, install.ps1, uninstall.ps1, dev-build.ps1, package-release.ps1 + zip-release.ps1 (zip téléchargeable)
                      + build-setup.ps1 (Rempart-<version>-Setup.exe)
.github/workflows/    release.yml (version compilée par GitHub et signée par SignPath Foundation)
tools/make-icon.ps1   génération de l'icône (aucun binaire versionné)
```

## Résultats des tests

Aucun laboratoire indépendant n'a testé Rempart. Ce sont nos propres tests, sur des échantillons Windows récents de
MalwareBazaar choisis par une règle fixée avant chaque test, dans notre propre machine virtuelle sans réseau. Ils sont petits :
ce n'est pas un taux de détection général.

### Version d'essai de la 0.8.1 (29 décembre 2026)

Rempart a affronté 60 échantillons, avec Defender coupé et un faux Internet. Il en a arrêté **58** : 39 dès l'arrivée du
fichier, 19 une fois lancés. Il en a manqué deux : un rançongiciel qui n'a rien fait pendant la minute où il a tourné, et un
script PowerShell. Les 5 derniers des 21 lancements se sont faits sans le faux Internet. La version publiée ajoute des
corrections faites après ce test.

### Rempart et Microsoft Defender sur les mêmes 60 fichiers (17 décembre 2026)

Un lot précédent de 60 échantillons a été lancé deux fois : une fois avec Rempart seul (une version d'essai de la 0.6.0), une
fois avec Microsoft Defender seul.

| | Arrêtés |
|---|---|
| Rempart, version d'essai de la 0.6.0 | **40 sur 60** |
| Microsoft Defender, sans réseau | **30 sur 60** |
| Au moins l'un des deux, en additionnant les deux passages | **50 sur 60** |

Les deux ont arrêté 20 des fichiers, Rempart seul 20 autres, Defender seul 10 autres, et aucun des deux les 10 derniers. Chacun
a vu des fichiers que l'autre a ratés : c'est pour cela que Rempart est fait pour fonctionner à côté de Defender.

Avant de citer ces chiffres :

* Defender n'avait pas Internet, donc pas sa protection par le cloud, et ses signatures avaient 18 jours. En ligne et à jour,
  il faut s'attendre à ce qu'il fasse mieux ;
* « arrêtés » compte trois programmes que Rempart a mis en pause en attendant la décision de l'utilisateur ;
* la dernière ligne additionne deux passages séparés : les deux antivirus ne tournaient pas ensemble ;
* les 58 de la version 0.8.1 viennent d'un autre lot : on ne peut pas les comparer aux 30 de Defender.

## Limites actuelles

Voir la section « Limites connues » de [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). En résumé :
* sans le pilote noyau (réservé à la VM tant qu'il n'est pas signé par Microsoft), le blocage au lancement intervient
  quelques millisecondes après la création du processus ;
* la base d'empreintes reste modeste sans clé abuse.ch (la détection repose surtout sur YARA, l'heuristique et le comportement) ;
* les règles YARA proviennent de la recherche de menaces (THOR) : elles sont pondérées et ne déclenchent seules une quarantaine
  que sur des fichiers non signés ;
* Rempart fonctionne en complément de Windows Defender (le remplacer officiellement exige une certification Microsoft) ;
* Microsoft Defender peut prendre Rempart, non signé et peu connu, pour un virus : il a retiré un fichier de deux de nos versions
  d'essai. Rempart prévient désormais quand cela arrive : redémarrez d'abord le PC, pour que Defender termine, puis relancez
  l'installateur et choisissez *Réparer* ;
* aucun laboratoire indépendant n'a testé Rempart : nous le testons nous-mêmes, voir [Résultats des tests](#résultats-des-tests).

## Signature du code

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

> **Statut :** les versions ne sont pas encore signées. Rempart compte utiliser la signature gratuite que SignPath
> Foundation offre aux projets libres. D'ici là, les versions restent non signées ; une fois signées, les propriétés des
> programmes de Rempart afficheront « SignPath Foundation » comme éditeur.

### Politique de signature

* **Ce qui est signé :** uniquement les programmes de Rempart (`Rempart.exe`, `Rempart.Service.exe`, les agents
  `Rempart*.exe` et les bibliothèques `Rempart.dll`, `Rempart.Service.dll`, `Rempart.Core.dll`), tous compilés à partir
  de ce dépôt par GitHub Actions ([release.yml](.github/workflows/release.yml)) sur les machines de GitHub. La liste exacte
  est dans [docs/signpath/artifact-configuration.xml](docs/signpath/artifact-configuration.xml). Les bibliothèques de
  Microsoft (.NET, WPF) gardent leur propre signature. Le pilote noyau n'est pas signé de cette façon : il reste réservé
  aux machines de test.
* **Approbation :** chaque demande de signature est approuvée à la main dans SignPath, version par version.
* **Équipe :**
  * auteurs et contributeurs avec droit d'écriture (*committers*) : [Mitras310](https://github.com/Mitras310) ;
  * relecteurs (*reviewers*) : [Mitras310](https://github.com/Mitras310) ;
  * approbateurs (*approvers*) : [Mitras310](https://github.com/Mitras310).

  Une contribution extérieure passe par une *pull request*, relue avant d'être fusionnée. Tous les membres utilisent
  l'authentification à plusieurs facteurs sur GitHub et sur SignPath.
* **Modifications du système :** l'installateur, `Installer.cmd` et `install.ps1` annoncent ce qu'ils font (voir
  [Installer](#installer-protection-complète)) : copie dans `C:\Program Files\Rempart`, service `Rempart`, raccourci du menu
  Démarrer, entrée de Paramètres > Applications (installateur) et, si vous l'acceptez, autorisation dans l'Accès contrôlé
  aux dossiers. En fonctionnement, Rempart pose des filtres de pare-feu (session dynamique, retirés
  à l'arrêt), une section balisée dans le fichier `hosts` si vous bloquez des sites, et des fichiers leurres invisibles.
  La désinstallation (Paramètres > Applications), `Desinstaller.cmd` et `uninstall.ps1` retirent tout cela.

### Confidentialité

Ce programme ne transfère aucune information vers d'autres systèmes en réseau, sauf à la demande expresse de
l'utilisateur ou de la personne qui l'installe ou l'utilise. Concrètement :

* aucune télémétrie, aucun envoi de fichier, aucun compte ;
* la mise à jour des signatures (**Paramètres → Mettre à jour les signatures** ou `--update-signatures`) ne fait que
  télécharger des listes publiques (GitHub, abuse.ch). Avec une clé abuse.ch facultative, cette clé est envoyée à abuse.ch ;
* le bouton « Voir sur VirusTotal » ouvre la page de l'empreinte du fichier dans votre navigateur, seulement quand vous
  cliquez dessus.

### Code signing policy (English)

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).
Only Rempart's own binaries (listed in [docs/signpath/artifact-configuration.xml](docs/signpath/artifact-configuration.xml))
are signed. They are built from this repository by GitHub Actions on GitHub-hosted runners
([release.yml](.github/workflows/release.yml)). Every signing request is approved manually. Committers, reviewers and approvers:
[Mitras310](https://github.com/Mitras310). Privacy: this program will not transfer any information to other networked
systems unless specifically requested by the user or the person installing or operating it.

## Licence

Rempart est un logiciel libre, publié sous la licence **GNU GPL version 3** (fichier [LICENSE](LICENSE)). Vous pouvez
l'utiliser, l'étudier, le modifier et le redistribuer ; toute version modifiée et distribuée doit rester libre, sous la
même licence.

Les règles YARA **signature-base** ne font pas partie de ce dépôt : `scripts\build.ps1` les télécharge. Elles appartiennent
à Florian Roth / Nextron Systems et sont utilisées selon la **Detection Rule License (DRL) 1.1** ; l'attribution est
livrée avec Rempart (`Signatures\signature-base-LICENCE.txt`).

Le modèle de détection par apprentissage automatique a été entraîné par Rempart sur le jeu de données **EMBER2024**
(licence Apache 2.0) ; son extraction de caractéristiques reproduit en C# la bibliothèque libre `thrember` (licence
Apache 2.0).

Les règles **SigmaHQ** intégrées à Rempart sont utilisées selon la **Detection Rule License (DRL) 1.1** : chaque règle garde son
auteur, affiché avec l'alerte. Les autres sources publiques (LOLBAS, HijackLibs, CCADB, NDSS 2026, CESNET-CC25…) sont citées avec
leur licence dans [Base de signatures](#base-de-signatures) et dans [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

Le bac à sable des scripts exécute le JavaScript avec **Jint** (Sebastien Ros, licence BSD 2-Clause) et son analyseur
**Acornima** (Adam Simon, licence BSD 3-Clause) ; leurs mentions sont livrées avec Rempart
([THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)).
