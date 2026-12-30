# Architecture de Rempart

## Vue d'ensemble

```
┌──────────────────────────── Session utilisateur (sans privilèges) ────────────────────────────┐
│  Rempart.exe  (WPF, .NET 10)                                                                   │
│  Tableau de bord · Analyse · Boucliers · Activité en direct · Quarantaine · Règles · Réglages   │
│  Icône de notification · notifications · glisser-déposer                                       │
└───────────────────────────────────────────┬────────────────────────────────────────────────────┘
                                            │ canal nommé local \\.\pipe\Rempart.Control.v1
                                            │ (JSON préfixé par sa longueur, ACL : réseau interdit,
                                            │  client vérifié : seul Rempart.exe installé est accepté)
┌───────────────────────────────────────────┴──────────────── LocalSystem ───────────────────────┐
│  Rempart.Service.exe  (service Windows, .NET 10)                                               │
│                                                                                                │
│  ProtectionEngine ── ResponseManager (quarantaine, arrêt d'arborescence, coupure réseau)       │
│        │            ── AlertManager (décisions utilisateur) ── ActivityBus (journal en direct) │
│        │                                                                                       │
│  ┌─────┴──────────── Boucliers ──────────────────────────────────────────────────────────┐    │
│  │ Fichiers      FileSystemWatcher sur tous les disques + USB → analyse à la fin d'écriture│    │
│  │ Processus     ETW Kernel-Process : suspension au lancement, ligne de commande, injection│    │
│  │ Ransomware    Leurres + ETW Kernel-File (renommages/suppressions massifs) + extensions  │    │
│  │ Anti-espion   ETW Kernel-File (coffres d'identifiants) + Kernel-Audit (accès LSASS)     │    │
│  │ Scripts       ETW AMSI (PowerShell, VBS, JS, VBA, .NET en mémoire) + PowerShell 4104    │    │
│  │ Réseau        Table TCP (IP Helper) + pare-feu WFP en session dynamique                 │    │
│  └────────────────────────────────────────────────────────────────────────────────────────┘    │
│        │ EtwHub : UNE session ETW temps réel partagée, filtres d'ID d'événements fusionnés     │
└────────┼───────────────────────────────────────────────────────────────────────────────────────┘
         │
┌────────┴──────────── Rempart.Core (bibliothèque, aucune dépendance externe) ───────────────────┐
│  ScanEngine : exclusions → cache → SHA-256 (liste blanche / signatures) → règles Aho-Corasick │
│               → analyse PE → analyse de script → archives ZIP/Office → heuristiques de nom    │
│               → confiance Authenticode (intégrée + catalogues, hors-ligne) → contexte → verdict│
│  CommandLineAnalyzer · QuarantineManager (AES-256 + DPAPI machine) · ExclusionManager · IPC    │
└────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Choix techniques

| Besoin | Choix | Pourquoi |
|---|---|---|
| Langage | C# / .NET 10 (LTS) | Performances natives (JIT + PGO), interop Win32 complète, sûreté mémoire. |
| Télémétrie système | ETW temps réel (TraceEvent) | Visibilité de niveau noyau **sans pilote signé** : processus, threads, fichiers, API sensibles, AMSI. |
| Blocage pré-exécution | Suspension `NtSuspendProcess` dès l'événement ETW + analyse | Seule approche fiable sans pilote noyau signé (voir limites). |
| Pare-feu | Windows Filtering Platform (mode utilisateur, session dynamique) | Filtrage au niveau noyau, filtres retirés automatiquement si le service s'arrête. |
| Moteur de motifs | Aho-Corasick maison (octets, flux, tableaux compacts) | Des dizaines de milliers de motifs ASCII + UTF-16 en un seul passage, sans dépendance. |
| Règles YARA | Interpréteur maison (≈ 98 % des règles publiques : expressions régulières, xor/base64, boucles, modules `pe` et `hash`) | ~10 800 règles (signature-base + YARA Forge core) : atomes ≤ 12 octets dans un seul automate (données mises en minuscules, casse vérifiée ensuite), atome pris n'importe où dans un motif hexadécimal (vérification à rebours), expressions régulières évaluées seulement autour de leur texte fixe, dans une fenêtre bornée par leur longueur maximale ; module `pe` lu une seule fois par fichier, à la demande ; chaque expression régulière n'est préparée qu'à sa première utilisation (la plupart ne servent jamais : ~480 Mo de mémoire en moins par programme). Les blocs de travail des gros fichiers sont rendus à Windows par un gardien (`Util/MemoryTrim.cs`), dans le service et dans chaque agent. |
| Modèle de détection | Arbres de décision LightGBM (1 500 arbres, dont 300 de correction) entraînés sur EMBER2024, lus par un évaluateur C# maison ; extraction des 2 480 caractéristiques PE de `thrember` réécrite en C# (identique à la bibliothèque Python sur 6 100 fichiers sains et abîmés) | Juge un programme jamais vu d'après sa structure, sur le processeur (~20 ms), sans Internet ni carte graphique ; chaque avis est expliqué (contributions de chaque caractéristique regroupées en raisons en clair). Modèle compressé (~1 Mo) intégré à `Rempart.Core.dll`. |
| Dépliage des scripts | Analyseurs lexicaux maison (JScript, VBScript, PowerShell, Batch) : chaînes remplacées par des repères, puis réécriture jusqu'à stabilité (concaténations, codes de caractères, `split/reverse/join`, `replace`, `-f`, `StrReverse`, propagation des constantes entre variables, `%var:~d,l%`…), décodage Base64 / hexadécimal / gzip, jusqu'à 3 couches imbriquées | Un script camouflé est jugé à son arrivée sur ce qu'il ferait (lancer, télécharger, écrire, exécuter du code fabriqué, se cacher, s'inscrire au démarrage), comme Windows le déplierait au lancement : une capacité **cachée** (absente du texte, présente une fois déplié) pèse lourd, un programme encodé à l'intérieur est analysé comme un fichier. Règles, YARA et analyse des lignes de commande relisent ce qui était caché. Budget de 4 s par script, scripts web (bundles) laissés de côté. |
| Bac à sable des scripts | Interpréteur JavaScript Jint (BSD-2-Clause, écrit en C#, analyseur Acornima BSD-3-Clause) exécuté dans un programme à part (`Rempart.Service.exe --script-emulate`), enfermé dans un job Windows (un seul processus, 768 Mo, tué à la fermeture), sans aucun objet .NET exposé ; faux Windows Script Host (WScript.Shell, FileSystemObject, XMLHTTP, ADODB.Stream, XMLDOM, WMI, Planificateur…) qui note chaque geste sans le faire ; compilation conditionnelle `@cc_on` lue comme JScript ; limites de temps (3 s), d'instructions, de mémoire et de récursion | Un camouflage, aussi épais soit-il, finit par appeler les objets de Windows : le bac à sable voit l'adresse téléchargée, le fichier écrit (un programme déposé est analysé comme un fichier), la commande lancée (jugée comme au lancement), la recopie au démarrage, la description du PC envoyée. Exécuté pour les JScript reconnus et pour tout `.js` arrivé d'Internet ou rangé là où arrivent les fichiers reçus (hors dossiers de développement), une seule fois par contenu. |
| Raccourcis | Lecteur MS-SHLLINK maison (cible locale, bloc de variables, liste d'éléments du Shell, arguments, icône) | La commande d'un raccourci est jugée comme au lancement ; les arguments repoussés derrière des espaces (invisibles dans les propriétés) et l'icône d'emprunt sont relevés. Un chemin lu dans un fichier ou au démarrage de Windows et qui mène à un autre ordinateur (`\\serveur\…`) est jugé sur son adresse, jamais ouvert (`Util/LocalFile.cs`) : le simple fait de demander s'il existe s'y connecte. |
| Boîtes | Lecteurs maison : ZIP (.NET), images disque ISO 9660 / Joliet / UDF (jusqu'à 2.50), fichiers composés et tables des installateurs MSI, cabinets CAB (sans compression, MSZIP, LZX), installateurs Inno Setup (LZMA, LZMA2, zlib) | Ce que Windows ouvre d'un double-clic est ouvert aussi : chaque fichier rangé dedans est jugé comme un fichier ordinaire (modèle de détection compris), jusqu'à 3 boîtes imbriquées, avec un budget commun (5 000 fichiers, 512 Mo) contre les « bombes ». Les trois arborescences d'une image sont réunies (une image piégée peut en montrer une différente à chaque lecteur). Scripts des actions personnalisées d'un .msi extraits comme des fichiers .js / .vbs, et leurs commandes jugées comme un lancement par msiexec. Code source des macros VBA décompressé ([MS-OVBA]) pour les règles de documents, anciens (.doc, .xls) comme récents (vbaProject.bin). Décodage vérifié à l'octet près contre `expand.exe` et des images fabriquées par IMAPI2. |
| Confiance | WinVerifyTrust + catalogues, révocation hors-ligne | Fondation du « zéro faux positif » sans aucun accès réseau. |
| Quarantaine | AES-256-CBC, clé protégée par DPAPI (portée machine) | Fichiers inertes, restaurables, vérifiés par empreinte. |
| Interface | WPF + thème sur mesure | Rendu GPU fluide, aucun framework tiers, déploiement simple. |

**L'accueil en citadelle.** Les vues et les vols de caméra sont des images calculées d'avance (dossier `Citadelle`) : aucun calcul
3D sur le PC. *Qualité de la citadelle* (Automatique, Haute, Équilibrée, Légère) règle la finesse des images et le mouvement :
en automatique, elle dépend de la puissance du PC, de la carte graphique et du bureau à distance, et baisse d'un cran après
deux vols saccadés (`DisplayChoice.cs`, `CitadelQuality.cs`). Rien ne bouge quand la fenêtre n'est pas au premier plan. La
détection n'en dépend jamais.

## Modèle de décision (score 0-100)

* **Règles définitives** (fichiers de test, Mimikatz, contournement AMSI, empreintes connues) : score direct.
* **Heuristiques** (PE, scripts, noms, règles comportementales) : additionnées, plafonnées par famille.
* **YARA** : score de la règle (méta `score` de signature-base, sinon selon la catégorie : générique 45, PUA 50, exploit/porte
  dérobée 70, autres 75) ; la plus forte règle compte entièrement, chaque règle supplémentaire +10 (20 au plus). Traité comme
  une heuristique : soumis aux mêmes réductions de confiance (signé, Program Files, Store). Fichiers texte : règles ≥ 70 seulement.
* **Modèle de détection** (programmes PE seulement, désactivable) : trois paliers réglés sur des programmes sains jamais vus
  pendant l'entraînement (« inhabituel » +15, « suspect » +50, « malveillant » +80). Traité comme une heuristique, donc soumis
  aux mêmes réductions de confiance ; n'est même pas consulté là où une heuristique ne peut pas changer le verdict. Pas
  appliqué aux contenus exécutés en mémoire vus par AMSI (non réglé pour eux). Version 2026.12.24-v3 : les
  1 200 arbres de la version 2 (2,6 millions de programmes d'EMBER2024, 2023-2024), suivis de 300 arbres de correction appris sur
  des programmes sains récents (catalogue winget, jamais lancés) ET sur des virus d'EMBER2024 fabriqués avec les mêmes outils
  (PyInstaller, NSIS, Inno Setup, Go…), pour ne pas confondre « même outil » et « sain ». Les mesures qui datent un fichier
  (date de fabrication, versions d'outils, date de signature) sont interdites à la correction : elle n'apprend pas « récent = sain ».
  Paliers réglés pour ne jamais reconnaître moins de virus que la version 2, palier par palier et famille par famille, sur les
  270 000 programmes des six dernières semaines du jeu de test, jamais vues : au palier « suspect », 91,3 % des 135 033 malveillants
  reconnus pour 119 fausses alertes sur 134 967 programmes sains (134 avant) ; au palier « malveillant », 78,2 % pour 10 (78,0 % pour 6).
  Sur 3 157 malveillants « difficiles » du jeu challenge : 49,1 % et 34,5 % (47,6 % et 32,6 %) ; l'autre moitié de ce jeu a servi à
  l'entraînement, le progrès est donc sans doute plus petit sur des ruses d'une autre sorte. Sur 45 843 programmes sains du PC de
  réglage, 2 passent le palier « suspect » avant les réductions de confiance, aucun le palier « malveillant ». Programmes sains
  récents non signés téléchargés seuls, d'éditeurs jamais vus par la correction : de 32-34 % à 5-7 % au palier « suspect ». L'avis
  de la version 2 reste calculable (`--inspect` l'affiche) pour vérifier au labo, sur des virus de 2026, que la correction n'en fait
  manquer aucun : EMBER2024 s'arrête fin 2024. Ces chiffres valent pour ces données.
  Cette vérification a servi : dans le lot du 26/12, un virus noté 99 % par la version 2 n'avait plus que 16 % avec la version 3. Au
  total, la correction gagne autant de virus qu'elle en perd (1 283 et 1 283 sur 135 033 au palier « suspect »), mais ce ne sont pas les
  mêmes. Règle ajoutée : ce que la version 2 tient pour « quasi certain » le reste, quoi que dise la correction ; quand les deux versions
  trouvent un programme suspect, la plus sévère l'emporte ; sinon l'avis sévère reste en attente (`BrainDissent`) et revient, au niveau
  « suspect », dès qu'un second indice indépendant d'au moins 25 points l'appuie (`DecisionCenter.Settle`) : la question est alors posée,
  sans quarantaine sur ce seul avis. Garder d'office tout avis « malveillant » de la version 2 faisait passer les programmes sains récents
  signalés de 31 à 46 sur 517. Au lancement, ce doute compte dans l'enquête à côté d'une autre
  piste (lancement, comportement, réseau) : il peut faire poser la question, jamais retirer un fichier.
* **Centre de décision — règle du témoin unique** (`DecisionCenter`) : sous son palier « quasi certain », l'avis du modèle
  ne suffit pas à mettre un fichier en quarantaine. Il peut donner l'alerte (lancement mis en pause, décision demandée),
  et son avis « malveillant » compte comme « suspect » (+50) tant qu'aucun second indice indépendant d'au moins 25 points
  ne le confirme (règle, YARA, empreinte, signature invalide, nom trompeur… ; le contexte — emplacement à risque, marque du
  Web — ne compte pas : un logiciel honnête téléchargé l'a aussi). Le total reste alors sous le seuil de quarantaine et la
  retenue est expliquée. Une boîte dont le contenu est jugé ainsi en hérite. Raison : au palier « malveillant » (0,9975),
  le programme sain le mieux noté du PC de réglage est à 0,9960 — zéro fausse alerte, mais peu de marge. Le palier
  « quasi certain » (0,9998) est réglé avec une marge : aucune fausse alerte sur les 134 967 programmes sains du test
  et 2,8 points de score brut au-dessus de ce programme ; il reconnaît encore 58,6 % des malveillants du lot test.
* **Fil d'attaque** (cerveau « comportement », `Engine/Story/AttackStory.cs` + `Behavior/StoryKeeper.cs`) : chaque indice
  de comportement — de tous les boucliers, même sous le seuil, et de l'analyse de chaque lancement (règles de la ligne de
  commande, commande de reconnaissance, programme inconnu jugé suspect) — est rattaché à la **famille** du processus qui l'a
  produit. La racine d'une famille est le premier processus lancé par un programme de confiance (Explorateur, service,
  application signée non détournable) : un virus et tout ce qu'il lance forment une seule histoire.
  Dans une famille, chaque fichier exécuté (programme, script, bibliothèque,
  paquet) est un acteur, et les commandes qu'il fait exécuter à Windows sont les siennes ; les indices de deux acteurs ne
  s'additionnent que si celui qui les a lancés est lui-même en cause (programme inconnu, indices révélateurs à lui, script
  qui télécharge puis lance un programme inconnu). Les programmes indépendants lancés par un même script honnête
  (installation, banc d'essai) restent des histoires séparées, et ce script n'est jamais arrêté à cause d'eux (défaut vu
  au labo le 15/12 : le lanceur du test reliait des virus sans rapport et fut arrêté). Chaque indice est rangé
  dans une étape d'attaque (programme suspect, entrée, exécution, reconnaissance, téléchargement, persistance, contournement
  des défenses, injection, vol d'identifiants, propagation, contrôle à distance, envoi de données, destruction). Score de
  l'histoire = étape la plus forte + la moitié de chacune des autres (un indice répété compte une fois ; la reconnaissance
  compte selon le nombre de questions différentes posées au PC, plafonnée à 45). Garde-fous : une histoire d'une seule
  étape ou qui ne dépasse pas son plus fort indice n'ajoute rien (son bouclier l'a déjà jugée) ; une histoire faite
  seulement d'étapes banales (télécharger, s'installer au démarrage, exécuter) n'alerte pas ; l'arrêt de toute la famille
  exige une étape décisive (identifiants, injection, destruction, contournement, propagation) ou quatre étapes différentes,
  sinon c'est une pause avec décision de l'utilisateur. Un terminal ouvert à la main n'est jamais fermé et ses commandes de
  reconnaissance sont celles de l'utilisateur. Indices oubliés après 30 minutes. Le récit des étapes accompagne l'alerte.
  Vérifié par l'auto-test (`--story-check`) : 6 scénarios de vie normale sans action dans les trois sensibilités, 8
  enchaînements d'attaque documentés (simulés en texte) vus ; rejeu d'un enregistrement réel des lancements d'un PC
  (`--story-check --replay`). Limite : non encore mesuré sur de vrais programmes malveillants (labo VM).
* **Centre de décision — le détective** (`Engine/Investigation/Detective.cs`, `Shields/ProcessShield.Investigation.cs`) :
  à chaque lancement, un dossier est ouvert sur le VRAI fichier en cause — le programme, la bibliothèque que rundll32 /
  regsvr32 exécute (analysée à ce moment-là), ou le script qu'un interpréteur lit. Les indices y sont rangés par angle,
  chacun une piste indépendante : contenu (règles, modèle), lancement (outil détourné, chaîne de scripts, PowerShell caché
  qui contourne la stratégie d'exécution), comportement (ajouté si le programme passe aux actes ensuite), provenance (marque
  du Web, dossier à risque, signature absente, arrivée de moins de 24 h, lancé par un fichier venu d'Internet ; plafonnée à
  25 points). Deux indices du même angle se recoupent : le plus fort compte, les autres ajoutent au plus 20 points. Une piste
  « dure » (contenu, lancement, comportement) compte à partir de 25 points ; la provenance n'est qu'un contexte et ne
  condamne jamais seule. Les alibis sont vérifiés avant de conclure : signé Microsoft ou approuvé par l'utilisateur (absolu :
  rien n'est retenu), éditeur reconnu ou dossier d'installation (fort : la décision s'arrête à l'alerte), présent depuis
  30 jours ou habituel sur ce PC (faible : la provenance ne compte plus). Conclusion proportionnée : deux pistes dures
  indépendantes et 80 points → arrêt et quarantaine (du fichier en cause aussi, jamais d'un fichier de Windows ou signé
  Microsoft) ; une piste dure confirmée par une provenance Internet (marque du Web ou lignée), pendant l'exécution, et 65
  points → pause et question ; sinon rien de plus que les boucliers. Le détective ne fait qu'aggraver une décision, jamais
  la relâcher, et ne rouvre jamais le dossier d'un programme que l'utilisateur a laissé continuer. Le rapport d'enquête
  (pistes, alibi, conclusion) accompagne l'alerte. Réglé sur le lot de vrais virus du 17/12 : son effet ne pourra être
  mesuré honnêtement que sur un lot NEUF.
* **Mémoire du PC** (cerveau 6, `Engine/Investigation/PcMemory.cs`, désactivable) : retient, sur ce PC seulement, les
  programmes lancés sans aucun indice (par empreinte) et quel programme en lance quel autre. Un programme lancé au moins
  5 fois sur 5 jours différents est « habituel » : alibi faible pour le détective. Après 7 jours d'apprentissage, ce qui
  n'a jamais été vu ici pèse un peu (5 points de provenance, ou 15 points de lancement qui ne font que renforcer une piste
  existante) — jamais assez pour agir seul. Un programme signalé est aussitôt oublié ; plafonds de 20 000 programmes et
  10 000 couples (les plus anciens s'effacent). Fichier `pc-memory.json` du dossier de données, effaçable depuis les
  Paramètres.
* **Vigilance** (cerveau 7, `Engine/Investigation/Vigilance.cs` et `Shields/ProcessShield.Vigilance.cs`, désactivable) :
  repère les moments à risque au lancement — un programme d'extraction (7-Zip, WinRAR, Bandizip…) qui ouvre une archive
  venue d'Internet, msiexec qui installe un paquet MSI venu d'Internet sans signature reconnue, un programme ou un script
  venus d'Internet sans signature reconnue — et y rattache tout ce qu'ils lancent (le service Windows Installer compris)
  pendant 30 minutes. Chaque nouveau fichier qu'ils créent (événement « nouveau fichier » du noyau, ETW) et qui s'exécute ou
  se charge (programmes, bibliothèques, scripts, scripts Python ou AutoIt, charges .dat/.bin/.tmp, fichiers sans extension)
  est retenu avec sa généalogie 7 jours (`vigilance.json`, 20 000 fichiers et 5 000 par moment au plus) et remis aussitôt à
  l'analyse. Sans marque du Web, il est traité comme venu d'Internet : contexte `CTX.LINEAGE` (+10, comme `CTX.MOTW`), bac à
  sable des scripts, et pour le détective un indice de provenance décisif (15) le premier jour, léger (5) ensuite ; un
  programme qui en est né garde son dossier d'enquête ouvert même sans indice, pour qu'un comportement s'y ajoute. Un
  téléchargement qui se termine (nom provisoire `.crdownload`, `.opdownload`, `.part`, `.partial`, `.!ut`, `.!qB` remplacé par
  le vrai) est retenu de la même façon s'il s'agit d'un programme, d'un script, d'une archive ou d'un document actif : Windows
  peut être réglé pour ne plus poser la marque du Web (`SaveZoneInformation`), et certains logiciels ne la posent pas. Le chemin
  parle aussi : pièce jointe d'un e-mail (15, comme Internet), clé USB ou disque externe (10, contexte). La provenance ne
  condamne jamais seule. Seuls les fichiers et les programmes sont observés ; rien ne quitte le PC.
* **Adaptation** (cerveau 8, `Engine/Adapting/Adaptation.cs` et `Service/Core/AdaptationMonitor.cs`, désactivable) : règle
  l'effort du **travail de fond** — sentinelles et analyses complètes — et de lui seul. Configuration du PC (processeurs
  logiques, mémoire, SSD ou disque mécanique : le point le plus faible décide) et moment (processeur pris par les autres
  programmes, mémoire libre, batterie et économiseur, application en plein écran, moment à risque signalé par Vigilance dans
  les 10 dernières minutes), mesurés toutes les 2 s, donnent des consignes : rythme et effectif des sentinelles, fichiers
  analysés en même temps (`Scanning/ScanLanes.cs` ; deux au plus par disque mécanique), total des gros fichiers ouverts
  ensemble, mémoire gardée en réserve par les sentinelles. Ordre de priorité : mémoire presque pleine, moment à risque, plein
  écran, économiseur, PC au calme. Le rythme ne tombe jamais à zéro de son fait. Les boucliers en temps réel, les règles et les
  seuils n'en dépendent pas (vérifié par l'auto-test : réglages de détection identiques, cerveau allumé ou éteint). Seul un
  oui/non « plein écran » vient de l'interface, jamais le nom de l'application ; aucune frappe, aucun délai d'inactivité.
* **Programmes signés** (`Engine/Ml/ProgramBrain.cs`, `Engine/Trust/`) : une signature valide dit qui a signé, pas que le programme
  est honnête. Un certificat se vole ou s'achète au nom d'une société écran. Cinq vérifications :
  * un second modèle, entraîné uniquement sur des programmes signés (virus signés d'EMBER2024 contre programmes signés sains), donne
    son avis et explique ses raisons. Il ne met rien en quarantaine seul. Mesure de la version 2026-12-23 sur 134 864 programmes
    signés sains jamais vus : 78,5 % des virus signés au-dessus du palier « suspect » pour 0,03 % de fausses alertes, 69,7 % pour
    0,01 %. Pour les grands éditeurs (`EstablishedPublishers`), il doit être quasi certain ;
  * un livre des certificats (`CertificateBook`) : 50 851 certificats retirés par les autorités (61 listes officielles) et 1 917
    certificats connus pour avoir signé des virus (étude NDSS 2026). La date de signature compte : ce qu'un éditeur a signé avant le
    vol reste valable ;
  * les autorités ajoutées à la main sur le PC (`SystemRoots`) : une signature qui remonte à une autorité absente de la liste publique
    de Microsoft est traitée comme non signée ;
  * ce qui est caché dans la zone de signature sans la casser (`HiddenPayload`), et les pilotes dangereux retouchés sans casser la
    signature (`SignedHash`) ;
  * **l'éditeur inconnu** : signé par quelqu'un que presque personne ne connaît, rangé chez l'utilisateur et pas encore habituel sur ce
    PC, un programme n'est pas suspect pour autant, mais ses gestes sont surveillés presque comme ceux d'un programme sans
    signature (comportement, rançongiciel, mots de passe, réseau, scripts).
* **Bibliothèques piégées** (`Engine/Investigation/Companions.cs`) : un programme honnête et signé, déposé à côté d'une bibliothèque
  qui ne l'est pas, est la ruse la plus courante pour passer sous une signature valide. La bibliothèque voisine est jugée au
  lancement (signature différente de ses voisines, couple connu de la liste HijackLibs, arrivée récente).
* **Outils de Windows détournés** (`Engine/ToolAbuse*.cs`, `Engine/Sigma/`) : catalogue maison relu face aux commandes publiées par
  LOLBAS, et 1 428 règles SigmaHQ de 415 auteurs, réduites à celles qu'une ligne de commande suffit à juger. L'arrêt ou la
  désinstallation d'un antivirus par un script, et les outils faits pour aveugler les antivirus, sont reconnus par leur nom.
* **Date d'arrivée** (`Util/Arrival.cs`) : un virus peut se donner une vieille date. Rempart retient le moment où il a vu le fichier
  arriver, et un fichier qui se prétend plus vieux devient un indice.
* **Gardien du réseau** (cerveau 9, `Engine/Investigation/NetworkReasoning.cs`, `NetworkMemory.cs` et
  `Service/Network/NetworkGuardian.cs`, désactivable) : ce que les programmes INCONNUS font d'Internet et du réseau local. Ni les
  logiciels signés, ni les navigateurs, ni les dossiers protégés, ni les programmes approuvés ne sont suivis ; le contenu des
  échanges n'est jamais lu.
  * Ses yeux : connexions et volumes du pare-feu, noms de sites demandés à Windows (événement 3008 du client DNS), et, une fois
    par seconde, les connexions restées sans réponse (table TCP, état « SYN envoyé ») : Windows n'annonce que celles qui
    aboutissent, un ver devant des portes fermées serait sinon invisible.
  * Sa mesure du temps (`Util/SteadyClock.cs`) : l'heure de l'échange donnée par le noyau, sur une horloge que les remises à
    l'heure de Windows ne déforment pas.
  * Les noms fabriqués par les virus (`Ml/SiteNameBrain.cs`) : petit modèle LightGBM (120 arbres, 16 mesures, 135 Ko avec sa
    table) appris hors ligne sur UMUDGA (université de Murcie, licence MIT : 50 familles, un million de vrais sites). Sur des
    familles jamais vues à l'entraînement : 62 % des noms reconnus et 0,5 % des vrais sites signalés à tort, contre 50 % et
    2,3 % pour la règle précédente. Limite : les noms faits de vrais mots collés (Suppobox, Matsnu, Nymaim) lui échappent.
    Il faut huit noms introuvables et fabriqués pour un seul indice. Examen sur deux bases jamais vues à l'entraînement (Selvi,
    Zenodo 4643821 ; Patsakis et Casino, Zenodo 4010620 ; CC BY 4.0) : 83 % des noms de virus de Selvi reconnus, 0,2 à 0,6 %
    des vrais sites signalés à tort. Réapprendre avec les noms en vrais mots de Patsakis n'apportait rien (62,4 → 61,8 % sur des
    familles jamais vues) : ces noms-là ne se voient pas un par un, mais par leur nombre (quinze sites introuvables différents en
    dix minutes, indice faible).
  * Le rythme des rappels : régulier à 25 % près sur six contacts, ou brouillé mais tenu sur vingt visites. Réglé et mesuré sur
    TQH-C2 (Zenodo 21523144, CC BY 4.0 : Sliver, Merlin et Mythic, 48 réglages) : avec 70 % de hasard, 97 % des rappels vus au
    lieu de 48 %, sans fausse alerte de plus sur les 5 191 liens ordinaires de la base. Les seuils ont été choisis sur ces mêmes
    enregistrements : ce n'est pas un examen indépendant. `--rhythms liens.json` refait la mesure avec le programme compilé.
  * Ses indices : serveur rappelé à intervalle régulier, site de rendez-vous (tunnel, nom à adresse changeante, texte ou fichier
    anonyme, messagerie pour robots, minage, passerelle Tor), noms tirés au hasard, serveur appelé par son numéro, envoi massif,
    e-mails ou FTP, balayage des appareils voisins, serveur d'un programme déjà arrêté, serveur d'une liste d'abuse.ch.
  * Les listes d'abuse.ch (`Engine/Investigation/ServerList.cs`), si l'utilisateur a donné sa clé gratuite : serveurs de
    ThreatFox (confiance ≥ 75 ; une adresse sert 60 jours, à la porte signalée) et sites d'URLhaus qui distribuent encore un
    virus, sans les sites de partage. Elles servent à reconnaître un serveur, jamais à entraîner un modèle.
  * Son avis : il ne juge jamais seul. Ses indices sont l'angle « Réseau » du détective, à côté du contenu, de la provenance et
    des gestes. Avec une provenance Internet, il peut conduire à une pause ; à un arrêt, seulement aux côtés d'une autre piste
    solide (au moins 40 points, ou deux autres pistes).
  * Sa mémoire (`network-memory.json`) : des empreintes seulement, jamais un nom de site ; une destination contactée trois jours
    différents par un programme sans indice devient habituelle. Les serveurs des programmes arrêtés sont retenus 30 jours.
  * Deux modes : observer (départ : il note « aurait mis en pause » et ne change rien) ou agir (`NetworkBrainActs`).
* **Fausses alertes corrigées à la source** (`Rules/DetectionRule.cs`, `Ml/KnownPrograms.cs`) : une règle peut nommer les mots
  ordinaires qui contiennent par hasard un de ses motifs (« NoLevelsAssociated », présent dans tous les jeux Unreal, contient le
  nom du programme qui garde les mots de passe) ; ces apparitions sont retranchées, une seule autre suffit à la déclencher. Un
  programme officiel, reconnu à son empreinte SHA-256 exacte publiée, n'est plus jugé par le modèle ; toutes les autres couches
  continuent de le juger. La liste (environ 5 200 empreintes, 16 octets chacune) est faite par `scripts/programmes-officiels.py`
  à partir des catalogues publics Scoop « Main » et « Extras », sans les outils que les pirates détournent (contrôle à distance,
  tunnels, mineurs, attaque, injection). Les programmes trouvés dans une archive ou un installateur de la liste sont retenus
  (`programmes-officiels.bin` du dossier de données, 50 000 au plus) pour être reconnus une fois extraits. Limites : une version
  sortie après la liste est jugée comme un inconnu, et un catalogue dit qui publie un fichier, pas qu'il est sans danger.
* **Lecture des scripts — ajouts du 17/12** (`Engine/Scripts/ScriptUnfolder.cs`, `ScriptBrain.cs`) : un script est lu dans
  son vrai langage (un fichier de commandes Batch nommé « .ps1 » est lu comme du Batch) ; le PowerShell écrit sur la ligne
  de commande d'un fichier Batch, ou le fichier entier quand PowerShell le relit (`%~f0`), est déplié comme du PowerShell ;
  les fonctions PowerShell qui ne gardent qu'un caractère sur N de leur argument (chargeurs GuLoader, Remcos) sont
  reconnues (départ et pas lus dans la fonction) et leurs appels décodés. Trois jugements nouveaux : télécharger une
  archive, la décompresser puis lancer son contenu (Batch et Windows Script Host vers un dossier de l'utilisateur ou sans
  fenêtre, PowerShell seulement s'il se cache ou s'inscrit au démarrage : 70) ; transporter un gros contenu encodé
  (4 000 caractères Base64 au moins), le décoder puis l'enregistrer ou l'exécuter (75, même si le contenu est chiffré) ;
  Batch qui télécharge puis lance vers un dossier de l'utilisateur ou sans fenêtre (50).
* **Installateurs Inno Setup** (`Engine/Containers/InnoContainer.cs`, `Lzma.cs`, `InnoCodes.cs`) : ouverts sans être lancés, comme un .zip.
  Chaque fichier est décompressé en mémoire, son empreinte vérifiée, puis jugé sous le nom qu'il aura une fois installé ; les
  programmes lancés, les inscriptions au démarrage et les textes du programme d'installation compilé sont lus aussi. Le modèle de
  détection jugeait surtout l'emballage, le même pour tous les éditeurs. Son avis sur l'emballage tombe seulement si tout est
  réuni : lanceur et moteur identiques à une version connue d'Inno Setup, contenu lu en entier, aucun téléchargement ni interpréteur
  dans le programme d'installation, aucun fichier suspect à l'intérieur ; et jamais au palier « quasi certain ». Illisibles, donc
  jugés comme avant : bzip2, mot de passe, fichiers à part. Lecture limitée à 96 Mo de contenu ; au-delà, les petits fichiers et
  ceux que l'installateur nomme lui-même (programme lancé, raccourci) sont encore étudiés. Au lancement, le programme attend :
  8 Mo seulement (2 à 3,5 s mesurées), ce résultat partiel n'est pas gardé, et un installateur qui paraît suspect est relu en
  entier avant d'être accusé. Ceux de Microsoft et des éditeurs reconnus ne sont pas ouverts. Essais : `--installer-check`.
* **Installateurs .msi** (`Engine/Containers/MsiContainer.cs`) : en plus des actions personnalisées qui lancent un
  programme ou un script, les textes donnés aux propriétés (actions « fixer une propriété », table Property) sont lus :
  une ligne de commande (lanceurs génériques comme WiX QuietExec) est jugée comme un lancement par msiexec, un script
  PowerShell (Advanced Installer) comme un script. Le service Windows Installer (`msiexec.exe /V`) sert toutes les
  installations : il n'est jamais mis en pause ni arrêté (le geler bloquait les installations suivantes) ; ce qu'il
  inscrit au démarrage est rattaché au programme inscrit. Un programme sans signature arrivé d'Internet depuis moins d'un
  jour (marque du Web ou lignée Vigilance) qui s'inscrit au démarrage depuis un dossier de l'utilisateur est signalé.
* **Ajouts du 18/12** :
  * *Scripts Node et pages web* (`ScriptEmulator.Web.cs`) : un script qui ne fait rien sous Windows Script Host est rejoué dans
    un faux Node (modules `fs`, `http(s)`, `child_process`, `os`, `crypto`… et les clients courants ; `import` et `await`
    compris), puis dans une fausse page web. Les réponses d'Internet imaginaires portent une marque : si elle se retrouve dans
    du code exécuté ou une commande, le script exécute ce qu'il reçoit. Jugé sur des enchaînements sans usage ordinaire : code
    reçu exécuté (85), mots de passe ou portefeuilles lus puis connexion (85), commande placée dans le presse-papiers (85),
    description du PC envoyée et commandes (70 à 85), téléchargement lancé depuis Temp ou AppData (70). Les `.mjs` et `.cjs`
    sont désormais analysés comme les `.js`.
  * *Pages HTA* : un script distant, ou un téléchargement suivi d'une écriture ou d'un lancement (70) ; une page de quelques
    lignes qui écrit ou lance (40, ne suffit pas seul).
  * *Installateurs .msi* : un programme du paquet lancé avec un fichier de données du paquet au type inhabituel
    (`ARCHIVE.CARRIER`, 55) ; un programme sans signature que le modèle juge malveillant (95 % ou plus) et que l'installateur
    lance aussitôt (`ARCHIVE.LAUNCHED`, 20) : dans ce seul cas, un paquet **signé** garde 75 % de ses indices, plafonnés à 60
    (alerte, jamais la quarantaine). Vigilance suit aussi les paquets signés venus d'Internet, sauf ceux de Microsoft.
  * *Programme qui s'installe tout seul* : copie conforme (même empreinte) d'un programme venu d'Internet, inscrite au
    démarrage : alerte ; sous un nom qui imite Windows (« windows.exe »), inscription retirée et copie en quarantaine, même
    signée (sauf Microsoft). Un programme signé au nom honnête n'est pas concerné.
  * *Faux composant de Windows* : un programme qui porte le nom d'un composant de Windows hors de sa place n'est plus seulement
    arrêté, son fichier part en quarantaine ; si c'est une vraie copie de Microsoft, ce sont les bibliothèques sans signature
    rangées à côté sous un nom de System32 qui partent.
  * *Fil d'attaque* : un programme qui agit avant que sa ligne de commande soit lue est jugé seul ; ses gestes ne sont plus
    attribués au script qui l'a lancé.
* **Ajouts du 18/12 au soir** (défauts vus sur un lot neuf) :
  * *Très gros scripts* : une chaîne bâtie par milliers de morceaux (« A = A + "x" ») était recopiée à chaque étape et pouvait
    épuiser la mémoire ; l'analyse n'aboutissait alors jamais. Le code déplié est plafonné (32 Mo, une longue chaîne n'est écrite
    en entier qu'une fois) et un script qui fait échouer le dépliage est jugé sur son texte brut.
  * *Batch* : noms de variables avec espaces, accents ou émojis (jusqu'à 400 caractères), lettres tirées de valeurs connues de
    Windows (`%public:~4,1%`), définitions au milieu d'une ligne.
  * *Décodeurs PowerShell* « un caractère sur N » : pas écrit comme un calcul, fonction appelée par un nom entre guillemets ou
    dans une variable ; une commande PowerShell reconstituée par un VBScript, ou lancée dans le bac à sable, est dépliée à son tour.
  * *Avis nouveaux* : image ou document recopié en programme puis lancé (85), sites nommés seulement dans un contenu encodé et
    dont le script lance ce qu'il télécharge (60 à 75), au moins 40 calculs qui s'annulent ou commandes sans effet (70), code
    demandé à une chaîne de blocs par des adresses brouillées (85 ; le bac à sable répond au format attendu), pages d'attaque
    contre les navigateurs (80).
  * *Commandes* : fichier téléchargé droit dans le dossier Démarrage (85), archive décompressée dans Public sans fenêtre (60),
    code lu dans le registre puis exécuté (80), site au nom trompeur (« microsoftsigner », 45), noms voisins de ceux de Windows
    complétés (« islass.exe », 70).
  * *Installateurs* : programme lancé sous un faux nom de Windows ou vers un faux site de Microsoft (`ARCHIVE.DISGUISED`) ; comme
    pour `ARCHIVE.LAUNCHED`, un paquet signé monte alors jusqu'à 60 (alerte, jamais la quarantaine).
  * *Démarrage* : une variable inventée dans le compte de l'utilisateur (« %TORO% » = chemin de PowerShell) est remplacée par sa
    valeur avant le jugement.
* **Ajouts du 18/12 dans la nuit** (défauts vus sur un autre lot neuf) :
  * *Scripts dépliés* : variable bâtie morceau par morceau puis retravaillée (sa valeur est suivie jusqu'à la fin de cette première
    transformation) ; code PowerShell dont une lettre est partout remplacée par un mot parasite (« functiCapsn ») ; textes
    chiffrés octet par octet par une fonction XOR, quand la clé est écrite dans le script (`TXor`).
  * *Procédés précis* (`Scripts/ScriptTells.cs`) : contenu encodé coupé en au moins vingt morceaux puis exécuté (80 à 85), jeton
    d'un serveur en nuage déposé dans un dossier web (85), redirection glissée devant une bibliothèque connue (70 à 80), serveur web
    Node détourné (85 ; le bac à sable lui présente une demande POST imaginaire). Ces procédés sont jugés même si le bac à sable n'a
    pas pu exécuter le script.
  * *Excuse* : « télécharge puis exécute » à l'adresse officielle d'un outil connu (Chocolatey, Scoop, uv…) ne vaut plus que 25.
  * *Installateurs* : les tables Registry et Shortcut sont lues (script inscrit au démarrage : `ARCHIVE.AUTOSTART`), de même
    l'interpréteur livré et lancé par l'installateur (`ARCHIVE.INTERPRETER`) et la prise de contrôle à distance permanente vers une
    adresse IP (`ARCHIVE.REMOTECONTROL`, qui peut alerter malgré une signature). Dans une boîte, le bac à sable est limité (12
    exécutions, 25 s ; 4 exécutions, 8 s pour les scripts ordinaires), données d'abord aux scripts lancés ou camouflés.
  * *Raccourcis* : cible rangée sur un autre ordinateur lue ; un programme sur un serveur d'Internet est bloqué (`LNK.REMOTE`).
  * *Commandes* : code sorti d'une variable d'environnement et donné à un programme au nom caché (`CMD.ENVPIPE`, 80 à 88).
  * *Démarrage* : script venu d'Internet inscrit au démarrage, jugé avec ses voisins (fichier suspect à côté, nom tiré au hasard
    mesuré par `NameShape`, inscriptions répétées) ; un service de prise de contrôle à distance est mis en pause et soumis à
    l'utilisateur.
* **Ajouts du 18/12, lot de 19 h 56** (57/60 ; défauts vus sur ce lot et trois fausses alertes sur des fichiers de Windows) :
  * *Fichiers que Windows installe* : un programme encore en cours d'écriture (la signature qu'il annonce manque) ou qui
    appartient à TrustedInstaller sans signature enregistrée est relu plus tard, dix minutes au plus (`UnfinishedFile`) ; un
    lancement est toujours jugé tout de suite. Un constat « sans signature » dans le dossier Windows ne vaut que deux minutes.
  * *Copies compilées par Windows* (`NativeImages_…`, jamais signées) : l'original signé est retrouvé par son nom et la clé de son
    éditeur ; seules les règles que l'original ne déclenche pas lui aussi sont retenues (`NativeImage`).
  * *mofcomp* : le fichier .mof est lu. De simples définitions sont notées (30) ; un abonnement, une bibliothèque branchée sur WMI
    ou un fichier illisible restent refusés (80). Windows Defender s'enregistre ainsi à chaque mise à jour.
  * *Scripts venus d'Internet* (.js, .vbs, .bat, .ps1, .hta, .lnk…) notés 65 ou plus, dont 50 au moins pour leur seul contenu : mis de côté dès leur arrivée, en
    quarantaine restaurable, au lieu d'être seulement signalés (mode automatique). Parmi les scripts sains mesurés, seuls nos propres
    scripts de test du labo atteignent 50.
  * *Script d'origine* : quand un programme est jugé malveillant, le script venu d'Internet qui l'a lancé est arrêté et isolé
    aussi (`ResponseManager.StopOrderingScript`).
  * *Installateurs au lancement* : `msiexec /i paquet.msi` est jugé sur le contenu du paquet (`CMD.PACKAGE`) : suspect, il est mis
    en pause avant l'installation.
  * *Prise de contrôle à distance* : un accès permanent relié à un nom de site pose la question si le fichier arrive d'Internet,
    même signé par l'éditeur de l'outil ; le service est mis en pause en attendant la réponse.
  * *Signature fabriquée* : certificat au nom de Microsoft (ou d'un autre grand éditeur, s'il s'est signé lui-même) que personne
    n'a délivré (`TRUST.FORGED`, 70).
  * *Certificat fait maison, tout neuf* (26/12) : programme venu d'Internet, signé avec un certificat que son auteur s'est délivré à
    lui-même moins de cinq jours plus tôt (25 points). Sur 998 programmes sains récents, 9 ont un certificat fait maison, tous d'au moins
    une semaine : l'indice ne suffit pas seul à faire une alerte.
  * *Code caché en mémoire, dans un fichier qui a déjà un vrai défaut* (26/12, `Detective.JudgeWithMemory`) : du code qui n'appartient à
    aucun fichier (16 Ko au moins) est trop courant chez les logiciels honnêtes pour agir seul ; il n'était que noté. Dans un programme
    venu d'Internet, sans alibi, dont le fichier porte à lui seul un indice d'au moins 25 points, il devient un second témoin : pause et
    question, jamais plus. 1 programme sain sur 998 porte un tel indice sans être déjà signalé (114 si une somme de petites bizarreries
    suffisait, d'où cette condition). La mémoire est aussi examinée au premier échange avec Internet, quand le vrai code est déplié.
  * *Outil de prise de contrôle inconnu, installé en silence* (26/12, `ToolAbuse.UnknownRemoteAgent`) : programme inconnu lancé avec un
    serveur à appeler, une clé d'inscription, un mode silencieux et un ordre d'installation, les quatre à la fois (40 points). S'il vient
    aussi d'être téléchargé par un autre programme, il est mis en pause.
  * *Signature volée ou cassée* (ajoutée le 23/12, comme les deux suivantes) : vraie signature de Microsoft (ou d'un autre grand éditeur) sur un contenu qu'il n'a pas signé
    (`TRUST.STOLEN`, 45). Venu d'Internet, le fichier est signalé, puis mis en pause s'il est lancé ; un programme modifié sur
    place par son utilisateur ne l'est pas. 0 cas sur 2 815 programmes installés du PC de développement.
  * *Fausse bibliothèque* (`Engine/LibraryIdentity.cs`, `LIB.IMPOSTER`, 75) : DLL au nom d'une bibliothèque répandue (Python,
    OpenSSL, SQLite, Visual C++, Qt…) qui n'en offre presque aucune fonction. Même signée, elle ne vaut pas alibi ; rangée à côté
    d'un vrai programme lancé depuis un dossier de l'utilisateur, c'est elle que l'enquête juge.
  * *Logiciel indésirable connu* (`Engine/UnwantedPublishers.cs`, `PUA.PUBLISHER`, 50) : reconnu à son éditeur, simple alerte.
  * *Scripts* : mots piochés lettre par lettre dans un texte mélangé (`TPicked`), y compris dans une commande encodée ; fichier
    .bat qui vérifie sa propre taille ; page HTA réglée pour rester invisible ; script gonflé qui se recopie sans fenêtre.
* **Ajouts du 19/12** (58/60 ; défauts vus sur ce lot) :
  * *Programme pris à une adresse en chiffres* (`ScriptTells.RawDelivery`) : un script télécharge un programme depuis un serveur
    sans nom, l'enregistre et lance ce même programme. Sans fenêtre, ou avec un document ouvert pour détourner l'attention : 85.
    Lancé normalement : 70. Les adresses du réseau local et les programmes seulement téléchargés ne comptent pas.
  * *Code injecté* (`MemoryInspector.ExpelInjectedThreads`) : après une injection avérée, toutes les tâches étrangères du programme
    visé sont arrêtées (pas seulement la première), puis il est revérifié après 3 s et 15 s. S'il en reste, Rempart demande de
    redémarrer le PC. Auparavant, un virus déjà refermé pouvait laisser son code tourner dans l'Explorateur sans que Rempart le dise.
  * *Surveillance seule* : le jugement des comportements ne met plus rien en quarantaine et n'arrête plus rien dans ce mode.
* **Ajouts de la nuit du 23/12** (relecture complète du code, puis essais ; rien de tout cela n'est encore revu face à de vrais virus) :
  * *Complices* (`ProcessTracker.Family`) : quand un programme est jugé malveillant, tous ceux qu'il a lancés s'arrêtent avec lui, même
    derrière une commande déjà refermée ; ils sont d'abord figés pour qu'aucun n'en relance un autre. Un composant critique de Windows
    n'est jamais traversé : si un script a relancé l'Explorateur, les applications de l'utilisateur ne sont pas ses complices.
  * *Faux composant critique* : un « svchost » ou un « spoolsv » lancé par un programme étranger à Windows n'est plus protégé par son nom.
  * *Fichier qui refuse d'être lu* (`Native/GuardedFile.cs`) : un virus qui interdit sa lecture, même au système, est ouvert avec le
    droit de sauvegarde de Windows ; ce refus compte contre lui (`EVASION.DENIED`, 35). Un fichier qu'on n'a pas pu lire est annoncé
    comme tel, jamais donné pour sain, et le bilan d'une analyse en donne le nombre.
  * *Portes d'entrée de Windows* (`PersistenceShield.Doors.cs`) : outils d'accessibilité de l'écran de connexion remplacés, nouvelle
    autorité de confiance, passage par un serveur intermédiaire (proxy). Alerte seulement : une entreprise ou un outil de développement
    peuvent le faire.
  * *Comptes professionnels et scolaires* (Entra) : protégés comme les comptes ordinaires.
  * *Confiance liée au contenu* (`ExclusionManager`) : « faire confiance » vaut pour ce fichier, ou les mises à jour du même éditeur ;
    un autre fichier mis à la même place n'en hérite pas. Une adresse écrite à la main dans les réglages reste une adresse.
  * *Enchaînements de 2026* (`CommandLineAnalyzer.Chains.cs`) : réponse d'un site versée dans un terminal (faux projets VS Code), site
    web branché comme un disque puis programme lancé de là, recherche Windows ouverte sur un ordinateur d'Internet, paquet de
    développeur pris à une adresse sans nom. 2 039 commandes honnêtes de ce PC relues : aucune refusée ni suspecte.
  * *Mémoire immunitaire* : un fichier désigné par une seule règle téléchargée, sans autre indice, n'est retenu qu'à l'identique ; une
    version voisine est signalée (70), pas retirée. « Restaurer et faire confiance » endort aussi le souvenir. Trouvé sur nous-mêmes :
    une phrase de test avait fait prendre la version suivante de Rempart pour une variante de virus.
  * *Signatures par catalogue* : le cerveau des programmes signés n'est pas consulté pour elles (il n'a appris que des signatures
    contenues dans le fichier) ; 15 pilotes d'imprimante étaient signalés à tort.
  * *Leurres discrets* (`RansomwareShield`) : en plus des deux « Rempart-Leurre », deux fichiers cachés au nom ordinaire, tiré d'un
    secret propre au PC. Le code étant public, un rançongiciel pouvait éviter les premiers par leur nom. Un document de l'utilisateur
    qui porterait ce nom n'est jamais touché.
  * *Exclusion par le nom seul* : ne vaut que pour un programme signé ou installé dans un dossier protégé.
  * *Windows retourné contre l'utilisateur* (`ToolAbuse.Impact.cs`, `CommandLineAnalyzer.Chains.cs`) : disque verrouillé par BitLocker
    depuis une commande, machine virtuelle cachée sous un autre nom, règle de Windows (WDAC) ou pare-feu qui interdit l'antivirus,
    service rendu invisible, droits ouverts à tous, fichier « .rdp » reçu qui donne les disques, administrateur ou compte caché créé
    par une commande, extension imposée au navigateur, rclone ou cloudflared renommés. Sur 40 commandes d'essai tirées des analyses
    de 2024 à 2026, 28 n'étaient pas remarquées avant, 5 après (dont 3 vues par la surveillance du registre).
  * *Vol et prise de contrôle écrits dans une commande* (`CommandLineAnalyzer.Theft.cs`) : portefeuille ou session de messagerie
    recopiés, code d'Internet exécuté par Python, Node ou PowerShell depuis une adresse sans nom, code caché dans une réponse DNS,
    presse-papiers ou écran surveillés sans fenêtre, outil de dépannage à distance installé en silence. Sur 51 commandes d'essai, 23
    n'étaient pas remarquées avant, 1 après. 5 399 lancements d'un journal public de Windows sains (Nextron) : aucune de ces règles
    ne s'y déclenche.
  * *Petits fichiers piégés* (`LureFile`) : raccourci Internet, bibliothèque ou recherche, thème, icône, tableau `.slk`, requête
    Excel, Bureau à distance, Windows Sandbox, faux réglage de Windows. Lus sans être ouverts, sans contacter de serveur ; un
    ordinateur du réseau local ne donne aucune remarque, et la commande qu'ils cachent est jugée comme les autres.
  * *Annuaire de Windows* (`HostsGuard`) : site de sécurité coupé, ou site connu envoyé à une adresse d'Internet. Alerte seulement.
  * *Extensions imposées au navigateur* (`PersistenceShield.Browsers.cs`) : la règle « ExtensionSettings », seconde façon d'écrire
    ce qui était déjà surveillé (« ExtensionInstallForcelist »), est lue aussi ; Vivaldi et Opera ajoutés. Alerte seulement.
    Une extension choisie par l'utilisateur dans le magasin, puis devenue malveillante, n'est pas vue.
  * *Assistants de programmation* (`PersistenceShield.Assistants.cs`) : commandes ajoutées aux réglages de Claude, Codex, Cursor, Gemini,
    Copilot, Windsurf ou VS Code (vers des paquets de 2025-2026), jugées comme un démarrage automatique. Alerte seulement ; les
    réglages rangés dans un projet ne sont pas lus, leur commande est jugée quand elle se lance.
* **Confiance** : binaire Microsoft → heuristiques ignorées ; éditeur signé valide → heuristiques ×0,3 et plafonnées à 45
  (jamais de quarantaine automatique sur simple soupçon) ; signature invalide → +30.
* **Seuils** : Standard 80 / 50, Élevée 70 / 40, Maximale 60 / 30 (malveillant / suspect).
* **Réponse** : malveillant → arrêt + quarantaine + coupure réseau ; suspect (comportement) → mise en pause et décision
  de l'utilisateur ; suspect (fichier) → alerte. Mode « surveillance seule » : tout est journalisé, rien n'est bloqué.
* **Pause de toute la famille** (`Core/FamilyPause.cs`) : un suspect est gelé avec ce qu'il a lancé et avec les autres
  programmes de la même attaque (fil d'attaque), pour que ses complices n'agissent pas pendant que la question attend. Restent
  libres : les programmes de Windows, ceux d'un éditeur reconnu, ceux que l'utilisateur a approuvés ou lance souvent, la fenêtre
  de console ; un terminal ouvert à la main n'entraîne pas ce qu'il avait lancé. Une seule question, pour le programme en cause :
  sa réponse vaut pour tous. Un complice jugé suspect entre-temps garde la sienne, posée quand le premier est autorisé. Si le
  suspect se ferme, la question passe au plus ancien des programmes gelés : aucun ne reste figé sans qu'elle soit posée.
* **Un indice compte une fois, un programme n'a qu'une question** : le fil d'attaque ne transmet au détective que ce que le
  dossier du programme ne sait pas déjà (`StoryJudge.Beyond`) ; sinon un lancement suspect comptait comme deux témoins. Un second
  avis sur un programme en pause complète la question (trois ajouts au plus) au lieu d'en poser une autre. L'étude d'un lancement
  ne lève jamais une pause décidée par un autre cerveau. Heure des événements du noyau : si elle s'écarte de plus de 3 secondes de
  celle de Windows, l'heure de réception est retenue (`KernelProcessTrace.EventUtc`) ; l'écart, 13 secondes en machine virtuelle,
  faisait étudier presque chaque lancement deux fois. Essais sur de vraies commandes inoffensives : `--family-check`.
* **Marge des fichiers sains** (`scripts\marge-sains.ps1`) : « zéro fausse alerte » ne suffit pas, un fichier sain noté
  45 passera le seuil à la prochaine règle qui lui ajoute 5 points. Le script analyse ~55 000 fichiers sains (Program Files,
  Program Files (x86), System32, `%LOCALAPPDATA%\Programs`) en sensibilité maximale et note pour chacun le score final et
  le score brut (avant les réductions de confiance : c'est la marge réelle si la même copie arrivait, non signée, dans
  Téléchargements). Comparé à une mesure précédente sur les fichiers identiques, il échoue si le score final le plus haut
  monte ou si un fichier de plus atteint un score brut de 80 — à passer avant chaque version qui change les règles ou le
  modèle.
* **Contrôle local des règles téléchargées** (`Engine/RuleHold.cs`, `Services/RuleGate.cs`) : les règles publiques
  téléchargées par « Mettre à jour les signatures » n'ont pas passé ce contrôle. Le paquet est téléchargé à part
  (`Signatures.nouveau`) ; avant qu'il ne remplace les signatures en service, chaque fichier du PC où une règle YARA peut
  changer le verdict (profils des utilisateurs puis ProgramData, types surveillés, 60 000 fichiers et 60 minutes au plus)
  est analysé avec le nouveau paquet, puis avec l'ancien s'il passe la ligne d'alerte. Un fichier qui n'alerte qu'avec le
  nouveau paquet met en observation les règles nouvelles (ou plus fortes qu'avant) qui ont réagi sur lui : partout, elles
  peuvent alerter mais pas mettre en quarantaine à elles seules (une preuve indépendante garde la quarantaine), y compris
  dans les sentinelles et l'examen de la mémoire. Aucune levée automatique ni délai : l'utilisateur décide fichier par
  fichier dans Paramètres > Base de signatures — confiance (empreinte + règle, la règle reste active pour tout le reste)
  ou menace (quarantaine). Une règle sort d'observation quand plus aucun fichier n'attend pour elle. La commande
  `--update-signatures` dépose aussi son paquet dans ce dossier d'attente ; le service le contrôle à son démarrage.
  État dans `rule-hold.json` (dossier de données). Vérifié par l'auto-test (règle retenue, preuve indépendante, confiance
  limitée à une empreinte, essai sur un dossier).

## Garde-fous de sûreté

* Jamais d'action sur un processus critique (csrss, lsass, services, svchost signés Microsoft…) ni sur un processus dont le
  chemin ne peut pas être vérifié.
* Les binaires Microsoft et les interpréteurs (PowerShell, cmd…) ne sont jamais mis en quarantaine : le processus fautif est
  arrêté à la place.
* Filtres réseau en session WFP dynamique : impossible de laisser le PC hors ligne en cas de panne.
* Données (`C:\ProgramData\Rempart`) verrouillées : SYSTEM et Administrateurs en écriture, utilisateurs en lecture seule ;
  quarantaine inaccessible aux utilisateurs.

## Sentinelles

`src/Rempart.Service/Sentinels/` : une colonie de threads (un par sentinelle, priorité réduite, disque en basse priorité) qui
parcourt des territoires. `SentinelInstincts` contient les règles pures (homéostasie, repos, attrait), `DangerField` les signaux
de danger, `SentinelMemory` la mémoire (empreinte salée du chemin → taille et date), `Territory` les rondes. `SentinelColony`
ne dépend que de `ISentinelHost` : l'auto-test et la mesure d'impact l'exécutent sans service ni quarantaine. Réglages dans un
fichier séparé de `settings.json`, pour ne relancer aucun bouclier. Mode d'emploi : [SENTINELLES.md](SENTINELLES.md).

## Activité en direct

`src/Rempart.Service/Monitoring/` : `SystemMonitor` échantillonne une seule requête noyau (`NtQuerySystemInformation`) par
seconde, **seulement quand la page est ouverte**, et n'envoie que ce qui a changé (`MonitorSnapshot.Revision`). Réseau par
programme : événements ETW du noyau ; carte graphique et disques : compteurs de performance. Les processus cachés sont cherchés
en comparant la liste du noyau à un balayage des identifiants (deux passes avant d'alerter). `SystemActions` exécute les actions
demandées : réservées aux comptes administrateurs (`PipeServer`), refusées sur les processus et services vitaux. L'interface
partage un seul tableau (`TableModel` + `TableGrid`) : colonnes, vues et recherche (`FilterQuery`) y sont communes.

## Pare-feu

`src/Rempart.Service/Network/` : `FirewallPlanner` (pur, testé sans droits) traduit `FirewallConfig` en filtres ordonnés,
`WfpSession` les pose dans une session dynamique en une transaction et reçoit les connexions refusées, `FirewallEngine` gère les
demandes, horaires, volumes, remplacement de programmes et le journal, `HostsFile` les sites. Ordre : ce PC avec lui-même, mode
Hors ligne, protections, règles de l'utilisateur, programmes, mode. Affaiblir le pare-feu exige le code de protection s'il existe.

## Limites connues (honnêteté)

* **Téléchargements** : un téléchargement seul ressemble exactement à une action normale. Rempart suit donc le fichier pendant
  24 h et juge son lancement ; le réglage « Fichiers téléchargés par un script » permet d'être plus strict.
* **Pare-feu** : les sites bloqués par `hosts` sont contournés par un navigateur réglé sur un DNS chiffré ; une connexion IPv6
  déjà ouverte ne peut pas être coupée (elle ne peut plus se rouvrir) ; la colonne « Disque » compte toutes les lectures et
  écritures d'un programme, pas seulement celles du disque.

* **Gardien du réseau** : il ne suit ni un logiciel signé par un éditeur connu, ni un programme installé dans un dossier protégé,
  même détourné ; il prévient seulement si l'un d'eux appelle un serveur de virus de la liste d'abuse.ch. Un virus qui parle rarement, à un site ordinaire, sans rythme et sans gros envoi lui échappe. Un programme qui fait lui-même
  ses demandes de noms (DNS chiffré) paraît appeler ses serveurs par leur numéro ; un virus peut imiter un partage de fichiers
  entre particuliers pour cacher ses envois. Des rappels cachés dans une seule connexion restée ouverte, ou en HTTP/3 (UDP),
  n'ont pas de rythme visible. Au premier essai face à de vrais virus (VM du 23/12, faux Internet), neuf ont appelé un serveur
  et il n'en a noté aucun. Une cause est prouvée (journal des noms de Windows) et corrigée : le faux Internet prête l'adresse du
  serveur à la VM, et Windows la donnait aussitôt en réponse à « ..localmachine », ce qui passait pour un nom de site. Propre à ce
  banc : sur un vrai réseau, l'adresse d'un serveur n'est jamais celle du PC. Pas encore revérifiée en VM.
* **Adaptation** : sur un petit PC ou pendant un long jeu, la patrouille avance moins vite : un fichier malveillant endormi
  depuis longtemps est trouvé plus tard (il est toujours analysé s'il se lance). Le plein écran n'est connu que si l'interface
  de Rempart tourne.
* **Vigilance** : elle ne voit que ce qu'un moment à risque crée lui-même ; un fichier copié ou déplacé ensuite dans un autre
  dossier perd sa généalogie. Sans la marque du Web, un téléchargement n'est reconnu que si Rempart tournait quand il s'est
  terminé, et pendant 7 jours. 7-Zip, lancé depuis le menu de l'Explorateur, ne nomme pas l'archive sur sa ligne de
  commande : Vigilance retient alors la plus récente archive venue d'Internet du dossier d'extraction. Les scripts Python ou
  AutoIt sont suivis et analysés par les règles, pas encore dépliés ni lus comme les scripts Windows.
* **Scripts** : le décodeur « un caractère sur N » ne reconnaît que les fonctions dont le départ et le pas sont des nombres
  écrits dans la fonction (calculs simples compris) ; un contenu chiffré transporté par un script est jugé sur le geste (décoder, enregistrer,
  lancer), jamais lu. Les textes chiffrés par XOR sont lus quand la clé est écrite dans le script ; avec une clé reçue d'Internet
  ou un vrai chiffrement (AES), non.
* **Scripts Node et web** : le faux Node et la fausse page imitent les modules et les objets courants, pas tous ; un script qui
  exige un module rare ou une vraie page peut ne rien montrer.
* **Virus signés** : environ un virus signé sur cinq passe encore sous le palier « suspect » du modèle ; il reste jugé sur ce qu'il
  fait. Les listes de certificats retirés datent du dernier téléchargement. Un certificat volé hier, chez un grand éditeur, à un
  programme sans autre défaut, passe jusqu'à son premier geste.
* **Fichiers interdits de lecture** : le droit de sauvegarde n'existe que dans le service ; cette lecture est vérifiée par les tests sur
  un fichier refusé à l'utilisateur, pas encore face à un vrai virus.
* **Outils de prise de contrôle à distance signés** : rien ne distingue, dans le fichier, l'installateur d'un vrai service de
  dépannage de celui d'un escroc (même outil, même signature). Rempart pose donc la question à l'utilisateur ; il ne tranche pas.
  Un outil dont les réglages ne sont pas écrits dans l'installateur passe pour un logiciel ordinaire.
* **Faux composants de Windows** : le virus est retiré, mais un code déjà injecté dans un programme de Windows en marche
  (l'Explorateur, par exemple) peut y rester jusqu'au redémarrage du PC s'il ne s'est pas fait remarquer. Après une injection
  vue par Rempart, ce code est arrêté et le programme visé revérifié ; s'il en reste, Rempart demande de redémarrer le PC.
* **Bac à sable des scripts** : seul JavaScript (JScript, Node, page web) est exécuté ; VBScript et PowerShell sont dépliés, pas exécutés. Un
  script qui attend longtemps, vérifie qu'il est dans une vraie machine ou exige une réponse précise de son serveur peut ne
  rien montrer dans le temps imparti : il reste jugé par le dépliage, les règles et le comportement au lancement.
* **Blocage au lancement** : sans pilote noyau, quelques millisecondes séparent la création du processus de sa suspension
  (latence ETW). Le bouclier Fichiers compense en neutralisant les fichiers *dès leur écriture*, avant toute exécution.
* **Signatures** : ~4 800 règles YARA publiques sont livrées. Aucune donnée d'abuse.ch ne l'est : la liste IP Feodo arrive avec la
  première mise à jour des signatures ; les empreintes MalwareBazaar et les serveurs ThreatFox et URLhaus nécessitent une clé abuse.ch gratuite. Depuis le 21/10/2026, abuse.ch ne donne que les empreintes
  des 48 dernières heures par ce chemin : elles s'ajoutent à chaque mise à jour. Lecture vérifiée sur des lignes inventées au
  format publié, pas encore avec une vraie clé. ~1 100 règles signature-base (regex, modules `pe`/`math`, `xor`/`base64`) ne sont pas encore prises en
  charge. Mise à jour manuelle uniquement (aucune connexion automatique).
* **Centre de sécurité Windows** : l'enregistrement officiel comme antivirus (désactivant Defender) est réservé aux éditeurs
  membres du programme Microsoft MVI. Rempart fonctionne donc **en complément** de Windows Defender.
* **Autoprotection** (`SelfDefense/Citadel`) : sans pilote, un programme administrateur qui obtient les privilèges de débogage ou
  le compte SYSTEM peut encore tuer le processus (Windows le relance). Le pilote l'empêche, mais il n'est signé que pour les
  tests, et un attaquant qui charge SON propre pilote noyau passe au-dessus. La protection « PPL » de Windows est réservée aux
  éditeurs certifiés (ELAM). Le mode sans échec ouvre volontairement les verrous.

## Feuille de route

1. ~~Pilote minifiltre (WDK)~~ **fait (version de test)** : blocage pré-exécution, autodéfense, protection des fichiers de
   Rempart (`src/Rempart.Driver`, port `\RempartPort`, protocole partagé `RempartProtocol.h`). Suite : protection de LSASS
   par filtrage des poignées, détection du chiffrement de masse au niveau E/S, signature d'attestation Microsoft.
2. Fournisseur AMSI natif (DLL COM) pour *bloquer* (et non seulement détecter) les scripts malveillants.
3. Corrélation inter-boucliers (ex. : accès aux mots de passe puis connexion sortante = exfiltration certaine).
4. Moteur d'apprentissage local (modèle ONNX entraîné hors-ligne) pour le classement statique des exécutables.
5. Analyse ISO/IMG/VHD, RAR/7z ; YARA : module `math`, reste du module `dotnet`.
