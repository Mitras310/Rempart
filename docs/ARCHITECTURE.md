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
| Règles YARA | Interpréteur maison (sous-ensemble sans regex ni modules) | ~4 800 règles signature-base : atomes ≤ 12 octets dans deux automates (exact / insensible à la casse), vérification complète puis évaluation de la condition uniquement pour les règles candidates. Chargement 0,5 s, ~24 Mo. |
| Confiance | WinVerifyTrust + catalogues, révocation hors-ligne | Fondation du « zéro faux positif » sans aucun accès réseau. |
| Quarantaine | AES-256-CBC, clé protégée par DPAPI (portée machine) | Fichiers inertes, restaurables, vérifiés par empreinte. |
| Interface | WPF + thème sur mesure | Rendu GPU fluide, aucun framework tiers, déploiement simple. |

## Modèle de décision (score 0-100)

* **Règles définitives** (fichiers de test, Mimikatz, contournement AMSI, empreintes connues) : score direct.
* **Heuristiques** (PE, scripts, noms, règles comportementales) : additionnées, plafonnées par famille.
* **YARA** : score de la règle (méta `score` de signature-base, sinon selon la catégorie : générique 45, PUA 50, exploit/porte
  dérobée 70, autres 75) ; la plus forte règle compte entièrement, chaque règle supplémentaire +10 (20 au plus). Traité comme
  une heuristique : soumis aux mêmes réductions de confiance (signé, Program Files, Store). Fichiers texte : règles ≥ 70 seulement.
* **Confiance** : binaire Microsoft → heuristiques ignorées ; éditeur signé valide → heuristiques ×0,3 et plafonnées à 45
  (jamais de quarantaine automatique sur simple soupçon) ; signature invalide → +30.
* **Seuils** : Standard 80 / 50, Élevée 70 / 40, Maximale 60 / 30 (malveillant / suspect).
* **Réponse** : malveillant → arrêt + quarantaine + coupure réseau ; suspect (comportement) → mise en pause et décision
  de l'utilisateur ; suspect (fichier) → alerte. Mode « surveillance seule » : tout est journalisé, rien n'est bloqué.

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

* **Blocage au lancement** : sans pilote noyau, quelques millisecondes séparent la création du processus de sa suspension
  (latence ETW). Le bouclier Fichiers compense en neutralisant les fichiers *dès leur écriture*, avant toute exécution.
* **Signatures** : ~4 800 règles YARA publiques et la liste IP Feodo sont livrées ; les empreintes MalwareBazaar nécessitent une
  clé abuse.ch gratuite. ~1 100 règles signature-base (regex, modules `pe`/`math`, `xor`/`base64`) ne sont pas encore prises en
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
5. Analyse ISO/IMG/VHD, RAR/7z ; YARA : expressions régulières et module `pe`.
