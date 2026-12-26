# Les sentinelles de Rempart — mode d'emploi

Les **boucliers** réagissent quand quelque chose se passe : un fichier arrive, un programme démarre.
Les **sentinelles** cherchent ce qui dort déjà dans le PC. Comme les globules blancs, elles circulent, reconnaissent
l'intrus, préviennent les autres et se souviennent.

Page **Sentinelles** de l'application. Chaque réglage est appliqué immédiatement.

## En 30 secondes

1. Rien à faire : elles patrouillent déjà, en mode **Homéostasie**.
2. Onglet **Nombre et rythme** : choisir un mode.
3. Onglet **Où et quoi** : cocher les endroits et les types de fichiers, ou ajouter un dossier.
4. Onglet **En patrouille** : les regarder travailler.
5. Onglet **À examiner** : jeter un œil de temps en temps.

L'interrupteur en haut à droite les déploie ou les rappelle toutes.

## Les modes

| Mode | Inspiration | Sentinelles | Rythme | Quand le choisir |
|---|---|---|---|---|
| Hibernation | L'ours | 1 | 10 % | Petit PC. Seulement au calme et sur secteur. |
| **Homéostasie** (recommandé) | Le corps humain | 2 | 25 % | Presque tout le monde. |
| Meute | Les loups | 4 | 40 % | PC puissant, ou après une période à risque. |
| Fièvre | Le corps contre l'infection | jusqu'à 12 | 70 % | Infection suspectée. |
| Nocturne | La chouette | 4 | 60 % | PC laissé allumé. Seulement au calme et sur secteur. |
| Personnalisé | Vous | 1 à 12 | 5 à 80 % | Vous fixez tout. |

L'effectif ne dépasse jamais le nombre de cœurs du processeur (12 au plus).

**Impact annoncé** = nombre × rythme ÷ nombre de cœurs. Exemple : 2 sentinelles à 25 % sur 8 cœurs = 6,3 % au maximum.
C'est un plafond : elles ralentissent quand les programmes travaillent, s'arrêtent au-delà de 85 % de charge, lisent le
disque en basse priorité et vont moitié moins vite sur batterie. Un seul gros fichier est lu à la fois, pour la mémoire.

Le réglage **Adaptation** (Paramètres, allumé d'origine) règle ensuite leur effort sur votre PC : une seule sentinelle sur un
petit PC ; presque rien pendant un jeu ou un film en plein écran, ou quand la mémoire est presque pleine ; un peu d'avance
quand le PC est au calme ; toutes mobilisées sur les Téléchargements, le Bureau, les fichiers temporaires et le démarrage quand
**Vigilance** repère un moment à risque. Les modes « Fièvre » et « Personnalisé » gardent l'effectif que vous avez choisi. La
protection en temps réel ne dépend pas de ce réglage.

## Où les déployer

- **Zones sensibles** (Téléchargements, Bureau, Fichiers temporaires, Démarrage, clés USB, vos propres dossiers) :
  une nouvelle ronde 5 minutes après la précédente.
- **Autres zones** (AppData, Dossiers partagés, Documents, Programmes, Windows, tous les disques) : une heure après.

Seuls les fichiers nouveaux ou modifiés sont relus. La toute première ronde est donc la plus longue.

## Ce qu'elles font d'un fichier

| Verdict | Action |
|---|---|
| Menace certaine | Relue pour confirmer, puis quarantaine (chiffrée, restaurable) et notification. « Certaine » = signature connue, empreinte d'une menace déjà isolée ou contenu très dangereux (90 et plus) ; ou seuil de menace atteint **et** fichier récent (3 jours) ou proche d'une menace avérée. L'emplacement ne compte jamais comme une preuve. |
| Soupçon, ou fichier ancien douteux | Rangé dans « À examiner », **sans alerte**. Près d'une menace avérée, il devient une alerte. |
| Sain | Mémorisé, pas relu tant qu'il ne change pas. |

Dans « À examiner » : **Isoler** (quarantaine), **Faire confiance** (plus jamais signalé), **Ignorer** (signalé de nouveau
s'il change). Dans le doute, on peut ne rien faire.

## Ce que la nature leur a appris

- **Chimiotaxie** (globules blancs) : une menace neutralisée par n'importe quel bouclier laisse un signal dans son dossier.
  Une sentinelle y accourt et examine **tout**, même les types non cochés. Le signal perd la moitié de sa force en 10 minutes.
- **Pistes** (fourmis) : pas de chef. Les lieux sensibles, agités ou délaissés attirent davantage.
- **Mémoire immunitaire** (lymphocytes) : 400 000 fichiers au plus, oubliés après 14 jours.
- **Vaccin** : nouvelles règles, signatures ou sensibilité = mémoire effacée, tout est ré-examiné.
- **Signatures** : l'empreinte d'une menace isolée avec certitude (score ≥ 90) est recherchée partout où elles patrouillent.
- **Double signal** (lymphocytes) : un soupçon seul ne suffit jamais à vous déranger.
- **Quorum** (abeilles, bactéries) : 3 menaces au même endroit en 10 minutes = un foyer, annoncé une seule fois.
- **Fièvre** : après une menace, moitié plus de sentinelles et un rythme plus rapide pendant 10 minutes.
- **Homéostasie** : l'effort s'adapte en permanence à l'état du PC.

Rôles : **Éclaireuse** (nouveautés des 3 derniers jours dans les zones sensibles), **Nettoyeuse** (tous les dossiers,
méthodiquement), **Renfort** (pendant la fièvre).

## Ce qu'elles ne font pas

Elles ne remplacent pas les boucliers. Elles n'envoient rien sur Internet, ne téléchargent pas les fichiers stockés dans
le cloud, ne vont pas sur les partages réseau. Elles respectent les exclusions et le mode « surveillance seule », et
s'effacent pendant une analyse lancée par l'utilisateur.

## Pendant les tests Atomic Red Team

Désactivez-les (interrupteur en haut à droite) : une sentinelle qui isole un fichier pendant un test fausserait la mesure
des boucliers. Réactivez-les ensuite.

## Pour les curieux

- Réglages : `C:\ProgramData\Rempart\sentinels.json` ; mémoire : `sentinels.mem` ; à examiner : `sentinels-suspects.json`.
- Code : `src/Rempart.Service/Sentinels/` (instincts, colonie, lien avec le service).
- Mesurer l'impact sans aucune action : `Rempart.Service.exe --sentinel-bench --mode meute --seconds 60`.
- Vérifier : `Rempart.Service.exe --selftest` (instincts, mémoire, vraie colonie dans un dossier temporaire). Ces deux options
  demandent `Rempart.SelfTests.dll` (projet `src/Rempart.SelfTests`), absent de la version publiée.
