# Pannes CI et déploiements

- [Lecture des échecs](#lecture-des-échecs)
- [Donner accès aux journaux](#donner-accès-aux-journaux)
- [Correction proposée](#correction-proposée)
- [Choisir le dépôt GitHub suivi](#choisir-le-dépôt-github-suivi)
- [Décider d’une relance](#décider-dune-relance)
- [Modèle affiné](#modèle-affiné)
- [Déploiement de test](#déploiement-de-test)

## Lecture des échecs

Le service `devsec.ci` lit les exécutions en échec d’un dépôt GitHub, avec des requêtes de lecture uniquement. Au départ, c’est le workflow `tests.yml` de `elwafiZiad/devsec-agent`, lu toutes les 60 secondes (30 échecs les plus récents). Il crée une fiche par exécution et tentative : le premier job en échec, son étape, une preuve extraite du journal, ce que l’erreur veut dire et une correction proposée. Les autres jobs en échec sont lus aussi, quatre au plus, et listés dans la fiche ; les variantes d’un même job (versions, systèmes) sont seulement comptées.

Les règles reconnaissent un test en échec, une dépendance introuvable ou incompatible, une erreur de compilation, de type ou de style, un secret, une variable ou un droit manquant, et l’échec de construction ou de déploiement d’une image. Elles couvrent pip, pytest et Docker, mais aussi npm, pnpm, Yarn, Go, Rust, Java, .NET, C++ et leurs outils (`devsec/ci_signatures.py`). Trois compléments évitent une fiche vide ou trop vague :

- **La ligne trouvée n’est qu’un résumé** (« 24 Error(s) », « There was 1 failure: ») : l’agent y ajoute la première vraie erreur écrite à côté (`devsec/ci_neighbours.py`). Pour pytest, il compte et nomme les tests en échec, ainsi que les fichiers cités après la coupure d’un message trop long.
- **Aucune règle ne correspond :** la fiche montre la ligne d’erreur la plus probable, sous le titre « Erreur repérée, type non déterminé ». « Cause indéterminée » ne reste que si l’étape n’affiche aucune erreur ; la dernière ligne écrite et le code de sortie sont alors donnés.
- **Un module Python manque :** l’agent lit les fichiers `requirements*.txt` à la racine du dépôt, à la version testée, et dit lequel déclare le paquet sans être installé par le job (`devsec/ci_repository.py`). Il demande ensuite à PyPI si les versions de ce fichier acceptent le Python du job, et donne sinon la version à demander. Seuls des noms et versions de paquets sont envoyés à `pypi.org`, sans jeton, et jamais pour un dépôt privé : la fiche invite alors à vérifier soi-même.

Une exécution en échec sans aucun job signale un fichier de workflow refusé par GitHub.

Sur 20 échecs réels jamais vus, l’agent cite la vraie erreur 18 fois (14 fois avec la version précédente, sur les mêmes échecs). Sur 10 autres échecs réels jamais vus et rejoués, 5 corrections proposées réussissent, pour un objectif de 7. Diagnostic et correction sont donc des pistes à vérifier. Voir [l’évaluation](../evaluation/reel/RESULTATS.md).

Le tableau de bord affiche les 50 dernières fiches du dépôt suivi, avec un lien vers la tentative sur GitHub. Le bouton « Relire maintenant » demande une lecture immédiate.

## Donner accès aux journaux

GitHub refuse le téléchargement des journaux sans connexion, **même pour un dépôt public** (HTTP 403). Sans journal, aucune cause ne peut être trouvée, ni par les règles, ni par le modèle affiné, ni par l’IA locale. DevSec cherche une connexion dans cet ordre :

1. `DEVSEC_GITHUB_TOKEN`. Un jeton en lecture seule suffit pour un dépôt public. Pour un dépôt privé, il lui faut l’accès Actions en lecture ;
2. en lancement natif, la connexion GitHub déjà enregistrée par Git sur le poste. Si elle manque, la commande `git credential-manager github login` ouvre la page de connexion de GitHub.

Une fiche sans journal porte le titre « Journal non lu » et en donne la raison : aucune connexion sur le poste, compte sans droit de lecture, ou journal supprimé par GitHub (90 jours par défaut). Dès qu’une connexion est trouvée, ces fiches sont relues sans attendre ; sinon elles sont revérifiées toutes les heures. Sans connexion, GitHub limite aussi les lectures à 60 par heure : le dépôt suivi n’est lu que toutes les dix minutes.

Ni le jeton ni le journal brut ne sont enregistrés en base. En cas de problème, consulter `.local/ci.log`.

## Correction proposée

À l’import, l’agent relit toute l’étape en échec avec son contexte : versions de Python, de Node.js ou de Rust, paquets installés, commande lancée (`devsec/ci_fixes.py`). Quand une situation connue est reconnue, il propose un changement précis et sa commande, par exemple la version de Python à demander, ou la commande du job transformée pour réparer le code (`black --check src` devient `black src`). Cette correction est conservée avec la fiche.

Sinon, la correction vient de la seule ligne de preuve (`devsec/ci_corrections.py` et `ci_advice.py`) : elle nomme la ligne de `requirements.txt` et une version publiée, le test et les valeurs comparées, le fichier et la ligne qui lèvent l’exception, la variable à déclarer dans le workflow, l’instruction du Dockerfile ou le conteneur à supprimer, et rappelle la dernière version saine déployée. Elle s’accompagne d’une commande de vérification locale. À défaut, le conseil général de la catégorie est affiché (« Action proposée »).

Une correction ne reprend que des identifiants extraits par des motifs stricts, jamais une ligne brute du journal. L’agent ne l’applique jamais lui-même.

Quand les règles changent, les échecs déjà importés sont relus une fois, si l’échec figure encore parmi les plus récents et si GitHub garde son journal.

## Choisir le dépôt GitHub suivi

Dans « CI et déploiements », le mainteneur écrit `propriétaire/nom`, ou colle l’adresse GitHub du projet, puis choisit « Suivre ce dépôt ». Le champ « Workflow » accepte le nom d’un fichier (`tests.yml`) ; vide, tous les workflows sont lus. Le changement prend effet en une minute au plus, sans redémarrage. La page indique ensuite la date de la dernière lecture, ou la raison d’un refus de GitHub. Chaque choix est conservé avec son auteur et sa date.

Un autre dépôt est suivi en lecture seule : DevSec n’y lance ni relance, ni commentaire, ni déploiement. Les déploiements de test et la « dernière version saine » restent ceux de `elwafiZiad/devsec-agent`. Les fiches de chaque dépôt sont gardées et reviennent quand il est de nouveau suivi. Pour un autre dépôt, les 10 échecs les plus récents sont lus à chaque passage.

La lecture demande une connexion GitHub : voir [Donner accès aux journaux](#donner-accès-aux-journaux).

## Décider d’une relance

Dans « CI et déploiements », sélectionner une tentative, puis autoriser ou refuser la relance. Seul le mainteneur peut décider : le serveur refuse les accords de l’opérateur (HTTP 403) et l’interface ne lui propose pas les boutons. Une session ouverte avant l’ajout des rôles est traitée comme opérateur.

Le mainteneur confirme le dépôt, la branche et la version. Le serveur vérifie que le workflow, le dépôt source, la version et la tentative correspondent encore à l’échec courant avant de demander à GitHub de relancer ses jobs en échec. Une décision par tentative est conservée, avec son auteur, la date, la réponse de GitHub et le résultat ultérieur. Un délai réseau ambigu ne déclenche pas de deuxième envoi.

L’accord demande `DEVSEC_RERUN_TOKEN`, un jeton limité au dépôt avec Actions en écriture, donné au service API avant le démarrage. Le lancement natif peut utiliser le gestionnaire d’identifiants Git local. Le refus fonctionne sans jeton.

## Modèle affiné

Un petit modèle de texte (DistilRoBERTa, Apache 2.0), affiné sur de vrais échecs CI, indique la ligne probable de l’erreur. Il ne peut donc rien dire quand GitHub n’a pas donné le journal. Sa lecture s’ajoute sous la correction, avec la mention « avis différent du diagnostic » quand il montre une autre ligne que les règles : elle ne remplace pas le diagnostic, ne déclenche rien et n’est pas transmise au modèle de langage. Le type d’erreur n’est affiché que si la confiance atteint 80 %.

Le modèle n’est pas dans le dépôt (330 Mo). Le [notebook d’entraînement](../evaluation/finetuning/devsec_finetuning_ci.ipynb), pour Kaggle ou un PC avec carte graphique, le produit. Placer `fiche.json`, `endroit.onnx`, `famille.onnx` et `tokenizer.json` dans `.local/ci-modele`, puis relancer DevSec.

Sans ces fichiers, ou si une empreinte ne correspond pas, l’agent garde ses signatures seules et le signale dans `.local/ci.log`. La lecture se fait sur processeur : moins d’une seconde pour un journal court, jusqu’à une minute et demie pour les 4 000 dernières lignes d’un très long journal.

## Déploiement de test

Après les tests sur `main`, le job `deploy-test` construit l’image de l’application observée au commit testé et la lance dans l’environnement GitHub `devsec-test`, sur un runner temporaire. La sonde intégrée vérifie la réponse JSON de `/health` : le job ne réussit qu’après une sonde positive. Le runner est libéré en fin de job, donc la « dernière version vérifiée » désigne un succès passé, pas un service en ligne. Une CI rouge empêche ce déploiement.

`devsec.ci` lit aussi les déploiements de cet environnement (les 30 derniers et ceux encore ouverts localement). Pour un dépôt privé, son jeton doit pouvoir lire Actions et Deployments. Les échecs apparaissent dans « Déploiements de test » avec le commit et la date.
