# DevSec Lab — collecte et règle R1

## Lancer la plateforme complète depuis un clone neuf

Prérequis : Docker avec Compose, ports 8020 et 8021 libres et accès réseau pour
les images et le premier téléchargement du modèle Ollama.

```sh
docker compose -f compose.stack.yaml up -d --build
```

Ouvrir http://127.0.0.1:8020 pour DevSec et http://127.0.0.1:8021 pour
l’application observée. Pour consulter les identifiants de cette installation
dans un terminal personnel :

```sh
docker compose -f compose.stack.yaml exec api cat /app/.local/ACCESS_LOCAL.md
```

Les services utilisent des volumes propres à cette installation. La commande
`docker compose -f compose.stack.yaml ps -a` affiche l’état des composants.
L’initialisation des secrets et le téléchargement du modèle sont des tâches
qui se terminent. Le LLM devient disponible après le téléchargement. Sur CPU, le premier chargement
peut prendre plusieurs minutes ; l’API Compose attend jusqu’à 300 secondes.
Pour arrêter l’environnement en conservant les données, utiliser
`docker compose -f compose.stack.yaml down`. Le lancement historique du
Bureau reste disponible sur 8010/8011.

### Décider d’une relance GitHub

Dans « CI et déploiements », sélectionner une tentative, puis autoriser ou
refuser la relance. Seul le compte mainteneur (`admin`) peut décider : le compte
`operateur` consulte les incidents et demande des explications, mais le serveur
refuse ses décisions (HTTP 403) et l’interface ne lui propose pas les boutons.
Une session ouverte avant l’ajout des rôles est traitée comme opérateur.
Le mainteneur confirme le dépôt, la branche et la version. Le serveur vérifie que le workflow, le dépôt source, la version
et la tentative correspondent encore à l’échec courant avant de demander à
GitHub de relancer ses jobs en échec. Une décision par tentative est conservée
avec l’opérateur, la date, la réponse GitHub et le résultat ultérieur. Un délai
réseau ambigu ne déclenche pas de deuxième envoi.

Pour Compose, fournir au service API `DEVSEC_RERUN_TOKEN` (jeton limité au dépôt
avec Actions en écriture) avant le démarrage pour activer les approbations.
Le worker utilise séparément `DEVSEC_GITHUB_TOKEN` (lecture Actions et Deployments)
si nécessaire. Le refus fonctionne sans jeton. Le lancement natif peut utiliser
le gestionnaire d’identifiants Git local pour le dépôt. Ne pas commiter les jetons.

Les mesures de détection sur les scénarios HTTP étiquetés et les conditions
de reproduction sont dans [le rapport d’évaluation](evaluation/RESULTATS.md).

Application de test → fichier JSONL → collecteur persistant → API FastAPI → base SQL → tableau de bord.

Le prototype collecte les événements, applique R1 à R4 et C1, suit les incidents CI et les déploiements, et explique les incidents à la demande via un LLM local.

## Démarrer sous Windows

Prérequis : Python 3.10 ou plus. Pour PostgreSQL, Docker Desktop doit fonctionner en mode conteneurs Linux.

```powershell
cd <dossier-agent-devsec>
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

Le script crée l’environnement Python, installe les dépendances, initialise les secrets locaux, démarre PostgreSQL via Compose puis les quatre processus Python. Les identifiants du tableau de bord sont générés dans **ACCESS_LOCAL.md** : un compte mainteneur et un compte opérateur. Une installation existante reçoit le compte opérateur au prochain démarrage, sans changement du mot de passe mainteneur. Ils ne doivent pas être publiés.

Pour un démarrage local sans Docker :

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Database sqlite
```

PostgreSQL est la cible du projet ; SQLite est un mode de développement et de tests. Chaque mode possède ses propres événements. Le collecteur déjà acquitté ne renvoie pas les anciens logs lors d’un changement de base : produire une nouvelle tentative de connexion pour vérifier le nouveau mode.

## Essayer le parcours

1. Ouvrir **http://127.0.0.1:8010** et se connecter avec les identifiants de `ACCESS_LOCAL.md`.
2. Ouvrir **http://127.0.0.1:8011**.
3. Tester `etudiant` avec un mot de passe incorrect : un événement `auth.failure` est écrit.
4. Tester `etudiant` / `demo-lab` : un événement `auth.success` est écrit.
5. Attendre environ 2 à 5 secondes : consulter les événements, filtrer par résultat et cliquer sur « Voir le log ».

L’application observée simule une authentification. Une connexion réussie permet de consulter la route de test protégée /administration/statut. Ses comptes sont fictifs. Le tableau de bord, lui, possède une vraie session locale de consultation (expiration 8 h, cookie HttpOnly, contrôle d’origine, limitation des tentatives).

## Commandes de développement

```powershell
.\.venv\Scripts\python.exe -m devsec.setup
.\.venv\Scripts\python.exe -m devsec.run --database postgres
.\.venv\Scripts\python.exe -m pytest -q
```

Ctrl+C arrête les processus Python du lanceur. La base Docker reste démarrée pour conserver son service ; `docker compose stop` l’arrête sans supprimer les données. Ne pas utiliser `down -v` si vous voulez conserver les événements.

Si le prototype a été lancé en arrière-plan : `powershell -ExecutionPolicy Bypass -File .\stop.ps1` arrête uniquement ses processus Python enregistrés, après vérification de leur exécutable et de leur commande.

Les journaux techniques sont dans `.local/api.log`, `.local/demo.log` et `.local/collector.log`. Ils n’affichent pas les clés d’accès. Le fichier observé est `.local/logs/demo.jsonl`. Le collecteur conserve curseurs, lots en attente et motifs de quarantaine dans `.local/collector.db`.

## Garanties vérifiées par les tests

- Contrainte unique `(source, event_id)` : livraison répétée sans événement supplémentaire.
- Un même ID avec un contenu différent est rejeté explicitement.
- Enregistrement du lot en base avant acquittement ; réponse par événement.
- Spool et curseur atomiques, reprise après indisponibilité de l’API ou perte de sa réponse.
- Ligne incomplète attendue ; JSON invalide, ligne trop longue ou événement rejeté mis en quarantaine sans conserver sa valeur brute.
- Rotation par renommage avec archives conservées à côté du fichier ; troncature détectée si la taille devient inférieure au curseur.
- Horodatages avec fuseau, contrôle des champs, source autorisée, taille de lot bornée.
- Mot de passe absent des événements ; utilisateur pseudonymisé ; HTML affiché via échappement et `textContent`.
- Tableau de bord et endpoints de lecture protégés, collecteur authentifié par clé distincte.

Limite de rotation : une troncature suivie d’une réécriture plus longue entre deux lectures peut être invisible. Utiliser la rotation par renommage, conserver les archives jusqu’à lecture et ne pas supprimer les fichiers encore en attente. La collecte n’offre pas de garantie face à une suppression externe des sources non lues.

## Organisation

```text
devsec/
  api.py          # ingestion, session et lecture des événements
  collector.py    # fichier → spool SQLite → API
  demo.py         # application observée, émission de logs
  database.py     # schéma SQLAlchemy partagé SQLite/PostgreSQL
  schemas.py      # contrat strict du premier type d’événement
  config.py       # configuration et secrets locaux
  run.py          # lanceur des trois processus
  templates/      # connexion, tableau de bord, démo
  static/         # CSS et JavaScript sans dépendance externe
tests/            # scénarios d’intégration et de reprise
compose.yaml      # PostgreSQL 16, volume persistant
```

Les deux applications sont réunies dans ce dossier pour faciliter ce premier incrément ; la séparation en deux dépôts prévue par le dossier sera faite lors de l’intégration CI/CD. Le schéma initial est créé automatiquement de manière non destructive. Les migrations Alembic sont à ajouter avant sa première évolution.

## Périmètre local et prochaines étapes

Les services n’écoutent que sur `127.0.0.1`. Ce lancement n’est pas un déploiement public : HTTPS, gestion multi-utilisateur, rôles opérateur/mainteneur, rétention 30 jours et durcissement du déploiement restent à réaliser.

L’API n’accepte pour l’instant que `auth.failure` et `auth.success` de `demo-auth`, volontairement. L’extension aux sources système, accès HTTP et pare-feu nécessitera des schémas et parseurs spécifiques, pas un assouplissement silencieux du contrat.

Prochain incrément proposé : ajouter les sources et règles suivantes après validation de R1.


## Règle R1 — échecs de connexion répétés

- Au moins **5 échecs dans une fenêtre glissante de 5 minutes**, bornes incluses.
- Clé : compte pseudonymisé + IP + service + environnement.
- Calcul sur l’heure des événements UTC, et non leur heure de réception.
- Gravité moyenne, état initial nouveau. Une connexion réussie n’annule pas les échecs précédents.
- Un épisode continue tant qu’il n’y a pas plus de 5 minutes sans échec pour cette clé. Les fenêtres qualifiantes enrichissent le même incident ; une pause supérieure à 5 minutes permet un nouvel épisode.
- Les preuves sont l’union des fenêtres ayant atteint le seuil ; `peak_count` est le maximum d’échecs sur UNE fenêtre de cinq minutes, pas le total sur toute la durée de l’incident.
- Les événements tardifs sont réévalués ; deux épisodes reliés tardivement sont fusionnés avec conservation de l’identifiant le plus ancien correspondant. Les événements sources ne sont jamais supprimés par R1.

Le worker `python -m devsec.rules` est lancé automatiquement par `devsec.run`. Il analyse toutes les données toutes les 2 secondes : ce choix simple convient au laboratoire, pas à une grande volumétrie. Un seul worker R1 doit tourner en SQLite ; PostgreSQL utilise un verrou transactionnel de règle.

### Tester visuellement

1. Lancer avec `start.ps1 -Database sqlite`, ouvrir le tableau de bord et l’application de test.
2. Choisir un nouveau nom d’utilisateur fictif pour isoler l’essai.
3. Faire quatre tentatives avec un mot de passe incorrect : aucun incident pour ce compte.
4. Faire la cinquième dans les cinq minutes : attendre environ 2 à 7 secondes.
5. Dans « Incidents R1 », cliquer sur « Voir les preuves » : cinq logs justifient l’incident.
6. Une sixième tentative enrichit l’incident au lieu de le dupliquer.

La liste `/incidents` est paginée et `/incidents/{id}` expose les preuves ; ces routes exigent une session de consultation. Aucun blocage ni aucune autre action n’est exécuté.

### Évolution additive du stockage

Deux nouvelles tables, `incidents` et `incident_evidence`, sont créées au lancement avec clés et contraintes. Les tables existantes et les logs sont conservés. Le lanceur initialise le schéma avant de démarrer les processus pour éviter une course au premier lancement. Aucun champ existant n’est modifié ; une future modification de colonnes nécessitera une migration versionnée. Faire une sauvegarde avant cette future évolution.

`rules.log` contient les erreurs du moteur ; un incident visible ne prouve pas que le worker tourne actuellement. La supervision explicite du worker sera ajoutée au suivi d’exploitation.

## Simulation R3

Le simulateur émet une délégation pour un compte fictif. Elle autorise le redémarrage
de demo-worker pendant une heure. Choisir X seule, X puis Y exécutée, ou X puis Y refusée.
Y représente la modification des paramètres. Seule son exécution hors périmètre
déclenche un incident. Aucun service ni droit système réel ne change.

Le moteur rapproche compte, service, environnement, opération et ressource au moment
de l’action. L’échéance est exclue. Une nouvelle délégation remplace la précédente
pour le compte sur ce service. Une rétrogradation révoque la délégation.
Les anciens événements de rôle et de maintenance gardent leur interprétation historique.

## Incidents CI

Le service devsec.ci consulte le workflow tests.yml de elwafiZiad/devsec-agent
toutes les 60 secondes. Il consulte les 30 échecs les plus récents et importe
une fiche par exécution et tentative. La fiche présente le premier job en échec,
son étape, une preuve extraite du journal et une correction proposée. Les règles
reconnaissent un test pytest en échec, une dépendance introuvable, une variable
d’environnement manquante, et l’échec de construction ou de déploiement de l’image
dans le job deploy-test. Une preuve insuffisante affiche « Cause indéterminée ».

La correction est précise quand la preuve le permet (devsec/ci_corrections.py) :
elle nomme la ligne de requirements.txt et une version publiée, le test et les valeurs
comparées, le fichier et la ligne qui lèvent l’exception, la variable à déclarer dans
le workflow, l’instruction du Dockerfile ou le conteneur à supprimer, et rappelle la
dernière version saine déployée. Elle s’accompagne d’une commande de vérification
locale. Elle ne reprend que des identifiants extraits par des motifs stricts, jamais
une ligne brute du journal, et n’est jamais appliquée par l’agent. Sinon, le conseil
général de la catégorie est affiché (« Action proposée »).
Le lien ouvre la tentative sur GitHub. Un journal indisponible est revérifié après
une heure tant que la tentative figure parmi les 30 échecs récents.
Le tableau de bord local affiche les 50 dernières fiches. En cas de problème
de connexion, consulter .local/ci.log.

Pour un dépôt privé, le service peut utiliser DEVSEC_GITHUB_TOKEN (accès Actions
en lecture sur le dépôt) ou la connexion Git déjà configurée pour ce dépôt.
Le jeton et le journal brut ne sont pas enregistrés en base.

## R4 — Horaires de connexion

Le fichier devsec/schedules.json décrit les comptes fictifs et leur fuseau IANA.
Les jours vont de 1 (lundi) à 7 (dimanche). Chaque créneau inclut son début et
exclut sa fin. Une fin antérieure au début correspond au lendemain. Un compte
listé dans service_accounts peut utiliser le planning du service si son propre
planning est absent. Les autres comptes sans planning affichent « Horaire inconnu ».
Le fichier peut être remplacé via schedule_file dans .local/config.json. Relancer
les services après modification : le prototype réévalue l’historique avec la
configuration active. Seuls les auth.success hors planning créent un incident
de gravité faible, visible avec son fuseau et ses créneaux dans les preuves.

## Déploiement de test

Après les tests sur main (push ou lancement manuel), le job deploy-test construit
l’image de l’application observée au commit testé et la lance dans l’environnement
GitHub devsec-test sur un runner temporaire. La sonde intégrée vérifie la réponse
JSON de /health. Le job réussit seulement après une sonde positive. Le runner est
libéré en fin de job. La dernière version vérifiée désigne donc un succès historique.

Le worker devsec.ci consulte également les déploiements GitHub de cet environnement
(30 derniers et déploiements locaux encore ouverts). Pour un dépôt privé, son jeton
doit pouvoir lire Actions et Deployments. Les échecs de déploiement apparaissent
dans « Déploiements de test » avec le commit et la date. Une CI rouge empêche
le démarrage du job de déploiement. Le worker garde un seul enregistrement par
identifiant de déploiement. La vue authentifiée est disponible sur GET /deployments.


## C1 — Corrélation entre authentification et accès sensible

Dans l’application observée, produire cinq refus sur le compte etudiant, puis une
connexion réussie depuis la même IP dans les cinq minutes suivant le premier
des cinq refus. Ouvrir « Consulter le statut protégé » dans ce navigateur.
Le tableau de bord affiche un incident C1 par session. « Voir les preuves »
présente les refus, la connexion acceptée et les consultations, en ordre temporel.

La session de laboratoire dure 16 heures et expire aussi au redémarrage de
l’application observée. Seul un identifiant de corrélation est journalisé.
Une lecture autorisée du statut douze heures après la connexion reste corrélable.
Elle donne lieu à une vérification de contexte, sans conclure à une violation
des droits. R3 évalue séparément les délégations et les actions.

## Explication locale des incidents

Le bouton « Expliquer avec l’IA » interroge Ollama sur 127.0.0.1:11434.
Le modèle par défaut est qwen3-vl:2b. Pour un nouveau poste, installer Ollama,
récupérer le modèle avec `ollama pull qwen3-vl:2b` et démarrer le service avec
`ollama serve` si nécessaire. DEVSEC_LLM_MODEL permet de choisir un autre
modèle local compatible avec les réponses JSON structurées.

Le dossier transmis contient le diagnostic et des faits sélectionnés. Les IP,
identifiants de session, noms de comptes et journaux bruts restent hors du prompt.
Les références renvoient aux faits affichés sous la réponse. En cas de panne
du modèle ou de référence inconnue, le panneau affiche le diagnostic technique.
Les propositions du modèle sont consultatives. Pour un incident avec preuves HTTP, la dernière fenêtre scorée contenant une preuve peut être citée sous ML1.


## Isolation Forest sur le trafic HTTP

Le worker devsec.anomalies analyse toutes les 30 secondes les minutes UTC terminées,
par IP, service et environnement. Seules les minutes contenant des accès HTTP sont
évaluées. Les trois entrées du TP5 sont les nombres de requêtes, de chemins
distincts (hors query string) et de réponses 4xx/5xx. Un événement arrivé en retard
met à jour la même fenêtre et ses preuves. Les fenêtres de faible trafic peuvent
sortir de la plage d’entraînement (8 à 75 requêtes).

Le modèle embarqué est devsec-http version 2, run MLflow
0b7eb72d99074bdd9129552ef521b40a, scikit-learn 1.5.2, contamination 0,05.
Le worker vérifie l’empreinte de l’artefact avant chargement. Le score affiché est
decision_function : sous zéro, la fenêtre est atypique. L’observation ne crée pas
d’incident ni d’action. Le tableau de bord permet de consulter les logs associés ;
l’API authentifiée expose /traffic/windows et /traffic/windows/{id}/events.
Les échecs de calcul sont consignés dans .local/anomalies.log.
