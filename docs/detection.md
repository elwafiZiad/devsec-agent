# Détection

Le service `devsec.rules` analyse toutes les données toutes les 2 secondes et crée les incidents. Le service `devsec.anomalies` évalue le trafic HTTP toutes les 30 secondes. Ils observent seulement : aucune règle ne bloque ni n’agit.

| Signal | Ce qu’il cherche | Gravité |
|---|---|---|
| R1 | échecs de connexion répétés | moyenne |
| R2 | exploration web ou d’API | moyenne |
| R3 | usage de privilèges hors du périmètre autorisé | moyenne |
| R4 | connexion hors horaires | faible |
| C1 | échecs, puis connexion, puis accès sensible | haute |
| C2 | exploration, puis accès sensible | haute |
| C3 | connexion atypique, puis privilèges | haute |
| ML1 | volume de trafic HTTP atypique (Isolation Forest) | aucun incident créé |

Tout est calculé sur l’heure des événements (UTC), pas sur leur heure de réception. Un événement en retard est donc réévalué. Changer un seuil demande de changer aussi `RULES_VERSION` dans `devsec/rules.py`, conservée avec chaque décision humaine.

## R1 — Échecs de connexion répétés

- Au moins **5 échecs dans une fenêtre glissante de 5 minutes**, bornes incluses.
- Clé : compte pseudonymisé, IP, service et environnement.
- Une connexion réussie n’annule pas les échecs précédents.
- Un épisode continue tant qu’il n’y a pas plus de 5 minutes sans échec pour cette clé. Les fenêtres suivantes enrichissent le même incident ; une pause plus longue ouvre un nouvel épisode.
- Les preuves sont l’union des fenêtres ayant atteint le seuil. `peak_count` est le maximum d’échecs sur **une** fenêtre, pas le total de l’incident.
- Deux épisodes reliés par un événement tardif sont fusionnés, avec l’identifiant le plus ancien. R1 ne supprime jamais un événement.

## R2 — Exploration

Au moins **20 routes ou appels d’API distincts en 60 secondes**, dont au moins la moitié de refus (403 ou 404 pour le web). Les identifiants dans les chemins sont généralisés : `/clients/12` et `/clients/13` comptent pour une seule route.

## R3 — Privilèges

- **Délégation :** une action sensible hors du périmètre accordé (opération, ressource, durée) crée un incident. L’échéance est exclue. Une nouvelle délégation remplace la précédente pour le compte sur ce service ; une rétrogradation la révoque. Une action refusée ne crée pas d’incident.
- **Changement de droits :** une action privilégiée dans les 15 minutes qui suivent un changement de rôle ou de droits, hors maintenance déclarée, crée un incident.

**Simulation.** L’application observée délègue à un compte fictif le redémarrage de `demo-worker` pendant une heure. Choisir X seule, X puis Y exécutée, ou X puis Y refusée ; Y est la modification des paramètres. Seule Y exécutée déclenche un incident. Aucun service ni droit système réel ne change.

## R4 — Horaires de connexion

`devsec/schedules.json` décrit les comptes fictifs et leur fuseau IANA. Les jours vont de 1 (lundi) à 7 (dimanche). Chaque créneau inclut son début et exclut sa fin ; une fin antérieure au début correspond au lendemain. Un compte listé dans `service_accounts` utilise le planning du service si le sien est absent. Les autres comptes sans planning affichent « Horaire inconnu ».

Seule une connexion réussie hors planning crée un incident, de gravité faible, avec son fuseau et ses créneaux dans les preuves. Le fichier peut être remplacé avec `schedule_file` dans `.local/config.json`. Relancer DevSec après une modification : l’historique est réévalué avec les nouveaux horaires.

## C1 — Échecs, connexion, accès sensible

Cinq refus sur un compte, puis une connexion réussie depuis la même IP dans les cinq minutes qui suivent le premier des cinq refus, puis un accès protégé avec cette session. Le tableau de bord affiche un incident par session ; « Voir les preuves » présente les refus, la connexion et les accès dans l’ordre.

La session de laboratoire dure 16 heures et expire aussi au redémarrage de l’application observée. Un accès autorisé douze heures après la connexion reste donc relié. C1 invite à vérifier le contexte, sans conclure à une violation des droits.

## C2 — Exploration puis accès sensible

Une exploration (R2) suivie, en dix minutes au plus et depuis la même origine, d’un accès sensible réussi : page protégée, connexion d’un compte à privilèges, changement de droits, ou lecture d’un secret, d’un code ou d’un script de démarrage sur un compte cloud.

Pour les appels d’API, l’origine est l’identité et l’adresse. Pour le web, seule l’adresse relie les deux étapes : l’incident signale ce lien faible.

## C3 — Connexion atypique puis privilèges

Une connexion hors planning, ou depuis une adresse nouvelle pour ce compte depuis moins de 24 heures, puis un changement de droits, puis une opération privilégiée, le tout en dix minutes et hors maintenance déclarée. La première adresse connue d’un compte n’est jamais « nouvelle ».

Dans les journaux réels, l’administration du serveur ne nomme pas le compte : c’est l’adresse qui relie les étapes, et l’incident le précise.

## Isolation Forest sur le trafic HTTP

Le service évalue les minutes UTC terminées qui contiennent des accès HTTP, par IP, service et environnement. Trois mesures : le nombre de requêtes, de chemins distincts (sans les paramètres) et de réponses 4xx ou 5xx.

Le modèle livré est `devsec-http v3`, entraîné sur les 14 premiers jours de mars 2018 du catalogue de la bibliothèque de l’université de Thessalonique (trafic réel, Zenodo 3477932, CC BY 4.0), avec scikit-learn 1.5.2 et une contamination de 0,02 choisie sur la semaine suivante. Sur les dix derniers jours, jamais vus, il signale 1,8 % des fenêtres. Jeu, découpage et empreinte : `devsec/models/http-bibliotheque.json`.

L’empreinte du fichier est vérifiée avant chargement. Le score affiché est `decision_function` : sous zéro, la fenêtre est atypique. Elle ne crée ni incident ni action, mais ses journaux restent consultables.

`devsec/models/http-if-v2.pkl` est l’ancien modèle du laboratoire. L’agent ne l’utilise plus : il sert de point de comparaison dans `evaluation/reel/entrainer_http.py` et dans le jeu de non-régression CI.

## Passage à l’échelle

Reparcourir tout l’historique à chaque passage convient au laboratoire, pas à une grande volumétrie. Un seul service de règles doit tourner en SQLite ; PostgreSQL utilise un verrou transactionnel.
