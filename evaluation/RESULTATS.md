# Évaluation HTTP de DevSec — 5 décembre 2026

Le modèle utilisé est le champion TP5 devsec-http v2. La commande suivante
rejoue les scénarios dans un répertoire temporaire, avec l’application FastAPI,
le collecteur, SQLite et le calcul des fenêtres du projet.

```powershell
.venv/Scripts/python -m evaluation.http_traffic
```

Les fenêtres sont étiquetées avant l’inférence. Chaque lot contient 5 minutes
de sondes légitimes (1 à 4 appels), 10 de navigation (12 à 46 requêtes),
5 avec une faute de chemin, 5 boucles sur une page absente (18 à 40 requêtes)
et 5 boucles anormales de sondes (85 à 105 requêtes). Les deux dernières
familles sont étiquetées atypiques. Le serveur traite chaque requête et écrit
son vrai statut HTTP. L’horloge et le client sont contrôlés pour rejouer les
minutes sans attendre une heure. Il s’agit de trafic de laboratoire étiqueté.

| Lot | Seuil strict (score inférieur) | Atypiques détectées / 10 | Manquées | Fausses alertes / 20 normales |
|---|---:|---:|---:|---:|
| Validation | 0 | 10 | 0 | 5 (25 %) |
| Validation | −0,02601018655716547 | 10 | 0 | 0 (0 %) |
| Test | 0 | 10 | 0 | 5 (25 %) |
| Test | −0,02601018655716547 | 10 | 0 | 0 (0 %) |

Le seuil candidat maximise les détections sur la validation parmi les seuils
à 5 % de faux positifs au plus. À égalité, on minimise les fausses alertes
puis l’écart au seuil zéro. Le test utilise une autre graine et le même catalogue
de cinq comportements. Le seuil zéro reste actif en observation. Les 20 fenêtres
normales du test sont trop peu nombreuses pour valider l’objectif de 5 % en
exploitation ; une seule fausse alerte ferait déjà 5 %. Le prochain contrôle
doit porter sur des sessions d’utilisation indépendantes sur plusieurs jours.


# Évaluation du diagnostic CI — 9 décembre 2026

Le jeu figé `evaluation/ci_cases.py` (version `ci-2026-12-09`) contient 25 exécutions
GitHub Actions reconstituées, conformément au §33 du cahier des charges : 5 échecs
par famille (dépendances, tests/code, construction Docker, déploiement/configuration)
et 5 exécutions saines. Chaque cas fixe à l’avance la catégorie, le job, l’étape et
le fragment de preuve attendus. Les journaux suivent le format des journaux de jobs
GitHub et les étapes de `.github/workflows/tests.yml`. La commande suivante fait passer
chaque cas par le vrai connecteur `devsec.ci.synchronize`, avec une API GitHub simulée
et une base SQLite temporaire, sans accès réseau :

```powershell
.venv/Scripts/python -m evaluation.ci_pipeline
```

Un diagnostic est exact si la catégorie, le job, l’étape et le fragment attendu dans
la preuve sont tous corrects. Une exécution saine est correcte si aucun incident n’est
créé ; elle est volontairement renvoyée par la liste des échecs, ce qui est plus strict
que GitHub.

| Famille | Avant (main, 4dec19b) | Après |
|---|---:|---:|
| Dépendances | 4 / 5 | 5 / 5 |
| Tests / code | 4 / 5 | 5 / 5 |
| Construction Docker | 0 / 5 | 5 / 5 |
| Déploiement / configuration | 1 / 5 | 5 / 5 |
| **Diagnostics exacts** | **9 / 20** | **20 / 20** |
| Diagnostics inventés sur 5 exécutions saines | 0 | 0 |

Erreurs de la version de référence :

- le job `deploy-test` était ignoré : aucun échec de construction Docker ni de
  déploiement ne produisait d’incident (8 cas) ;
- TST-3 : un message pip présent dans la sortie capturée d’un test l’emportait sur la
  ligne `FAILED` et donnait « dépendance » ;
- CFG-1 : une variable d’environnement manquante signalée par pytest était classée
  « test » ;
- DEP-3 : un conflit de versions pip (`ResolutionImpossible`) n’était pas reconnu.

Corrections : `deploy-test` est analysé ; l’étape de livraison est reconnue d’après la
commande affichée par GitHub (`docker build` → construction, `docker run` ou sonde de
santé → déploiement) ; la ligne de résumé pytest prime sur la sortie capturée et son
message est analysé ; deux catégories et leurs corrections proposées sont ajoutées.
Les nouvelles règles ont été développées sur des variantes distinctes, dans
`tests/test_ci.py`, puis le jeu figé a été rejoué sans modification.
`tests/test_ci_evaluation.py` rejoue ce jeu en CI pour éviter toute régression.

**Limites.** Ce 20 / 20 est optimiste. Les cas et les règles ont été écrits par le même
auteur, et la mesure de référence a révélé les erreurs à corriger : le jeu a donc
servi au développement. Pour une mesure L2 non biaisée, un autre membre doit écrire
un second jeu, sans le montrer avant la mesure. Les journaux sont reconstitués et non
issus de vraies exécutions. La qualité des corrections proposées (objectif : 7
corrections efficaces sur 10 après application humaine) n’est pas encore mesurée :
les corrections restent des textes génériques par catégorie, sans fichier ni diff.
