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

## Précision des corrections proposées (D04) — 10 décembre 2026

**Objet.** Avant ce travail, la correction affichée était une phrase fixe par catégorie
(« Rejouer le test indiqué… »). `devsec/ci_corrections.py` la reconstruit désormais à
partir de la preuve enregistrée : elle nomme ce qu’il faut changer et donne une commande
de vérification locale. Les fiches déjà importées en bénéficient sans migration.

**Protocole.** `evaluation/ci_corrections.py` (jeu `corrections-2026-12-10`) reprend les
20 échecs du jeu figé `ci-2026-12-09`, inchangés. Pour chacun, il liste les éléments
qu’une correction juste doit nommer : le paquet et une version publiée, le test et les
valeurs comparées, le fichier et la ligne qui lèvent l’exception, la variable, le chemin
exclu, le conteneur. Une correction est « précise » si elle les nomme tous.

```powershell
.\.venv\Scripts\python.exe -m evaluation.ci_corrections
```

| Famille | Avant (phrase fixe) | Après |
|---|---:|---:|
| Dépendances | 0 / 5 | 5 / 5 |
| Tests / code | 0 / 5 | 5 / 5 |
| Construction Docker | 0 / 5 | 5 / 5 |
| Déploiement / configuration | 0 / 5 | 5 / 5 |
| **Corrections précises** | **0 / 20** | **20 / 20** |

Le diagnostic reste à 20 / 20 et à 0 diagnostic inventé sur les exécutions saines.

Exemples (sortie complète : commande ci-dessus) :

| Cas | Correction proposée | Vérification |
|---|---|---|
| DEP-2 | Ajouter PyJWT à requirements.txt (le module jwt est fourni par ce paquet)… | `python -m pip install PyJWT` |
| TST-4 | devsec/deployments.py, ligne 30, lève KeyError 'sha' pendant tests/test_deployments.py::test_failed_deployment_is_listed : corriger ce code… | `python -m pytest tests/test_deployments.py::test_failed_deployment_is_listed -q` |
| BLD-1 | Le Dockerfile copie models/http-if-v3.pkl, absent du contexte de construction : le dépôt contient devsec/models/http-if-v2.pkl… | `docker build -t devsec-demo:local .` |
| DPL-2 | Un conteneur devsec-stage reste d’un déploiement précédent : ajouter docker rm -f devsec-stage \|\| true avant docker run… Dernière version saine déployée : … | `docker rm -f devsec-stage` |

Changements du diagnostic nécessaires : la preuve garde désormais la version demandée et
les trois dernières versions publiées listées par pip, la contrainte à l’origine d’un
conflit (« X depends on Y »), le message court du test en échec et la ligne de code qui
lève l’exception (`fichier.py:ligne`). Seuls des identifiants extraits par des motifs
stricts entrent dans la correction, puis dans le conseil transmis au modèle local.

Vérification sur les 2 vrais échecs de `demo-ci` en base (exécution 44790685522) :
la correction nomme `tests/test_demo_ci.py::test_demo_deux_incidents_apres_cinq_echecs`,
la valeur obtenue (1) et attendue (2), et la commande pytest qui rejoue ce seul test.

**Limites.** Cette mesure est la *précision* (la correction nomme les bons éléments), pas
l’*efficacité* demandée par le cahier des charges : 7 corrections sur 10 qui font repasser
la CI au vert une fois appliquées par un humain. Les éléments attendus ont été écrits par
l’auteur des règles, après avoir vu le jeu ; le score est donc optimiste. Certaines
corrections s’appuient sur la copie locale du dépôt (version épinglée, `FROM`,
`.dockerignore`, fichier le plus proche), qui peut différer du commit en échec.
Pour les assertions, la convention « assert obtenu == attendu » est supposée.

**Prochaine mesure (efficacité).** Provoquer 10 échecs réels et variés sur `demo-ci`,
appliquer à la lettre la correction proposée, et compter les exécutions qui repassent au
vert sans autre modification.
