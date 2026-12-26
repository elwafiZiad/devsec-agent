# DevSec — agent de supervision DevOps et sécurité

Prototype académique qui tourne en local. L’agent lit les journaux d’une application et les échecs GitHub Actions, détecte les incidents, les explique, puis propose une action. Un humain décide toujours.

```text
application observée ─┐
                      ├─> fichier JSONL ─> collecteur ─> API FastAPI ─> base SQL ─> tableau de bord
journaux réels ───────┘                                                   │
                                          règles, corrélations, Isolation Forest, IA locale
GitHub Actions ───────────────────────────────────────────────────────────┘
```

| Fonction | Ce que fait l’agent | Détail |
|---|---|---|
| Détection | règles R1 à R4, corrélations C1 à C3, Isolation Forest sur le trafic HTTP | [docs/detection.md](docs/detection.md) |
| Pannes CI | lit les échecs GitHub Actions du dépôt choisi, cite l’erreur, dit ce qu’elle signifie et propose une correction | [docs/ci.md](docs/ci.md) |
| Explication | explique un incident avec un modèle local (Ollama) | [docs/ia-locale.md](docs/ia-locale.md) |
| Décision | classement des incidents, blocage d’une adresse pendant 5 minutes, relance CI, toujours avec accord et historique | [docs/utilisation.md](docs/utilisation.md) |
| Données réelles | rejoue de vrais journaux publics dans la même chaîne | [docs/utilisation.md](docs/utilisation.md#travailler-sur-des-données-réelles) |

## Démarrer sous Windows

Prérequis : Python 3.10 ou plus.

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Database sqlite     # laboratoire, sans Docker
powershell -ExecutionPolicy Bypass -File .\start.ps1                      # laboratoire, avec PostgreSQL (Docker Desktop)
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Donnees reelles     # rejeu de vrais journaux publics
```

Le script crée l’environnement Python, installe les dépendances, crée les secrets locaux et lance les services. Ouvrir ensuite :

| Adresse | Contenu |
|---|---|
| http://127.0.0.1:8010 | tableau de bord DevSec |
| http://127.0.0.1:8011 | application observée (laboratoire) |
| http://127.0.0.1:8012 | poste client de test (laboratoire) |

Les identifiants sont créés au premier lancement dans `ACCESS_LOCAL.md`, un fichier local à ne jamais publier. Ctrl+C arrête DevSec.

Le laboratoire et les données réelles ont chacun leur base : le laboratoire est vide au premier lancement.

## Démarrer avec Docker

Prérequis : Docker avec Compose, et les ports 8020 à 8022 libres.

```sh
docker compose -f compose.stack.yaml up -d --build
docker compose -f compose.stack.yaml exec api cat /app/.local/ACCESS_LOCAL.md   # identifiants
```

Le tableau de bord est sur http://127.0.0.1:8020. Le modèle de langage est téléchargé au premier lancement, ce qui peut prendre plusieurs minutes. Voir [docs/utilisation.md](docs/utilisation.md#pile-docker-complète).

## Résultats mesurés sur des données réelles

| Fonction | Résultat | Objectif |
|---|---|---|
| Isolation Forest, fenêtres signalées sur 10 jours jamais vus | 1,8 % | ≤ 5 % : atteint |
| Pannes CI, 20 échecs jamais vus : la vraie erreur est citée | 18 / 20 (14 / 20 pour la version précédente) | 16 / 20 : atteint |
| Pannes CI, ces mêmes échecs : l’IA locale explique vraiment l’erreur | 14 / 20 | 16 / 20 : manqué |
| Corrections CI rejouées, 10 échecs jamais vus | 5 / 10 réussissent | 7 / 10 : manqué |
| Explications de l’IA locale, 20 rapports mixtes (version précédente) | 12 / 20 cohérentes | 16 / 20 : manqué |

R4 et le pare-feu ne sont pas évalués, faute de données réelles convenables. Protocoles, limites et autres mesures : [evaluation/reel/RESULTATS.md](evaluation/reel/RESULTATS.md).

## Organisation du dépôt

```text
devsec/                 l’application
  run.py                  lanceur des services et changement de mode
  api.py                  ingestion, sessions, tableau de bord
  collector.py            fichier → file SQLite → API
  demo.py, client.py      application observée et poste client de test
  rules.py, anomalies.py  détection
  incidents.py, blocking.py   décisions humaines et blocage temporaire
  ci*.py, reruns.py, deployments.py   GitHub Actions
  explanations.py         explications par le modèle local
  models/                 modèles HTTP
  replays/                extraits de vrais journaux, avec leurs sources
  static/, templates/     interface, sans dépendance externe
evaluation/             mesures et fine-tuning, voir evaluation/README.md
tests/                  tests automatisés, un fichier par fonction
docs/                   documentation, cahier des charges et dossier de conception
.github/workflows/      tests et déploiement de test
start.ps1, stop.ps1     lancement et arrêt sous Windows
compose.yaml            PostgreSQL seul, pour le lancement sous Windows
compose.stack.yaml      pile complète dans Docker
```

Le rôle de chaque module est décrit dans [docs/architecture.md](docs/architecture.md).

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

GitHub Actions lance les mêmes tests à chaque envoi, avec Python 3.10. Sur `main`, il construit ensuite l’image de l’application observée et vérifie qu’elle répond.

## Documentation

- [Utilisation](docs/utilisation.md) : modes, incidents, blocage, démonstration, configuration
- [Détection](docs/detection.md) : règles, corrélations, Isolation Forest
- [Pannes CI](docs/ci.md) : diagnostic, corrections, dépôt suivi, modèle affiné, relance, déploiement
- [IA locale](docs/ia-locale.md) : explications et confidentialité
- [Architecture](docs/architecture.md) : modules, garanties de la collecte, stockage
- [Validation](docs/validation.md) : ce qui a été essayé, et ce qui ne l’a pas été
- [Évaluation](evaluation/README.md) : comment refaire les mesures
- [Cahier des charges](docs/Cahier_des_charges_DevOps_Securite_v3.pdf) et [dossier de conception](docs/Dossier_conception_DevOps_Securite_v1.pdf)

## Limites

Ce lancement n’est pas un déploiement public : les services n’écoutent que sur `127.0.0.1`. Restent à réaliser :

- HTTPS et durcissement du déploiement ;
- rétention de 30 jours ;
- migrations de base versionnées (Alembic) ;
- collecte du pare-feu ;
- séparation de l’application observée dans son propre dépôt.
