# Architecture

```text
application observée ou rejeu ─> fichier JSONL ─> collecteur ─> API FastAPI ─> base SQL ─> tableau de bord
                                                                                 │
                                              rules · anomalies · ci · blocking ─┘
```

`devsec.run` lance chaque service dans son propre processus et change de mode à la demande. Dans Docker, `compose.stack.yaml` lance les mêmes services, un par conteneur.

## Modules de `devsec/`

| Rôle | Module | Contenu |
|---|---|---|
| Lancement | `run.py` | processus d’un mode, bascule vers l’autre |
| | `modes.py` | demande de changement de mode |
| | `config.py`, `setup.py`, `stack_setup.py` | configuration et secrets locaux |
| Collecte | `demo.py` | application observée, émission des journaux |
| | `client.py` | poste client de test, avec sa propre adresse |
| | `replay.py`, `sources.py` | mode « données réelles », lecteurs des journaux publics |
| | `collector.py` | fichier → file SQLite → API |
| | `schemas.py` | contrats stricts des événements |
| Stockage et API | `database.py` | schéma SQLAlchemy, commun à SQLite et PostgreSQL |
| | `api.py` | ingestion, sessions, lecture, tableau de bord |
| Détection | `rules.py` | règles R1 à R4, corrélations C1 à C3 |
| | `schedules.py`, `schedules.json` | horaires de R4 |
| | `anomalies.py`, `models/` | Isolation Forest sur le trafic HTTP |
| Décision | `incidents.py` | états, décisions humaines, historique |
| | `blocking.py`, `denylist.py` | blocage temporaire et liste de refus |
| GitHub | `ci.py`, `ci_source.py` | lecture des échecs, dépôt suivi |
| | `ci_diagnosis.py`, `ci_signatures.py`, `ci_neighbours.py` | cause probable, ligne de preuve et ce que disent les lignes voisines |
| | `ci_repository.py` | fichiers `requirements*.txt` du dépôt, quand un module manque, et Python demandé par leurs versions (PyPI) |
| | `ci_meaning.py` | explication en français, sans IA |
| | `ci_fixes.py`, `ci_twins.py`, `ci_packages.py` | corrections tirées de toute l’étape |
| | `ci_corrections.py`, `ci_advice.py` | corrections tirées de la ligne de preuve |
| | `ci_model.py`, `ci_text.py` | modèle affiné, facultatif |
| | `reruns.py`, `deployments.py` | relances approuvées, déploiements de test |
| IA locale | `explanations.py`, `ci_excerpt.py` | explications, lignes de journal masquées |

`static/` et `templates/` contiennent l’interface, sans dépendance externe.

## Contrats d’événements

L’API n’accepte que deux contrats stricts : ceux de l’application de test (`synthetic: true`, environnement `lab`) et ceux des journaux réels rejoués (`synthetic: false`, environnement `replay`). Une nouvelle source, comme le pare-feu, demande son propre schéma et son lecteur, pas un assouplissement du contrat.

## Garanties de la collecte, vérifiées par les tests

- Contrainte unique `(source, event_id)` : une livraison répétée n’ajoute pas d’événement.
- Un même identifiant avec un contenu différent est rejeté explicitement.
- Le lot est enregistré en base avant l’acquittement, avec une réponse par événement.
- File et curseur atomiques, reprise après indisponibilité de l’API ou perte de sa réponse.
- Ligne incomplète attendue ; JSON invalide, ligne trop longue ou événement rejeté mis en quarantaine sans conserver sa valeur brute.
- Rotation par renommage, avec archives conservées à côté du fichier ; troncature détectée si la taille devient inférieure au curseur.
- Horodatages avec fuseau, contrôle des champs, source autorisée, taille de lot bornée.
- Mot de passe absent des événements, utilisateur pseudonymisé, HTML affiché avec échappement et `textContent`.
- Tableau de bord et lecture protégés par session, collecteur authentifié par une clé distincte.

**Limite.** Une troncature suivie d’une réécriture plus longue entre deux lectures peut être invisible. Utiliser la rotation par renommage et conserver les archives jusqu’à leur lecture. La collecte ne protège pas contre la suppression externe d’un fichier non lu.

## Stockage

Le schéma est créé au lancement, avant les services, de façon additive : une nouvelle version ajoute ses tables sans toucher aux données existantes. Une modification de colonne demandera une migration versionnée (Alembic, à ajouter) et une sauvegarde préalable.

## Routes principales de l’API

| Route | Usage |
|---|---|
| `POST /events/batch` | envoi du collecteur |
| `GET /events`, `/stats`, `/traffic/windows` | lecture |
| `GET /incidents`, `/incidents/{id}` | incidents et preuves |
| `GET`, `POST /incidents/{id}/decisions` | historique et décisions |
| `POST /incidents/{id}/block` | proposer un blocage |
| `POST /actions/{id}/approve`, `/reject`, `/revoke` | mainteneur : accepter, refuser, lever |
| `GET /ci/incidents`, `POST /ci/source` | fiches CI, dépôt suivi |
| `POST /ci/source/read` | relire le dépôt suivi sans attendre |
| `POST /ci/incidents/{run}/{tentative}/rerun/{décision}` | mainteneur : relance CI |
| `POST …/explanation` | explication par l’IA locale |
| `GET /deployments` | déploiements de test |
| `POST /mode` | mainteneur : changer de mode |

Toutes demandent une session, sauf l’envoi du collecteur, protégé par sa clé.
