# Évaluation

Les résultats du projet sont mesurés sur des **données réelles** : voir [reel/RESULTATS.md](reel/RESULTATS.md).

| Dossier ou fichier | Contenu |
|---|---|
| [`reel/`](reel/RESULTATS.md) | mesures sur journaux publics réels : scripts, étiquettes figées et résultats |
| `finetuning/` | fine-tuning du modèle qui montre la ligne de l’erreur : [notebook](finetuning/devsec_finetuning_ci.ipynb), sa source, la fiche des scores et la [matrice de confusion](finetuning/confusion.png) |
| `ci_cases.py`, `ci_pipeline.py`, `ci_corrections.py` | jeu de non-régression du diagnostic CI, rejoué par les tests |

## Dossier `reel/`

| Fichier | Rôle |
|---|---|
| `donnees.py` | télécharger, vérifier et lire les jeux publics |
| `extraits.py` | fabriquer les extraits rejoués par le mode « données réelles » |
| `entrainer_http.py` | entraîner et figer l’Isolation Forest |
| `mesurer.py` | mesurer les règles et les corrélations |
| `ci_reels.py`, `ci_reels.json`, `ci_reels_2.json`, `ci_reels_3.json` | diagnostic CI sur trois jeux de 20 échecs réels étiquetés |
| `explications.py` | qualité des explications de l’IA locale |
| `feuille_relecture.*`, `feuille_explications.html` | feuilles à remplir par un second annotateur |
| `resultats/` | résultats publiés, relus par les tests |

Les commandes sont dans [reel/RESULTATS.md](reel/RESULTATS.md#refaire-les-mesures). Les jeux complets vont dans `.local/donnees`, hors du dépôt.

**Ne rien régler d’après ces cas.** Les réponses des trois jeux CI, des corrections et des explications sont connues : une nouvelle amélioration demande un nouveau jeu.

## Jeu de non-régression CI

`ci_cases.py` contient 25 exécutions GitHub Actions **reconstituées** : 5 échecs par famille (dépendances, tests et code, construction Docker, déploiement et configuration) et 5 exécutions saines. Il passe par le vrai connecteur `devsec.ci.synchronize`, avec une API GitHub simulée et sans accès réseau.

```powershell
.\.venv\Scripts\python.exe -m evaluation.ci_pipeline        # diagnostic : 20 / 20, aucun incident inventé
.\.venv\Scripts\python.exe -m evaluation.ci_corrections     # corrections précises : 20 / 20
```

Ces scores ne mesurent **pas** la qualité de l’agent : les cas et les règles ont été écrits par le même auteur, et le jeu a servi au développement. Il sert seulement à repérer une régression. Ne pas modifier un cas pour améliorer un score : ajouter un nouveau cas et dater ici la nouvelle version du jeu (actuelle : `ci-2026-12-09`).

## Licences des données

Les sources et leurs licences sont dans [reel/RESULTATS.md](reel/RESULTATS.md#sources-et-licences) et [devsec/replays/SOURCES.md](../devsec/replays/SOURCES.md). Les lignes de journaux citées dans `ci_reels*.json` et `resultats/` viennent de GHALogs et restent sous licence CC BY-SA 4.0. Ne jamais ajouter au dépôt les extraits de flaws.cloud (aucune licence déclarée) ni ceux du jeu Figshare (licence à confirmer).
