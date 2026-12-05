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
