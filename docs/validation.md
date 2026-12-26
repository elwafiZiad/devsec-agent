# Validation

État au 25 décembre 2026. Les mesures de qualité (diagnostic, corrections, explications, détection) sont dans [evaluation/reel/RESULTATS.md](../evaluation/reel/RESULTATS.md) ; cette page liste les essais de fonctionnement.

**Tests automatisés : 371 réussis sur 371** (Python 3.10, sous Linux, comme dans GitHub Actions).

## Ce qui a été essayé

| Fonction | Essai | Environnement |
|---|---|---|
| Collecte et tableau de bord | connexion, tentative refusée puis acceptée, événements, filtre, détail de preuve, affichage à 1440 et 390 px | Windows, Python 3.10, Edge, SQLite |
| R1 sur PostgreSQL | cinquième échec déclencheur, cinq preuves, données conservées après redémarrage du conteneur | Windows, Docker Desktop 4.83, PostgreSQL 16 |
| Incidents et blocage | démonstration complète, avec les vrais processus | Linux, Python 3.10, Chromium |
| Changement de mode | passages répétés dans les deux sens, échec provoqué et retour au mode précédent | Linux, Python 3.10, Chromium, SQLite et PostgreSQL 16 |
| Diagnostic et corrections CI | vrais journaux GitHub Actions (GHALogs) passés par le vrai connecteur | Linux, Python 3.11 |
| Choix du dépôt suivi | dépôt accepté, adresse refusée avec son message, lecture seule respectée | Linux, Chromium, faux serveur GitHub |
| Explications de l’IA | vrais modèles, sur processeur seul | Linux, Ollama 0.13.5 |
| Dépôt réel IA-DEV, sur le vrai GitHub | trois échecs relus seuls en 25 secondes, comparés aux vrais journaux : cause juste dans les trois cas, tous les tests en échec nommés ; explications de `qwen3:4b-instruct` en 99 et 126 secondes, incomplètes (corrigé depuis, sauf nouvel essai sur ce poste) ; relecture demandée servie en 8 secondes | Windows 11, SQLite, connexion GitHub de Git |
| Conseil « Python 3.12 » donné pour IA-DEV | conseil suivi sur le code du dépôt : l’installation réussit et l’erreur `No module named 'yaml'` disparaît ; quatre autres tests échouent ensuite pour d’autres raisons (fiches vides, modèle absent). Avec Python 3.11, l’installation est refusée | Linux, Python 3.12, vrai PyPI |
| Dépôt réel IA-DEV, trois échecs | journaux reproduits à partir du code des trois versions, cause retrouvée dans les trois cas ; réponses de GitHub simulées, avec et sans droit de lecture | Linux, Chromium |

Quelques constats précis :

- **Blocage :** 5 minutes réelles, de 00:24:10 à 00:29:10. Pendant ce temps, le poste client reçoit HTTP 403 et `127.0.0.1` accède toujours à l’application. Levée anticipée vérifiée.
- **Changement de mode :** de 3 à 5 secondes. Les 5 364 événements et 31 incidents des données réelles sont conservés, comme ceux du laboratoire. Avec le port du laboratoire occupé, retour aux données réelles en 14 secondes et explication à l’écran. Ctrl+C pendant un passage ne laisse aucun processus.
- **Mise à jour d’une installation existante :** événements, incidents et mots de passe conservés ; les nouvelles tables s’ajoutent sans toucher aux anciennes.
- **Explications :** environ 50 secondes en durée médiane, 97 secondes au plus. Deux lignes de journal écrites pour donner un ordre au modèle ont été ignorées ; deux essais ne prouvent pas que ce soit toujours le cas.
- **Relance :** refusée sur un autre dépôt que celui du projet, vérifié par un test automatisé.

Les tests automatisés couvrent aussi les droits, le contrôle d’origine, les propositions et accords expirés, le double clic simultané, l’adresse protégée, la perte de réponse, la reprise après panne et le masquage des secrets avant l’envoi au modèle.

## Ce qui n’a pas été essayé

- Sous Windows : le blocage d’une adresse.
- La pile Docker complète, depuis l’ajout des services `client` et `blocking`.
- Le changement de mode avec PostgreSQL lancé par Docker.
- La lecture d’un dépôt privé.
- Les corrections touchant Docker, les secrets ou une publication.
- La charge : le moteur de règles reparcourt l’historique et n’a pas été évalué à grande volumétrie.
- L’avis d’un lecteur humain sur les explications, et l’accord d’un second annotateur sur les pannes CI.
