# Utiliser DevSec

- [Lancer et arrêter](#lancer-et-arrêter)
- [Premier parcours](#premier-parcours)
- [Travailler sur des données réelles](#travailler-sur-des-données-réelles)
- [Changer de mode](#changer-de-mode)
- [Traiter un incident](#traiter-un-incident)
- [Bloquer une adresse](#bloquer-une-adresse)
- [Démonstration de sécurité](#démonstration-de-sécurité)
- [Pile Docker complète](#pile-docker-complète)
- [Configuration](#configuration)
- [Journaux techniques](#journaux-techniques)

## Lancer et arrêter

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Database sqlite     # laboratoire, sans Docker
powershell -ExecutionPolicy Bypass -File .\start.ps1                      # laboratoire, avec PostgreSQL
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Donnees reelles     # rejeu de vrais journaux publics
```

PostgreSQL est la cible du projet et demande Docker Desktop en mode conteneurs Linux. SQLite est un mode de développement et de tests.

Les identifiants du tableau de bord sont générés dans `ACCESS_LOCAL.md` : un compte mainteneur (`admin`) et un compte opérateur (`operateur`). Ils ne doivent pas être publiés. Une installation plus ancienne reçoit le compte opérateur au démarrage suivant, sans changement du mot de passe mainteneur.

Ctrl+C arrête DevSec. S’il a été lancé en arrière-plan, `stop.ps1` arrête uniquement ses processus Python enregistrés, après vérification de leur exécutable et de leur commande. La base Docker reste démarrée : `docker compose stop` l’arrête sans supprimer les données. Ne pas utiliser `down -v` pour conserver les événements.

Les mêmes étapes, une par une :

```powershell
.\.venv\Scripts\python.exe -m devsec.setup                       # secrets et configuration, dans .local
.\.venv\Scripts\python.exe -m devsec.run --database postgres     # ou sqlite ; --donnees reelles
```

## Premier parcours

1. Ouvrir http://127.0.0.1:8010 et se connecter avec les identifiants de `ACCESS_LOCAL.md`.
2. Ouvrir l’application observée, http://127.0.0.1:8011.
3. Tester `etudiant` avec un mot de passe incorrect : un événement `auth.failure` est écrit.
4. Tester `etudiant` / `demo-lab` : un événement `auth.success` est écrit.
5. Attendre 2 à 5 secondes, puis consulter les événements dans le tableau de bord, filtrer par résultat et cliquer sur « Voir le log ».

Les comptes de l’application observée sont fictifs. Le tableau de bord, lui, a une vraie session : expiration après 8 heures, cookie HttpOnly, contrôle d’origine, limitation des tentatives.

Pour déclencher la règle R1 : faire cinq tentatives avec un mot de passe incorrect en moins de cinq minutes, avec un nom d’utilisateur neuf. Un incident apparaît en 2 à 7 secondes, avec ses cinq preuves. Une sixième tentative enrichit le même incident.

## Travailler sur des données réelles

Le mode « données réelles » rejoue des journaux publics dans la chaîne normale : fichier JSONL, collecteur, API, règles, modèle et tableau de bord. L’application de test n’est pas lancée et le stockage est séparé (`.local/reel`).

Les événements gardent leurs vraies dates. Le rejeu avance d’environ 100 événements par seconde : tout est affiché en une minute environ. Un second lancement ne rejoue rien deux fois. Pour recommencer la démonstration, arrêter DevSec puis supprimer le dossier `.local/reel`.

| Extrait livré | Contenu | Événements | Incidents |
|---|---|---:|---|
| `bibliotheque` | 20 minutes d’un catalogue universitaire, mars 2018 | 2 125 | R2 |
| `serveur` | l’intrusion du 29 avril 2025 et deux scans web du même jour | 2 270 | R1, R2, R3, C3 |
| `pots-de-miel` | six pots de miel SSH pendant 40 minutes, juin 2025 | 969 | R1, C1 |

Sources, licences et choix des tranches : [devsec/replays/SOURCES.md](../devsec/replays/SOURCES.md). Deux ajouts demandent un téléchargement, à lancer avec `.\.venv\Scripts\python.exe -m …` :

- **C2 sur un compte AWS réellement attaqué** (240 Mo, jeu sans licence, donc non livré) : `evaluation.reel.donnees aws`, puis `evaluation.reel.extraits aws`, puis relancer DevSec.
- **Les 20 échecs GitHub Actions réels** (6 Mo) : `evaluation.reel.donnees ghalogs`, puis `evaluation.reel.ci_reels --afficher`.

## Changer de mode

Le mode affiché est écrit en haut de chaque page, sous le logo et dans le titre de l’onglet : vert pour « Laboratoire », orange pour « Données réelles ».

Le mainteneur change de mode avec les deux boutons sous le logo. DevSec arrête ses services, les relance sur l’autre base, puis la page se recharge toute seule. La fenêtre PowerShell reste ouverte et indique chaque étape.

- **Deux bases séparées :** rien n’est copié d’un mode à l’autre, sauf les connexions en cours, pour ne pas avoir à se reconnecter.
- **Un seul mode à la fois :** le changement vaut pour toutes les personnes connectées. L’opérateur voit le mode, sans les boutons.
- **Base du laboratoire :** celle utilisée au dernier lancement du laboratoire, SQLite si aucune n’est connue. `-Database` permet de la choisir, même avec `-Donnees reelles`.
- **Échec :** si le mode demandé ne démarre pas, DevSec revient au précédent et explique pourquoi en haut de la page.
- **Blocage en cours :** l’application de test s’arrête avec le laboratoire. Au retour, un blocage encore valable s’applique toujours ; un blocage expiré est levé et noté dans l’historique.

Le collecteur ne renvoie pas les anciens journaux après un changement de base du laboratoire : produire une nouvelle tentative de connexion pour vérifier la nouvelle base.

## Traiter un incident

Dans « Incidents de sécurité », le bouton « Traiter » ouvre le dossier : état, décision, blocage et historique.

| État | Décisions possibles |
|---|---|
| Nouveau | confirmer, faux positif, demander un examen |
| À examiner | confirmer, faux positif |
| Confirmé | résolu, non résolu, rouvrir ; proposer un blocage |
| Action en cours | aucune avant la fin du blocage |
| Non résolu | résolu, rouvrir |
| Faux positif, résolu | rouvrir |

L’opérateur et le mainteneur classent les incidents. Une justification est obligatoire pour clore ou rouvrir : « résolu » indique ce qui a été vérifié. L’historique garde l’auteur, la date, la justification, le nombre de preuves, l’empreinte du contexte et les versions des règles et du modèle. Une preuve arrivée après une décision est signalée, sans changer l’état. Le moteur de règles ne supprime jamais un incident déjà classé.

## Bloquer une adresse

Sur un incident confirmé de l’application de test, l’opérateur ou le mainteneur propose le blocage de l’IP. Seul le mainteneur l’approuve, le refuse ou le lève avant l’heure. Le service `devsec.blocking` l’applique alors :

- **Portée :** la liste de refus de l’application de test (`.local/logs/blocages.json`). Le pare-feu du poste n’est jamais modifié.
- **Durée :** 5 minutes. L’application ignore d’elle-même un blocage expiré, même si l’agent est arrêté.
- **Accord :** la proposition expire après 10 minutes, puis l’accord après 10 minutes s’il n’a pas pu être exécuté. Il est annulé si l’incident est reclassé ou si l’adresse devient protégée. De nouvelles preuves ne l’annulent pas : sinon, une attaque en cours empêcherait tout blocage.
- **Double exécution :** un seul blocage ouvert par adresse, un identifiant unique, et une heure de fin fixée avant le premier envoi. Un renvoi ne prolonge donc rien.
- **Adresses protégées :** `127.0.0.1`, `::1`, l’adresse de la personne connectée et celles de `protected_ips`. Un signal de gravité faible (R4) ne permet pas de blocage.
- **Vérification :** après l’envoi puis après la levée, le service interroge l’application depuis le poste client de test. Si l’adresse visée est une autre, l’historique indique que le refus n’a pas été vérifié.
- **Panne :** après trois essais sans réponse, le résultat est « inconnu » et le service vérifie l’état réel dès que l’application répond.

Sur un seul PC, tous les navigateurs arrivent de `127.0.0.1`, adresse protégée. Le poste client de test (http://127.0.0.1:8012) ouvre la même application depuis `127.0.0.2` : c’est lui qu’on bloque.

En mode « données réelles », les incidents se classent de la même façon, mais aucun blocage n’est proposé : les applications qui ont écrit ces journaux ne sont pas sur ce poste.

## Démonstration de sécurité

1. Lancer `start.ps1 -Database sqlite`, puis ouvrir DevSec (8010) et le poste client de test (8012).
2. Sur le poste client : cinq mots de passe faux, puis `etudiant` / `demo-lab`, puis « Consulter le statut protégé ».
3. Dans DevSec, attendre l’incident C1, cliquer sur « Traiter », puis « Confirmer » et « Proposer le blocage ».
4. Avec le compte `admin`, cliquer sur « Approuver ce blocage ». Recharger le poste client : l’accès est refusé.
5. Attendre 5 minutes ou cliquer sur « Lever maintenant », puis recharger : l’accès revient.
6. Écrire la vérification faite et cliquer sur « Marquer résolu ».

Les événements produits ici viennent de l’application de test, pas des journaux réels.

## Pile Docker complète

```sh
docker compose -f compose.stack.yaml up -d --build
docker compose -f compose.stack.yaml exec api cat /app/.local/ACCESS_LOCAL.md   # identifiants
docker compose -f compose.stack.yaml ps -a                                      # état des composants
docker compose -f compose.stack.yaml down                                       # arrêt, données conservées
```

DevSec est sur http://127.0.0.1:8020, l’application observée sur 8021 et le poste client de test sur 8022. Les services utilisent des volumes propres à cette installation. L’initialisation des secrets et le téléchargement du modèle sont des tâches qui se terminent ; l’IA devient disponible après le téléchargement. Sur processeur, le premier chargement peut prendre plusieurs minutes.

Dans cette pile, le mode s’affiche mais ne se change pas depuis la page.

## Configuration

Les réglages locaux sont dans `.local/config.json`, créé au premier lancement :

| Clé | Rôle |
|---|---|
| `protected_ips` | adresses jamais bloquées, en plus de `127.0.0.1` et `::1` |
| `block_seconds` | raccourcit la durée d’un blocage pour une démonstration ; ne peut pas l’allonger |
| `schedule_file` | remplace les horaires de `devsec/schedules.json` (règle R4) |

Variables d’environnement, toutes facultatives :

| Variable | Rôle |
|---|---|
| `DEVSEC_GITHUB_TOKEN` | lecture de GitHub (Actions et Deployments) |
| `DEVSEC_RERUN_TOKEN` | relance CI approuvée (Actions en écriture, sur le seul dépôt du projet) |
| `DEVSEC_GITHUB_REPO`, `DEVSEC_GITHUB_WORKFLOW` | dépôt suivi au départ, tant qu’aucun choix n’a été fait sur la page |
| `DEVSEC_LLM_MODEL` | autre modèle Ollama |
| `DEVSEC_LLM_TIMEOUT` | attente maximale d’une explication, 300 secondes par défaut |
| `DEVSEC_OLLAMA_URL` | adresse d’Ollama, `http://127.0.0.1:11434` par défaut |
| `DEVSEC_DONNEES` | dossier des jeux téléchargés pour l’évaluation, `.local/donnees` par défaut |

Ne jamais écrire un jeton dans un fichier du dépôt.

## Journaux techniques

Chaque service écrit dans `.local/<service>.log` : `api`, `demo`, `client`, `collector`, `rules`, `ci`, `anomalies`, `blocking`. Les clés d’accès n’y figurent pas. Le fichier observé est `.local/logs/demo.jsonl`. Le collecteur garde ses curseurs, ses lots en attente et les motifs de quarantaine dans `.local/collector.db`.

Un incident visible ne prouve pas que le moteur de règles tourne encore : en cas de doute, consulter `.local/rules.log`.
