# Extraits de journaux publics réels

Chaque extrait garde tous les événements lisibles de ses tranches horaires, sans tri ni retouche. Il est fabriqué par `python -m evaluation.reel.extraits`. Les noms de comptes sont remplacés par des pseudonymes calculés avec une clé jetable. Les mots de passe, le texte des commandes et les paramètres d’URL ne sont pas copiés.

## `bibliotheque.jsonl.gz`

- **Source** : journaux web de la bibliothèque de l’université Aristote de Thessalonique, mars 2018, [doi 10.5281/zenodo.3477932](https://doi.org/10.5281/zenodo.3477932).
- **Licence** : CC BY 4.0.
- **Tranche** : 27 mars 2018, de 18:20 à 18:40 UTC. Cette journée fait partie du test du modèle, pas de son apprentissage.
- **Transformation** : la source publie des adresses tronquées (`66.249.34457`). Chacune devient une adresse privée stable en `fd…`.

## `serveur.jsonl.gz`

- **Source** : journaux d’un serveur web indonésien, organisation Y, [doi 10.5281/zenodo.20001206](https://doi.org/10.5281/zenodo.20001206).
- **Licence** : MIT.
- **Tranches**, le 29 avril 2025 en UTC : SSH et panneau d’administration de 05:55 à 06:20, sites web de 09:00 à 09:30 et de 12:10 à 12:25. S’y ajoutent les connexions acceptées et les opérations d’administration du 20 avril au 29 avril à 07:15, qui donnent les adresses déjà connues.
- **Transformation** : deux adresses de relais, qui cachent le vrai client, sont écartées des sites web.

## `pots-de-miel.jsonl.gz`

- **Source** : 160 pots de miel SSH Cowrie, [doi 10.5281/zenodo.21260400](https://doi.org/10.5281/zenodo.21260400), article [doi 10.1038/s41597-026-08668-0](https://doi.org/10.1038/s41597-026-08668-0).
- **Licence** : CC BY 4.0.
- **Tranche** : 27 juin 2025, de 12:00 à 12:40 UTC, sur les six pots de miel visités par une même adresse.
- **Transformation** : la source publie des adresses masquées. Chacune devient une adresse privée stable en `fd…`.

## Extrait non livré

Les appels d’API du compte AWS [flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/) n’ont pas de licence déclarée. Le projet livre seulement le script qui fabrique l’extrait sur le poste de l’utilisateur. Ne pas publier ce fichier.
