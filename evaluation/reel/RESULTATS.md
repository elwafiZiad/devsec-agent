# Évaluation sur données réelles — 24 et 25 décembre 2026

Ces mesures portent sur les journaux publics complets, pas sur les extraits du tableau de bord. Le code mesuré est celui de `devsec/`, sans copie ni réglage propre à l'évaluation. La lecture des pannes CI a changé le 25 décembre au soir : la section « troisième jeu » mesure la version livrée, à quelques ajouts près qui y sont listés ; les autres mesures de CI décrivent la version d'avant.

## L'essentiel

| Fonction | Données réelles | Résultat | Objectif |
|---|---|---|---|
| Isolation Forest, fausses alertes | bibliothèque, 10 jours jamais vus, 93 637 fenêtres | **1,8 %** (pire jour : 2,3 %) | ≤ 5 % : atteint |
| R1, échecs répétés | serveur, 28 jours, 778 866 échecs SSH | 360 adresses vues sur 2 141, qui portent **92,9 %** des tentatives ; 0 alerte sur 13 adresses légitimes | aucun chiffre fixé |
| R2 et modèle, sondages web | serveur, 53 025 fenêtres | R2 seule **15,1 %**, modèle seul 49,0 %, ensemble 49,2 % | aucun chiffre fixé |
| C1, échecs puis accès | 160 pots de miel, 15 heures | 68 séquences, 42 adresses | illustration |
| C2, exploration puis accès | flaws.cloud, 1,9 million d'appels | 150 explorations, dont **16** suivies d'une lecture sensible | illustration |
| C3, connexion puis privilèges | serveur, 16 mois | l'intrusion du 29 avril 2025 est retrouvée ; 10 autres alertes | illustration |
| **Pannes CI, ligne de la vraie erreur, version livrée** | 20 autres échecs GitHub Actions jamais vus, ordre naturel | **18 / 20** (14 / 20 pour la version précédente sur les mêmes) | 16 / 20 : atteint |
| Explications de l'IA locale, version livrée | ces 20 autres échecs | l'erreur est vraiment expliquée dans **14 / 20** cas ; 8 / 20 sans aucun défaut | 16 / 20 : **manqué** |
| Diagnostic CI, famille (version précédente) | 20 nouveaux échecs GitHub Actions, jamais vus | **15 / 20** justes, 3 fausses, 2 indéterminées (5 / 20 le 24 décembre, sur un autre jeu) | 16 / 20 : **manqué d'un cas** |
| Corrections CI réellement appliquées | 10 nouveaux échecs GitHub Actions, jamais vus, rejoués | **5 / 10** réussissent (4 / 10 pour la version précédente sur les mêmes ; 3 / 10 sur le jeu précédent) | 7 / 10 : **manqué** |
| Explications de l'IA locale, rapports mixtes | 10 pannes CI et 10 incidents de sécurité réels | **12 / 20** cohérentes (4 / 20 avant), toutes les preuves citées existent | 16 / 20 : **manqué** |
| Explications de l'IA locale, pannes CI (version précédente) | les 20 nouveaux échecs | l'erreur est vraiment expliquée dans **18 / 20** cas (3 / 20 avant) ; **8 / 20** sans aucun défaut (2 / 20 avant) | aucun chiffre fixé |
| Diagnostic CI, exécutions saines | 5 nouvelles exécutions GitHub Actions | 0 incident inventé | 0 : atteint |
| Ligne de l'erreur, modèle affiné | les mêmes 20 nouveaux échecs | **11 / 20**, contre 15 / 20 pour les signatures | aucun chiffre fixé |

R4 (horaires) et le pare-feu ne sont pas évalués : aucun jeu réel convenable n'a été trouvé.

## Trafic HTTP : Isolation Forest

**Protocole.** Trafic du catalogue de la bibliothèque de l'université de Thessalonique, mars 2018, 4 060 391 requêtes. Découpage par journées entières, fixé avant l'entraînement : 1 au 14 pour l'apprentissage, 15 au 21 pour le réglage, 22 au 31 pour le test. Une fenêtre compte les requêtes, les chemins distincts et les erreurs d'une adresse pendant une minute. Le taux de contamination (0,02) est choisi sur le réglage.

| Test final | Résultat |
|---|---:|
| Fenêtres signalées | 1,76 % |
| Pire journée | 2,30 % |
| Ancien modèle v2 du laboratoire, mêmes fenêtres | 70,4 % |
| Fenêtres de sondage du serveur signalées | 45,7 % sur 714 |
| dont fenêtres d'au moins 5 requêtes | 100 % sur 182 |

**Limites.** La bibliothèque étiquette les robots, pas les attaques : les 1,8 % signalées ne sont pas toutes de fausses alertes. Le modèle ne voit que des volumes. Un sondage d'une à quatre requêtes ressemble à une visite normale et lui échappe.

## R1 : échecs de connexion répétés

**Protocole.** Journal SSH complet du serveur, 28 jours, 2 141 adresses en échec sans aucune connexion acceptée.

- R1 crée 5 581 incidents et voit 360 adresses (16,8 %). Ces adresses portent 92,9 % des tentatives.
- Les 13 adresses qui se sont aussi connectées normalement ne déclenchent aucune alerte.
- 320 adresses ont fait moins de cinq essais en tout : aucune règle à cinq échecs ne peut les voir.
- **Variante mesurée.** Compter par adresse seule, sans le compte, ferait voir 680 adresses (31,8 %), toujours sans alerte sur les 13 adresses légitimes.

Le cahier des charges fixe un couple adresse et compte : R1 est conforme. Une attaque qui change de compte à chaque essai lui échappe donc. Le même paragraphe demande de conserver le nombre de comptes visés par adresse, ce que l'agent ne fait pas encore : ce serait la correction naturelle, à décider par l'équipe.

## R2 et modèle : sondages web

**Protocole.** 127 993 requêtes des sites du serveur, en 53 025 fenêtres d'une minute. Une fenêtre est un « sondage » si une adresse y demande un chemin que seul un outil d'attaque demande (`/.env`, `/.git`, `phpunit`…). Ni R2 ni le modèle ne lisent ces chemins.

| Méthode | Fenêtres de sondage vues, sur 1 232 | Adresses par jour vues, sur 825 | Autres adresses par jour signalées |
|---|---:|---:|---:|
| R2 seule | 15,1 % | 12,8 % | 55 |
| Modèle seul | 49,0 % | 50,2 % | 474 |
| Ensemble | 49,2 % | 50,2 % | 474 |

R2 est plus précise, le modèle en voit plus. Une « autre adresse signalée » n'est pas forcément une fausse alerte : la liste des chemins ne reconnaît pas toutes les attaques.

## C1, C2 et C3

Ces trois mesures montrent que les corrélations fonctionnent sur de vraies attaques. **Elles ne donnent pas de taux de détection** : aucun jeu n'indique toutes les séquences à trouver.

- **C1.** Une journée de 160 pots de miel SSH (231 987 échecs, 60 580 sessions). C1 trouve 68 séquences « cinq échecs, connexion acceptée, commandes » de 42 adresses. C'est 0,12 % des sessions avec commande : la plupart des robots entrent en moins de cinq essais. Sur un pot de miel, toute connexion est une attaque : on ne peut pas y mesurer les fausses alertes. Sur le serveur, C1 donne 1 alerte en 16 mois.
- **C2.** Compte AWS flaws.cloud, volontairement vulnérable et réellement attaqué, 1 875 858 appels. La règle trouve 150 explorations. 16 d'entre elles sont suivies de la lecture d'un script de démarrage. La liste des appels sensibles a été complétée après un premier résultat : ce chiffre n'est donc pas une mesure indépendante.
- **C3.** Panneau d'administration et journal système du serveur. L'intrusion du 29 avril 2025 (`243.23.54.175`) est retrouvée, avec le changement de mot de passe, la création d'un compte et la suppression d'un site. C3 a été mise au point sur ce cas, le seul connu. Les 10 autres alertes ressemblent au travail d'un administrateur dont l'adresse change : rien ne permet de le confirmer. R3 donne 43 alertes, dont 2 sur l'intrusion.

Le journal du panneau ne nomme pas les comptes. Pour C3, R3 et une partie de C1, seule l'adresse relie les étapes. L'interface affiche « Lien faible ».

## Pannes CI, troisième jeu : 20 échecs dans leur ordre naturel (25 décembre)

**Ce qui a changé.** L'agent lit tous les jobs en échec, ajoute à une ligne vague (« 24 Error(s) ») la première vraie erreur écrite à côté, compte et nomme les tests en échec, et montre la ligne d'erreur la plus probable quand aucune règle ne correspond. Mise au point sur d'autres échecs de GHALogs et sur trois échecs du dépôt IA-DEV, déjà connus.

**Protocole.** Code figé (empreintes dans [ci_reels_3.json](ci_reels_3.json)), puis lecture des échecs mis de côté à partir du rang 1165, le premier jamais lu. Les 20 premiers échecs lisibles forment le jeu, sans choix par famille. Les passages où la vraie erreur est écrite ont été notés avant de lancer l'agent, puis **une seule mesure**. Cinq rangs ont été écartés avec leur raison, donnée dans le fichier.

| Méthode, sur les mêmes 20 échecs | La ligne citée porte la vraie erreur |
|---|---:|
| Version précédente de l'agent | 14 / 20 |
| Modèle affiné seul | 13 / 20 |
| **Version livrée** | **18 / 20** (objectif : 16) |

- **Les deux cas manqués.** LIB-16 : l'agent s'arrête sur un avertissement du script au lieu du fichier JSON invalide. LIB-20 : `git fetch` échoue sans que le journal dise pourquoi ; l'agent annonce une cause indéterminée et montre la commande.
- **Une correction de compte.** Le premier décompte donnait 19 : l'étiquette de LIB-20 acceptait le rappel de la commande, ce que la règle des jeux précédents refuse. Le cas est compté comme manqué.
- **Ce que ce chiffre ne dit pas.** Il ne se compare pas aux 15 / 20 du deuxième jeu : celui-ci avait cinq cas par famille, dont Docker, plus difficile ; ici, la proportion est naturelle. Seule la comparaison avec la version précédente, sur les mêmes échecs, mesure le progrès.

**Explications de l'IA locale sur ces 20 échecs** (`qwen3:4b-instruct` pour les deux versions, même grille que plus bas, notées une seule fois) :

| Point de la grille | Version précédente | **Livrée** |
|---|---:|---:|
| Cause juste | 18 / 20 | 18 / 20 |
| Preuves pertinentes | 17 / 20 | 18 / 20 |
| Rien d'inventé ni de faux | 7 / 20 | 8 / 20 |
| Conseil adapté | 13 / 20 | 14 / 20 |
| Cohérentes, les quatre points | 7 / 20 | 8 / 20 |
| **Erreur vraiment expliquée** | 14 / 20 | **14 / 20** (objectif : 16, **manqué**) |
| Durée médiane, processeur seul, 4 cœurs | non comparée | 44 s (maximum 97 s) |

**Pas de progrès mesurable sur les explications.** Un cas d'écart sur 20 ne prouve rien. Le modèle recevait déjà les lignes du journal : mieux choisir la ligne citée ne change pas sa façon de l'interpréter. Il ajoute encore des explications fausses autour d'une erreur bien citée, et retirer les phrases qui nomment un fichier ou une version absents du journal n'en écarte qu'une partie. Le progrès de cette version est ailleurs : la ligne citée, l'accès aux journaux, et une explication affichée même sans Ollama.

**Ajouts après la mesure.** Essayée sur un PC Windows avec le dépôt IA-DEV, cette version trouvait les trois causes, mais oubliait la version de Python dans un conseil et deux fichiers sur trois dans une explication. Le code livré corrige ces points : il interroge PyPI avant de conseiller l'installation d'un fichier, nomme les fichiers situés après la coupure d'un long message, écrit sous la réponse de l'IA les tests et fichiers qu'elle oublie, et remet le conseil entier quand elle recopie mal une commande. Vérification sur les 20 échecs ci-dessus : diagnostic, preuve, conseil et texte donné à l'IA sont identiques, au caractère près, à ceux de la version mesurée, donc les chiffres restent valables. Sur 645 échecs de mise au point, aucune catégorie ne change et une seule preuve est complétée.

**Limites.** Un seul lecteur, une IA, a étiqueté les cas et noté les explications, en sachant quelle version les avait écrites. Vingt cas donnent un ordre de grandeur. Ces réponses sont maintenant connues : ne rien régler d'après elles. Dernier rang lu du lot de test : 1191. Détail : [ci_3.json](resultats/ci_3.json).

## Diagnostic CI, second jeu : 20 échecs jamais vus (25 décembre)

**Protocole.** L'agent a été amélioré sur 1 400 nouveaux échecs de GHALogs, sans toucher aux 20 cas du premier jeu. Un quart des propriétaires de dépôts, choisi par l'empreinte de leur nom, était mis de côté avant toute lecture. Ordre suivi : code figé (empreintes dans [ci_reels_2.json](ci_reels_2.json)), lecture des échecs mis de côté dans l'ordre du tirage, étiquetage de chacun, puis **une seule mesure**. Les cinq premiers de chaque famille forment les 20 cas. Rien n'a été réglé ensuite : le code livré ce jour-là est celui de la mesure.

| Famille | Juste | Fausse | Indéterminée |
|---|---:|---:|---:|
| Dépendances | 3 / 5 | 1 | 1 |
| Tests / code | 4 / 5 | 0 | 1 |
| Construction Docker | 3 / 5 | 2 | 0 |
| Déploiement / configuration | 5 / 5 | 0 | 0 |
| **Total** | **15 / 20** | **3** | **2** |

- **Ligne montrée.** L'agent cite une ligne qui énonce la cause 15 fois sur 20, contre 7 pour la dernière ligne d'erreur et 11 pour le modèle affiné.
- **Proportion naturelle.** Les 20 cas sont équilibrés, la réalité ne l'est pas. Sur les 67 échecs étiquetés dans l'ordre du tirage, dont 40 de tests ou de code : 53 justes (79 %), 8 fausses, 6 indéterminées. 15 autres échecs lus ont été écartés avec leur raison, car aucune des quatre définitions ne s'y applique nettement.
- **Exécutions saines.** Aucun incident inventé. Contrôle plus sévère : en présentant ces étapes réussies comme des échecs, l'agent donne à tort une cause à 1 sur 5.
- **Le prix du progrès.** L'ancien agent s'abstenait et ne se trompait jamais. Le nouveau répond bien plus souvent, et se trompe parfois.

**Les cinq cas manqués.** ChromeDriver trop ancien, lu comme un test en échec. Registre Docker injoignable, lu comme un problème de droits. Commande `pack` absente pendant la construction d'une image, lue comme une dépendance. Plugin Gradle incompatible et erreur de modèle Eleventy, non reconnus. Le cas `pack` est limite : les définitions le classent dans Docker, et ce choix a été fait avant la mesure ; il n'a pas été revu ensuite.

**Limites.** Une seule personne a étiqueté les cas. Avec 20 cas, un cas pèse 5 points : 15 et 16 ne se distinguent pas vraiment. Les réponses sont maintenant connues : une nouvelle amélioration demandera un nouveau jeu. L'ancien jeu de 20 donne aujourd'hui 19 / 20, mais ses réponses étaient connues : ce chiffre ne prouve rien.

## Corrections CI, second jeu : 10 échecs jamais vus (25 décembre)

**Protocole.** L'agent relit maintenant toute l'étape en échec (`devsec/ci_fixes.py`). Ces règles ont été mises au point sur les échecs de mise au point de GHALogs, sans toucher au jeu précédent. Ordre suivi : code figé (empreintes dans [corrections_2.json](resultats/corrections_2.json)), lecture des échecs mis de côté à partir du rang 701, choix des dix premiers qui se reproduisent ici avec le même message à partir des seuls paquets publiés, correction de référence trouvée et vérifiée pour chacun, liste arrêtée, puis **une seule mesure**. Une panne identique dans deux projets ne compte qu'une fois. Rien n'a été réglé ensuite : le code livré est celui de la mesure.

| Rang | Projet | Commande en échec | Proposition de l'agent | Résultat | Version précédente |
|---:|---|---|---|---|---|
| 724 | grpc-rs | `cargo clippy` | `cargo clippy --fix`, reste à la main | échec : 1 règle sur 2 corrigée | échec |
| 781 | node-lambda | `npm i -g npm` | `npm install -g npm@9` | **réussite** | réussite |
| 782 | move | `cargo install cargo-audit` | corriger l'étape suivante | échec | échec |
| 816 | nalgebra | `cargo clippy` | `cargo clippy --fix`, reste à la main | échec : bonne ligne, non corrigée seule | échec |
| 855 | markdown-it-py | ruff, par pre-commit | `ruff check --fix` sur les trois fichiers | **réussite** | échec |
| 891 | art | `python setup.py install` | installer setuptools | **réussite** | réussite |
| 972 | interactions.py | ruff, par pre-commit | `pre-commit run --all-files` | **réussite** | réussite |
| 977 | pylast | `check-wheel-contents` | conseil général | échec | échec |
| 998 | Ayaka | `cargo install --locked mdbook-i18n` | `cargo update -p proc-macro2` | échec | échec |
| 1056 | rust-nostr | `cargo test` | version de Rust plus récente dans le workflow | **réussite** | réussite |

**5 / 10**, pour un objectif de 7 / 10 : **manqué**.

- **Le progrès mesuré est petit.** Sur ces dix mêmes échecs, la version précédente en réussit 4. Le passage de 3 à 5 vient donc autant du changement de jeu que des nouvelles règles, et un seul cas de plus ne prouve pas une amélioration.
- **Ce que le nombre ne montre pas.** Pour npm et Rust, la version précédente disait la bonne idée dans son texte mais affichait une commande sans effet (`node --version`, `cargo update`). La commande affichée est maintenant celle qui répare.
- **Cas limite, compté comme dans le premier jeu.** Pour rust-nostr, relever Rust fait passer la commande, mais ce job vérifiait justement Rust 1.64. L'autre solution proposée convient mieux, sans que l'agent donne la version à écrire. En le refusant : 4 / 10, contre 3 / 10 pour la version précédente.
- **Ce qui manque encore.** Suivre la bonne étape quand une étape de compte rendu échoue après elle ; distinguer `cargo install` d'une compilation du projet ; nommer la dépendance Python trop ancienne derrière une erreur interne ; les corrections que clippy n'applique pas seul.

**Limites.** Dix cas donnent un ordre de grandeur. Comme pour le premier jeu, seuls les échecs qui se rejouent sans le dépôt d'origine sont mesurés : installations et outils y dominent ; Docker, les secrets et les publications ne sont pas couverts. Pour les deux cas pre-commit, la configuration du projet n'est pas publiée : elle a été reconstituée d'après le journal, avec la même version de ruff. Ces réponses sont maintenant connues : une nouvelle amélioration demandera un nouveau jeu, à partir du rang 1 165 du tirage.

## Corrections CI, premier jeu : 10 échecs (25 décembre)

**Protocole.** Dans l'ordre du tirage du lot de test, les dix premiers échecs qui se reproduisent ici avec le même message, à partir des seuls paquets publiés par leurs auteurs (PyPI, npm, crates.io), les registres étant remis à la date de l'échec. Pour chacun, une correction de référence a été trouvée et vérifiée **avant** de lire celle de l'agent. Une correction réussit si la même commande passe une fois la proposition appliquée telle quelle. Aucun test n'est retiré ni désactivé.

| Rang | Projet | Commande en échec | Proposition de l'agent | Résultat |
|---:|---|---|---|---|
| 15 | pytorch-ood | `pip install libmr` | installer numpy, déjà présent | échec |
| 22 | yutto | `pip install yutto` | conseil général | échec |
| 66 | racer | `cargo build` | corriger le code | échec |
| 152 | moolib | `black --check` | `black .` | **réussite** |
| 167 | markdown-rs | `cargo tarpaulin --out Xml` | aucune cause trouvée | échec |
| 267 | cbindgen | `cargo semver-checks` | aucune cause trouvée | échec |
| 373 | uom | `cargo test` | version de Rust plus récente dans le workflow | **réussite** |
| 452 | rq-dashboard | `pip install -r requirements.txt` | Werkzeug ≥ 3.0.0 | **réussite** |
| 473 | snapshot.js | `npm ci` | corriger le style du code | échec |
| 491 | actix/examples | `cargo install sqlx-cli` | corriger une bibliothèque tierce | échec |

**3 / 10**, pour un objectif de 7 / 10. Détail dans [resultats/corrections.json](resultats/corrections.json). Pour uom, relever Rust fait passer la commande, mais ce job vérifiait justement Rust 1.60 : l'autre solution proposée, garder une version plus ancienne de la dépendance, convient mieux et passe aussi, une fois répétée pour `memchr`.

Dans la plupart des échecs, la vraie cause est la version d'un outil ou d'un langage (Rust nightly, Python 3.12, cargo-tarpaulin) : l'agent cite la conséquence, ou ne reconnaît rien. **Limites :** ces dix cas se rejouent sans le dépôt d'origine, donc les installations et les outils y dominent. Docker, les secrets et les publications ne sont pas couverts.

## Explications de l'IA locale (25 décembre)

**Ce qui n'allait pas.** L'IA recevait la catégorie de la panne et le numéro de ligne, jamais le texte de l'erreur. Elle ne pouvait donc pas l'expliquer, et parlait parfois d'une « attaque » pour un simple test en échec. Elle reçoit maintenant la commande lancée et les lignes importantes du journal : douze au plus, 1 500 caractères au plus, secrets et adresses masqués (`devsec/ci_excerpt.py`). Le modèle par défaut passe de `qwen3-vl:2b` à `qwen3:4b-instruct`.

**Protocole.** La grille du cahier des charges a été écrite avant de lire la moindre explication : cause juste, preuves pertinentes, rien d'inventé, conseil adapté. Une explication est cohérente si les quatre points sont vrais ; dans le doute, la réponse est non. Un cinquième point, compté à part, répond à la question « sans ouvrir le journal, sait-on quelle erreur s'est produite et ce qu'elle veut dire ? ». La nouvelle version a été mise au point sur d'autres échecs de GHALogs, puis figée. Pour chaque cas, les explications des différentes versions ont été mélangées et notées sans savoir laquelle les avait écrites. Aucune n'est un texte de secours : toutes viennent du modèle.

| 20 pannes CI jamais vues par la mise au point | Avant | Lignes de l'erreur, petit modèle | **Livrée** : lignes de l'erreur, modèle 4B |
|---|---:|---:|---:|
| Cause juste | 11 | 14 | **18** |
| Preuves pertinentes | 15 | 17 | **18** |
| Rien d'inventé ni de faux | 4 | 6 | **11** |
| Conseil adapté | 8 | 9 | **13** |
| **Cohérentes, les quatre points** | 2 | 6 | **8** |
| Erreur vraiment expliquée | 3 | 10 | **18** |
| Durée médiane, processeur seul, 4 cœurs | 13 s | 23 s | 49 s (maximum 69 s) |

| 10 incidents de sécurité réels | Avant | **Livrée** |
|---|---:|---:|
| Scénario juste | 5 | **9** |
| Preuves pertinentes | 10 | 9 |
| Rien d'inventé ni de faux | 3 | **9** |
| Conseil adapté | 10 | 10 |
| **Cohérentes, les quatre points** | 2 | **7** |
| Durée médiane, processeur seul, 4 cœurs | 32 s | 48 s (maximum 97 s) |

Pour la sécurité, le texte envoyé n'a pas changé : l'écart vient du modèle seul. Le conseil est celui de l'agent, recopié.

Les 20 rapports mixtes du cahier des charges sont ces 10 incidents et 10 des 20 pannes CI, choisies par un tirage fixé d'avance : **12 cohérentes sur 20**, contre 4 avant. L'objectif de 16 est manqué.

**Exemple, panne DPL-N3.** Avant : « Le déploiement a échoué lors de l'exécution du job avec une tentative de 1. L'erreur provient probablement d'un problème de configuration du conteneur ou d'une version inadaptée de l'application. ». Maintenant : « La commande dotnet nuget push échoue : l'argument --api-key est manquant. L'erreur précise que la valeur pour l'option 'api-key' est absente. »

**Ce qui reste faux dans la version livrée.**

- Neuf explications CI ajoutent un détail inventé ou inexact autour d'une erreur le plus souvent bien lue : un nom de secret supposé, une seconde cause qui n'existe pas.
- Sept conseils CI ne mènent pas à la correction. Dans deux cas au moins (DEP-N1, DPL-N1), l'IA reprend un mauvais conseil de l'agent : la suite passe donc par de meilleurs conseils, pas seulement par un meilleur modèle.
- Deux erreurs ne sont pas expliquées. Pour DEP-N4, la ligne décisive n'était pas dans l'extrait ; pour DPL-N1, la cause est inventée.

**Limites.** Un seul lecteur, une IA, a noté : ce n'est pas l'évaluation humaine demandée. `explications.py --feuille` prépare une page pour qu'une personne note les mêmes 20 pannes, puis calcule l'accord. Vingt cas donnent un ordre de grandeur. Ces 20 pannes avaient déjà servi à mesurer le diagnostic ; aucune n'a servi à régler les explications. Pour les incidents de sécurité, les textes sont courts et les deux modèles ont un style reconnaissable : l'anonymat y est moins sûr. Notes et textes complets : [explications.json](resultats/explications.json).

## Diagnostic CI, premier jeu : 20 échecs réels (24 décembre)

**Protocole.** 500 exécutions en échec tirées au hasard dans GHALogs (graine 20261224, une par dépôt), hors des dépôts du jeu d'entraînement. Les cinq premières de chaque famille sont gardées, avec 5 exécutions saines. Les étiquettes de [ci_reels.json](ci_reels.json) ont été écrites avant de lancer l'agent. Chaque journal passe par le vrai connecteur `devsec.ci.synchronize`.

| Famille | Juste | Fausse | Indéterminée |
|---|---:|---:|---:|
| Dépendances | 2 / 5 | 0 | 3 |
| Tests / code | 0 / 5 | 0 | 5 |
| Construction Docker | 3 / 5 | 0 | 2 |
| Déploiement / configuration | 0 / 5 | 0 | 5 |
| **Total** | **5 / 20** | **0** | **15** |

L'objectif de 16 / 20 est manqué. Le 20 / 20 obtenu en décembre portait sur des journaux reconstitués par l'auteur des règles. Les signatures connaissent pip, pytest et Docker : les vrais dépôts utilisent aussi npm, Gradle, CMake ou Playwright. L'agent ne se trompe pas, il s'abstient.

**Limites.** Une seule personne a étiqueté les cas : l'accord avec un second annotateur reste à mesurer. Les familles ont été présélectionnées d'après la commande de l'étape, ce qui favorise la famille Docker, reconnue de la même façon par l'agent. Vingt cas ne suffisent pas pour un pourcentage précis. Ces cas ne doivent pas servir à améliorer les signatures : il faudrait en tirer d'autres.

## Fine-tuning : où est l'erreur, et de quel type

**Protocole.** DistilRoBERTa affiné sur Kaggle (Tesla T4), évalué en cinq plis groupés par dépôt : chaque dépôt testé est absent de l'apprentissage. Tous les chiffres viennent de [fiche.json](../finetuning/fiche.json), produite par l'entraînement.

| Endroit de l'erreur, 784 journaux LogChunks (Travis CI) | Bonne ligne | Parmi les trois premières |
|---|---:|---:|
| Dernière ligne d'erreur | 16,5 % | 36,4 % |
| TF-IDF | 49,7 % | 59,7 % |
| **Modèle affiné** | **58,4 %** | **72,1 %** |

L'avance sur TF-IDF est de 8,7 points, avec un intervalle à 95 % de 0,9 à 16,8 points.

| Type d'erreur, 308 exécutions GitHub Actions | Exactitude | F1 macro |
|---|---:|---:|
| Toujours « Tests » | 53,2 % | 0,17 |
| **TF-IDF** | **70,1 %** | **0,58** |
| Modèle affiné | 63,3 % | 0,51 |

Pour le type d'erreur, le fine-tuning n'apporte rien : 308 exemples ne suffisent pas. L'écart avec TF-IDF n'est pas établi (F1 macro : de −0,17 à +0,01).

**Test final sur les 20 échecs GHALogs**, d'une autre plateforme que LogChunks :

| Méthode | Bonne ligne |
|---|---:|
| Signatures de l'agent | 3 / 20 |
| Dernière ligne d'erreur | 11 / 20 |
| Modèle affiné | 11 / 20 |

Sur ces 20 cas, le modèle ne fait pas mieux que la dernière ligne d'erreur : chacun trouve trois cas que l'autre manque. GitHub marque les erreurs dans ses journaux, ce qui aide beaucoup la méthode simple. Pour le type, le modèle donne la bonne famille 8 fois sur les 13 cas qui entrent dans ses quatre familles.

**Ce que l'agent en fait.** Il affiche la ligne proposée comme une hypothèse, sans pourcentage : la confiance du modèle ne distingue pas ses bonnes lignes des mauvaises (61 % de réussite au-dessus de 0,95, contre 60 % au-dessus de 0,5). Il n'affiche le type qu'à partir de 80 % de confiance, seuil où 81 % des réponses étaient justes pendant l'entraînement. Le diagnostic par signatures reste la référence.

## Refaire les mesures

```powershell
.\.venv\Scripts\python.exe -m evaluation.reel.donnees                 # télécharge et vérifie les jeux, environ 4 Go
.\.venv\Scripts\python.exe -m evaluation.reel.entrainer_http          # modèle HTTP
.\.venv\Scripts\python.exe -m evaluation.reel.mesurer                 # règles et corrélations
.\.venv\Scripts\python.exe -m evaluation.reel.ci_reels --jeu 3        # troisième jeu, ligne de l'erreur
.\.venv\Scripts\python.exe -m evaluation.reel.ci_reels --jeu 2        # second jeu de 20 échecs, plus les 47 autres
.\.venv\Scripts\python.exe -m evaluation.reel.ci_reels                # premier jeu, réponses connues : pour information
.\.venv\Scripts\python.exe -m evaluation.reel.feuille_relecture relecture-ci.html
.\.venv\Scripts\python.exe -m evaluation.reel.ci_reels relecture-ci.csv   # accord avec un second annotateur
.\.venv\Scripts\python.exe -m evaluation.reel.explications             # notes publiées des explications de l'IA
.\.venv\Scripts\python.exe -m evaluation.reel.explications --produire explications.json   # nouvelles explications, avec Ollama
.\.venv\Scripts\python.exe -m evaluation.reel.explications --feuille relecture-explications.html
.\.venv\Scripts\python.exe -m evaluation.reel.explications relecture-explications.csv   # accord avec un second lecteur
```

## Sources et licences

| Jeu | Usage | Licence |
|---|---|---|
| [Bibliothèque de Thessalonique](https://doi.org/10.5281/zenodo.3477932) | modèle HTTP | CC BY 4.0 |
| [Serveur indonésien, organisation Y](https://doi.org/10.5281/zenodo.20001206) | R1, R2, R3, C3 | MIT |
| [Pots de miel Cowrie](https://doi.org/10.5281/zenodo.21260400) | C1 | CC BY 4.0 |
| [flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/) | C2 | aucune licence déclarée : ne pas redistribuer |
| [GHALogs](https://doi.org/10.5281/zenodo.14796970) | test final CI | CC BY-SA 4.0 |
| [LogChunks](https://doi.org/10.5281/zenodo.3632351) | fine-tuning, endroit | CC BY 4.0 |
| [Échecs GitHub Actions étiquetés](https://doi.org/10.6084/m9.figshare.31141711.v3) | fine-tuning, type | licence à confirmer : ne pas redistribuer |
