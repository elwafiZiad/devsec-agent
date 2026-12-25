# Explications par l’IA locale

Le bouton « Expliquer avec l’IA » interroge Ollama sur le poste (`127.0.0.1:11434`). Les propositions du modèle sont consultatives : il ne déclenche rien.

## Installer le modèle

```powershell
ollama pull qwen3:4b-instruct     # 2,5 Go, une seule fois
ollama serve                      # si le service n’est pas déjà lancé
```

Si `qwen3:4b-instruct` n’est pas installé, DevSec utilise `qwen3-vl:2b`, plus rapide mais moins juste. `DEVSEC_LLM_MODEL` permet de choisir un autre modèle local compatible avec les réponses JSON structurées. Sans carte graphique, compter environ une minute par explication ; `DEVSEC_LLM_TIMEOUT` fixe l’attente maximale (300 secondes).

## Ce que le modèle reçoit

**Pour une panne CI :** la commande en échec, le diagnostic, le conseil et au plus douze lignes du journal, celle du diagnostic, ses voisines et les autres erreurs de l’étape. Ces lignes sont gardées avec l’incident (table `ci_excerpts`). Les mots de passe, jetons, clés, liens, adresses IP et adresses électroniques y sont masqués ligne par ligne ; un nom de compte écrit dans une erreur peut rester. Le journal est annoncé au modèle comme une donnée, sans consigne à suivre.

**Pour un incident de sécurité :** des faits sélectionnés. Les IP, identifiants de session, noms de comptes et journaux bruts restent hors du texte envoyé. Pour un incident avec preuves HTTP, la dernière fenêtre évaluée par l’Isolation Forest peut être citée sous ML1.

Tout reste sur le poste tant que `DEVSEC_OLLAMA_URL` désigne l’Ollama local.

## Ce que l’on affiche

Les références de la réponse renvoient aux faits affichés dessous. Pour une panne CI :

- une phrase qui nomme une version, un fichier ou une option absents du journal est retirée ;
- les tests en échec et les fichiers cités par l’erreur que le modèle a oubliés sont écrits sous sa réponse, « Relevé par DevSec dans le journal » ;
- si le modèle reprend le conseil en abîmant la commande ou en oubliant la version à demander, le conseil entier est affiché à la place ;
- une réponse déjà donnée à la même question est réaffichée tout de suite (table `ci_explanations`) ;
- si le journal n’a pas pu être lu, le modèle n’est pas interrogé : il n’aurait rien à expliquer.

Si le modèle ne répond pas, le panneau dit pourquoi, avec la commande qui répare : Ollama n’est pas lancé, le modèle n’est pas installé, la mémoire manque ou le délai est dépassé. Il affiche alors l’explication en français du diagnostic (`devsec/ci_meaning.py`), qui ne demande aucun modèle.

## Qualité mesurée

Sur 20 pannes CI jamais vues, l’erreur est vraiment expliquée 14 fois, et 8 explications n’ont aucun défaut. Sur 20 rapports mixtes réels, mesurés avec la version précédente, 12 explications sont cohérentes, pour un objectif de 16. Protocole, exemples et défauts restants : [evaluation/reel/RESULTATS.md](../evaluation/reel/RESULTATS.md).
