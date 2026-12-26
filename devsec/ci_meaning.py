"""A failure told in plain French from the diagnosis alone, for the page and for when no local model answers."""
import re

# Each sentence says what this kind of error means, never more than the diagnosis knows.
MEANINGS = {
    "test": "Un test automatique échoue. Le code ne donne plus le résultat que ce test attend, ou une donnée que le test vérifie manque ou a changé.",
    "code": "Un contrôle automatique (compilation, types ou style) refuse le code. L’erreur est dans le fichier cité, pas dans GitHub.",
    "dependency": "Le job n’a pas pu installer ou charger un paquet dont il a besoin : ce paquet manque, ou sa version ne convient pas.",
    "configuration": "Il manque au job un réglage : une variable, un secret, un droit, ou un fichier de workflow correct. Le code du projet n’est sans doute pas en cause.",
    "build": "L’image Docker n’a pas pu être construite : une instruction du Dockerfile, ou une commande qu’elle lance, a échoué.",
    "deployment": "La livraison a échoué : la publication, l’envoi ou le démarrage du service n’a pas abouti. Les étapes précédentes du job étaient passées.",
    "located": "DevSec a trouvé la ligne d’erreur la plus probable de l’étape, sans reconnaître son type. La lire telle quelle.",
    "unknown": "L’étape s’est arrêtée sans écrire d’erreur que DevSec sache lire.",
    "unavailable": "GitHub n’a pas donné le journal. DevSec sait quelle étape a échoué, mais pas encore pourquoi.",
}
# More precise than the family, when the evidence allows it. First match wins.
PRECISE = (
    ("dependency", r"No module named '([\w.]+)'", "Le code Python importe le module {0}, qui n’est pas installé dans le job. Ce qui marche sur un poste où il est déjà installé échoue donc sur GitHub."),
    ("dependency", r"Cannot find module '([\w@./-]+)'", "Le code demande le module {0}, introuvable dans le job : il n’est pas installé, ou son chemin est faux."),
    ("dependency", r"No matching distribution found for ([\w.\[\]=<>!~-]+)", "pip ne trouve aucune version de {0} qui convienne à ce job : le nom ou la version n’existe pas, ou pas pour cette version de Python."),
    ("dependency", r"conflicting dependencies|ERESOLVE", "Deux paquets demandent des versions incompatibles d’un même paquet : l’installateur ne peut pas les satisfaire ensemble."),
    ("configuration", r"Aucun job n’a démarré", "GitHub n’a lancé aucun job : le fichier de workflow est probablement invalide. Le code du projet n’a pas été testé."),
    ("configuration", r"(?i)environment variable[: ]+([A-Z_][A-Z0-9_]*)", "Le programme attend la variable {0}, que le job ne lui donne pas."),
    ("code", r"(?i)would reformat|would be reformatted|Code style issues", "Le code fonctionne peut-être, mais sa mise en forme ne suit pas les règles du projet : l’outil de style arrête le job."),
)


def meaning(category, evidence):
    for family, pattern, sentence in PRECISE:
        found = re.search(pattern, evidence) if family == category else None
        if found:
            return sentence.format(*found.groups())
    return MEANINGS[category]


def story(job, step, category, evidence):
    """What stopped, where, and the error that was read."""
    if not job:
        return evidence
    place = f"Le job « {job} » s’arrête à l’étape « {step} »." if step and step != job else f"Le job « {job} » s’arrête."
    found = re.match(r"Ligne (\d+) · (.*)", evidence, re.S)
    return f"{place} " + (f"Erreur relevée à la ligne {found[1]} du journal : {found[2]}" if found else evidence)
