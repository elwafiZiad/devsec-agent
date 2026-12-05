"""Classify explicit failure signatures; persist only the matched diagnostic fragment."""
import re

ANSI = re.compile(r"\x1b\[[0-9;]*m")
TIMESTAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z\s+")
TEST_FAILURE = re.compile(r"^(?:FAILED|ERROR) (tests/[\w./-]+\.py::[\w:.-]+)")
SIGNATURES = (
    ("dependency", re.compile(r"(?:E\s+)?ModuleNotFoundError: No module named '[\w.]+'")),
    ("dependency", re.compile(r"ERROR: (?:No matching distribution found for|Could not find a version that satisfies the requirement) [\w.-]+\b")),
    ("configuration", re.compile(r"(?:Error: |RuntimeError: |ValueError: )?(?:missing|required) environment variable[: ]+[A-Z_][A-Z0-9_]*\b", re.I)),
    ("configuration", re.compile(r"(?:.*?: )?[A-Z_][A-Z0-9_]*: unbound variable$")),
)
DESCRIPTIONS = {
    "test": ("Test en échec", "Rejouer le test indiqué et comparer le résultat obtenu au résultat attendu."),
    "dependency": ("Dépendance introuvable", "Vérifier le nom et la version de la dépendance, puis son installation dans le job."),
    "configuration": ("Configuration manquante", "Vérifier la présence de la variable attendue dans l’environnement du job."),
    "unknown": ("Cause indéterminée", "Consulter le journal de l’étape en échec pour identifier la première erreur."),
    "unavailable": ("Cause indéterminée", "Vérifier les droits de lecture Actions et la disponibilité du journal GitHub."),
}


def classify(log, step):
    # GitHub supplies UTC step bounds and timestamps in job logs (second precision for bounds).
    start = (step.get("started_at") or "")[:19]
    end = (step.get("completed_at") or "")[:19]
    test_result = None
    for number, raw in enumerate(log.splitlines(), 1):
        line = ANSI.sub("", raw).strip()
        stamp = TIMESTAMP.match(line)
        if stamp:
            when = stamp[1]
            if (start and when < start) or (end and when > end):
                continue
            line = line[stamp.end():].strip()
        line = line.removeprefix("##[error]").strip()
        for category, pattern in SIGNATURES:
            match = pattern.fullmatch(line) if category == "configuration" else pattern.match(line)
            if match:
                fragment = match[0]
                if fragment.endswith(": unbound variable"):
                    fragment = re.search(r"[A-Z_][A-Z0-9_]*: unbound variable$", fragment)[0]
                return category, "", f"Ligne {number} · {fragment}"
        test = TEST_FAILURE.match(line)
        if test and test_result is None:
            proof = f"Ligne {number} · {test[0]}"
            assertion = re.search(r"\bassert (-?\d+) == (-?\d+)(?:\s|$)", line[test.end():])
            if assertion:
                proof += f" · {assertion[0].strip()}"
            test_result = ("test", test[1], proof)
    return test_result or ("unknown", "", "Aucune signature reconnue dans le journal de l’étape.")
