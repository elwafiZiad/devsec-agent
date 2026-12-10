"""Classify explicit failure signatures; persist only the matched diagnostic fragment."""
import re

ANSI = re.compile(r"\x1b\[[0-9;]*m")
TIMESTAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z\s+")
BUILDKIT = re.compile(r"^#\d+ (?:\d+\.\d+ )?")
PYTEST_DETAIL = re.compile(r"^E\s+")
COMMAND = re.compile(r"^##\[group\]Run (.+)")
TEST_FAILURE = re.compile(r"^(?:FAILED|ERROR) (tests/[\w./-]+\.py::[\w:.-]+)")
EXCEPTION = r"(?:[A-Z]\w*(?:Error|Exception): )?"
REQUIREMENT = r"[A-Za-z0-9][\w.-]*(?:\[[\w,]+\])?(?:[=<>!~]=?=?[\w.*+!-]+(?:,[=<>!~]=?=?[\w.*+!-]+)*)?"
SIGNATURES = (
    ("dependency", re.compile(r"ModuleNotFoundError: No module named '[\w.]+'")),
    ("dependency", re.compile(r"ERROR: (?:No matching distribution found for|Could not find a version that satisfies "
                              rf"the requirement) {REQUIREMENT}(?: \(from versions: [^)]*\))?")),
    ("dependency", re.compile(r"ERROR: Cannot install .+ because these package versions have conflicting dependencies\.")),
    ("configuration", re.compile(rf"{EXCEPTION}(?:missing|required) environment variable[: ]+[A-Z_][A-Z0-9_]*\b", re.I)),
    ("configuration", re.compile(r"(?:.*?: )?[A-Z_][A-Z0-9_]*: unbound variable$")),
)
# Delivery stages are recognised from the command GitHub prints at the start of the step.
STAGES = (("build", re.compile(r"\bdocker (?:buildx )?build\b|\bdocker compose build\b")),
          ("deployment", re.compile(r"\bdocker (?:run|start|compose up)\b")))
DELIVERY_JOBS = {"deploy-test"}
# Pip names the constraint behind a conflict a few lines below it; pytest names the raising code line.
DEPENDS = re.compile(r"[A-Za-z0-9][\w.-]* [\w.+!-]+ depends on [A-Za-z0-9][\w.-]*[\w.,<>=!~ *]{0,120}")
LOCATION = re.compile(r"([\w.-]+(?:/[\w.-]+)*\.py):(\d+): [A-Z]\w*")
TEST_MESSAGE = re.compile(r"(?:AssertionError: )?(assert .{1,100}|[A-Z]\w*(?:Error|Exception)(?:: .{1,80})?)")
STAGE_ERROR = re.compile(r"(?:ERROR:? |COPY failed: |(?:docker: )?Error response from daemon: |Error: )\S.*"
                         r"|.*(?:/health|health ?check).*(?:fail|ne confirme|unhealthy).*", re.I)
DESCRIPTIONS = {
    "test": ("Test en échec", "Rejouer le test indiqué et comparer le résultat obtenu au résultat attendu."),
    "dependency": ("Dépendance introuvable", "Vérifier le nom et la version de la dépendance, puis son installation dans le job."),
    "configuration": ("Configuration manquante", "Vérifier la présence de la variable attendue dans l’environnement du job."),
    "build": ("Construction de l’image en échec", "Corriger l’instruction du Dockerfile ou le fichier cité, puis reconstruire l’image localement avec docker build."),
    "deployment": ("Déploiement en échec", "Vérifier le démarrage du conteneur et sa route /health sur la version citée, puis relancer le déploiement après correction."),
    "unknown": ("Cause indéterminée", "Consulter le journal de l’étape en échec pour identifier la première erreur."),
    "unavailable": ("Cause indéterminée", "Vérifier les droits de lecture Actions et la disponibilité du journal GitHub."),
}


def signature(text):
    for category, pattern in SIGNATURES:
        match = pattern.fullmatch(text) if category == "configuration" else pattern.match(text)
        if match:
            fragment = match[0]
            if fragment.endswith(": unbound variable"):
                fragment = re.search(r"[A-Z_][A-Z0-9_]*: unbound variable$", fragment)[0]
            versions = re.search(r" \(from versions: ([^)]*)\)$", fragment)
            if versions and versions[1].count(", ") > 2:
                # Pip lists every published version in ascending order; the most recent ones suffice.
                fragment = fragment[:versions.start()] + " (from versions: …, " + ", ".join(versions[1].split(", ")[-3:]) + ")"
            return category, fragment
    return None


def step_lines(log, step):
    # GitHub supplies UTC step bounds and timestamps in job logs (second precision for bounds).
    start = (step.get("started_at") or "")[:19]
    end = (step.get("completed_at") or "")[:19]
    for number, raw in enumerate(log.splitlines(), 1):
        line = ANSI.sub("", raw).strip()
        stamp = TIMESTAMP.match(line)
        if stamp:
            when = stamp[1]
            if (start and when < start) or (end and when > end):
                continue
            line = line[stamp.end():].strip()
        yield number, line


def classify(log, step, job=""):
    command, first_signature, first_test, stage_error = None, None, None, None
    conflict, location = None, None
    for number, line in step_lines(log, step):
        run = COMMAND.match(line)
        if run and command is None:
            command = run[1]
            continue
        line = BUILDKIT.sub("", line.removeprefix("##[error]").strip())
        test = TEST_FAILURE.match(line)
        if test:
            if first_test is None:
                first_test = (number, line, test)
            continue
        if location is None and (where := LOCATION.fullmatch(line)):
            location = f"{where[1]}:{where[2]}"
        if conflict is None and first_signature and "conflicting dependencies" in first_signature[2] \
                and DEPENDS.fullmatch(line):
            conflict = line
        found = signature(PYTEST_DETAIL.sub("", line))
        if found and first_signature is None:
            first_signature = (number, *found)
        if stage_error is None and STAGE_ERROR.fullmatch(line) and not line.startswith("Process completed"):
            stage_error = (number, line)

    stage = next((name for name, pattern in STAGES if command and pattern.search(command)), None)
    if stage is None and job in DELIVERY_JOBS:
        stage = "deployment"
    if stage:
        if stage_error:
            return stage, "", f"Ligne {stage_error[0]} · {stage_error[1]}"
        if first_signature:
            return stage, "", f"Ligne {first_signature[0]} · {first_signature[2]}"
        return stage, "", "Aucun message d’erreur reconnu dans l’étape de livraison."
    if first_test:
        # The pytest summary names the failing test; text captured inside other tests is ignored.
        number, line, test = first_test
        proof = f"Ligne {number} · {test[0]}"
        where = f" · {location}" if location else ""
        message = line[test.end():].partition(" - ")[2]
        cause = signature(message)
        if cause:
            return cause[0], test[1], f"{proof} · {cause[1]}{where}"
        summary = TEST_MESSAGE.fullmatch(message.strip())
        if summary:
            proof += f" · {summary[1]}"
        return "test", test[1], proof + where
    if first_signature:
        number, category, fragment = first_signature
        detail = f" · {conflict}" if conflict and category == "dependency" else ""
        return category, "", f"Ligne {number} · {fragment}{detail}"
    return "unknown", "", "Aucune signature reconnue dans le journal de l’étape."
