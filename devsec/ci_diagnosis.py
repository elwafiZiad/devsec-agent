"""Classify explicit failure signatures; persist only the matched diagnostic fragment."""
import re

from . import ci_neighbours, ci_signatures
from .ci_text import REFERENCE, SECRET, clean

ANSI = re.compile(r"\x1b\[[0-9;]*m")
TIMESTAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z(?:\s+|$)")
BUILDKIT = re.compile(r"^#\d+ (?:\d+\.\d+ )?")
PYTEST_DETAIL = re.compile(r"^E\s+")
COMMAND = re.compile(r"^##\[group\]Run (.+)")
TEST_FAILURE = re.compile(r"^(?:FAILED|ERROR) ((?:[\w.-]+/)*[\w.-]+\.py::[\w:.-]+)")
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
STARTS = re.compile(r"\bdocker (?:run|exec|compose (?:up|run|exec))\b")
# Without one of these, docker run only lends a tool to the job: its silence says nothing about a deployment.
SERVICE = re.compile(r" (?:-d|--detach|-[a-z]*d[a-z]*|up|start)\b|\bdocker start\b")
DELIVERY_JOBS = {"deploy-test"}
# Pip names the constraint behind a conflict a few lines below it; pytest names the raising code line.
DEPENDS = re.compile(r"[A-Za-z0-9][\w.-]* [\w.+!-]+ depends on [A-Za-z0-9][\w.-]*[\w.,<>=!~ *]{0,120}")
LOCATION = re.compile(r"([\w.-]+(?:/[\w.-]+)*\.py):(\d+): [A-Z]\w*")
TEST_MESSAGE = re.compile(r"(?:AssertionError: )?(assert .{1,100}|[A-Z]\w*(?:Error|Exception)(?:: .{1,80})?)")
LONG_MESSAGE = re.compile(r"[A-Z]\w*(?:Error|Exception|Exit|Failed): \S.*|Failed: \S.*")
MESSAGE_WIDTH = 200
OTHER_TESTS = 5
FILE_NAME = re.compile(r"(?<![\w./*-])[\w-][\w./-]{0,78}\.(?:py|jsx?|tsx?|json|ya?ml|toml|txt|cfg|ini|lock|md|rst|csv|sql|html|css|ipynb|go|rs|java|kt|rb|php|cs?|cpp|h|hpp|sh|xml|gradle)\b(?![\w/])")
TOTAL_FAILED = re.compile(r"^=* ?(\d+) failed\b")
EXIT_CODE = re.compile(r"Process completed with exit code (\d+)")
STAGE_ERROR = re.compile(r"(?:ERROR:? |COPY failed: |(?:docker: )?Error response from daemon: |Error: )\S.*"
                         r"|.*(?:/health|health ?check).*(?:fail|ne confirme|unhealthy).*", re.I)
DESCRIPTIONS = {
    "test": ("Test en échec", "Rejouer le test indiqué et comparer le résultat obtenu au résultat attendu."),
    "code": ("Code refusé par un contrôle", "Ouvrir le fichier et la ligne cités, corriger l’erreur de compilation, de type ou de style, puis relancer la même commande en local."),
    "dependency": ("Dépendance introuvable", "Vérifier le nom et la version de la dépendance, puis son installation dans le job."),
    "configuration": ("Configuration manquante", "Vérifier la présence de la variable attendue dans l’environnement du job."),
    "build": ("Construction de l’image en échec", "Corriger l’instruction du Dockerfile ou le fichier cité, puis reconstruire l’image localement avec docker build."),
    "deployment": ("Déploiement en échec", "Vérifier le démarrage du conteneur et sa route /health sur la version citée, puis relancer le déploiement après correction."),
    "located": ("Erreur repérée, type non déterminé", "Partir de la ligne citée : elle porte l’erreur la plus probable de l’étape. Relancer ensuite la même commande en local."),
    "unknown": ("Cause indéterminée", "Consulter le journal de l’étape en échec pour identifier la première erreur."),
    "unavailable": ("Journal non lu", "Vérifier les droits de lecture Actions et la disponibilité du journal GitHub."),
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


def failing_part(log, step):
    """Lines of the step from the command that failed.

    GitHub gives the bounds of a step to the second, so the end of the previous step can slip in; and a composite
    action prints one group per command.
    """
    lines = list(step_lines(log, step))
    last = next((i for i in range(len(lines) - 1, -1, -1) if lines[i][1].startswith("##[error]")), None)
    start = next((i for i in range(last, -1, -1) if COMMAND.match(lines[i][1])), 0) if last is not None else 0
    return lines[start:]


def step_script(lines):
    """Commands of the step, as GitHub echoes them before their output."""
    script, open_group = [], False
    for _, line in lines:
        if not open_group:
            if (run := COMMAND.match(line)):
                script, open_group = [run[1]], True
        elif line.startswith(("shell:", "with:", "env:", "##[endgroup]")):
            break
        else:
            script.append(line)
    # The title repeats the first command.
    return "\n".join(script[1:] or script)


def step_output(lines):
    """What the step printed itself: neither the command echoed by GitHub nor what follows its last error."""
    kept, held, echo, end = [], [], False, None
    for number, line in lines:
        if line.startswith("##[group]Run "):
            echo, held = True, []
        elif echo and not line.startswith("##[error]"):
            echo = line != "##[endgroup]"
            held.append((number, line))
        else:
            if echo:
                # The group was still open when the step failed: it held the output of a container, not a command.
                kept.extend(held)
                echo = False
            kept.append((number, line))
            if line.startswith("##[error]"):
                end = len(kept)
    return kept[:end]


def general(lines):
    """Reading by the message table of ci_signatures: (category, "", evidence) or None."""
    script = step_script(lines)
    output = step_output(lines)
    found = ci_signatures.read(output, script)
    if not found:
        return None
    category, number, line, inferred = found
    more = ci_signatures.detail(output, number) or clean(ci_neighbours.said(output, number))
    proof = f"Ligne {number} · {ci_signatures.fragment(line)}" if number else f"Commande en échec · {ci_signatures.fragment((ci_signatures.orders_of(script) or [script])[-1])}"
    return category, "", proof + (f" · {more}" if more else "") + (" · famille déduite de la commande" if inferred else "")


def silent(lines):
    """Evidence of a step that failed without printing why: its command and its exit code."""
    script = step_script(lines)
    code = next((found[1] for _, line in reversed(lines) if (found := EXIT_CODE.search(line))), None)
    order = ci_signatures.fragment((ci_signatures.orders_of(script) or [script])[-1])
    return f"La commande « {order} » s’arrête avec le code {code}, sans message d’erreur reconnu." if order and code else ""


def named_failures(evidence):
    """Read back from an evidence: (every failed test of the step, every file named by the error); a list of one name is empty."""
    first = re.match(r"Ligne \d+ · FAILED (\S+)(?: · (.*))?", evidence, re.S)
    if not first:
        return [], []
    others = re.search(r"tests en échec dans cette étape \(aussi ([^)]*)\)", evidence)
    tests = [first[1].rpartition("::")[2]] + (others[1].rstrip("…").split(", ") if others else [])
    message = re.split(r" · (?:\S+\.py:\d+|\d+ tests en échec)", first[2] or "")[0]
    files = list(dict.fromkeys(FILE_NAME.findall(message)))
    return tests if len(tests) > 1 else [], files if len(files) > 1 else []


def cut_files(message, kept):
    """« (aussi b.md, c.md) »: the files that a long message names after the point where it was cut."""
    rest = [name for name in dict.fromkeys(FILE_NAME.findall(REFERENCE.sub(" ", SECRET.sub(" ", message[:5000])))) if name not in kept]
    return f" (aussi {', '.join(rest[:OTHER_TESTS])}{'…' if len(rest) > OTHER_TESTS else ''})" if rest else ""


def pytest_message(raw):
    """What pytest wrote after the name of the test, bounded, without secrets nor links."""
    message = clean(raw)
    short = TEST_MESSAGE.fullmatch(message)
    if short:
        return short[1]
    long = LONG_MESSAGE.fullmatch(message)
    if not long or len(long[0]) <= MESSAGE_WIDTH:
        return long[0] if long else ""
    kept = long[0][:MESSAGE_WIDTH - 1] + "…"
    return kept + cut_files(raw, kept)


def also(names):
    """The other failed tests, by name: they often have another cause than the first one."""
    rest = list(dict.fromkeys(name for name in names if name != names[0]))
    return f" (aussi {', '.join(rest[:OTHER_TESTS])}{'…' if len(rest) > OTHER_TESTS else ''})" if rest else ""


def classify(log, step, job=""):
    command, first_signature, first_test, stage_error = None, None, None, None
    conflict, location, others = None, None, []
    lines = failing_part(log, step)
    for number, line in lines:
        run = COMMAND.match(line)
        if run and command is None:
            command = run[1]
            continue
        line = BUILDKIT.sub("", line.removeprefix("##[error]").strip())
        test = TEST_FAILURE.match(line)
        if test:
            if first_test is None:
                first_test = (number, line, test)
            others.append(test[1].rpartition("::")[2])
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
    wide = general(lines)
    if stage and wide and job not in DELIVERY_JOBS:
        # docker run also starts tests, and docker build can end with a refused push: the message decides.
        if wide[0] in (("test", "code", "dependency") if stage == "deployment" else ("deployment", "configuration")):
            return wide
        if stage == "build" and wide[0] != "build" and STARTS.search(step_script(lines)):
            return wide
    if stage:
        if stage_error:
            return stage, "", f"Ligne {stage_error[0]} · {stage_error[1]}"
        if first_signature:
            return stage, "", f"Ligne {first_signature[0]} · {first_signature[2]}"
        if wide and wide[0] == stage:
            return wide
        if stage == "build" or job in DELIVERY_JOBS or SERVICE.search(command):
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
        summary = pytest_message(message)
        if summary:
            proof += f" · {summary}"
        total = next((int(found[1]) for _, line in reversed(lines) if (found := TOTAL_FAILED.match(line))), 1)
        return "test", test[1], proof + where + (f" · {total} tests en échec dans cette étape{also(others)}" if total > 1 else "")
    if wide and not (first_signature and first_signature[1] == wide[0]):
        return wide
    if first_signature:
        number, category, fragment = first_signature
        detail = f" · {conflict}" if conflict and category == "dependency" else ""
        return category, "", f"Ligne {number} · {fragment}{detail}"
    return "unknown", "", "Aucune signature reconnue dans le journal de l’étape."
