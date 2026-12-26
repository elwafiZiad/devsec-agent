"""Propose a precise correction for a diagnosed CI failure (exigence D04).

The proposal is rebuilt from the stored evidence, so incidents imported before this
module also benefit. Only identifiers matched by strict patterns (package, module,
variable, path, line number, test id, short assertion operands) are inserted, never a
raw log line. When nothing precise is recognised, the generic advice of the category
is kept. The proposal is shown to people; the agent never applies it.
"""
import difflib
import fnmatch
import os
import re
from pathlib import Path

from .ci_advice import advise
from .ci_diagnosis import DESCRIPTIONS, named_failures
from .config import ROOT

WORKFLOW = ".github/workflows/tests.yml"
OTHER_DELIVERY = "Ouvrir l'étape de livraison à la ligne citée : identifiants manquants, version déjà publiée ou service injoignable sont les causes à vérifier d'abord."
BUILD_COMMAND = "docker build -t devsec-demo:local ."
NAME = r"[A-Za-z0-9][\w.-]*"
PATH = r"[\w.-]+(?:/[\w.-]+)*"
TEST_ID = re.compile(r"(?:[\w.-]+/)*[\w.-]+\.py::[\w:.\[\]-]+")
OPERAND = r"-?\d+(?:\.\d+)?|'[\w .:/-]{0,40}'|\"[\w .:/-]{0,40}\"|None|True|False|\[\]|\{\}"
SHA = re.compile(r"[0-9a-f]{7,40}")
# Import name -> PyPI distribution, when the two differ.
DISTRIBUTIONS = {"sklearn": "scikit-learn", "jwt": "PyJWT", "yaml": "PyYAML", "cv2": "opencv-python",
                 "PIL": "Pillow", "bs4": "beautifulsoup4", "dotenv": "python-dotenv",
                 "dateutil": "python-dateutil", "multipart": "python-multipart", "jose": "python-jose",
                 "psycopg2": "psycopg2-binary", "Crypto": "pycryptodome", "magic": "python-magic"}
INTERNAL = {"devsec", "tests", "evaluation"}
INSTRUCTIONS = ("FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD", "COPY", "ENTRYPOINT", "VOLUME",
                "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL")
SECRET = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL")
HINTS = {"KeyError": "la clé est absente du dictionnaire : vérifier la donnée reçue ou lire la clé avec .get()",
         "AttributeError": "l'objet n'a pas cet attribut : vérifier son type ou une valeur None",
         "TypeError": "un argument ou un type ne correspond pas à la fonction appelée",
         "ValueError": "une valeur reçue n'a pas le format attendu",
         "IndexError": "l'index dépasse la taille de la liste",
         "ZeroDivisionError": "une division par zéro n'est pas protégée"}
SKIPPED_DIRS = {".git", ".venv", "venv", ".local", "__pycache__", "node_modules", ".pytest_cache"}


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read(root, name):
    path = Path(root) / name
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def pinned(root):
    """Distributions named in requirements.txt: canonical name -> (name, pinned version or None)."""
    found = {}
    for line in read(root, "requirements.txt").splitlines():
        match = re.match(rf"\s*({NAME})(?:\[[\w,]+\])?\s*(?:==\s*([\w.]+))?", line)
        if match and not line.lstrip().startswith("#"):
            found[canonical(match[1])] = (match[1], match[2])
    return found


def location(evidence):
    match = re.search(rf" · ({PATH}\.py):(\d+)(?: · |$)", evidence)
    return (match[1], match[2]) if match else None


def nearest(path, root):
    """Closest existing file of the repository, by file name, for a path that does not exist."""
    target, candidates = Path(path).name, {}
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIPPED_DIRS]
        for name in files:
            candidates.setdefault(name, Path(folder, name).relative_to(root).as_posix())
    match = difflib.get_close_matches(target, list(candidates), n=1, cutoff=0.8)
    return candidates[match[0]] if match else None


def ignored(path, root):
    """Whether .dockerignore excludes path (last matching pattern wins, ! re-includes)."""
    excluded = False
    for raw in read(root, ".dockerignore").splitlines():
        pattern = raw.strip()
        if not pattern or pattern.startswith("#"):
            continue
        negate = pattern.startswith("!")
        pattern = pattern.lstrip("!").strip("/")
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path, pattern + "/**"):
            excluded = not negate
    return excluded


def dependency(evidence, root):
    module = re.search(r"No module named '([\w.]+)'", evidence)
    if module:
        name, top = module[1], module[1].split(".")[0]
        if top not in INTERNAL and ("." in name or top in ("setuptools", "pkg_resources", "distutils", "UserDict", "ConfigParser", "Queue", "StringIO")):
            return advise("dependency", evidence)
        if top in INTERNAL:
            return (f"Le module interne {name} est introuvable : vérifier que son fichier existe et qu'il est "
                    "commité, puis corriger le chemin d'import.", f"git ls-files {top}")
        package = DISTRIBUTIONS.get(top, top)
        origin = f" (le module {top} est fourni par ce paquet)" if package != top else ""
        return (f"Ajouter {package} à requirements.txt{origin}, épinglé à la version installée en local "
                f"(python -m pip show {package}), puis relancer l'installation.",
                f"python -m pip install {package}")

    conflict = re.search(r"Cannot install (?!with)(.+?) because", evidence)
    if conflict:
        rule = re.search(rf"({NAME}) ([\w.+!-]+) depends on ({NAME})([\w.,<>=!~ *]*)$", evidence)
        if not rule:
            names = ", ".join(dict.fromkeys(re.findall(rf"({NAME})==[\w.]+", conflict[1]))) or "les paquets cités"
            return (f"Conflit de versions entre {names} : aligner leurs versions dans requirements.txt, "
                    "ou retirer un épinglage pour laisser pip choisir.", "python -m pip install -r requirements.txt")
        owner, version, target, constraint = rule[1], rule[2], rule[3], rule[4].strip()
        text = f"Conflit de versions : {owner} {version} exige {target}{constraint}"
        pin = next((f"{n}=={v}" for n, v in re.findall(rf"({NAME})==([\w.]+)", conflict[1])
                    if canonical(n) == canonical(target)), None)
        line = re.search(r"requirements[\w.-]*\.txt \(line (\d+)\)", conflict[1])
        if pin:
            text += f", alors que {pin} est demandé"
        if line:
            text += f" (voir la ligne {line[1]} de requirements.txt)"
        return (text + f". Choisir dans requirements.txt une version de {target} qui respecte cette contrainte, "
                f"ou changer la version de {owner}.", "python -m pip install -r requirements.txt")

    missing = re.search(rf"(?:No matching distribution found for|satisfies the requirement) ({NAME})(?:\[[\w,]+\])?"
                        r"((?:[=<>!~]=?=?[\w.*+!-]+,?)*)(?: \(from versions: ([^)]*)\))?", evidence)
    if not missing:
        return None
    name, spec, versions = missing[1], missing[2], missing[3]
    listed = [v for v in (versions or "").split(", ") if v not in ("", "…", "none")]
    pins = pinned(root)
    if versions == "none" or not spec:
        known = {canonical(n): n for n, _ in pins.values()} | {canonical(d): d for d in DISTRIBUTIONS.values()}
        known.pop(canonical(name), None)
        guess = difflib.get_close_matches(canonical(name), list(known), n=1, cutoff=0.75)
        hint = f" (probablement {known[guess[0]]})" if guess else " en le comparant à pypi.org"
        return (f"Le paquet {name} est introuvable sur PyPI : corriger son nom dans requirements.txt{hint}.",
                f"python -m pip index versions {known[guess[0]] if guess else name}")
    local = pins.get(canonical(name))
    if local and local[1] and local[1] not in spec and (not listed or local[1] in listed):
        replacement, why = f"{local[0]}=={local[1]}", "la version épinglée dans la copie locale du dépôt"
    elif listed:
        replacement, why = f"{name}=={listed[-1]}", "la plus récente proposée par pip"
    else:
        return (f"La version {name}{spec} n'est pas publiée sur PyPI : choisir une version existante pour cette "
                "ligne de requirements.txt.", f"python -m pip index versions {name}")
    return (f"La version {name}{spec} n'est pas publiée sur PyPI : remplacer cette ligne de requirements.txt "
            f"par {replacement} ({why}).", f"python -m pip index versions {name}")


def configuration(evidence, root):
    match = re.search(r"(?i:environment variable)[: ]+([A-Z_][A-Z0-9_]*)|([A-Z_][A-Z0-9_]*): unbound variable", evidence)
    if not match:
        return None
    name = match[1] or match[2]
    if SECRET.search(name):
        text = (f"Le secret {name} n'est pas transmis au job : le créer dans Settings › Secrets and variables › "
                f"Actions, puis l'exposer dans {WORKFLOW} avec env: {name}: ${{{{ secrets.{name} }}}}.")
    else:
        text = f"La variable {name} n'est pas définie dans le job : l'ajouter au bloc env: du job dans {WORKFLOW}."
    if match[2]:
        text += f" Si elle est facultative, écrire ${{{name}:-}} dans le script de l'étape."
    where = location(evidence)
    if where:
        text += f" Elle est lue par {where[0]}, ligne {where[1]}."
    return text, f"git grep -n {name}"


def test_failure(evidence, test):
    if not TEST_ID.fullmatch(test or ""):
        named = TEST_ID.search(evidence)
        test = named[0] if named else None
    subject = test or "Le test en échec"
    command = f"python -m pytest {test} -q" if test else "python -m pytest -q"
    where = location(evidence)
    check = re.search(rf" · assert ({OPERAND}) (==|!=) ({OPERAND})(?: · |$)", evidence)
    error = re.search(r" · ([A-Z]\w*(?:Error|Exception))(?:: ('[\w.-]{1,40}'|[\w.-]{1,40}))?(?: · |$)", evidence)
    if check:
        left, operator, right = check[1], check[2], check[3]
        text = (f"{subject} obtient {left} au lieu de {right} attendu" if operator == "==" else
                f"{subject} obtient {left}, valeur que le test interdit")
        if where:
            text += f" ({where[0]}, ligne {where[1]})"
        return (text + ". Rejouer ce test, puis corriger le code testé ; si ce nouveau résultat est voulu, "
                "mettre à jour la valeur attendue dans le test.", command)
    if error:
        name = error[1] + (f" {error[2]}" if error[2] else "")
        hint = HINTS.get(error[1])
        if where and "test" not in where[0]:
            text = f"{where[0]}, ligne {where[1]}, lève {name} pendant {test or 'le test'} : corriger ce code"
        else:
            text = f"{subject} lève {name} : rejouer le test pour lire la trace, puis corriger le code qui la lève"
        return text + (f" ; {hint}." if hint else "."), command
    if test and re.search(r" · AssertionError: ", evidence):
        files = named_failures(evidence)[1]
        wrong = f"les fichiers qu'il nomme ({', '.join(files[:5])}{'…' if len(files) > 5 else ''})" if files else "le fichier ou le code qu'il nomme"
        return f"{test} écrit lui-même ce qui ne va pas dans le message cité : corriger {wrong}, puis rejouer ce test.", command
    if test:
        return f"Rejouer {test} pour lire l'assertion complète, puis corriger le code testé ou la valeur attendue.", command
    return None


def build(evidence, root):
    if re.search(r"No matching distribution|satisfies the requirement|Cannot install|No module named", evidence):
        found = dependency(evidence, root)
        return (f"Pendant la construction de l'image (RUN pip install), {found[0][0].lower()}{found[0][1:]}",
                BUILD_COMMAND) if found else None
    parse = re.search(r"dockerfile parse error on line (\d+): unknown instruction: (\w+)", evidence, re.I)
    if parse:
        guess = difflib.get_close_matches(parse[2].upper(), INSTRUCTIONS, n=1, cutoff=0.6)
        return (f"Dockerfile, ligne {parse[1]} : l'instruction {parse[2]} est inconnue"
                + (f", la remplacer par {guess[0]}." if guess else "."), BUILD_COMMAND)
    dockerfile = re.search(r"open (Dockerfile[\w.-]*): no such file", evidence)
    if dockerfile:
        return (f"Le fichier {dockerfile[1]} demandé à docker build n'existe pas : corriger l'option -f de la "
                "commande ou ajouter ce fichier au dépôt.", BUILD_COMMAND)
    missing = re.search(rf"\"/?({PATH})\": not found|stat ({PATH}): file does not exist", evidence)
    if missing:
        path = missing[1] or missing[2]
        text = f"Le Dockerfile copie {path}, absent du contexte de construction"
        if (Path(root) / path).exists():
            if ignored(path, root):
                rules = f"!{path}/ et !{path}/**" if (Path(root) / path).is_dir() else f"!{path}"
                text += f" : ce chemin est exclu par .dockerignore, y ajouter {rules}"
            else:
                text += f" : vérifier qu'il est commité (git add {path})"
        elif near := nearest(path, root):
            text += f" : le dépôt contient {near}, corriger le chemin de l'instruction COPY"
        else:
            text += " : ajouter ce fichier au dépôt ou retirer l'instruction COPY"
        return text + ".", BUILD_COMMAND
    image = re.search(r"(?:docker\.io/)?(?:library/)?([\w.-]+(?:/[\w.-]+)?:[\w.-]+): not found", evidence)
    if image:
        current = re.search(r"^FROM\s+(\S+)", read(root, "Dockerfile"), re.M)
        text = f"L'image de base {image[1]} est introuvable sur le registre : corriger la ligne FROM du Dockerfile"
        if current and current[1] != image[1]:
            text += f" (la copie locale utilise {current[1]})"
        return text + ".", f"docker pull {current[1] if current else image[1]}"
    return None


def deployment(evidence, root, last_healthy):
    workflow = read(root, WORKFLOW)
    container = re.search(r'container name "/([\w.-]+)" is already in use', evidence)
    port = re.search(r"Bind for [\d.:\[\]]*:(\d+) failed: port is already allocated", evidence)
    image = re.search(r"(?:pull access denied for |No such image: |Unable to find image ')([\w./-]+(?::[\w.-]+)?)", evidence)
    if container:
        name = container[1]
        found = (f"Un conteneur {name} reste d'un déploiement précédent sur le runner : ajouter "
                 f"docker rm -f {name} || true avant docker run dans {WORKFLOW}, ou démarrer avec --rm.",
                 f"docker rm -f {name}")
    elif port:
        found = (f"Le port {port[1]} est déjà occupé sur la machine de déploiement : arrêter le conteneur qui le "
                 "publie, ou publier la version sur un autre port.", f"docker ps --filter publish={port[1]}")
    elif image:
        tag = re.search(r"docker build[^\n]*?-t \"?([\w./:${}-]+)", workflow)
        expected = f" ({tag[1]} dans {WORKFLOW})" if tag else ""
        found = (f"L'image {image[1].rstrip('.')} est introuvable au démarrage : vérifier que l'étape de construction "
                 f"du même job produit exactement ce nom et ce tag{expected}.",
                 f"docker image ls {image[1].split(':')[0]}")
    elif re.search(r"/health|health ?check|unhealthy", evidence, re.I):
        name = re.search(r"--name ([\w.-]+)", workflow)
        name = name[1] if name else "<conteneur>"
        found = (f"La version démarre mais la sonde /health ne la déclare pas saine : lire les journaux du "
                 f"conteneur (docker logs {name}) et vérifier que l'application écoute sur le port attendu.",
                 f"docker logs {name}")
    else:
        return None
    text, command = found
    if last_healthy and SHA.fullmatch(last_healthy):
        text += f" Dernière version saine déployée : {last_healthy[:7]} ; y revenir si la correction tarde."
    return text, command


def absent_log(evidence):
    """What to do when GitHub gave no log, from the reason kept as evidence (see ci.missing_log)."""
    if "aucune connexion" in evidence:
        return ("GitHub ne donne les journaux qu'à un compte connecté, même pour un dépôt public. Connecter Git à GitHub sur ce poste avec la commande citée, "
                "ou définir DEVSEC_GITHUB_TOKEN (lecture seule) avant de lancer DevSec. Les journaux sont alors relus sans autre action.", "git credential-manager github login")
    if "pas le droit" in evidence:
        return "Vérifier que le compte connecté peut ouvrir ce dépôt. Avec un jeton, lui donner le droit Actions en lecture sur ce dépôt.", None
    if "supprimé" in evidence:
        return "GitHub efface les journaux après un délai, 90 jours par défaut. Relancer le workflow sur GitHub pour obtenir un nouveau journal.", None
    return None


def propose(category, test="", evidence="", last_healthy=None, root=ROOT):
    """Return {"text", "command", "precise"}; command is a local check to run, or None.

    `root` is None for a repository that is not this project: its files are not here, so nothing is looked up in them.
    """
    evidence = evidence or ""
    other = root is None
    root = ROOT / ".local" / "autre-depot" if other else root
    builders = {"dependency": lambda: dependency(evidence, root),
                "configuration": lambda: configuration(evidence, root),
                "test": lambda: test_failure(evidence, test),
                "unavailable": lambda: absent_log(evidence),
                "build": lambda: build(evidence, root),
                "deployment": lambda: deployment(evidence, root, last_healthy)}
    try:
        # Tests other than pytest have their own replay command.
        found = advise(category, evidence) if category == "test" and ".py::" not in evidence + test else None
        found = found or (builders[category]() if category in builders else None) or advise(category, evidence)
    except OSError:
        found = None
    if not found:
        return {"text": OTHER_DELIVERY if other and category == "deployment" else DESCRIPTIONS[category][1], "command": None, "precise": False}
    return {"text": found[0].replace(WORKFLOW, "le workflow du dépôt") if other else found[0], "command": found[1], "precise": category != "unavailable"}
