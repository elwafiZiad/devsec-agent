"""What the files of the failed repository add to its log. Read-only requests, for one situation: a missing Python module.

The log says that a module is missing, not whether the project already asks for it. When a requirements file names the package
and the job never installed that file, the correction is one line of the workflow, not a new dependency. The versions written in
that file may refuse the Python of the job: PyPI says so for each of them. Private repositories are never described to PyPI.
"""
import logging
import re

import httpx

from .ci_fixes import Job, accepts, distribution, nearest_python, numbers

FILE = re.compile(r"[\w.-]*requirements[\w.-]*\.txt")
INSTALLED = re.compile(r"(?:-r|--requirement)[ =]?(?:\./)?([\w./-]+\.txt)")
MISSING = re.compile(r"No module named '(\w+)")
PINNED = re.compile(r"\s*([A-Za-z0-9][\w.-]*)(?:\[[\w, -]+\])?\s*==\s*(\d[\w.!+-]*)\s*(?:#.*)?")
MOST = 6  # Files read for one failure.
MOST_PINS = 40  # Packages asked about to PyPI.
PYPI = "https://pypi.org/pypi"


def installed_files(log):
    """Requirements files that a command of the job gave to pip."""
    return sorted(set(INSTALLED.findall(log)))


def setting(log, step, job):
    """What the job says of its Python: its version, and the command that opens its virtual environment."""
    context = Job(log, step, job)
    return {"python": context.python, "activation": context.activation}


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def names(text):
    return {canonical(found[1]) for line in text.splitlines() if (found := re.match(r"\s*([A-Za-z0-9][\w.-]*)", line))}


def declaring(client, api, sha, headers, package):
    """{name: text} of the requirements files at the root of the repository, at that commit, that name the package."""
    listing = client.get(api + "/contents/", headers=headers, params={"ref": sha}, follow_redirects=True)
    listing.raise_for_status()
    files = [item["name"] for item in listing.json() if item.get("type") == "file" and FILE.fullmatch(item["name"])]
    found = {}
    for name in sorted(files)[:MOST]:
        answer = client.get(f"{api}/contents/{name}", headers={**headers, "Accept": "application/vnd.github.raw+json"}, params={"ref": sha}, follow_redirects=True)
        answer.raise_for_status()
        if canonical(package) in names(answer.text):
            found[name] = answer.text
    return found


def python_limits(client, text):
    """[(package, version, « >=3.12 »)] for the exact versions of a requirements file. None when PyPI did not answer."""
    limits = []
    for name, version in [found.groups() for line in text.splitlines() if (found := PINNED.fullmatch(line))][:MOST_PINS]:
        try:
            answer = client.get(f"{PYPI}/{name}/{version}/json", timeout=5, follow_redirects=True)
            if answer.status_code == 404:
                continue  # Published elsewhere, or withdrawn.
            answer.raise_for_status()
            limits.append((name, version, answer.json()["info"]["requires_python"] or ""))
        except (httpx.HTTPError, ValueError, TypeError, KeyError) as error:
            logging.warning("PyPI non lu (%s), version de Python non vérifiée", type(error).__name__)
            return None
    return limits


def python_advice(limits, python):
    """What to add to the advice when the file refuses the Python of the job."""
    if not python:
        return ""
    if limits is None:
        return f" Vérifier d’abord que les versions de ce fichier acceptent Python {python}, celui du job."
    refusing = [(name, version, spec) for name, version, spec in limits if not accepts(spec, numbers(python)[:2])]
    if not refusing:
        return ""
    reasons = ", ".join(f"{name} {version} demande Python {spec}" for name, version, spec in refusing[:3])
    good = nearest_python(",".join(spec for _, _, spec in limits), python)
    return (f" Ce fichier ne s’installe pas avec Python {python}, celui du job ({reasons}) : "
            + (f"demander aussi python-version: '{good}' à actions/setup-python." if good else "aucune version de Python ne convient à tout le fichier, changer d’abord ces versions."))


def refine(client, api, run, headers, found):
    """The correction of `found`, more precise when the files of the repository explain the missing module. Never blocks an import."""
    module = MISSING.search(found["proof"])
    if not headers or found["category"] != "dependency" or not module or not found["fix"]:
        return found["fix"]
    package = distribution(module[1])
    if f"paquet {package} " not in found["fix"]["text"]:
        return found["fix"]  # Another rule spoke: the project itself, or a module that Python no longer has.
    try:
        files = {name: text for name, text in declaring(client, api, run["head_sha"], headers, package).items() if name not in found.get("requirements", ())}
    except (httpx.HTTPError, ValueError, TypeError, KeyError) as error:
        logging.warning("Fichiers du dépôt non lus (%s), correction du journal conservée", type(error).__name__)
        return found["fix"]
    if not files:
        return found["fix"]
    origin = f" (module {module[1]})" if canonical(package) != canonical(module[1]) else ""
    file, text = next(iter(files.items()))
    job, command = found.get("setting") or {"python": "", "activation": ""}, f"python -m pip install -r {file}"
    limits = python_limits(client, text) if not (run.get("repository") or {}).get("private", True) else None
    return {**found["fix"], "command": command,
            "text": f"Le paquet {package}{origin} est bien demandé par {file}, mais le job n’installe jamais ce fichier : ajouter « {job['activation']}{command} » au workflow, avant la commande en échec."
                    + python_advice(limits, job["python"])}
