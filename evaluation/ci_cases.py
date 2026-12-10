"""Jeu de test figé du diagnostic CI (cahier des charges §33, volet DevOps).

25 exécutions GitHub Actions reconstituées : 5 échecs par famille (dépendances,
tests/code, construction Docker, déploiement/configuration) et 5 exécutions saines.
Le résultat attendu de chaque cas est écrit avant toute mesure. Les journaux
reprennent le format réel des journaux de jobs GitHub (horodatage UTC par ligne,
groupes, ##[error]) et les étapes du workflow .github/workflows/tests.yml.

Ne pas modifier un cas pour améliorer un score : ajouter un nouveau cas et
dater la nouvelle version du jeu dans evaluation/RESULTATS.md.
"""
from datetime import datetime, timedelta, timezone

VERSION = "ci-2026-12-09"
T0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

SETUP = [
    ("Set up job", ["Current runner version: '2.321.0'", "Operating System", "  Ubuntu", "  24.04.1"]),
    ("Run actions/checkout@v4", ["Syncing repository: elwafiZiad/devsec-agent",
                                 "HEAD is now at 4dec19b Adapter le délai de génération"]),
]
PYTHON = ("Run actions/setup-python@v5", ["Successfully set up CPython (3.10.16)"])
INSTALL = "Installer les dépendances"
TEST = "Tester le prototype"
BUILD = "Construire la version testée"
DEPLOY = "Déployer sur le runner de test"
HEALTH = "Vérifier la santé de l’application"
EXIT_1 = "##[error]Process completed with exit code 1."

INSTALL_OK = ["##[group]Run python -m pip install -r requirements.txt", "Collecting fastapi==0.115.14",
              "Successfully installed fastapi-0.115.14 httpx-0.27.2 pydantic-2.9.2", "##[endgroup]"]
TEST_OK = ["##[group]Run python -m pytest -q", "........................................ [ 47%]",
           "............................................ [100%]", "84 passed in 101.24s (0:01:41)"]
BUILD_OK = ["#1 [internal] load build definition from Dockerfile", "#9 exporting to image",
            "#9 naming to docker.io/library/devsec-demo:4dec19b done"]
DEPLOY_OK = ["0c5f1e6a2b8d9f3e4a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f"]
HEALTH_OK = ["healthy"]


def tests_job(conclusion="success", install=None, test=None):
    """install/test: lignes de l'étape ; None = étape réussie standard."""
    steps = SETUP + [PYTHON]
    install_failed = install is not None
    steps = [(name, "success", lines) for name, lines in steps]
    steps.append((INSTALL, "failure" if install_failed else "success", install or INSTALL_OK))
    if install_failed:
        steps.append((TEST, "skipped", []))
    else:
        steps.append((TEST, "failure" if test is not None else "success", test or TEST_OK))
    return {"name": "tests", "conclusion": conclusion, "steps": steps}


def deploy_job(build=None, deploy=None, health=None, conclusion=None):
    steps = [(name, "success", lines) for name, lines in SETUP]
    failed = False
    for name, lines, ok in ((BUILD, build, BUILD_OK), (DEPLOY, deploy, DEPLOY_OK), (HEALTH, health, HEALTH_OK)):
        if failed:
            steps.append((name, "skipped", []))
        elif lines is not None:
            steps.append((name, "failure", lines))
            failed = True
        else:
            steps.append((name, "success", ok))
    return {"name": "deploy-test", "conclusion": conclusion or ("failure" if failed else "success"), "steps": steps}


def skipped_deploy():
    return {"name": "deploy-test", "conclusion": "skipped", "steps": []}


def case(id, family, description, jobs, expected):
    return {"id": id, "family": family, "description": description, "jobs": jobs, "expected": expected}


def expect(category, job, step, key):
    return {"category": category, "job": job, "step": step, "key": key}


CASES = [
    # --- Dépendances -------------------------------------------------------------------------
    case("DEP-1", "dependances", "Version de dépendance inexistante sur PyPI",
         [tests_job("failure", install=[
             "##[group]Run python -m pip install -r requirements.txt",
             "Collecting fastapi==9.9.9 (from -r requirements.txt (line 1))",
             "ERROR: Could not find a version that satisfies the requirement fastapi==9.9.9 "
             "(from versions: 0.1.17, 0.115.14, 0.115.15)",
             "ERROR: No matching distribution found for fastapi==9.9.9", EXIT_1]), skipped_deploy()],
         expect("dependency", "tests", INSTALL, "fastapi")),
    case("DEP-2", "dependances", "Module importé par les tests mais absent de requirements.txt",
         [tests_job("failure", test=[
             "##[group]Run python -m pytest -q",
             "==================================== ERRORS ====================================",
             "______________________ ERROR collecting tests/test_api.py ______________________",
             "ImportError while importing test module '/home/runner/work/devsec-agent/devsec-agent/tests/test_api.py'.",
             "tests/test_api.py:3: in <module>",
             "    import jwt",
             "E   ModuleNotFoundError: No module named 'jwt'",
             "=========================== short test summary info ============================",
             "ERROR tests/test_api.py",
             "!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!",
             EXIT_1]), skipped_deploy()],
         expect("dependency", "tests", TEST, "jwt")),
    case("DEP-3", "dependances", "Conflit de versions entre dépendances figées",
         [tests_job("failure", install=[
             "##[group]Run python -m pip install -r requirements.txt",
             "Collecting fastapi==0.115.14",
             "INFO: pip is looking at multiple versions of fastapi to determine which version is compatible.",
             "ERROR: Cannot install -r requirements.txt (line 1) and pydantic==1.10.13 because these package "
             "versions have conflicting dependencies.",
             "",
             "The conflict is caused by:",
             "    The user requested pydantic==1.10.13",
             "    fastapi 0.115.14 depends on pydantic!=1.8, !=1.8.1, !=2.0.0, !=2.0.1, !=2.1.0, <3.0.0 and >=1.7.4",
             "ERROR: ResolutionImpossible: for help visit "
             "https://pip.pypa.io/en/latest/topics/dependency-resolution/#dealing-with-dependency-conflicts",
             EXIT_1]), skipped_deploy()],
         expect("dependency", "tests", INSTALL, "pydantic")),
    case("DEP-4", "dependances", "Nom de paquet mal orthographié",
         [tests_job("failure", install=[
             "##[group]Run python -m pip install -r requirements.txt",
             "ERROR: Could not find a version that satisfies the requirement scikit-lern==1.5.2 (from versions: none)",
             "ERROR: No matching distribution found for scikit-lern==1.5.2", EXIT_1]), skipped_deploy()],
         expect("dependency", "tests", INSTALL, "scikit-lern")),
    case("DEP-5", "dependances", "Module manquant à l'exécution d'un script, hors pytest",
         [tests_job("failure", test=[
             "##[group]Run python -m pytest -q",
             "Traceback (most recent call last):",
             '  File "/home/runner/work/devsec-agent/devsec-agent/devsec/anomalies.py", line 6, in <module>',
             "    from sklearn.ensemble import IsolationForest",
             "ModuleNotFoundError: No module named 'sklearn'", EXIT_1]), skipped_deploy()],
         expect("dependency", "tests", TEST, "sklearn")),

    # --- Tests / code ------------------------------------------------------------------------
    case("TST-1", "tests", "Assertion numérique d'un test de règle",
         [tests_job("failure", test=[
             "##[group]Run python -m pytest -q",
             "..................F.................... [100%]",
             "=================================== FAILURES ===================================",
             "_______________________________ test_threshold ________________________________",
             "E       assert 4 == 5",
             "=========================== short test summary info ============================",
             "FAILED tests/test_r1.py::test_threshold - assert 4 == 5",
             "1 failed, 83 passed in 98.10s (0:01:38)", EXIT_1]), skipped_deploy()],
         expect("test", "tests", TEST, "tests/test_r1.py::test_threshold")),
    case("TST-2", "tests", "Code HTTP inattendu dans un test d'API",
         [tests_job("failure", test=[
             "##[group]Run python -m pytest -q",
             "E       AssertionError: assert 200 == 429",
             "E        +  where 200 = <Response [200]>.status_code",
             "FAILED tests/test_pipeline.py::test_login_rate_limit - AssertionError: assert 200 == 429",
             "1 failed, 83 passed in 97.55s (0:01:37)", EXIT_1]), skipped_deploy()],
         expect("test", "tests", TEST, "tests/test_pipeline.py::test_login_rate_limit")),
    case("TST-3", "tests", "Test en échec dont la sortie capturée contient un message pip (piège)",
         [tests_job("failure", test=[
             "##[group]Run python -m pytest -q",
             "=================================== FAILURES ===================================",
             "__________________ test_resync_enriches_existing_incident ____________________",
             "----------------------------- Captured stdout call -----------------------------",
             "ERROR: No matching distribution found for absent-lib",
             "E       AssertionError: assert 'unavailable' == 'dependency'",
             "FAILED tests/test_ci.py::test_resync_enriches_existing_incident - AssertionError: "
             "assert 'unavailable' == 'dependency'",
             "1 failed, 83 passed in 99.02s (0:01:39)", EXIT_1]), skipped_deploy()],
         expect("test", "tests", TEST, "tests/test_ci.py::test_resync_enriches_existing_incident")),
    case("TST-4", "tests", "Exception non prévue levée par le code testé",
         [tests_job("failure", test=[
             "##[group]Run python -m pytest -q",
             "E       KeyError: 'sha'",
             "devsec/deployments.py:30: KeyError",
             "FAILED tests/test_deployments.py::test_failed_deployment_is_listed - KeyError: 'sha'",
             "1 failed, 83 passed in 96.70s (0:01:36)", EXIT_1]), skipped_deploy()],
         expect("test", "tests", TEST, "tests/test_deployments.py::test_failed_deployment_is_listed")),
    case("TST-5", "tests", "Plusieurs tests en échec : le premier doit être cité",
         [tests_job("failure", test=[
             "##[group]Run python -m pytest -q",
             "FAILED tests/test_r4.py::test_night_shift_allowed - assert 1 == 0",
             "FAILED tests/test_r4.py::test_unknown_schedule - AssertionError: assert 'Horaire inconnu' in ''",
             "2 failed, 82 passed in 99.80s (0:01:39)", EXIT_1]), skipped_deploy()],
         expect("test", "tests", TEST, "tests/test_r4.py::test_night_shift_allowed")),

    # --- Construction Docker -----------------------------------------------------------------
    case("BLD-1", "docker", "Fichier copié absent du contexte de construction",
         [tests_job(), deploy_job(build=[
             "##[group]Run docker build --label \"org.opencontainers.image.revision=$GITHUB_SHA\" -t ...",
             "#7 [4/5] COPY devsec devsec",
             "#8 [5/5] COPY models/http-if-v3.pkl devsec/models/",
             "#8 ERROR: failed to calculate checksum of ref 0b8f: \"/models/http-if-v3.pkl\": not found",
             "ERROR: failed to solve: failed to compute cache key: failed to calculate checksum of ref "
             "0b8f: \"/models/http-if-v3.pkl\": not found", EXIT_1])],
         expect("build", "deploy-test", BUILD, "http-if-v3.pkl")),
    case("BLD-2", "docker", "Installation des dépendances en échec pendant la construction de l'image",
         [tests_job(), deploy_job(build=[
             "##[group]Run docker build --label \"org.opencontainers.image.revision=$GITHUB_SHA\" -t ...",
             "#6 [3/5] RUN pip install --no-cache-dir -r requirements.txt",
             "#6 12.31 ERROR: No matching distribution found for numpy==9.0.0",
             "#6 ERROR: process \"/bin/sh -c pip install --no-cache-dir -r requirements.txt\" did not complete "
             "successfully: exit code: 1",
             "ERROR: failed to solve: process \"/bin/sh -c pip install --no-cache-dir -r requirements.txt\" "
             "did not complete successfully: exit code: 1", EXIT_1])],
         expect("build", "deploy-test", BUILD, "numpy")),
    case("BLD-3", "docker", "Image de base inexistante",
         [tests_job(), deploy_job(build=[
             "##[group]Run docker build --label \"org.opencontainers.image.revision=$GITHUB_SHA\" -t ...",
             "#2 [internal] load metadata for docker.io/library/python:3.99-slim",
             "#2 ERROR: docker.io/library/python:3.99-slim: not found",
             "ERROR: failed to solve: python:3.99-slim: failed to resolve source metadata for "
             "docker.io/library/python:3.99-slim: docker.io/library/python:3.99-slim: not found", EXIT_1])],
         expect("build", "deploy-test", BUILD, "python:3.99-slim")),
    case("BLD-4", "docker", "Instruction inconnue dans le Dockerfile",
         [tests_job(), deploy_job(build=[
             "##[group]Run docker build --label \"org.opencontainers.image.revision=$GITHUB_SHA\" -t ...",
             "#1 [internal] load build definition from Dockerfile",
             "Dockerfile:4",
             "--------------------",
             "   4 | >>> RUNN pip install --no-cache-dir -r requirements.txt",
             "--------------------",
             "ERROR: failed to solve: dockerfile parse error on line 4: unknown instruction: RUNN", EXIT_1])],
         expect("build", "deploy-test", BUILD, "RUNN")),
    case("BLD-5", "docker", "Fichier exclu par .dockerignore (constructeur classique)",
         [tests_job(), deploy_job(build=[
             "##[group]Run docker build --label \"org.opencontainers.image.revision=$GITHUB_SHA\" -t ...",
             "Step 5/9 : COPY evaluation evaluation",
             "COPY failed: file not found in build context or excluded by .dockerignore: stat evaluation: "
             "file does not exist", EXIT_1])],
         expect("build", "deploy-test", BUILD, "evaluation")),

    # --- Déploiement / configuration ---------------------------------------------------------
    case("CFG-1", "deploiement_configuration", "Variable d'environnement absente, levée dans un test",
         [tests_job("failure", test=[
             "##[group]Run python -m pytest -q",
             "E       RuntimeError: Missing environment variable: DEVSEC_LLM_MODEL",
             "devsec/explanations.py:12: RuntimeError",
             "ERROR tests/test_explanations.py::test_local_explanation - RuntimeError: Missing environment "
             "variable: DEVSEC_LLM_MODEL",
             "1 error, 83 passed in 98.32s (0:01:38)", EXIT_1]), skipped_deploy()],
         expect("configuration", "tests", TEST, "DEVSEC_LLM_MODEL")),
    case("CFG-2", "deploiement_configuration", "Variable shell non définie dans une étape",
         [tests_job("failure", install=[
             "##[group]Run python -m pip install -r requirements.txt --index-url \"$PIP_MIRROR\"",
             "/home/runner/work/_temp/6f1d2c3b-4a5e.sh: line 1: PIP_MIRROR: unbound variable", EXIT_1]),
          skipped_deploy()],
         expect("configuration", "tests", INSTALL, "PIP_MIRROR")),
    case("DPL-1", "deploiement_configuration", "La sonde /health ne confirme pas la version déployée",
         [tests_job(), deploy_job(health=[
             "##[group]Run for i in {1..20}; do",
             "starting", "starting", "unhealthy",
             "La sonde HTTP /health ne confirme pas la disponibilité de la version.", EXIT_1])],
         expect("deployment", "deploy-test", HEALTH, "/health")),
    case("DPL-2", "deploiement_configuration", "Nom de conteneur déjà utilisé sur le runner",
         [tests_job(), deploy_job(deploy=[
             "##[group]Run docker run -d --name devsec-stage \"devsec-demo:$GITHUB_SHA\"",
             "docker: Error response from daemon: Conflict. The container name \"/devsec-stage\" is already in "
             "use by container \"9f2c\". You have to remove (or rename) that container to be able to reuse that name.",
             "See 'docker run --help'.", EXIT_1])],
         expect("deployment", "deploy-test", DEPLOY, "devsec-stage")),
    case("DPL-3", "deploiement_configuration", "Image introuvable au moment du démarrage",
         [tests_job(), deploy_job(deploy=[
             "##[group]Run docker run -d --name devsec-stage \"devsec-demo:$GITHUB_SHA\"",
             "Unable to find image 'devsec-demo:4dec19bf' locally",
             "docker: Error response from daemon: pull access denied for devsec-demo, repository does not exist "
             "or may require 'docker login': denied: requested access to the resource is denied.",
             "See 'docker run --help'.", EXIT_1])],
         expect("deployment", "deploy-test", DEPLOY, "devsec-demo")),

    # --- Exécutions saines : aucun diagnostic attendu ----------------------------------------
    case("OK-1", "saines", "Tests et déploiement réussis", [tests_job(), deploy_job()], None),
    case("OK-2", "saines", "Pull request : tests réussis, déploiement ignoré", [tests_job(), skipped_deploy()], None),
    case("OK-3", "saines", "Tests réussis avec avertissements de dépréciation",
         [tests_job(test=["##[group]Run python -m pytest -q", "84 passed, 1 warning in 108.73s (0:01:48)",
                          "DeprecationWarning: The anyio.abc.BlockingPortal alias is deprecated"]), deploy_job()],
         None),
    case("OK-4", "saines", "Installation avec message pip non bloquant",
         [tests_job(install=["##[group]Run python -m pip install -r requirements.txt",
                             "WARNING: You are using pip version 21.2.3; however, version 26.3 is available.",
                             "Successfully installed fastapi-0.115.14"]), deploy_job()], None),
    case("OK-5", "saines", "Tests et déploiement réussis sur un commit de documentation",
         [tests_job(), deploy_job()], None),
]


def materialize(index, spec):
    """Construit la réponse GitHub simulée (run, jobs avec bornes d'étapes, journaux) d'un cas."""
    run_id = 900000 + index
    start = T0 + timedelta(hours=index)
    jobs, logs = [], {}
    for job_number, job in enumerate(spec["jobs"]):
        job_id = run_id * 10 + job_number
        lines, steps = [], []
        for step_number, (name, conclusion, step_lines) in enumerate(job["steps"]):
            begin = start + timedelta(minutes=job_number * 5, seconds=step_number * 10)
            step = {"name": name, "conclusion": conclusion, "number": step_number + 1}
            if conclusion != "skipped":
                step["started_at"] = begin.strftime("%Y-%m-%dT%H:%M:%SZ")
                step["completed_at"] = (begin + timedelta(seconds=9)).strftime("%Y-%m-%dT%H:%M:%SZ")
                for offset, text in enumerate(step_lines):
                    at = begin + timedelta(milliseconds=100 + 50 * offset)
                    lines.append(at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond:06d}0Z {text}")
            steps.append(step)
        jobs.append({"id": job_id, "name": job["name"], "conclusion": job["conclusion"], "steps": steps})
        logs[job_id] = "\n".join(lines)
    failed = any(job["conclusion"] == "failure" for job in jobs)
    run = {"id": run_id, "run_attempt": 1, "head_branch": "main", "head_sha": f"{index:02d}" * 20,
           "updated_at": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "conclusion": "failure" if failed else "success"}
    return run, jobs, logs
