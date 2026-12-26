"""Lire les pannes de n'importe quel dépôt : accès, journaux absents, jobs multiples, erreurs sans règle, explication sans IA."""
import json
import subprocess
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from devsec import ci, ci_meaning, ci_source, explanations
from devsec.ci_corrections import propose
from devsec.ci_diagnosis import DESCRIPTIONS, classify
from devsec.database import CIDiagnosis, CIExplanation, CIIncident, CIOtherJobs, CISource
from test_ci import window
from test_pipeline import config, login
from test_roles import app, login_operator

REPO, TOKEN = "YoussefElGharbaouiDevs/IA-DEV", {"Authorization": "Bearer x"}
API = f"/repos/{REPO}"


def job(number, name, step="Run pytest"):
    return {"id": number, "name": name, "conclusion": "failure", "steps": [{"name": "Set up job", "conclusion": "success"}, {"name": step, "conclusion": "failure"}]}


def journal(*lines, command="pytest -q", code=1):
    return "\n".join((f"##[group]Run {command}", command, "##[endgroup]", *lines, f"##[error]Process completed with exit code {code}."))


class GitHub:
    """One failed run: its jobs, their logs (a text, or the HTTP status of a refusal) and the files of the repository. `pypi`: Python asked by each package."""
    def __init__(self, jobs, logs, files=None, **run):
        self.jobs, self.logs, self.files, self.asked = jobs, logs, files or {}, []
        self.pypi, self.run = run.pop("pypi", {}), {"repository": {"private": False}, **run}

    def __call__(self, request):
        path = request.url.path
        self.asked.append(path.removeprefix(API))
        if request.url.host == "pypi.org":
            assert "authorization" not in request.headers  # The GitHub token never leaves GitHub.
            asked = self.pypi.get(path.split("/")[2])
            return httpx.Response(asked if isinstance(asked, int) else 200, json={"info": {"requires_python": asked}})
        if path.endswith("/runs"):
            return httpx.Response(200, json={"workflow_runs": [{"id": 90, "run_attempt": 1, "head_branch": "main", "head_sha": "b" * 40, "updated_at": "2026-11-20T18:00:10Z", **self.run}]})
        if path.endswith("/jobs"):
            return httpx.Response(200, json={"jobs": self.jobs})
        if "/contents/" in path:
            name = path.split("/contents/")[1]
            return httpx.Response(200, text=self.files[name]) if name else httpx.Response(200, json=[{"type": "file", "name": name} for name in self.files])
        log = self.logs[int(path.split("/")[-2])]
        return httpx.Response(log, json={"message": "Must have admin rights to Repository."}) if isinstance(log, int) else httpx.Response(200, text=log)

    def count(self, end):
        return sum(path.endswith(end) for path in self.asked)


@pytest.fixture
def follow(app, config):
    """Reads the repository as the CI service does; returns the page's only card."""
    with app.state.sessions.begin() as db:
        db.add(CISource(repo=REPO, workflow="", changed="2026-12-01T00:00:00Z", operator="admin"))
    api = TestClient(app)
    login(api)

    def read(github, headers=TOKEN, state=None):
        with httpx.Client(transport=httpx.MockTransport(github)) as client:
            ci.follow(client, app.state.sessions, headers, {} if state is None else state)
        return next(iter(api.get("/ci/incidents").json()["items"]), None)
    read.api, read.sessions, read.origin = api, app.state.sessions, {"Origin": config["api_url"]}
    return read


# --- Access -----------------------------------------------------------------------------------------------------------------

def test_the_git_connection_is_used_without_a_git_folder(monkeypatch, tmp_path):
    asked = []

    def run(command, **options):
        asked.append((command, options["input"], options["env"]["GIT_TERMINAL_PROMPT"]))
        return subprocess.CompletedProcess(command, 0, stdout="protocol=https\nusername=a\npassword=secret=1\n")
    monkeypatch.setattr(ci, "ROOT", tmp_path)
    monkeypatch.setattr(ci.shutil, "which", lambda _: "git")
    monkeypatch.setattr(ci.subprocess, "run", run)
    monkeypatch.delenv("DEVSEC_GITHUB_TOKEN", raising=False)
    assert ci.credentials() == {"Authorization": "Bearer secret=1"}
    assert asked[0][0] == ["git", "credential", "fill"] and "host=github.com" in asked[0][1] and asked[0][2] == "0"

    def slow(command, **_):
        raise subprocess.TimeoutExpired(command, 10)
    monkeypatch.setattr(ci.subprocess, "run", slow)
    assert ci.credentials() == {}


@pytest.mark.parametrize("status,headers,proof,advice,command", [
    (403, {}, "aucune connexion GitHub sur ce poste (HTTP 403)", "même pour un dépôt public", "git credential-manager github login"),
    (403, TOKEN, "pas le droit de le lire (HTTP 403)", "Actions en lecture", None),
    (404, TOKEN, "supprimé ou introuvable sur GitHub (HTTP 404)", "90 jours", None),
    (410, {}, "supprimé ou introuvable sur GitHub (HTTP 410)", "Relancer le workflow", None),
])
def test_the_card_says_why_a_log_is_missing(follow, monkeypatch, status, headers, proof, advice, command):
    item = follow(GitHub([job(5, "tp1")], {5: status}), headers)
    assert (item["cause"], item["job"], item["step"]) == ("Journal non lu", "tp1", "Run pytest")
    assert proof in item["evidence"] and advice in item["correction"] and item["command"] == command and item["precise"] is False
    # Nothing was read: the model is not even asked, it could only invent.
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", lambda *_: pytest.fail("modèle interrogé sans journal"))
    answer = follow.api.post("/ci/incidents/90/1/explanation", headers=follow.origin).json()
    assert answer["source"] == "fallback" and "n’a pas été lu" in answer["reason"] and "tp1" in answer["resume"]


def test_refused_logs_are_read_again_as_soon_as_github_is_reachable(follow):
    github, state = GitHub([job(5, "tp1")], {5: 403}), {}
    assert follow(github, {}, state)["cause"] == "Journal non lu"
    state["next"] = 0
    follow(github, {}, state)
    assert github.count("/logs") == 1  # Same access: the refusal would be the same. It is asked again after an hour.
    github.logs[5] = journal("E   ModuleNotFoundError: No module named 'redis'")
    time.sleep(1.1)  # Dates are kept to the second.
    item = follow(github, TOKEN, state)
    assert (item["category"], github.count("/logs")) == ("dependency", 2)
    assert follow.api.get("/ci/incidents").json()["source"]["ok"] is True


def test_anybody_signed_in_can_ask_for_a_new_reading(follow, app):
    github, state = GitHub([job(5, "tp1")], {5: 404}), {}
    follow(github, TOKEN, state)
    follow(github, TOKEN, state)
    assert github.count("/logs") == 1
    stranger = TestClient(app)
    assert stranger.post("/ci/source/read", headers=follow.origin).status_code == 401
    login_operator(stranger)
    assert stranger.post("/ci/source/read").status_code == 403
    time.sleep(1.1)
    assert stranger.post("/ci/source/read", headers=follow.origin).status_code == 202
    began = time.monotonic()
    ci.wait(follow.sessions, state, seconds=20, step=1)
    assert time.monotonic() - began < 5  # The service does not wait for the end of the minute.
    follow(github, TOKEN, state)
    assert github.count("/logs") == 2


def test_a_deleted_log_never_erases_what_was_read(follow):
    github, state = GitHub([job(5, "tp1")], {5: journal("E   ModuleNotFoundError: No module named 'redis'")}), {}
    before = follow(github, TOKEN, state)
    with follow.sessions.begin() as db:
        db.get(ci.CICorrection, (90, 1)).rules = 0  # As if the rules had changed since.
        db.get(CIDiagnosis, (90, 1)).checked_at = 0
    github.logs[5] = 410
    for _ in range(2):
        after = follow(github, TOKEN, state)
    assert (after["category"], after["evidence"]) == (before["category"], before["evidence"]) and github.count("/logs") == 2


# --- What the log says ------------------------------------------------------------------------------------------------------

def test_long_message_and_number_of_failed_tests_are_kept():
    message = "AssertionError: rubriques vides ou trop courtes : " + ", ".join(f"cas{n}.md / Besoin en une phrase" for n in range(9))
    log, step = window(f"FAILED tests/test_cadrage.py::test_sections_are_filled - {message}", "FAILED tests/test_cadrage.py::test_one - assert 0 == 1", "2 failed, 35 passed in 3.54s")
    category, test, proof = classify(log, step)
    assert (category, test) == ("test", "tests/test_cadrage.py::test_sections_are_filled")
    assert "rubriques vides ou trop courtes : cas0.md" in proof and proof.endswith("… (aussi cas5.md, cas6.md, cas7.md, cas8.md) · 2 tests en échec dans cette étape (aussi test_one)")
    assert "corriger les fichiers qu'il nomme (cas0.md, cas1.md, cas2.md, cas3.md, cas4.md…)" in propose(category, test, proof)["text"]
    secret, step = window("FAILED tests/test_x.py::test_a - ValueError: token=ghp_0123456789abcdefghij refusé")
    assert "ghp_" not in classify(secret, step)[2]


@pytest.mark.parametrize("command,lines,proof", [
    ("rake test", ("1) Error:", "FormattingTest#test_next_9:", "ParseError: Invalid next"), "1) Error: · FormattingTest#test_next_9 : ParseError: Invalid next"),
    ("vendor/bin/phpunit", ("There was 1 failure:", "", "1) UserAgentTest::collisions", "link-check collided with backlink-check"),
     "There was 1 failure: · 1) UserAgentTest::collisions : link-check collided with backlink-check"),
    ("npm test", ("14 passing (2s)", "1 failing", "", "1) Tray icon", "creates the icon:", "Error: EBUSY: resource busy or locked", "at unlinkSync (node:fs:1883:3)"),
     "1 failing · 1) Tray icon : creates the icon : Error: EBUSY: resource busy or locked"),
    ("npm test", ("FAIL src/bot.test.ts", "● Console", "● screenshot › bot can save", "", "expect(received).toBe(expected)"),
     "FAIL src/bot.test.ts · screenshot › bot can save : expect(received).toBe(expected)"),
    ("go test ./...", ("--- FAIL: TestLoad (0.86s)", "crontab_test.go:199:", "Error Trace: crontab_test.go:199", "Error: Received unexpected error:", "exec: \"crontab.exe\": not on the disk", "Test: TestLoad", "FAIL"),
     "--- FAIL: TestLoad (0.86s) · Received unexpected error : exec: \"crontab.exe\": not on the disk"),
    ("go test -v ./...", ("=== RUN TestOther", "other_test.go:4: want 1", "=== RUN TestResize", "map_test.go:9: started", "map_test.go:97: value was not found", "--- FAIL: TestResize (6.57s)"),
     "--- FAIL: TestResize (6.57s) · map_test.go:97: value was not found"),
    ("python -m unittest", ("ERROR: test_whitelist (tests.test_count.TestCount)", "-----", "Traceback (most recent call last):", 'File "validate.py", line 8, in check', "kb.ValidateError: whitelist.txt is empty", "Ran 198 tests in 53.313s", "FAILED (errors=1)"),
     "FAILED (errors=1) · ERROR: test_whitelist (tests.test_count.TestCount) : kb.ValidateError: whitelist.txt is empty"),
    ("flutter analyze", ("info • old call • lib/a.dart:1:1 • deprecated", "info • older call • lib/b.dart:2:3 • deprecated", "2 issues found. (ran in 4s)"),
     "2 issues found. (ran in 4s) · info • old call • lib/a.dart:1:1 • deprecated"),
    ("phpstan analyse", ("------ ------", "Line   Spinner.php", "------ ------", "92     Closure invoked with 1 parameter,", "zero required.", "------ ------", "[ERROR] Found 1 error"),
     "[ERROR] Found 1 error · Spinner.php:92 : Closure invoked with 1 parameter, zero required."),
    ("pre-commit run -a", ("check json....Passed", "- hook id: check-json", "black....Failed", "- hook id: black", "- files were modified by this hook", "", "reformatted cache.py"), "contrôle « black » : reformatted cache.py"),
    ("make", ("a.o: in function `f':", "a.cc:(.text+0x13): multiple definition of `f()'", "collect2: error: ld returned 1 exit status"), "multiple definition of `f()'"),
])
def test_a_heading_or_a_count_is_completed_with_the_first_real_error(command, lines, proof):
    log = "\n".join(f"2026-11-20T18:00:0{min(9, n)}.0000000Z {line}" for n, line in enumerate(journal(*lines, command=command).split("\n")))
    step = {"started_at": "2026-11-20T18:00:00Z", "completed_at": "2026-11-20T18:00:10Z"}
    assert proof in classify(log, step)[2]


@pytest.mark.parametrize("lines,category,proof", [
    (("Checking", "Error: Can not upsert crawler", "make: *** [Makefile:27: crawl] Error 1"), "located", "Ligne 5 · Error: Can not upsert crawler"),
    (("Version Pattern: ^## v", "Please update the notes"), "unknown", "Ligne 5 · Please update the notes · dernière ligne affichée. La commande « ./verifier » s’arrête avec le code 3"),
    ((), "unknown", "La commande « ./verifier » s’arrête avec le code 3, sans message d’erreur reconnu."),
])
def test_an_error_without_a_rule_is_still_shown(follow, lines, category, proof):
    item = follow(GitHub([job(5, "notes", "Run ./verifier")], {5: journal(*lines, command="./verifier", code=3)}))
    assert item["category"] == category and item["evidence"].startswith(proof)
    assert item["cause"] == DESCRIPTIONS[category][0] and item["meaning"] == ci_meaning.MEANINGS[category]


def test_every_failed_job_is_described(follow):
    jobs = [job(1, "test (3.10)"), job(2, "test (3.12)"), job(3, "lint", "Run black"), job(4, "docs", "Run make html"), {"id": 9, "name": "ok", "conclusion": "success", "steps": []}]
    github = GitHub(jobs, {1: journal("FAILED tests/test_a.py::test_one - assert 1 == 2"), 3: journal("would reformat src/app.py", command="black --check src"), 4: 500})
    item = follow(github)
    assert (item["job"], item["category"]) == ("test (3.10)", "test")
    others = {other["job"]: other for other in item["others"]}
    assert set(others) == {"test (3.12)", "lint", "docs"} and github.count("/2/logs") == 0  # Same job on another version: not read twice.
    assert others["test (3.12)"]["category"] == "same"
    assert others["lint"]["cause"] == "Code refusé par un contrôle" and "src/app.py" in others["lint"]["evidence"]
    assert others["docs"]["category"] == "unread"  # A log that fails to come never blocks the others.


def test_without_a_connection_the_other_jobs_are_only_named(follow):
    github = GitHub([job(1, "test"), job(2, "lint")], {1: 403, 2: 403})
    item = follow(github, {})
    assert [other["category"] for other in item["others"]] == ["unread"] and github.count("/logs") == 1


def test_a_run_without_any_job_points_at_the_workflow_file(follow):
    item = follow(GitHub([], {}, path=".github/workflows/ci.yml"))
    assert item["category"] == "configuration" and "fichier de workflow .github/workflows/ci.yml" in item["evidence"]
    assert item["command"] == "actionlint .github/workflows/ci.yml" and "n’a lancé aucun job" in item["meaning"]
    odd = ci.refused_workflow({"path": "x.yml; rm -rf /"})
    assert odd["fix"]["command"] == "actionlint" and "rm" not in odd["proof"]


# --- The files of the repository --------------------------------------------------------------------------------------------

INSTALL = "##[group]Run python -m venv .venv && . .venv/bin/activate && pip install pandas pytest\nshell: bash\n##[endgroup]\nSuccessfully installed pandas-2.2.3\n"
MISSING = journal("src/prepare.py:4: in <module>", "    import yaml", "E   ModuleNotFoundError: No module named 'yaml'", "ERROR tests/test_tp5.py")


def test_the_requirements_file_that_the_job_forgets_is_named(follow):
    files = {"README.md": "PyYAML", "requirements.txt": "pandas==2.2.3\n", "requirements-tp5.txt": "# suivi\nPyYAML==6.0.4\nmlflow==3.18.0\n"}
    github = GitHub([job(5, "tp1")], {5: INSTALL + MISSING}, files)
    item = follow(github)
    assert "PyYAML (module yaml) est bien demandé par requirements-tp5.txt" in item["correction"] and "n’installe jamais ce fichier" in item["correction"]
    assert item["command"] == "python -m pip install -r requirements-tp5.txt" and "README.md" not in str(github.asked)
    assert "importe le module yaml" in item["meaning"] and "Python" not in item["correction"].partition("en échec.")[2]


# The versions of IA-DEV, and what PyPI answered for them on 25 December 2026.
TP5, ASKED = "numpy==2.5.5\npandas==3.1.1  # calcul\nPyYAML==6.0.4\ndvc[s3]==3.67.1\nlocal>=1\n", {"numpy": ">=3.12", "pandas": ">=3.11", "PyYAML": ">=3.10", "dvc": None}
ON_311 = "pythonLocation: /opt/hostedtoolcache/Python/3.11.14/x64\n" + INSTALL + MISSING.replace("pytest -q", ". .venv/bin/activate && pytest -q")


@pytest.mark.parametrize("pypi,private,wanted", [
    (ASKED, False, "ne s’installe pas avec Python 3.11, celui du job (numpy 2.5.5 demande Python >=3.12) : demander aussi python-version: '3.12'"),
    ({**ASKED, "numpy": ">=3.11"}, False, None), ({**ASKED, "numpy": 404}, False, None), ({**ASKED, "numpy": ">=3.12", "dvc": "<3.12"}, False, "aucune version de Python ne convient"),
    ({**ASKED, "numpy": 503}, False, "Vérifier d’abord que les versions de ce fichier acceptent Python 3.11"), (ASKED, True, "Vérifier d’abord que les versions de ce fichier acceptent Python 3.11"),
])
def test_the_forgotten_file_is_compared_with_the_python_of_the_job(follow, pypi, private, wanted):
    github = GitHub([job(5, "tp1")], {5: ON_311}, {"requirements-tp5.txt": TP5}, pypi=pypi, repository={"private": private})
    correction = follow(github)["correction"]
    assert "ajouter « . .venv/bin/activate && python -m pip install -r requirements-tp5.txt » au workflow" in correction
    assert wanted in correction if wanted else correction.endswith("avant la commande en échec.")
    assert private is not any(path.startswith("/pypi/") for path in github.asked) and "local" not in str(github.asked)


@pytest.mark.parametrize("log,files,wanted", [
    (INSTALL + MISSING, {"requirements.txt": "pandas\n"}, "la commande pip install du workflow"),
    (INSTALL.replace("pandas pytest", "-r requirements.txt") + MISSING, {"requirements.txt": "PyYAML\n"}, "l'ajouter à requirements.txt"),
])
def test_other_missing_packages_keep_the_correction_of_the_log(follow, log, files, wanted):
    item = follow(GitHub([job(5, "tp1")], {5: log}, files))
    assert wanted in item["correction"] and item["command"] == "python -m pip install PyYAML"


def test_unreadable_files_never_block_the_import(follow):
    class Closed(GitHub):
        def __call__(self, request):
            return httpx.Response(404, json={}) if "/contents/" in request.url.path else super().__call__(request)
    assert follow(Closed([job(5, "tp1")], {5: INSTALL + MISSING}))["command"] == "python -m pip install PyYAML"


# --- The explanation --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("answer,reason,command", [
    (httpx.ConnectError("refused"), "Ollama n’est pas lancé", "ollama serve"),
    (httpx.ReadTimeout("slow"), "n’a pas répondu à temps", None),
    (httpx.Response(404, json={"error": "model not found"}), "n’est pas installé", "ollama pull qwen3:4b-instruct"),
    (httpx.Response(500, json={"error": "model requires more system memory (3.5 GiB) than is available (0.7 GiB)"}), "assez de mémoire", None),
    (httpx.Response(500, text="panne"), "HTTP 500", None),
    (httpx.Response(200, json={"done": True, "response": "illisible"}), "réponse incomplète", None),
])
def test_without_the_model_the_failure_is_explained_all_the_same(follow, monkeypatch, answer, reason, command):
    monkeypatch.delenv("DEVSEC_LLM_MODEL", raising=False)
    follow(GitHub([job(5, "tp1")], {5: MISSING}))

    def respond(_, request):
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", respond)
    told = follow.api.post("/ci/incidents/90/1/explanation", headers=follow.origin).json()
    assert told["source"] == "fallback" and reason in told["reason"] and told["command"] == command
    assert "« tp1 »" in told["resume"] and "No module named 'yaml'" in told["resume"]
    assert "importe le module yaml" in told["hypothese"] and "PyYAML" in told["recommandation"]
    with follow.sessions() as db:
        assert db.get(CIExplanation, (90, 1)) is None


def test_an_answer_is_kept_and_what_it_invents_is_removed(follow, monkeypatch):
    monkeypatch.delenv("DEVSEC_LLM_MODEL", raising=False)
    follow(GitHub([job(5, "tp1")], {5: MISSING}))
    calls = []

    def respond(_, request):
        calls.append(request)
        return httpx.Response(200, json={"done": True, "response": json.dumps({"references": ["L6"],
            "resume": "Python ne trouve pas le module yaml. Il est importé par src/prepare.py. La version 9.8.7 est requise.",
            "hypothese": "Le fichier config/absent.toml serait faux.", "recommandation": "Installer PyYAML dans le job."})})
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", respond)
    first, second = (follow.api.post("/ci/incidents/90/1/explanation", headers=follow.origin).json() for _ in range(2))
    assert first == second and len(calls) == 1
    assert first["source"] == "llm" and first["resume"] == "Python ne trouve pas le module yaml. Il est importé par src/prepare.py."
    assert "absent.toml" not in first["hypothese"] and "importe le module yaml" in first["hypothese"]
    assert first["recommandation"] == "Installer PyYAML dans le job."


def test_what_the_model_forgets_is_written_under_its_answer(follow, monkeypatch):
    """IA-DEV: three failed tests, three empty sheets, the last two beyond the point where the message is cut."""
    monkeypatch.delenv("DEVSEC_LLM_MODEL", raising=False)
    empty = ", ".join(f"{sheet}.md / {part}" for sheet in ("cas1-pharmacie", "cas2-reglement", "cas3-avis-negatifs") for part in ("Besoin en une phrase", "Utilisateur final", "Justification", "Données nécessaires", "Métrique de succès"))
    github = GitHub([job(5, "tp1")], {5: journal(f"FAILED tests/test_cadrage.py::test_sections - AssertionError: rubriques vides : {empty}", "assert not ['cas1-pharmacie.md']",
                                                "FAILED tests/test_cadrage.py::test_approche - AssertionError: cas1-pharmacie.md : cocher une approche",
                                                "FAILED tests/test_git.py::test_auteur - AssertionError: auteur inconnu", "3 failed, 35 passed in 3.54s")})
    item = follow(github)
    assert "(aussi cas2-reglement.md, cas3-avis-negatifs.md) · 3 tests en échec dans cette étape (aussi test_approche, test_auteur)" in item["evidence"]
    assert "les fichiers qu'il nomme (cas1-pharmacie.md, cas2-reglement.md, cas3-avis-negatifs.md)" in item["correction"]

    def respond(_, request):
        asked = json.loads(request.content)["prompt"]
        assert "Fichiers cités par l’erreur : cas1-pharmacie.md, cas2-reglement.md, cas3-avis-negatifs.md." in asked and "test_auteur - AssertionError: auteur inconnu" in asked
        return httpx.Response(200, json={"done": True, "response": json.dumps({"references": ["L4"], "resume": "Le test test_sections échoue : cas1-pharmacie.md a des rubriques vides.",
            "hypothese": "La fiche ne serait pas remplie, comme le dit aussi test_auteur.", "recommandation": "Remplir la fiche."})})
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", respond)
    told = follow.api.post("/ci/incidents/90/1/explanation", headers=follow.origin).json()
    assert told["complement"] == "Tests aussi en échec : test_approche. Fichiers aussi cités par l’erreur : cas2-reglement.md, cas3-avis-negatifs.md."


@pytest.mark.parametrize("said,kept", [
    ("Ajouter . .venv/bin/activate && python -m pip install -r requirements-tp  txt avant pytest.", False),  # Written by qwen3:4b-instruct on IA-DEV.
    ("Lancer python -m pip install -r requirements-tp5.txt avant pytest.", False), ("Installer requirements-tp5.txt dans le job.", False),
    ("Lancer python -m pip install -r requirements-tp5.txt avec Python 3.12.", True), ("Retirer l'import de yaml.", True),
])
def test_an_advice_taken_up_by_the_model_stays_whole(said, kept):
    advice = "Ajouter « python -m pip install -r requirements-tp5.txt » : demander aussi python-version: '3.12' à actions/setup-python."
    assert explanations.damaged(said, advice, "python -m pip install -r requirements-tp5.txt") is not kept


def test_every_cause_has_a_meaning():
    assert set(ci_meaning.MEANINGS) == set(DESCRIPTIONS)
    for category in DESCRIPTIONS:
        assert ci_meaning.meaning(category, "") == ci_meaning.MEANINGS[category]
    assert "variable DB_HOST" in ci_meaning.meaning("configuration", "Ligne 4 · RuntimeError: Missing environment variable: DB_HOST")
