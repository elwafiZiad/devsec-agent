import json

import httpx
import pytest
from fastapi.testclient import TestClient

from devsec import ci, ci_fixes, ci_source
from devsec.api import create_app
from devsec.database import CICorrection, CIDiagnosis, CIExcerpt, CIIncident, CISource, RerunDecision
from test_pipeline import config, login
from test_roles import app, login_operator

PUBLIC = "pallets/flask"
LOG = "\n".join(f"2026-11-20T18:00:0{n}.000Z {line}" for n, line in enumerate((
    "##[group]Run python -m black --check src", "python -m black --check src", "##[endgroup]", "would reformat src/app.py", "Oh no! 1 file would be reformatted.",
    "##[error]Process completed with exit code 1."), 2))
STEP = {"name": "Run python -m black --check src", "conclusion": "failure", "started_at": "2026-11-20T18:00:01Z", "completed_at": "2026-11-20T18:00:09Z"}


class GitHub:
    """Answers of the API for one failed run, and the addresses asked."""
    def __init__(self, log=LOG, runs=1, logs=200, listing=200, headers=None):
        self.log, self.runs, self.logs, self.listing, self.headers, self.asked = log, runs, logs, listing, headers or {}, []

    def __call__(self, request):
        self.asked.append((request.method, str(request.url)))
        path = request.url.path
        if path.endswith("/runs"):
            return httpx.Response(self.listing, headers=self.headers, json={"workflow_runs": [
                {"id": 90 + n, "run_attempt": 1, "head_branch": "main", "head_sha": "b" * 40, "updated_at": "2026-11-20T18:00:10Z"} for n in range(self.runs)]})
        if path.endswith("/jobs"):
            return httpx.Response(200, json={"jobs": [{"id": 5, "name": "style", "conclusion": "failure", "steps": [STEP]}]})
        return httpx.Response(self.logs, text=self.log)

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self))


def choose(api, config, repo, workflow=""):
    return api.post("/ci/source", headers={"Origin": config["api_url"]}, json={"repo": repo, "workflow": workflow})


@pytest.mark.parametrize("typed,workflow,expected", [
    ("pallets/flask", "", ("pallets/flask", "")),
    (" https://github.com/pallets/flask/actions/runs/12 ", "tests.yaml", ("pallets/flask", "tests.yaml")),
    ("https://github.com/pallets/flask.git", ".github/workflows/tests.yaml", ("pallets/flask", "tests.yaml")),
    ("ELWAFIZIAD/DevSec-Agent", "", (ci_source.HOME, "tests.yml")),
])
def test_repository_is_read_from_a_name_or_an_address(typed, workflow, expected):
    assert ci_source.parse(typed, workflow) == expected


@pytest.mark.parametrize("typed,workflow", [
    ("flask", ""), ("", ""), ("pallets/..", ""), ("https://gitlab.com/pallets/flask", ""), ("https://github.com.exemple.fr/a/b", ""), ("pallets/flask?per_page=1", ""),
    ("../../user/repos", ""), ("pallets/flask", "../secrets"), ("pallets/flask", "tests"), ("pallets/flask", "a/b.yml"), ("pal lets/flask", ""),
])
def test_anything_else_is_refused(typed, workflow):
    with pytest.raises(ValueError, match="attendu"):
        ci_source.parse(typed, workflow)


def test_environment_gives_the_first_repository(monkeypatch, config):
    sessions = create_app(config).state.sessions
    with sessions() as db:
        monkeypatch.delenv("DEVSEC_GITHUB_REPO", raising=False)
        assert ci_source.current(db) == (ci_source.HOME, "tests.yml")
        monkeypatch.setenv("DEVSEC_GITHUB_REPO", PUBLIC)
        monkeypatch.setenv("DEVSEC_GITHUB_WORKFLOW", "tests.yaml")
        assert ci_source.current(db) == (PUBLIC, "tests.yaml")
        monkeypatch.setenv("DEVSEC_GITHUB_REPO", "pas un dépôt")
        assert ci_source.current(db) == (ci_source.HOME, "tests.yml")


def test_only_the_maintainer_chooses_from_the_page(app, config):
    api = TestClient(app)
    assert choose(api, config, PUBLIC).status_code == 401
    login_operator(api)
    assert choose(api, config, PUBLIC).status_code == 403
    login(api)
    assert api.post("/ci/source", headers={"Origin": "http://autre"}, json={"repo": PUBLIC}).status_code == 403
    refused = choose(api, config, "https://gitlab.com/a/b")
    assert refused.status_code == 422 and "propriétaire/nom" in refused.json()["detail"]
    followed = choose(api, config, "https://github.com/" + PUBLIC, "tests.yaml").json()
    assert (followed["repo"], followed["workflow"], followed["home"], followed["operator"]) == (PUBLIC, "tests.yaml", False, "admin")
    choose(api, config, PUBLIC, "tests.yaml")  # The same choice adds nothing to the history.
    choose(api, config, ci_source.HOME)
    with app.state.sessions() as db:
        assert [row.repo for row in db.query(CISource).order_by(CISource.id)] == [PUBLIC, ci_source.HOME]


def test_a_followed_repository_is_only_read(app, config):
    api, github = TestClient(app), GitHub()
    login(api)
    choose(api, config, PUBLIC)
    with github.client() as client:
        ci.follow(client, app.state.sessions, {}, {})
    assert {method for method, _ in github.asked} == {"GET"}
    assert all(address.startswith(f"https://api.github.com/repos/{PUBLIC}/actions/") for _, address in github.asked)
    answer = api.get("/ci/incidents").json()
    assert answer["source"]["ok"] is True and answer["source"]["repo"] == PUBLIC
    item, = answer["items"]  # The incident of the project's own repository, in the fixture, is not mixed with it.
    assert (item["repo"], item["category"], item["rerunnable"], item["precise"]) == (PUBLIC, "code", False, True)
    assert item["command"] == "python -m black src"
    assert item["url"].startswith(f"https://github.com/{PUBLIC}/actions/runs/90/")
    for decision in ("approve", "refuse"):
        assert api.post(f"/ci/incidents/90/1/rerun/{decision}", headers={"Origin": config["api_url"]}).status_code == 404
    with app.state.sessions() as db:
        assert db.query(RerunDecision).count() == 0
    choose(api, config, ci_source.HOME)
    assert [row["run_id"] for row in api.get("/ci/incidents").json()["items"]] == [7]


def test_advice_for_another_repository_names_none_of_our_files(app, config):
    api = TestClient(app)
    login(api)
    choose(api, config, PUBLIC)
    with app.state.sessions.begin() as db:
        for run, (category, evidence) in enumerate((("dependency", "Ligne 4 · ModuleNotFoundError: No module named 'flask_login'"), ("deployment", "Ligne 4 · dial tcp 127.0.0.1:2375: connection refused"),
                                                    ("configuration", "Ligne 4 · RuntimeError: Missing environment variable: DB_HOST"), ("unknown", ""))):
            db.add(CIIncident(run_id=run, attempt=1, repo=PUBLIC, branch="", sha="", job="j", step="s", test="", evidence=evidence, updated="2026-12-01T00:00:00Z"))
            db.flush()
            db.add(CIDiagnosis(run_id=run, attempt=1, category=category, checked_at=0))
    items = api.get("/ci/incidents").json()["items"]
    assert len(items) == 4
    text = json.dumps(items, ensure_ascii=False)
    assert "tests.yml" not in text and "Dockerfile du projet" not in text and "devsec-demo" not in text


@pytest.mark.parametrize("answer,headers,message", [
    (dict(listing=404), {}, "introuvable, ou dépôt privé"),
    (dict(listing=404), {"Authorization": "Bearer x"}, "introuvable avec ce jeton"),
    (dict(listing=401), {"Authorization": "Bearer x"}, "refuse le jeton"),
    (dict(listing=403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "0"}), {}, "Limite de requêtes GitHub atteinte"),
    (dict(listing=500), {}, "HTTP 500"),
    (dict(logs=403), {}, "connecter Git à GitHub sur ce poste"),
    (dict(logs=403), {"Authorization": "Bearer x"}, "Actions en lecture pour un jeton"),
    (dict(runs=0), {}, "Aucune exécution en échec"),
])
def test_page_says_why_nothing_arrives(app, config, answer, headers, message):
    github = GitHub(**answer)
    with github.client() as client:
        ci.follow(client, app.state.sessions, headers, {})
    api = TestClient(app)
    login(api)
    source = api.get("/ci/incidents").json()["source"]
    assert message in source["message"]
    assert source["ok"] is ("Aucune" in message)
    assert "Bearer" not in source["message"]


def test_without_token_a_public_repository_is_read_slowly(app, config):
    github, state = GitHub(), {}
    with app.state.sessions.begin() as db:
        db.add(CISource(repo=PUBLIC, workflow="", changed="2026-12-01T00:00:00Z", operator="admin"))
    with github.client() as client:
        ci.follow(client, app.state.sessions, {}, state)
        first = len(github.asked)
        ci.follow(client, app.state.sessions, {}, state)
        assert len(github.asked) == first
        # Choosing another repository does not wait for the end of the delay.
        ci_source.follow(app.state.sessions, ci_source.Choice(repo="pallets/click"), "admin")
        ci.follow(client, app.state.sessions, {}, state)
    assert "pallets/click" in github.asked[first][1]


def test_older_incident_gets_its_correction_once(app, config):
    github = GitHub()
    with app.state.sessions.begin() as db:
        db.add(CIIncident(run_id=90, attempt=1, repo=ci_source.HOME, branch="", sha="", job="style", step="s", test="", evidence="Ligne 4 · would reformat src/app.py", updated="2026-12-01T00:00:00Z"))
        db.flush()
        db.add(CIDiagnosis(run_id=90, attempt=1, category="code", checked_at=0))
        db.add(CIExcerpt(run_id=90, attempt=1, lines='["gardé"]'))
    with github.client() as client:
        for _ in range(2):
            ci.synchronize(client, app.state.sessions, {"Authorization": "Bearer x"})
    assert sum(address.endswith("/logs") for _, address in github.asked) == 1
    with app.state.sessions() as db:
        kept = db.get(CICorrection, (90, 1))
        assert (kept.command, kept.rules) == ("python -m black src", ci_fixes.VERSION_OF_RULES)
        assert db.get(CIIncident, (90, 1)).evidence == "Ligne 4 · would reformat src/app.py"


def test_a_failing_rule_never_blocks_the_import(app, config, monkeypatch):
    def broken(*_):
        raise RuntimeError("règle illisible")
    monkeypatch.setattr(ci_fixes, "correct", broken)
    with GitHub().client() as client:
        ci.synchronize(client, app.state.sessions, {})
    with app.state.sessions() as db:
        assert db.get(CIDiagnosis, (90, 1)).category == "code"
        assert db.get(CICorrection, (90, 1)).text == ""
