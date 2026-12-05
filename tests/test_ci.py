import httpx
import pytest
from fastapi.testclient import TestClient

from devsec.api import create_app
from devsec.ci import synchronize
from devsec.ci_diagnosis import classify
from devsec.database import CIDiagnosis, CIIncident
from test_pipeline import config, login


def test_import_failed_attempt_once(config):
    app = create_app(config)
    api = TestClient(app)
    assert api.get("/ci/incidents").status_code == 401
    run = {"id": 44648482329, "run_attempt": 1, "head_branch": "demo-ci",
           "head_sha": "a"*40, "updated_at": "2026-11-20T18:00:00Z"}
    downloads = []

    def respond(request):
        if request.url.path.endswith("/runs"):
            return httpx.Response(200, json={"workflow_runs": [run]})
        if request.url.path.endswith("/jobs"):
            return httpx.Response(200, json={"jobs": [{"id": 5, "name": "tests", "conclusion": "failure",
                                  "steps": [{"name": "pytest", "conclusion": "failure"}]}]})
        if request.url.path.endswith("/logs"):
            return httpx.Response(302, headers={"location": "https://storage.example/log"})
        assert "Authorization" not in request.headers
        downloads.append(True)
        return httpx.Response(200, text="unused\nFAILED tests/test_demo.py::test_one - assert 1 == 2")

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        for _ in range(2):
            synchronize(client, app.state.sessions, {"Authorization": "Bearer test"})
    login(api)
    items = api.get("/ci/incidents").json()["items"]
    assert len(items) == len(downloads) == 1
    assert items[0]["test"] == "tests/test_demo.py::test_one"
    assert items[0]["evidence"] == "Ligne 2 · FAILED tests/test_demo.py::test_one · assert 1 == 2"
    assert items[0]["sha"] == run["head_sha"]

    assert items[0]["category"] == "test"
    assert items[0]["cause"] == "Test en échec"
    assert items[0]["correction"]
    assert items[0]["url"].endswith("/44648482329/attempts/1")


@pytest.mark.parametrize(("line", "category", "fragment"), [
    ("E   ModuleNotFoundError: No module named 'yaml'", "dependency", "yaml"),
    ("ERROR: No matching distribution found for missing-lib==1.0", "dependency", "missing-lib"),
    ("RuntimeError: Missing environment variable: DB_HOST", "configuration", "DB_HOST"),
    ("/runner/task.sh: line 2: APP_PORT: unbound variable", "configuration", "APP_PORT"),
    ("Process completed with exit code 1", "unknown", "Aucune signature"),
])
def test_diagnosis_uses_failed_step_evidence(line, category, fragment):
    step = {"started_at": "2026-11-20T18:00:01Z", "completed_at": "2026-11-20T18:00:03Z"}
    log = ("2026-11-20T18:00:00.011Z ERROR: No matching distribution found for unrelated\n"
           "2026-11-20T18:00:01.120Z unrelated secret-value\n"
           f"2026-11-20T18:00:02.510Z {line}")
    result, _, proof = classify(log, step)
    assert result == category
    assert fragment in proof
    assert "unrelated" not in proof and "secret-value" not in proof


def test_resync_enriches_existing_incident_after_missing_log(config):
    app = create_app(config)
    with app.state.sessions.begin() as db:
        db.add(CIIncident(run_id=7, attempt=1, repo="elwafiZiad/devsec-agent", branch="demo-ci",
                          sha="b"*40, job="build", step="install", test="",
                          evidence="Étape en échec : install", updated="2026-11-20T18:00:00Z"))
    status = 410

    def respond(request):
        if request.url.path.endswith("/runs"):
            return httpx.Response(200, json={"workflow_runs": [{"id": 7, "run_attempt": 1}]})
        if request.url.path.endswith("/jobs"):
            return httpx.Response(200, json={"jobs": [{"id": 8, "name": "build", "conclusion": "failure",
                                  "steps": [{"name": "install", "conclusion": "failure"}]}]})
        return httpx.Response(status, text="ERROR: No matching distribution found for absent-lib")

    api = TestClient(app)
    login(api)
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        synchronize(client, app.state.sessions, {})
        assert api.get("/ci/incidents").json()["items"][0]["category"] == "unavailable"
        with app.state.sessions.begin() as db:
            db.get(CIDiagnosis, (7, 1)).checked_at = 0
        status = 200
        synchronize(client, app.state.sessions, {})
    item, = api.get("/ci/incidents").json()["items"]
    assert item["category"] == "dependency"
    assert item["evidence"] == "Ligne 1 · ERROR: No matching distribution found for absent-lib"
