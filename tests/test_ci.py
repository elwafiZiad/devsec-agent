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


def window(*lines, command="python -m pytest -q"):
    step = {"started_at": "2026-11-20T18:00:01Z", "completed_at": "2026-11-20T18:00:09Z"}
    body = [f"##[group]Run {command}", *lines, "##[error]Process completed with exit code 1."]
    return "\n".join(f"2026-11-20T18:00:0{2 + i // 10}.{i % 10}00Z {line}" for i, line in enumerate(body)), step


def test_failed_test_line_outweighs_captured_output():
    log, step = window("----- Captured stderr call -----",
                       "E   ModuleNotFoundError: No module named 'fixture_only'",
                       "FAILED tests/test_x.py::test_parser - AssertionError: assert [] == ['a']")
    category, test, proof = classify(log, step)
    assert (category, test) == ("test", "tests/test_x.py::test_parser")
    assert "fixture_only" not in proof


@pytest.mark.parametrize(("message", "category", "fragment"), [
    ("KeyError: Missing environment variable: API_SECRET_NAME", "configuration", "API_SECRET_NAME"),
    ("ModuleNotFoundError: No module named 'redis'", "dependency", "redis"),
])
def test_failed_test_message_reveals_cause(message, category, fragment):
    log, step = window(f"FAILED tests/test_x.py::test_boot - {message}")
    result, test, proof = classify(log, step)
    assert (result, test) == (category, "tests/test_x.py::test_boot")
    assert fragment in proof


def test_pip_resolution_conflict_is_a_dependency():
    log, step = window("ERROR: Cannot install httpx==0.1 and respx==0.21 because these package versions "
                       "have conflicting dependencies.", command="pip install -r requirements-dev.txt")
    category, _, proof = classify(log, step)
    assert category == "dependency" and "respx" in proof


@pytest.mark.parametrize(("command", "lines", "category", "fragment"), [
    ("docker buildx build -t app .", ["#5 [2/4] RUN apt-get install -y libpq-dev",
                                      "#5 3.112 E: Unable to locate package libpq-dev",
                                      "#5 ERROR: process \"/bin/sh -c apt-get install -y libpq-dev\" did not "
                                      "complete successfully: exit code: 100"], "build", "libpq-dev"),
    ("docker build -t app .", ["ERROR: failed to solve: failed to read dockerfile: open Dockerfile.prod: "
                               "no such file or directory"], "build", "Dockerfile.prod"),
    ("docker run -d -p 8080:80 app", ["docker: Error response from daemon: No such image: app:latest."],
     "deployment", "app:latest"),
    ("docker compose up -d", ["Error response from daemon: driver failed programming external connectivity: "
                              "Bind for 0.0.0.0:8080 failed: port is already allocated"], "deployment", "8080"),
])
def test_container_stage_is_identified(command, lines, category, fragment):
    log, step = window(*lines, command=command)
    result, _, proof = classify(log, step, "deliver")
    assert result == category and fragment in proof


def test_deploy_job_without_docker_command_is_a_deployment():
    log, step = window("curl: (7) Failed to connect to 127.0.0.1 port 8011", "Error: health check failed",
                       command="./scripts/probe.sh")
    category, _, proof = classify(log, step, "deploy-test")
    assert category == "deployment" and "health check failed" in proof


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
