import pytest
from fastapi.testclient import TestClient

from devsec.api import create_app
from devsec.ci_corrections import propose
from devsec.ci_diagnosis import DESCRIPTIONS, classify
from devsec.database import CIDiagnosis, CIIncident, Deployment
from evaluation.ci_corrections import measure
from test_ci import window
from test_pipeline import config, login


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "requirements.txt").write_text("httpx==0.27.2\nrequests==2.32.3\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY app app\n", encoding="utf-8")
    (tmp_path / ".dockerignore").write_text("**\n!Dockerfile\n!app/\n!app/**\n", encoding="utf-8")
    (tmp_path / "app" / "static").mkdir(parents=True)
    (tmp_path / "app" / "static" / "logo-v1.svg").write_text("<svg/>", encoding="utf-8")
    (tmp_path / "docs").mkdir()
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "tests.yml").write_text(
        'run: docker build -t "web:$GITHUB_SHA" .\nrun: docker run -d --name web-stage "web:$GITHUB_SHA"\n',
        encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(("category", "evidence", "expected", "command"), [
    ("dependency", "Ligne 4 · ModuleNotFoundError: No module named 'yaml'", ["PyYAML", "requirements.txt"],
     "python -m pip install PyYAML"),
    ("dependency", "Ligne 4 · ModuleNotFoundError: No module named 'devsec.cache'", ["devsec.cache", "interne"],
     "git ls-files devsec"),
    ("dependency", "Ligne 2 · ERROR: Could not find a version that satisfies the requirement httpx==9.1 "
                   "(from versions: …, 0.27.0, 0.27.2, 0.28.1)", ["httpx==0.27.2", "copie locale"], None),
    ("dependency", "Ligne 2 · ERROR: Could not find a version that satisfies the requirement rich==99 "
                   "(from versions: …, 13.8.0, 13.9.4)", ["rich==13.9.4", "plus récente"], None),
    ("dependency", "Ligne 2 · ERROR: Could not find a version that satisfies the requirement reqests==2.32.3 "
                   "(from versions: none)", ["reqests", "probablement requests"], None),
    ("configuration", "Ligne 7 · KeyError: Missing environment variable: SLACK_TOKEN",
     ["secrets.SLACK_TOKEN", "Settings"], "git grep -n SLACK_TOKEN"),
    ("test", "Ligne 9 · FAILED tests/test_x.py::test_total · assert 3.5 == 4.0 · tests/test_x.py:12",
     ["obtient 3.5 au lieu de 4.0", "tests/test_x.py, ligne 12"], "python -m pytest tests/test_x.py::test_total -q"),
    ("test", "Ligne 9 · FAILED tests/test_x.py::test_load · AttributeError: x · app/load.py:8",
     ["app/load.py, ligne 8", "AttributeError"], None),
    ("build", 'Ligne 3 · ERROR: failed to calculate checksum of ref 1a: "/app/static/logo-v2.svg": not found',
     ["app/static/logo-v1.svg"], "docker build -t devsec-demo:local ."),
    ("build", "Ligne 3 · COPY failed: file not found in build context or excluded by .dockerignore: stat docs: "
              "file does not exist", ["!docs/", "!docs/**"], None),
    ("build", "Ligne 3 · ERROR: docker.io/library/python:3.13-slm: not found", ["python:3.12-slim"],
     "docker pull python:3.12-slim"),
    ("build", "Ligne 5 · ERROR: failed to solve: dockerfile parse error on line 2: unknown instruction: COPPY",
     ["ligne 2", "COPY"], None),
    ("deployment", 'Ligne 5 · docker: Error response from daemon: Conflict. The container name "/web-stage" '
                   "is already in use by container \"1\".", ["docker rm -f web-stage", "abc1234"], None),
    ("deployment", "Ligne 5 · Error response from daemon: driver failed programming external connectivity: "
                   "Bind for 0.0.0.0:8080 failed: port is already allocated", ["port 8080"],
     "docker ps --filter publish=8080"),
    ("deployment", "Ligne 5 · docker: Error response from daemon: No such image: web:latest.",
     ["web:latest", "web:$GITHUB_SHA"], None),
    ("deployment", "Ligne 5 · Error: health check failed", ["docker logs web-stage"], "docker logs web-stage"),
])
def test_correction_names_what_to_change(repo, category, evidence, expected, command):
    proposal = propose(category, "", evidence, "abc1234" + "0" * 33, root=repo)
    assert proposal["precise"]
    for element in expected:
        assert element in proposal["text"]
    if command:
        assert proposal["command"] == command


@pytest.mark.parametrize(("category", "evidence"), [
    ("test", "Ligne 2 · FAILED secret-token"),
    ("build", 'Ligne 2 · ERROR: process "/bin/sh -c make" did not complete successfully: exit code: 2'),
    ("deployment", "Aucun message d’erreur reconnu dans l’étape de livraison."),
    ("unknown", "Aucune signature reconnue dans le journal de l’étape."),
    ("unavailable", "Journal indisponible sur GitHub."),
])
def test_nothing_precise_keeps_generic_advice(repo, category, evidence):
    proposal = propose(category, "", evidence, None, root=repo)
    assert proposal == {"text": DESCRIPTIONS[category][1], "command": None, "precise": False}


def test_raw_log_text_never_enters_the_proposal(repo):
    # Operands outside the strict patterns, and invalid test ids, are not repeated.
    proposal = propose("test", "secret-branch", "Ligne 3 · FAILED x · assert 'tok en$%' == 'b'", None, root=repo)
    assert "secret" not in proposal["text"] and "tok en" not in proposal["text"]


def test_diagnosis_keeps_what_the_correction_needs():
    log, step = window("ERROR: Cannot install -r requirements.txt (line 2) and httpx==0.1 because these package "
                       "versions have conflicting dependencies.", "The conflict is caused by:",
                       "    respx 0.21.1 depends on httpx>=0.21.0", command="pip install -r requirements.txt")
    category, _, proof = classify(log, step)
    assert category == "dependency" and proof.endswith(" · respx 0.21.1 depends on httpx>=0.21.0")
    assert "httpx>=0.21.0" in propose(category, "", proof)["text"]

    many = ", ".join(f"1.{n}" for n in range(40))
    log, step = window(f"ERROR: Could not find a version that satisfies the requirement rich==9 (from versions: {many})",
                       command="pip install -r requirements.txt")
    assert classify(log, step)[2].endswith("rich==9 (from versions: …, 1.37, 1.38, 1.39)")

    log, step = window("tests/test_x.py:3: in <module>", "app/load.py:8: KeyError",
                       "FAILED tests/test_x.py::test_load - KeyError: 'id'")
    assert classify(log, step)[2].endswith("tests/test_x.py::test_load · KeyError: 'id' · app/load.py:8")


def test_dashboard_lists_precise_correction_with_rollback(config):
    app = create_app(config)
    with app.state.sessions.begin() as db:
        db.add(CIIncident(run_id=5, attempt=1, repo="elwafiZiad/devsec-agent", branch="main", sha="c" * 40,
                          job="deploy-test", step="Déployer", test="",
                          evidence='Ligne 4 · docker: Error response from daemon: Conflict. The container name '
                                   '"/devsec-stage" is already in use by container "9f".',
                          updated="2026-12-10T10:00:00Z"))
        db.add(CIDiagnosis(run_id=5, attempt=1, category="deployment", checked_at=0))
        db.add(Deployment(id=1, environment="devsec-test", sha="d" * 40, state="success",
                          updated="2026-12-09T10:00:00Z", status_id=1))
    api = TestClient(app)
    login(api)
    item, = api.get("/ci/incidents").json()["items"]
    assert item["precise"] and item["command"] == "docker rm -f devsec-stage"
    assert "docker rm -f devsec-stage || true" in item["correction"] and "dddddd" in item["correction"]


def test_frozen_set_corrections_are_precise():
    rows = measure()
    assert len(rows) == 20
    assert [case["id"] for case, _, missing in rows if missing] == []
