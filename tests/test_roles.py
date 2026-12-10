import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from devsec import config as config_module
from devsec.api import create_app
from devsec.ci import REPO
from devsec.config import password_hash
from devsec.database import CIIncident, LoginSession, RerunDecision
from test_pipeline import config, login

PATH = "/ci/incidents/7/1/rerun/"


@pytest.fixture
def app(config):
    config.update(operator_username="operateur", operator_salt="ef" * 16,
                  operator_hash=password_hash("operator-password", "ef" * 16))
    app = create_app(config)
    with app.state.sessions.begin() as db:
        db.add(CIIncident(run_id=7, attempt=1, repo=REPO, branch="demo-ci", sha="a" * 40, job="j", step="s",
                          test="", evidence="", updated="2026-12-01T00:00:00Z"))
    return app


def login_operator(client):
    return client.post("/login", headers={"Origin": "http://testserver"},
                       data={"username": "operateur", "password": "operator-password"})


def decisions(app):
    with app.state.sessions() as db:
        return db.query(RerunDecision).count()


def test_operator_reads_but_cannot_decide(app, config):
    api = TestClient(app)
    assert login_operator(api).status_code == 200
    assert api.get("/ci/incidents").status_code == 200
    origin = {"Origin": config["api_url"]}
    for choice in ("approve", "refuse"):
        response = api.post(PATH + choice, headers=origin)
        assert response.status_code == 403
        assert response.json()["detail"] == "Décision réservée au mainteneur."
    assert decisions(app) == 0
    assert 'data-role="operateur"' in api.get("/").text


def test_maintainer_decision_names_the_account(app, config):
    api = TestClient(app)
    login(api)
    assert 'data-role="mainteneur"' in api.get("/").text
    result = api.post(PATH + "refuse", headers={"Origin": config["api_url"]}).json()
    assert result["state"] == "refused" and result["operator"] == "admin"


def test_session_without_known_role_gets_least_privilege(app, config):
    token = "session-created-before-roles"
    with app.state.sessions.begin() as db:
        db.add(LoginSession(token_hash=hashlib.sha256(token.encode()).hexdigest(), expires_at="2999-01-01T00:00:00"))
    api = TestClient(app, cookies={"devsec_session": token})
    assert api.get("/ci/incidents").status_code == 200
    assert api.post(PATH + "approve", headers={"Origin": config["api_url"]}).status_code == 403
    assert decisions(app) == 0


def test_wrong_operator_password_is_rejected(app):
    api = TestClient(app)
    response = api.post("/login", headers={"Origin": "http://testserver"},
                        data={"username": "operateur", "password": "test-password"})
    assert response.status_code == 401


def test_installation_without_operator_still_works(config):
    api = TestClient(create_app(config))
    assert login(api).status_code == 200
    assert login_operator(api).status_code == 401


@pytest.fixture
def folders(tmp_path, monkeypatch):
    monkeypatch.setattr(config_module, "ROOT", tmp_path)
    monkeypatch.setattr(config_module, "LOCAL", tmp_path / ".local")
    return tmp_path


def test_new_installation_creates_both_accounts(folders):
    assert config_module.initialize() == "created"
    data = json.loads((folders / ".local" / "config.json").read_text(encoding="utf-8"))
    assert data["admin_username"] == "admin" and data["operator_username"] == "operateur"
    access = (folders / "ACCESS_LOCAL.md").read_text(encoding="utf-8")
    assert "mainteneur" in access and "operateur" in access


def test_existing_installation_gains_operator_without_changing_admin(folders):
    assert config_module.initialize() == "created"
    path = folders / ".local" / "config.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in ("operator_username", "operator_salt", "operator_hash"):
        data.pop(key)
    path.write_text(json.dumps(data), encoding="utf-8")
    stack_copy = folders / ".local" / "ACCESS_LOCAL.md"
    stack_copy.write_text("# Accès\n- Mot de passe admin conservé\n", encoding="utf-8")
    admin_before = (data["password_salt"], data["password_hash"])

    assert config_module.initialize() == "upgraded"
    upgraded = json.loads(path.read_text(encoding="utf-8"))
    assert (upgraded["password_salt"], upgraded["password_hash"]) == admin_before
    assert upgraded["operator_username"] == "operateur"
    for access in (folders / "ACCESS_LOCAL.md", stack_copy):
        text = access.read_text(encoding="utf-8")
        assert "operateur" in text
    assert "Mot de passe admin conservé" in stack_copy.read_text(encoding="utf-8")
    assert config_module.initialize() is None
