from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import socket
import threading
import time
import uuid

from fastapi.testclient import TestClient
import httpx
import pytest
import uvicorn

from devsec.api import create_app
from devsec.blocking import Executor
from devsec.client import ADDRESS, create_client
from devsec.collector import Collector
from devsec.config import password_hash
from devsec.database import ActionRequest, Incident
from devsec.demo import create_demo
from devsec.denylist import DenyList
from devsec.rules import evaluate
from devsec.schemas import SESSION_PATH
from test_incidents import decide, folder
from test_pipeline import config, login
from test_roles import login_operator

ORIGIN = {"Origin": "http://testserver"}


class Lab:
    """The real chain: test application, collector, rules, API and worker, with a client on its own address."""

    def __init__(self, config, client_ip=ADDRESS):
        self.config = config
        config.update(action_token="test-action-key", client_url="http://client.test", operator_username="operateur",
                      operator_salt="ef" * 16, operator_hash=password_hash("operator-password", "ef" * 16))
        self.app = create_app(config)
        self.sessions = self.app.state.sessions
        self.admin, self.operator = TestClient(self.app), TestClient(self.app)
        login(self.admin)
        login_operator(self.operator)
        self.demo = create_demo(config)
        self.visitor = TestClient(self.demo, client=(client_ip, 50000))
        self.calls = []
        self.fault = None
        agent = TestClient(self.demo, client=("127.0.0.1", 50001), headers={"Authorization": "Bearer test-action-key"})

        def request(method, path, **content):
            self.calls.append(method)
            if self.fault == "down":
                raise httpx.ConnectError("arrêtée")
            answer = agent.request(method, path, **content)
            if self.fault == "lost":
                raise httpx.ReadTimeout("réponse perdue")
            return answer

        agent_only = type("Agent", (), {"request": staticmethod(request)})
        self.executor = Executor(self.sessions, config, agent_only, TestClient(self.demo, client=(ADDRESS, 50002)))

    def login(self, password):
        return self.visitor.post("/auth/login", headers=ORIGIN, json={"username": "etudiant", "password": password})

    def attack(self):
        for _ in range(5):
            assert self.login("mauvais").json()["success"] is False
        assert self.login("demo-lab").json()["success"] is True
        assert self.visitor.get(SESSION_PATH).status_code == 200
        collector = Collector(self.config, TestClient(self.app))
        collector.tick()
        collector.db.close()
        evaluate(self.sessions)
        return {i["rule"]: i["id"] for i in self.admin.get("/incidents").json()["items"]}

    def propose(self, incident_id, api=None):
        api = api or self.operator
        return api.post(f"/incidents/{incident_id}/block", headers=ORIGIN, json={"revision": folder(api, incident_id)["revision"]})

    def act(self, action, verb, api=None):
        body = {"json": {"context": action["context"]}} if verb == "approve" else {}
        return (api or self.admin).post(f"/actions/{action['id']}/{verb}", headers=ORIGIN, **body)

    def approved(self):
        incident_id = self.attack()["C1"]
        assert decide(self.operator, "confirmed", incident_id=incident_id).status_code == 200
        action = self.propose(incident_id).json()
        assert self.act(action, "approve").json()["state"] == "approved"
        return incident_id, action

    def blocked(self):
        incident_id, action = self.approved()
        self.executor.cycle()
        assert folder(self.admin, incident_id)["block"]["action"]["state"] == "active"
        return incident_id, action

    def change(self, action, **values):
        with self.sessions.begin() as db:
            for name, value in values.items():
                setattr(db.get(ActionRequest, action["id"]), name, value)

    def state(self, incident_id):
        data = folder(self.admin, incident_id)
        return data["state"], data["block"]["action"]["state"]


@pytest.fixture
def lab(config):
    return Lab(config)


def past(minutes=1):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


def test_whole_demonstration_with_automatic_lift(config):
    config["block_seconds"] = 1
    lab = Lab(config)
    incidents = lab.attack()
    incident_id = incidents["C1"]
    assert folder(lab.operator, incident_id)["block"]["obstacle"] == "Confirmer l’incident avant de proposer un blocage."
    assert lab.propose(incident_id).status_code == 409
    decide(lab.operator, "confirmed", incident_id=incident_id)
    action = lab.propose(incident_id).json()
    assert (action["state"], action["target"], action["proposed_by"]) == ("proposed", ADDRESS, "operateur")
    lab.executor.cycle()
    assert lab.calls == [] and lab.visitor.get("/").status_code == 200  # Nothing happens without an approval.

    assert lab.act(action, "approve").status_code == 202
    lab.executor.cycle()
    assert lab.state(incident_id) == ("in_progress", "active")
    assert "Refus vérifié" in folder(lab.admin, incident_id)["block"]["action"]["message"]
    page = lab.visitor.get("/", headers={"Accept": "text/html"})
    assert page.status_code == 403 and ADDRESS in page.text
    assert lab.login("demo-lab").status_code == 403 and lab.visitor.get(SESSION_PATH).status_code == 403
    assert TestClient(lab.demo, client=("127.0.0.1", 1)).get("/").status_code == 200
    assert decide(lab.admin, "resolved", "trop tôt", incident_id=incident_id).status_code == 409

    time.sleep(1.1)
    assert lab.visitor.get("/").status_code == 200  # The application lets it in again before the worker even looks.
    lab.executor.cycle()
    assert lab.state(incident_id) == ("confirmed", "ended")
    assert "Accès de nouveau possible" in folder(lab.admin, incident_id)["block"]["action"]["message"]
    assert decide(lab.operator, "resolved", "Accès rétabli, plus aucun échec.", incident_id=incident_id).status_code == 200
    history = folder(lab.admin, incident_id)["history"]
    assert [(h["kind"], h["actor"]) for h in history] == [
        ("decision", "operateur"), ("block.proposed", "operateur"), ("block.approved", "admin"), ("block.sent", "système"),
        ("block.active", "système"), ("block.ended", "système"), ("decision", "operateur")]
    assert [(h["before"], h["after"]) for h in history if h["before"] != h["after"]] == [
        ("new", "confirmed"), ("confirmed", "in_progress"), ("in_progress", "confirmed"), ("confirmed", "resolved")]


def test_only_the_maintainer_acts(lab):
    incident_id = lab.attack()["C1"]
    decide(lab.operator, "confirmed", incident_id=incident_id)
    action = lab.propose(incident_id).json()
    anonymous = TestClient(lab.app)
    for verb in ("approve", "reject", "revoke"):
        assert lab.act(action, verb, lab.operator).status_code == 403
        assert lab.act(action, verb, anonymous).status_code == 401
        body = {"json": {"context": action["context"]}} if verb == "approve" else {}
        assert lab.admin.post(f"/actions/{action['id']}/{verb}", headers={"Origin": "http://ailleurs.test"}, **body).status_code == 403
    assert lab.admin.post(f"/actions/{uuid.uuid4()}/reject", headers=ORIGIN).status_code == 404
    lab.executor.cycle()
    assert lab.calls == [] and lab.state(incident_id) == ("confirmed", "proposed")


def test_refusal_is_final_and_a_new_proposal_stays_possible(lab):
    incident_id = lab.attack()["C1"]
    decide(lab.operator, "confirmed", incident_id=incident_id)
    action = lab.propose(incident_id).json()
    assert lab.act(action, "reject").json()["state"] == lab.act(action, "reject").json()["state"] == "refused"
    assert lab.act(action, "approve").status_code == 409 and lab.act(action, "revoke").status_code == 409
    lab.executor.cycle()
    assert lab.calls == []
    assert lab.propose(incident_id).json()["id"] != action["id"]


def test_double_clicks_execute_once(lab):
    incident_id = lab.attack()["C1"]
    decide(lab.operator, "confirmed", incident_id=incident_id)
    with ThreadPoolExecutor(4) as pool:
        proposals = [f.result().json() for f in [pool.submit(lab.propose, incident_id) for _ in range(4)]]
        assert len({p["id"] for p in proposals}) == 1
        answers = [f.result() for f in [pool.submit(lab.act, proposals[0], "approve") for _ in range(4)]]
    assert {a.status_code for a in answers} == {202}
    lab.executor.cycle()
    end = folder(lab.admin, incident_id)["block"]["action"]["ends_at"]
    assert lab.act(proposals[0], "approve").json()["ends_at"] == end
    lab.executor.cycle()
    assert lab.calls == ["PUT"]
    kinds = [h["kind"] for h in folder(lab.admin, incident_id)["history"]]
    assert all(kinds.count(kind) == 1 for kind in ("block.proposed", "block.approved", "block.sent", "block.active"))


def test_one_open_block_per_address(lab):
    incidents = lab.attack()
    for incident_id in incidents.values():
        decide(lab.operator, "confirmed", incident_id=incident_id)
    assert lab.propose(incidents["C1"]).status_code == 201
    assert "déjà ouvert" in lab.propose(incidents["R1"]).json()["detail"]


@pytest.mark.parametrize("approve", [False, True])
def test_after_ten_minutes_nothing_is_executed(lab, approve):
    incident_id = lab.attack()["C1"]
    decide(lab.operator, "confirmed", incident_id=incident_id)
    action = lab.propose(incident_id).json()
    assert datetime.fromisoformat(action["expires_at"]) - datetime.fromisoformat(action["proposed_at"]) < timedelta(minutes=10, seconds=1)
    if approve:
        lab.act(action, "approve")
    lab.change(action, expires_at=past())
    assert approve or lab.act(action, "approve").status_code == 409
    lab.executor.cycle()
    assert lab.calls == [] and lab.state(incident_id) == ("confirmed", "expired")
    assert lab.propose(incident_id).status_code == 201


def test_approval_does_not_survive_a_changed_context(lab):
    incident_id, action = lab.approved()
    assert decide(lab.operator, "to_review", "Doute sur le compte.", incident_id=incident_id).status_code == 200
    lab.executor.cycle()
    assert lab.calls == [] and lab.state(incident_id) == ("to_review", "cancelled")
    decide(lab.operator, "confirmed", incident_id=incident_id)
    assert lab.act(action, "approve").status_code == 409

    again = lab.propose(incident_id).json()
    assert lab.act({**again, "context": "autre"}, "approve").status_code == 409
    lab.act(again, "approve")
    lab.config["protected_ips"] = [ADDRESS]
    lab.executor.cycle()
    assert lab.calls == [] and lab.state(incident_id) == ("confirmed", "cancelled")


def test_more_evidence_does_not_cancel_the_approval(lab):
    incident_id, action = lab.approved()
    lab.visitor.get(SESSION_PATH)
    collector = Collector(lab.config, TestClient(lab.app))
    collector.tick()
    collector.db.close()
    evaluate(lab.sessions)
    lab.executor.cycle()
    assert lab.state(incident_id) == ("in_progress", "active")


@pytest.mark.parametrize("case", ["administration", "configured", "own", "low"])
def test_protected_targets(config, case):
    lab = Lab(config, "127.0.0.1" if case == "administration" else ADDRESS)
    incident_id = lab.attack()["C1"]
    if case == "configured":
        config["protected_ips"] = [ADDRESS]
    if case == "own":
        lab.operator = TestClient(lab.app, client=(ADDRESS, 1))
        login_operator(lab.operator)
    if case == "low":
        with lab.sessions.begin() as db:
            db.get(Incident, incident_id).severity = "low"
    decide(lab.operator, "confirmed", incident_id=incident_id)
    refused = lab.propose(incident_id)
    assert refused.status_code == 409 and ("faible" if case == "low" else "protégée") in refused.json()["detail"]


def test_early_lift_restores_access_once(lab):
    incident_id, action = lab.blocked()
    assert lab.visitor.get("/").status_code == 403
    assert [lab.act(action, "revoke").json()["state"] for _ in range(2)] == ["lifting"] * 2
    lab.executor.cycle()
    assert lab.visitor.get("/").status_code == 200
    assert lab.state(incident_id) == ("confirmed", "lifted")
    assert "avant l’heure prévue. Accès de nouveau possible" in folder(lab.admin, incident_id)["block"]["action"]["message"]
    revoked = [h["actor"] for h in folder(lab.admin, incident_id)["history"] if h["kind"] == "block.revoked"]
    assert revoked == ["admin"] and lab.calls == ["PUT", "DELETE"]


def test_application_down_gives_a_visible_failure(lab):
    incident_id, action = lab.approved()
    lab.fault = "down"
    for _ in range(4):
        lab.executor.cycle()
    assert lab.state(incident_id) == ("in_progress", "uncertain")
    assert lab.calls.count("PUT") == 3
    lab.fault = None
    lab.executor.cycle()
    assert lab.state(incident_id) == ("confirmed", "failed") and lab.visitor.get("/").status_code == 200


def test_lost_answers_never_extend_the_block(lab):
    incident_id, action = lab.approved()
    lab.fault = "lost"
    for _ in range(4):
        lab.executor.cycle()
    ends = folder(lab.admin, incident_id)["block"]["action"]["ends_at"]
    assert lab.state(incident_id) == ("in_progress", "uncertain") and lab.visitor.get("/").status_code == 403
    lab.fault = None
    lab.executor.cycle()
    assert lab.state(incident_id) == ("in_progress", "active")
    stored, = json.loads(Path(lab.config["log_file"]).with_name("blocages.json").read_text()).values()
    assert datetime.fromisoformat(stored["expires_at"]) == datetime.fromisoformat(ends)


def test_wrong_action_key_is_a_failure(lab):
    incident_id, action = lab.approved()
    lab.config["action_token"] = "autre"
    lab.executor.cycle()
    assert lab.state(incident_id) == ("confirmed", "failed")
    assert "HTTP 401" in folder(lab.admin, incident_id)["block"]["action"]["message"]


def test_block_of_another_client_is_not_claimed_as_checked(config):
    lab = Lab(config, "192.0.2.50")
    incident_id, _ = lab.blocked()
    assert "Refus non vérifié" in folder(lab.admin, incident_id)["block"]["action"]["message"]
    assert lab.visitor.get("/").status_code == 403


def test_application_enforces_its_own_limits(config):
    config.update(action_token="test-action-key")
    api = TestClient(create_demo(config), client=("127.0.0.1", 1), headers={"Authorization": "Bearer test-action-key"})
    path, now = f"/internal/blocks/{uuid.uuid4()}", datetime.now(timezone.utc)
    body = {"address": ADDRESS, "expires_at": (now + timedelta(minutes=4)).isoformat()}
    for headers in ({"Authorization": ""}, {"Authorization": "Bearer test-collector-key"}):
        assert [api.request(m, path, headers=headers, json=body).status_code for m in ("PUT", "GET", "DELETE")] == [401] * 3
    assert api.get(path).status_code == 404
    assert api.put(path, json={**body, "address": "127.0.0.1"}).status_code == 422
    assert api.put(path, json={**body, "expires_at": (now + timedelta(minutes=6)).isoformat()}).status_code == 422
    first = api.put(path, json=body).json()
    later = {**body, "expires_at": (now + timedelta(minutes=5)).isoformat()}
    assert first["active"] and api.put(path, json=later).json() == first
    # A restart keeps the block; once lifted, the same identifier never brings it back.
    restarted = TestClient(create_demo(config), client=(ADDRESS, 1), headers=dict(api.headers))
    assert restarted.get("/").status_code == 403
    assert restarted.delete(path).json()["active"] is False
    assert restarted.put(path, json=body).json()["active"] is False
    assert restarted.get("/").status_code == 200
    config.pop("action_token")
    assert TestClient(create_demo(config)).get(path, headers={"Authorization": "Bearer None"}).status_code == 401


def test_expired_entry_is_ignored_without_cleanup(tmp_path):
    denied = DenyList(tmp_path / "blocages.json")
    denied.add("a", ADDRESS, datetime.now(timezone.utc) - timedelta(seconds=1))
    assert not denied.refuses(ADDRESS) and not DenyList(tmp_path / "blocages.json").refuses(ADDRESS)


def test_relay_reaches_the_application_from_its_own_address(config):
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    config.update(demo_url=f"http://127.0.0.1:{port}", client_url="http://testserver", action_token="test-action-key")
    server = uvicorn.Server(uvicorn.Config(create_demo(config), host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run)
    thread.start()
    try:
        while not server.started:
            time.sleep(0.02)
        browser, other = TestClient(create_client(config)), TestClient(create_client(config))
        browser.cookies.set("devsec_session", "session-du-tableau-de-bord")
        assert ADDRESS in browser.get("/", headers={"X-Forwarded-For": "192.0.2.1"}).text
        credentials = {"username": "etudiant", "password": "demo-lab"}
        assert browser.post("/auth/login", headers={"Origin": "http://ailleurs.test"}, json=credentials).status_code == 403
        assert browser.post("/auth/login", headers=ORIGIN, json=credentials).json()["success"] is True
        assert browser.get(SESSION_PATH).status_code == 200 and other.get(SESSION_PATH).status_code == 403
        # The action key never goes through the relay.
        assert browser.get(f"/internal/blocks/{uuid.uuid4()}", headers={"Authorization": "Bearer test-action-key"}).status_code == 401
        assert browser.get("/absente%2Fici?x=SECRET").status_code == 404
        rows = [json.loads(line) for line in Path(config["log_file"]).read_text(encoding="utf-8").splitlines()]
        assert {row["source_ip"] for row in rows} == {ADDRESS} and rows[-1]["path"] == "/absente%2Fici"
    finally:
        server.should_exit = True
        thread.join()
    assert browser.get("/").status_code == 502
