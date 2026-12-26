import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from devsec.api import create_app
from devsec.config import password_hash
from devsec.database import ActionRequest, Incident
from devsec.incidents import NEXT
from devsec.rules import evaluate
from test_pipeline import config, login, send
from test_r1 import events, setup
from test_roles import login_operator


@pytest.fixture
def operator(config):
    config.update(operator_username="operateur", operator_salt="ef" * 16, operator_hash=password_hash("operator-password", "ef" * 16))
    app = create_app(config)
    api = TestClient(app)
    login_operator(api)
    send(api, config, events([0, 10, 20, 30, 40]))
    evaluate(app.state.sessions)
    return app, api


def folder(api, incident_id=1):
    return api.get(f"/incidents/{incident_id}/decisions").json()


def decide(api, state, note="", incident_id=1, revision=None, origin="http://testserver"):
    return api.post(f"/incidents/{incident_id}/decisions", headers={"Origin": origin},
                    json={"state": state, "note": note, "revision": revision or folder(api, incident_id)["revision"]})


def test_operator_classifies_and_every_decision_is_audited(operator):
    app, api = operator
    assert folder(api)["state"] == "new" and folder(api)["history"] == []
    assert decide(api, "confirmed").json()["state"] == "confirmed"
    assert decide(api, "resolved", "Mot de passe changé, plus aucun échec depuis une heure.").status_code == 200
    assert decide(api, "to_review", "Nouveaux échecs signalés.").json()["state"] == "to_review"
    history = folder(api)["history"]
    assert [(h["actor"], h["before"], h["after"]) for h in history] == [
        ("operateur", "new", "confirmed"), ("operateur", "confirmed", "resolved"), ("operateur", "resolved", "to_review")]
    assert all(h["rules_version"] and h["model_version"] and h["context"] and h["evidence_count"] == 5 and h["at"] for h in history)
    assert [i["id"] for i in api.get("/incidents?state=to_review").json()["items"]] == [1]
    assert api.get("/incidents?state=confirmed").json()["items"] == []
    assert api.get("/incidents?state=inconnu").status_code == 422


@pytest.mark.parametrize("state", NEXT)
def test_only_listed_transitions_are_accepted(operator, state):
    app, api = operator
    with app.state.sessions.begin() as db:
        db.get(Incident, 1).state = state
    choices = {c["state"] for c in folder(api)["choices"]}
    assert choices == set(NEXT[state])
    for other in {"to_review", "confirmed", "false_positive", "resolved", "unresolved"} - choices:
        assert decide(api, other, "motif").status_code == 409
    assert folder(api)["state"] == state and folder(api)["history"] == []


def test_closing_or_reopening_needs_a_reason(operator):
    app, api = operator
    assert decide(api, "false_positive", "   ").status_code == 422
    assert decide(api, "false_positive", "Essai du professeur.").status_code == 200
    assert decide(api, "to_review").status_code == 422
    assert folder(api)["state"] == "false_positive"
    assert decide(api, "to_review", "x" * 501).status_code == 422


def test_stale_foreign_or_anonymous_decision_is_refused(operator, config):
    app, api = operator
    seen = folder(api)["revision"]
    assert decide(api, "to_review").status_code == 200
    assert decide(api, "confirmed", revision=seen).status_code == 409
    assert decide(api, "confirmed", origin="http://ailleurs.test").status_code == 403
    assert decide(api, "confirmed", incident_id=99, revision=seen).status_code == 404
    anonymous = TestClient(app)
    assert anonymous.get("/incidents/1/decisions").status_code == 401
    assert decide(anonymous, "confirmed", revision=seen).status_code == 401
    assert len(folder(api)["history"]) == 1


def test_new_evidence_keeps_the_decision_and_is_reported(operator, config):
    app, api = operator
    decide(api, "false_positive", "Oubli du mot de passe.")
    send(api, config, events([50, 60], prefix="suite"))
    evaluate(app.state.sessions)
    row, = api.get("/incidents").json()["items"]
    assert (row["state"], row["peak_count"], row["new_evidence"]) == ("false_positive", 7, 2)
    assert decide(api, "to_review", "Les échecs continuent.").status_code == 200
    assert api.get("/incidents").json()["items"][0]["new_evidence"] == 0


@pytest.mark.parametrize("decided,left", [((2,), [2]), ((1, 2), [1, 2]), ((), [1])])
def test_late_merge_never_erases_a_decision(config, decided, left):
    app, api = setup(config)
    # Two episodes, then the late failures that join them into one.
    send(api, config, events([0, 10, 20, 30, 40], prefix="a") + events([601, 610, 620, 630, 640], prefix="b"))
    evaluate(app.state.sessions)
    first, second = sorted(i["id"] for i in api.get("/incidents").json()["items"])
    for incident_id in decided:
        assert decide(api, "confirmed", incident_id=incident_id).status_code == 200
    send(api, config, events([330], prefix="tard"))
    for _ in range(2):
        evaluate(app.state.sessions)
        items = {i["id"]: i for i in api.get("/incidents").json()["items"]}
        assert sorted(items) == left
        assert all(items[i]["state"] == "confirmed" and len(folder(api, i)["history"]) == 1 for i in decided)
    assert len(api.get(f"/incidents/{left[0]}").json()["evidence"]) == 11


def test_existing_database_gains_the_new_tables_and_keeps_its_rows(config):
    app, api = setup(config)
    send(api, config, events([0, 10, 20, 30, 40]))
    evaluate(app.state.sessions)
    with app.state.engine.begin() as db:
        for table in ("audit_entries", "action_requests"):
            db.execute(text(f"DROP TABLE {table}"))
    app.state.engine.dispose()
    api = TestClient(create_app(config))
    login(api)
    assert api.get("/stats").json()["total"] == 5
    assert decide(api, "confirmed").json()["state"] == "confirmed"


def test_replayed_incident_is_classified_but_offers_no_block(config):
    app, api = setup(config)
    with app.state.sessions.begin() as db:
        db.add(Incident(rule="C3", entity_key="k", user_id="", source_ip="203.0.113.7", service="serveur", environment="replay", severity="high",
                        started_at="2025-04-29T05:35:00+00:00", last_event_at="2025-04-29T05:40:00+00:00", detected_at="x", updated_at="x", peak_count=1))
    assert decide(api, "confirmed").status_code == 200
    data = folder(api)
    assert "rejoués" in data["block"]["obstacle"]
    refused = api.post("/incidents/1/block", headers={"Origin": "http://testserver"}, json={"revision": data["revision"]})
    assert refused.status_code == 409
    with app.state.sessions() as db:
        assert db.scalars(select(ActionRequest)).all() == []
