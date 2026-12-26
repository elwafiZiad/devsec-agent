import json

import httpx
import pytest
from fastapi.testclient import TestClient

from devsec.api import create_app
from devsec.database import CIIncident, Deployment
from devsec.rules import evaluate
from test_pipeline import config, login, send
from test_r1 import events


def test_local_explanation_routes(config, monkeypatch):
    app = create_app(config)
    api = TestClient(app)
    send(api, config, events(range(5)))
    evaluate(app.state.sessions)
    with app.state.sessions.begin() as db:
        db.add(CIIncident(run_id=77, attempt=1, repo="test/repo", branch="test", sha="a"*40,
                          job="secret-branch-token", step="step", test="test", evidence="Ligne 3 · FAILED token=secret-token · assert 1 == 2",
                          updated="2026-12-01T12:00:00Z"))
        db.add(Deployment(id=4, environment="devsec-test", sha="a"*40, state="failure", updated="2026-12-01T12:00:00Z", status_id=1))
    calls = []
    def respond(_, req):
        calls.append(req)
        assert req.url.host == "127.0.0.1"
        prompt = json.loads(req.content)["prompt"]
        # The line of a CI error goes to the local model without its secrets; accounts, addresses and job names never do.
        assert "secret-" not in prompt and "127.0.0.1" not in prompt and "usr-" not in prompt
        return httpx.Response(200, json={"done":True,"response":json.dumps({
            "resume":"Résumé", "hypothese":"À confirmer", "recommandation":"Vérifier", "references":["P1"]})})
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", respond)
    origin = {"Origin": config["api_url"]}
    assert api.post("/incidents/1/explanation", headers=origin).status_code == 401
    login(api)
    assert api.post("/incidents/1/explanation").status_code == 403
    for path in ("/incidents/1", "/ci/incidents/77/1", "/deployments/4"):
        result = api.post(path + "/explanation", headers=origin).json()
        assert result["source"] == "llm" and result["evidence"]["P1"]
    assert api.post("/incidents/999/explanation", headers=origin).status_code == 404
    assert len(calls) == 3


@pytest.mark.parametrize("failure", ["timeout", "invalid", "unknown_reference"])
def test_fallback_preserves_evidence(failure, monkeypatch):
    from devsec.explanations import generate
    def respond(_, req):
        if failure == "timeout":
            raise httpx.ReadTimeout("busy")
        reply = "invalid" if failure == "invalid" else json.dumps({
            "resume":"Résumé", "hypothese":"Hypothèse", "recommandation":"Vérifier", "references":["P99"]})
        return httpx.Response(200, json={"done":True, "response":reply})
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", respond)
    facts = {"P1":"Échec CI vérifié"}
    result = generate(facts, "Rejouer le test")
    assert result["source"] == "fallback" and result["evidence"] == facts
    assert result["recommandation"] == "Rejouer le test"
