import httpx
from fastapi.testclient import TestClient

from devsec.api import create_app
from devsec.deployments import ENVIRONMENT, synchronize_deployments
from test_pipeline import config, login


def test_deployment_history_health_and_failed_release(config):
    app = create_app(config)
    api = TestClient(app)
    assert api.get("/deployments").status_code == 401
    login(api)
    items = [{"id": i, "sha": str(i) * 40, "created_at": "2026-12-01T10:00:00Z",
              "environment": ENVIRONMENT} for i in (1, 2)]
    states = {1: [], 2: []}

    def respond(request):
        if request.url.path.endswith("/deployments"):
            assert request.url.params["environment"] == ENVIRONMENT
            return httpx.Response(200, json=items)
        key = int(request.url.path.split("/")[-2])
        return httpx.Response(200, json=states[key])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        synchronize_deployments(client, app.state.sessions, {})
        assert api.get("/deployments").json()["last_healthy_sha"] is None
        states[1] = [{"id": 12, "state": "inactive", "created_at": "2026-12-03T10:00:00Z"},
                     {"id": 10, "state": "success", "created_at": "2026-12-01T11:00:00Z"}]
        states[2] = [{"id": 11, "state": "failure", "created_at": "2026-12-02T11:00:00Z"}]
        for _ in range(2):
            synchronize_deployments(client, app.state.sessions, {})
    result = api.get("/deployments").json()
    assert result["last_healthy_sha"] == "1" * 40
    failed, healthy = result["items"]
    assert failed["incident"] and failed["state"] == "failure"
    assert not healthy["incident"] and healthy["environment"] == ENVIRONMENT
    assert api.get("/ci/incidents").json()["items"] == []
