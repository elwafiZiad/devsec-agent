from datetime import datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from devsec.collector import Collector
from devsec.demo import create_demo
from devsec.rules import evaluate
from devsec.schemas import SESSION_PATH
from test_pipeline import config, send
from test_r1 import setup, events


def c1_items(api):
    return [item for item in api.get("/incidents").json()["items"] if item["rule"] == "C1"]


def test_c1_demo_to_dashboard(config):
    app, api = setup(config)
    demo = create_demo(config)
    a, b = [TestClient(demo, client=("127.0.0.1", 50000)) for _ in range(2)]
    def attempt(client, password):
        return client.post("/auth/login", headers={"Origin": config["demo_url"]},
                           json={"username": "etudiant", "password": password}).json()["success"]

    assert attempt(b, "demo-lab")
    for _ in range(5):
        assert not attempt(a, "wrong")
    assert a.get(SESSION_PATH).status_code == 403
    assert attempt(a, "demo-lab")
    assert b.get(SESSION_PATH).status_code == 200
    collector = Collector(config, api)
    try:
        collector.tick()
        evaluate(app.state.sessions)
        assert not c1_items(api)
        assert a.get(SESSION_PATH).status_code == 200
        collector.tick()
        evaluate(app.state.sessions)
        incident, = c1_items(api)
        assert a.get(SESSION_PATH).status_code == 200
        collector.tick()
        evaluate(app.state.sessions)
        current, = c1_items(api)
        assert current["id"] == incident["id"] and current["peak_count"] == 2
        detail = api.get(f"/incidents/{current['id']}").json()
        assert [e["event_type"] for e in detail["evidence"]] == ["auth.failure"]*5 + ["auth.success"] + ["http.access"]*2
        assert detail["evidence"][-1]["actor"]["session_id"] == detail["evidence"][5]["session_id"]
        assert a.cookies["devsec_demo"] not in Path(config["log_file"]).read_text(encoding="utf8")
    finally:
        collector.close()


@pytest.mark.parametrize("case,expected", [("12h", True), ("expired", False), ("different-ip", False),
                                           ("different-user", False), ("outside-window", False), ("denied", False)])
def test_c1_bounds_and_late_delivery(config, case, expected):
    app, api = setup(config)
    failures = events([0, 1, 2, 3, 4])
    success = events([301 if case == "outside-window" else 300], prefix="login")[0]
    success.update(event_type="auth.success", outcome="success", raw_redacted="authentication succeeded",
                   session_id="sid-" + "a"*32)
    if case == "different-ip":
        success["source_ip"] = "192.0.2.2"
    accessed = datetime.fromisoformat(success["event_time"]) + timedelta(hours=16 if case == "expired" else 12)
    access = {k: success[k] for k in ("environment", "service", "source_ip", "request_id", "schema_version", "synthetic")}
    access.update(event_type="http.access", source="demo-http", event_id="read", event_time=accessed.isoformat(),
                  method="GET", path=SESSION_PATH, status_code=403 if case == "denied" else 200,
                  actor={"session_id": success["session_id"], "user_id": "usr-" + "b"*24 if case == "different-user" else success["user_id"]})
    assert not send(api, config, [access, success]).json()["rejected"]
    evaluate(app.state.sessions)
    assert not c1_items(api)
    assert not send(api, config, failures[::-1]).json()["rejected"]
    evaluate(app.state.sessions)
    assert bool(c1_items(api)) == expected
