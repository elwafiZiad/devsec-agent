from datetime import datetime, timedelta, timezone

import pandas as pd
from fastapi.testclient import TestClient

from devsec.anomalies import FEATURES, RUN_ID, load_model, score_windows
from devsec.api import create_app
from test_pipeline import config, login, send


def test_closed_windows_observation_and_late_log(config):
    app = create_app(config)
    api = TestClient(app)
    minute = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    def event(i, seconds=0, ip="192.0.2.8", code=200, path="/health"):
        return dict(schema_version="1.0", source="demo-http", event_type="http.access", event_id=str(i),
                    event_time=(minute + timedelta(seconds=seconds)).isoformat(), service="demo-app",
                    environment="lab", source_ip=ip, request_id=str(i), synthetic=True, method="GET",
                    path=path, status_code=code)
    batch = [event(1), event(2, 59, code=404, path="/absente"), event(3, 60), event(4, ip="192.0.2.9")]
    assert not send(api, config, batch).json()["rejected"]
    assert api.get("/traffic/windows").status_code == 401
    login(api)
    model = load_model()
    now = minute + timedelta(minutes=1)
    assert score_windows(app.state.sessions, model, now) == 2
    target = next(w for w in api.get("/traffic/windows").json()["items"] if w["source_ip"] == "192.0.2.8")
    assert [target[k] for k in FEATURES] == [2, 2, 1]
    expected = model.decision_function(pd.DataFrame([[2, 2, 1]], columns=FEATURES))[0]
    assert target["score"] == expected and target["model_run"] == RUN_ID
    assert target["atypical"] == bool(expected < 0)
    send(api, config, batch)
    assert score_windows(app.state.sessions, model, now) == 0
    send(api, config, [event(5, 30, code=503)])
    assert score_windows(app.state.sessions, model, now) == 1
    updated = next(w for w in api.get("/traffic/windows").json()["items"] if w["id"] == target["id"])
    assert [updated[k] for k in FEATURES] == [3, 2, 2]
    proof = api.get(f"/traffic/windows/{target['id']}/events").json()
    assert [e["event_id"] for e in proof["items"]] == ["1", "2", "5"]
    assert score_windows(app.state.sessions, model, now + timedelta(minutes=1)) == 1
    assert not api.get("/incidents").json()["items"]

def test_demo_traffic_to_scored_windows(config, monkeypatch):
    from devsec.collector import Collector
    from devsec.demo import create_demo

    app = create_app(config)
    api = TestClient(app)
    demo = TestClient(create_demo(config), client=("127.0.0.1", 57575))
    start = datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
    scenarios = [["/health"], ["/", "/health", "/static/style.css", "/static/demo.js"] * 7,
                 ["/absente"] * 40]
    for i, paths in enumerate(scenarios):
        minute = (start + timedelta(minutes=i)).isoformat()
        monkeypatch.setattr("devsec.demo.utcnow", lambda stamp=minute: stamp)
        for path in paths:
            assert demo.get(path).status_code == (404 if path == "/absente" else 200)
    collector = Collector(config, TestClient(app))
    try:
        collector.tick()
    finally:
        collector.close()
    score_windows(app.state.sessions, load_model(), start + timedelta(minutes=3))
    login(api)
    windows = list(reversed(api.get("/traffic/windows").json()["items"]))
    assert [[w[k] for k in FEATURES] for w in windows] == [[1, 1, 0], [28, 4, 0], [40, 1, 40]]
    assert not windows[0]["atypical"]  # One request in a minute is common in the real training traffic.
    assert windows[-1]["atypical"]


def test_llm_context_only_with_overlapping_scored_proof(config, monkeypatch):
    from devsec import explanations
    from devsec.rules import evaluate
    from test_r2 import accesses

    app = create_app(config)
    api = TestClient(app)
    send(api, config, accesses())
    evaluate(app.state.sessions)
    login(api)
    incident = api.get("/incidents").json()["items"][0]
    path = f"/incidents/{incident['id']}/explanation"
    monkeypatch.setattr(explanations, "generate", lambda facts, advice: facts)
    origin = {"Origin": config["api_url"]}
    assert "ML1" not in api.post(path, headers=origin).json()
    score_windows(app.state.sessions, load_model(), datetime(2026, 12, 4, tzinfo=timezone.utc))
    assert "Isolation Forest" in api.post(path, headers=origin).json()["ML1"]
