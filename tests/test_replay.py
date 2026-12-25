from collections import Counter
from pathlib import Path

from devsec import replay
from devsec.anomalies import load_model, score_windows
from devsec.collector import Collector
from devsec.rules import evaluate
from test_pipeline import config
from test_r1 import setup


def test_real_mode_keeps_its_own_storage(config, monkeypatch, tmp_path):
    monkeypatch.setattr(replay, "REAL", tmp_path / "reel")
    path, real = replay.configure(config)
    assert path.exists() and real["demo_url"] == real["client_url"] == ""
    for field in ("database_url", "log_file", "collector_db"):
        assert real[field] != config[field] and "reel" in real[field]
    for field in ("password_hash", "collector_token", "pseudonym_key", "api_url"):
        assert real[field] == config[field]


def test_real_logs_through_the_whole_chain(config):
    config["demo_url"] = ""
    app, api = setup(config)
    folders = (replay.EXTRACTS,)
    assert replay.feed(config["log_file"], folders) == 5364
    size = Path(config["log_file"]).stat().st_size
    assert replay.feed(config["log_file"], folders) == 0  # A second start replays nothing twice.
    assert Path(config["log_file"]).stat().st_size == size
    collector = Collector(config, api)
    for _ in range(5364 // 200 + 1):
        collector.tick()
    assert collector.counts() == {"source": "demo-auth", "pending": 0, "quarantined": 0}
    collector.db.close()
    assert api.get("/stats").json()["total"] == 5364
    evaluate(app.state.sessions)
    items = api.get("/incidents").json()["items"]
    assert Counter(i["rule"] for i in items) == {"R1": 19, "C1": 6, "R2": 3, "R3": 2, "C3": 1}
    assert {i["environment"] for i in items} == {"replay"}

    intrusion = api.get(f"/incidents/{next(i['id'] for i in items if i['rule'] == 'C3')}").json()
    assert (intrusion["source_ip"], intrusion["severity"], intrusion["started_at"][:10]) == ("243.23.54.175", "high", "2025-04-29")
    assert "Lien faible" in intrusion["explanation"]
    assert {"auth.success", "audit.rights_change", "audit.privileged_operation"} <= {e["event_type"] for e in intrusion["evidence"]}

    score_windows(app.state.sessions, load_model())
    windows = api.get("/traffic/windows").json()["items"]
    assert len(windows) == 50 and {w["environment"] for w in windows} == {"replay"}
    page = api.get("/").text
    assert "Journaux publics réels" in page and "Application de test" not in page


def test_page_names_its_mode_and_knows_its_server(config):
    for demo_url, name in (("http://127.0.0.1:8011", "Laboratoire"), ("", "Journaux publics réels")):
        _, api = setup({**config, "demo_url": demo_url})
        start_id = api.get("/stats").json()["start_id"]
        page = api.get("/").text
        assert name in page and f'data-start="{start_id}"' in page
    _, restarted = setup(config)
    assert restarted.get("/stats").json()["start_id"] != start_id
