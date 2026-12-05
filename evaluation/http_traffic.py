"""Run labelled usage scenarios through the demo, collector and frozen HTTP model."""
import json
import random
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import select

from devsec.anomalies import load_model, score_windows
from devsec.api import create_app
from devsec.collector import Collector
from devsec.database import TrafficWindow
from devsec.demo import create_demo


def requests_for(profile, rng):
    pages = ["/", "/static/demo.js", "/static/style.css", "/health"]
    if profile == "idle":
        return ["/health"] * rng.randint(1, 4)
    if profile == "browse":
        return [rng.choice(pages) for _ in range(rng.randint(12, 46))]
    if profile == "typo":
        return ["/absente"] + pages * rng.randint(2, 7)
    if profile == "missing_page_loop":
        return ["/absente"] * rng.randint(18, 40)
    return ["/health"] * rng.randint(85, 105)


def run(folder):
    config = dict(database_url="sqlite:///" + (folder/"events.db").as_posix(),
                  log_file=str(folder/"events.jsonl"), collector_db=str(folder/"spool.db"),
                  collector_token="isolated-evaluation", pseudonym_key="78"*32,
                  demo_url="http://testserver", api_url="http://testserver")
    app = create_app(config)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    labels = {}
    profiles = ["idle"]*5 + ["browse"]*10 + ["typo"]*5 + ["missing_page_loop"]*5 + ["probe_loop"]*5
    collector = Collector(config, TestClient(app))
    try:
        with TestClient(create_demo(config), client=("127.0.0.1", 50001)) as demo:
            for split, seed in [("validation", 314), ("test", 709)]:
                rng = random.Random(seed)
                order = profiles.copy()
                rng.shuffle(order)
                for profile in order:
                    minute = start + timedelta(minutes=len(labels))
                    labels[minute.isoformat()] = (split, profile)
                    with patch("devsec.demo.utcnow", return_value=minute.isoformat()):
                        for path in requests_for(profile, rng):
                            assert demo.get(path).status_code == (404 if path == "/absente" else 200)
                    collector.tick()
        score_windows(app.state.sessions, load_model(), start+timedelta(minutes=len(labels)))
        with app.state.sessions() as db:
            rows = [(labels[w.minute], w.score) for w in db.scalars(select(TrafficWindow))]
        assert len(rows) == len(labels)
        return rows
    finally:
        collector.close()
        app.state.engine.dispose()


def measure(rows, split, threshold):
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    for (group, profile), score in rows:
        if group == split:
            actual = profile in ("missing_page_loop", "probe_loop")
            predicted = score < threshold
            counts[("t" if predicted == actual else "f") + ("p" if predicted else "n")] += 1
    return counts


def main():
    with tempfile.TemporaryDirectory() as directory:
        rows = run(Path(directory))
    candidates = {0.0} | {score for (split, _), score in rows if split == "validation"}
    valid = []
    for threshold in candidates:
        m = measure(rows, "validation", threshold)
        if m["fp"] <= 0.05 * (m["fp"] + m["tn"]):
            valid.append((m["tp"], -m["fp"], -abs(threshold), threshold))
    candidate = max(valid)[-1]
    for split in ("validation", "test"):
        for t in [0.0, candidate]:
            print(json.dumps(dict(split=split, threshold=t, **measure(rows, split, t))))


if __name__ == "__main__":
    main()
