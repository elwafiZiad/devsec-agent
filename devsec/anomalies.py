"""Batch inference on completed UTC minutes with the frozen model, trained on a month of real library traffic."""
import hashlib
import json
import logging
import pickle
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from sqlalchemy import select, text

from .config import settings
from .database import Event, TrafficWindow, database

# Data, split, parameters and threshold: models/http-bibliotheque.json. Training: evaluation/reel/entrainer_http.py.
VERSION = "devsec-http v3"
DIGEST = "aec7c26705db9fb3a0bbe4de3fc260634d96a2493095c846d9d7b7da607ae8f1"
RUN_ID = DIGEST[:32]
FEATURES = ["requests", "routes", "errors"]


def load_model():
    artifact = Path(__file__).with_name("models").joinpath("http-bibliotheque.pkl").read_bytes()
    if hashlib.sha256(artifact).hexdigest() != DIGEST:
        raise ValueError("Empreinte du modèle HTTP incorrecte")
    return pickle.loads(artifact)


def score_windows(sessions, model, now=None):
    cutoff = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(second=0, microsecond=0)
    with sessions.begin() as db:
        if db.bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(138002)"))
        else:
            db.execute(text("BEGIN IMMEDIATE"))
        groups = {}
        query = select(Event.id, Event.event_time, Event.service, Event.payload).where(
            Event.event_type == "http.access", Event.event_time < cutoff.isoformat()).order_by(Event.id)
        for event in db.execute(query):
            data = json.loads(event.payload)
            minute = datetime.fromisoformat(event.event_time).replace(second=0, microsecond=0).isoformat()
            key = (minute, event.service, data["environment"], data["source_ip"])
            ids, paths, errors = groups.setdefault(key, ([], set(), []))
            ids.append(event.id)
            paths.add(data["path"])
            if 400 <= data["status_code"] < 600:
                errors.append(event.id)

        existing = {(w.minute, w.service, w.environment, w.source_ip): w for w in db.scalars(select(TrafficWindow))}
        changed = []
        for key, (ids, paths, errors) in groups.items():
            row = existing.get(key)
            evidence = json.dumps(ids)
            if row is not None and row.evidence == evidence and row.model_run == RUN_ID:
                continue
            if row is None:
                minute, service, env, ip = key
                row = TrafficWindow(minute=minute, service=service, environment=env, source_ip=ip)
                db.add(row)
            row.requests, row.routes, row.errors = len(ids), len(paths), len(errors)
            row.evidence, row.model_run = evidence, RUN_ID
            changed.append(row)
        if changed:
            frame = pd.DataFrame([(w.requests, w.routes, w.errors) for w in changed], columns=FEATURES)
            for row, margin in zip(changed, model.decision_function(frame)):
                row.score = float(margin)
        return len(changed)


def main():
    engine, sessions = database(settings()["database_url"])
    model = None
    try:
        while True:
            try:
                if model is None:
                    model = load_model()
                score_windows(sessions, model)
            except Exception:
                logging.exception("Analyse du trafic indisponible, nouvel essai au prochain cycle")
            time.sleep(30)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
