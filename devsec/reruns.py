"""One operator decision per imported GitHub attempt."""
from datetime import datetime, timedelta, timezone
import os

import httpx
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .ci import API, REPO, repository_git_token
from .ci_corrections import WORKFLOW
from .database import CIIncident, RerunDecision, utcnow


def as_dict(row):
    return {c.name: getattr(row, c.name) for c in RerunDecision.__table__.columns}


def decide(sessions, run_id, attempt, operator, approved, client):
    key = (run_id, attempt)
    token = os.environ.get("DEVSEC_RERUN_TOKEN")
    with sessions.begin() as db:
        incident = db.get(CIIncident, key)
        if incident is None or incident.repo != REPO:
            raise HTTPException(404, "Tentative inconnue")
        previous = db.get(RerunDecision, key)
        if previous:
            return as_dict(previous)
        sha = incident.sha
        if approved and not token:
            token = repository_git_token()
        if approved and not token:
            raise HTTPException(503, "Configurer DEVSEC_RERUN_TOKEN (Actions en écriture) sur le service API.")
        row = RerunDecision(run_id=run_id, attempt=attempt, operator=operator, decided=utcnow(),
                            state="submitting" if approved else "refused",
                            message="Approbation enregistrée." if approved else "Relance refusée par l’opérateur.")
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
        except IntegrityError:
            return as_dict(db.get(RerunDecision, key))
        if not approved:
            return as_dict(row)

    headers = {"Authorization": f"Bearer {token}"}
    url = f"{API}/actions/runs/{run_id}"
    submitting = False
    try:
        remote = client.get(url, headers=headers)
        remote.raise_for_status()
        run = remote.json()
        current = (run["run_attempt"] == attempt and run["head_sha"] == sha and
                   run["status"] == "completed" and run["conclusion"] == "failure" and
                   run["path"] == WORKFLOW and
                   (run.get("head_repository") or {}).get("full_name","").lower() == REPO.lower())
        if current:
            submitting = True
            response = client.post(url + "/rerun-failed-jobs", headers=headers)
            response.raise_for_status()
            state, message = "accepted", "GitHub a accepté la relance des jobs en échec."
        else:
            state, message = "rejected", "La tentative a changé ou ne correspond pas au workflow autorisé."
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        state = "uncertain" if submitting and status >= 500 else "rejected"
        message = f"Réponse GitHub HTTP {status}."
    except (httpx.RequestError, KeyError, ValueError):
        state = "uncertain" if submitting else "rejected"
        message = "Réponse indisponible ; vérifier la tentative dans GitHub."
    with sessions.begin() as db:
        row = db.get(RerunDecision, key, with_for_update=True)
        row.state, row.message = state, message
        return as_dict(row)


def synchronize_reruns(client, sessions, headers):
    with sessions() as db:
        decisions = db.scalars(select(RerunDecision).where(RerunDecision.state.in_(
            ("accepted", "submitting", "uncertain", "observed")), RerunDecision.conclusion.is_(None))).all()
    for old in decisions:
        if old.state == "submitting" and datetime.fromisoformat(old.decided) > datetime.now(timezone.utc)-timedelta(minutes=2):
            continue
        url = f"{API}/actions/runs/{old.run_id}/attempts/{old.attempt+1}"
        result = client.get(url, headers=headers)
        if result.status_code == 404:
            continue
        result.raise_for_status()
        run = result.json()
        with sessions.begin() as db:
            row = db.get(RerunDecision, (old.run_id, old.attempt))
            if row.state != "accepted":
                row.message = "Tentative suivante observée ; origine de la relance non confirmée."
                row.state = "observed"
            row.conclusion = run.get("conclusion") if run.get("status") == "completed" else None
