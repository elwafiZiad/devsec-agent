"""Import failed GitHub Actions attempts for this repository, using read-only requests."""
import logging
import os
import shutil
import subprocess
import time

import httpx
from sqlalchemy.exc import IntegrityError

from .config import ROOT, settings
from .ci_diagnosis import classify
from .database import CIDiagnosis, CIIncident, database

REPO = "elwafiZiad/devsec-agent"
API = f"https://api.github.com/repos/{REPO}"


def repository_git_token():
    if not shutil.which("git") or not (ROOT / ".git").exists():
        return None
    result = subprocess.run(
        ["git", "credential", "fill"], cwd=ROOT, capture_output=True, text=True,
        input=f"protocol=https\nhost=github.com\npath={REPO}.git\n\n", timeout=10,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "Never"},
    )
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    return fields.get("password")


def credentials():
    token = os.environ.get("DEVSEC_GITHUB_TOKEN") or repository_git_token()
    return {"Authorization": f"Bearer {token}"} if token else {}


def get_json(client, path, headers, **params):
    response = client.get(API + path, headers=headers, params=params)
    response.raise_for_status()
    return response.json()


def first_failed_job(client, run_id, attempt, headers):
    path = f"/actions/runs/{run_id}/attempts/{attempt}/jobs"
    page = 1
    while True:
        jobs = get_json(client, path, headers, per_page=100, page=page)["jobs"]
        failed = next((job for job in jobs if job["conclusion"] == "failure" and job["name"] != "deploy-test"), None)
        if failed or len(jobs) < 100:
            return failed
        page += 1


def synchronize(client, sessions, headers):
    runs = get_json(client, "/actions/workflows/tests.yml/runs", headers, status="failure", per_page=30)
    for run in runs["workflow_runs"]:
        run_id, attempt = int(run["id"]), int(run["run_attempt"])
        with sessions() as db:
            previous = db.get(CIDiagnosis, (run_id, attempt))
            if previous and (previous.category != "unavailable" or time.time() - previous.checked_at < 3600):
                continue
        job = first_failed_job(client, run_id, attempt, headers)
        if not job:
            continue
        step = next((s for s in job["steps"] if s["conclusion"] == "failure"), {"name": job["name"]})
        response = client.get(API + f"/actions/jobs/{int(job['id'])}/logs", headers=headers)
        if response.is_redirect:
            # Signed download URL. No GitHub credentials go to the storage host.
            response = client.get(response.headers["location"], follow_redirects=True)
        if response.status_code in (403, 404, 410):
            category, test, proof = "unavailable", "", "Journal indisponible sur GitHub."
        else:
            response.raise_for_status()
            category, test, proof = classify(response.text, step)
        key = (run_id, attempt)
        with sessions.begin() as db:
            try:
                with db.begin_nested():
                    incident = db.get(CIIncident, key, with_for_update=True)
                    diagnosis = db.get(CIDiagnosis, key)
                    if diagnosis and diagnosis.category != "unavailable":
                        continue
                    if incident is None:
                        incident = CIIncident(run_id=run_id, attempt=attempt, repo=REPO, branch=run["head_branch"] or "",
                                              sha=run["head_sha"], updated=run["updated_at"])
                        db.add(incident)
                    if category in ("unavailable", "unknown") and incident.test:
                        # A previous importer retained a pytest result before the log expired.
                        category = "test"
                    else:
                        incident.job, incident.step = job["name"], step["name"]
                        incident.test, incident.evidence = test, proof
                    db.flush()
                    if diagnosis is None:
                        diagnosis = CIDiagnosis(run_id=run_id, attempt=attempt)
                        db.add(diagnosis)
                    diagnosis.category, diagnosis.checked_at = category, int(time.time())
                    db.flush()
            except IntegrityError:
                if db.get(CIDiagnosis, key) is None:
                    raise


def main():
    from .deployments import synchronize_deployments
    from .reruns import synchronize_reruns

    engine, sessions = database(settings()["database_url"])
    try:
        with httpx.Client(timeout=25) as client:
            while True:
                for sync in (synchronize, synchronize_deployments, synchronize_reruns):
                    try:
                        sync(client, sessions, credentials())
                    except httpx.HTTPStatusError as exc:
                        logging.warning("%s indisponible (HTTP %s)", sync.__name__, exc.response.status_code)
                    except Exception as exc:
                        logging.warning("%s interrompu (%s)", sync.__name__, type(exc).__name__)
                time.sleep(60)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
