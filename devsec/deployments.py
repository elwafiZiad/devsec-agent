"""Read the GitHub deployment and its latest meaningful status for the test environment."""
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .database import Deployment

ENVIRONMENT = "devsec-test"
FINAL = ("success", "failure", "error")


def synchronize_deployments(client, sessions, headers):
    from .ci import get_json

    recent = get_json(client, "/deployments", headers, environment=ENVIRONMENT, per_page=30)
    candidates = {item["id"]: item for item in recent if item["environment"] == ENVIRONMENT}
    with sessions() as db:
        for row in db.scalars(select(Deployment).where(Deployment.state.notin_(FINAL))):
            candidates.setdefault(row.id, {"id": row.id, "sha": row.sha, "environment": row.environment,
                                           "created_at": row.updated})
        completed = set(db.scalars(select(Deployment.id).where(Deployment.id.in_(candidates),
                                                               Deployment.state.in_(FINAL))))
    for key, item in candidates.items():
        if key in completed:
            continue
        statuses = get_json(client, f"/deployments/{int(key)}/statuses", headers, per_page=100)
        status = next((entry for entry in statuses if entry["state"] != "inactive"), None)
        if status is None and statuses:
            status = statuses[0]
        values = dict(id=key, sha=item["sha"], environment=ENVIRONMENT,
                      state=status["state"] if status else "pending",
                      updated=status["created_at"] if status else item["created_at"],
                      status_id=status["id"] if status else 0)
        with sessions.begin() as db:
            insert = sqlite_insert if db.bind.dialect.name == "sqlite" else postgres_insert
            stmt = insert(Deployment).values(**values)
            db.execute(stmt.on_conflict_do_update(index_elements=[Deployment.id],
                       set_={k: values[k] for k in ("state", "updated", "status_id")},
                       where=Deployment.status_id < values["status_id"]))
