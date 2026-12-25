"""Human decisions on incidents: allowed states, and the audit trail shared with the actions."""
import hashlib
import json
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update

from .database import ActionRequest, AuditEntry, Incident, IncidentEvidence, utcnow
from .rules import RULES_VERSION

MODEL_VERSION = json.loads(Path(__file__).with_name("models").joinpath("http-bibliotheque.json").read_text(encoding="utf-8"))["version"]
SYSTEM = "système"

# "in_progress" has no human exit: the end of the action brings the incident back to "confirmed".
NEXT = {
    "new": ("confirmed", "false_positive", "to_review"),
    "to_review": ("confirmed", "false_positive"),
    "confirmed": ("resolved", "unresolved", "to_review"),
    "in_progress": (),
    "unresolved": ("resolved", "to_review"),
    "resolved": ("to_review",),
    "false_positive": ("to_review",),
}


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["to_review", "confirmed", "false_positive", "resolved", "unresolved"]
    note: str = Field(default="", max_length=500)
    revision: str = Field(min_length=1, max_length=64)


def note_required(before, after):
    """Closing or reopening must say why: "resolved" stands for a result that somebody checked."""
    return after in ("false_positive", "resolved", "unresolved") or after == "to_review" and before != "new"


def revision(incident):
    """What a decision relies on. New evidence is left out: an attack still running must not prevent any decision."""
    facts = [incident.id, incident.rule, incident.severity, incident.state, incident.service, incident.environment,
             incident.user_id, incident.source_ip]
    return hashlib.sha256(json.dumps(facts).encode()).hexdigest()[:32]


def find(db, incident_id):
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Incident inconnu")
    return incident


def current(db, incident_id, seen):
    """The incident, provided it is still the one that the person has on screen."""
    incident = find(db, incident_id)
    if seen != revision(incident):
        raise HTTPException(409, "L’incident a changé depuis son affichage. Relire le dossier avant de décider.")
    return incident


def evidence_count(db, incident_id):
    return db.scalar(select(func.count()).select_from(IncidentEvidence).where(IncidentEvidence.incident_id == incident_id))


def record(db, incident, kind, actor, note="", before="", after="", action=None):
    db.add(AuditEntry(at=utcnow(), actor=actor, kind=kind, incident_id=incident.id, action_id=action.id if action else None,
                      before=before, after=after, note=note, evidence_count=evidence_count(db, incident.id),
                      context=revision(incident), rules_version=RULES_VERSION, model_version=MODEL_VERSION))


def advance(db, row, to, **values):
    """Change the state only if nobody changed it meanwhile: a double click or a second worker gets False."""
    kind = type(row)
    return db.execute(update(kind).where(kind.id == row.id, kind.state == row.state).values(state=to, **values)).rowcount == 1


def decide(sessions, incident_id, decision, actor):
    with sessions.begin() as db:
        incident = current(db, incident_id, decision.revision)
        before, note = incident.state, decision.note.strip()
        if decision.state not in NEXT[before]:
            raise HTTPException(409, "Une action est en cours sur cet incident." if before == "in_progress"
                                else "Cette décision n’est pas possible dans l’état actuel de l’incident.")
        if note_required(before, decision.state) and not note:
            raise HTTPException(422, "Justification obligatoire pour cette décision.")
        if not advance(db, incident, decision.state):
            raise HTTPException(409, "Une autre décision vient d’être enregistrée.")
        record(db, incident, "decision", actor, note, before, decision.state)
        # The approval was given for a confirmed incident: it does not survive another decision.
        for action in db.scalars(select(ActionRequest).where(ActionRequest.incident_id == incident_id,
                                                             ActionRequest.state.in_(("proposed", "approved")))):
            message = "Annulé : l’incident a été reclassé avant l’exécution."
            if advance(db, action, "cancelled", open_key=None, closed_at=utcnow(), message=message):
                record(db, incident, "block.cancelled", SYSTEM, message, action=action)


def history(db, incident_id):
    rows = db.scalars(select(AuditEntry).where(AuditEntry.incident_id == incident_id).order_by(AuditEntry.id))
    return [{column.name: getattr(row, column.name) for column in AuditEntry.__table__.columns} for row in rows]


def summaries(db, ids):
    """For the list: evidence received since the last human decision, and the state of an open action."""
    decided = select(func.max(AuditEntry.id)).where(AuditEntry.incident_id.in_(ids), AuditEntry.kind == "decision").group_by(AuditEntry.incident_id)
    known = dict(db.execute(select(AuditEntry.incident_id, AuditEntry.evidence_count).where(AuditEntry.id.in_(decided))).all())
    counts = dict(db.execute(select(IncidentEvidence.incident_id, func.count()).where(IncidentEvidence.incident_id.in_(known))
                             .group_by(IncidentEvidence.incident_id)).all())
    pending = dict(db.execute(select(ActionRequest.incident_id, ActionRequest.state).where(
        ActionRequest.incident_id.in_(ids), ActionRequest.open_key.is_not(None))).all())
    return {i: {"new_evidence": max(0, counts.get(i, 0) - known.get(i, counts.get(i, 0))), "action_state": pending.get(i)} for i in ids}
