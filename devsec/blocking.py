"""Temporary block of one lab client address: proposal, approval, execution, check, then lift.

The API only records what people decide. This worker (python -m devsec.blocking) alone talks to the test application,
so an approval interrupted by a stop is either resumed or expired, never replayed.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
import time
import uuid

import httpx
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .config import settings
from .database import ActionRequest, Incident, database, utcnow
from .denylist import LONGEST, protected
from .incidents import SYSTEM, advance, current, find, record, revision

APPROVAL = timedelta(minutes=10)
ATTEMPTS = 3
CLIENT = "vérifié depuis le poste client de test"


class Proposal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str = Field(min_length=1, max_length=64)


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    context: str = Field(min_length=1, max_length=64)


def duration(config):
    """Five minutes. "block_seconds" may only shorten it, for a demonstration."""
    return min(int(config.get("block_seconds", LONGEST.total_seconds())), int(LONGEST.total_seconds()))


def spelled(seconds):
    return f"{seconds // 60} min" if seconds % 60 == 0 else f"{seconds} s"


def after(delta):
    return (datetime.now(timezone.utc) + delta).isoformat()


def obstacle(config, incident, own_address=None):
    """Why no block can be proposed on this incident, or None."""
    if incident.environment != "lab":
        return "Journaux publics rejoués : l’application d’origine n’est pas sur ce poste, il n’y a rien à bloquer."
    if protected(config, incident.source_ip) or incident.source_ip == own_address:
        return "Adresse protégée : elle sert à l’administration ou au contrôle de santé."
    if incident.severity == "low":
        return "Signal de gravité faible : il ne suffit pas à justifier un blocage."
    if incident.state != "confirmed":
        return "Une action est en cours." if incident.state == "in_progress" else "Confirmer l’incident avant de proposer un blocage."
    return None


def context(incident, target, seconds):
    """What the approval covers: one incident in its present state, one address, one duration."""
    return hashlib.sha256(json.dumps([revision(incident), target, seconds]).encode()).hexdigest()


def as_dict(action):
    return {c.name: getattr(action, c.name) for c in ActionRequest.__table__.columns if c.name != "open_key"}


def latest(db, incident_id):
    row = db.scalars(select(ActionRequest).where(ActionRequest.incident_id == incident_id)
                     .order_by(ActionRequest.proposed_at.desc()).limit(1)).first()
    return as_dict(row) if row else None


def close(db, action, state, kind, message, actor=SYSTEM, **values):
    """End an action. The block itself settles nothing: the incident goes back to a person."""
    incident = db.get(Incident, action.incident_id)
    if not advance(db, action, state, open_key=None, closed_at=utcnow(), message=message, **values):
        return False
    before = incident.state
    if before == "in_progress":
        advance(db, incident, "confirmed")
    record(db, incident, kind, actor, message, before, incident.state, action)
    return True


def expire(sessions):
    """An unanswered proposal, or an approval that could not be executed, stops being valid after ten minutes."""
    with sessions.begin() as db:
        for action in db.scalars(select(ActionRequest).where(ActionRequest.state.in_(("proposed", "approved")),
                                                             ActionRequest.expires_at <= utcnow())).all():
            close(db, action, "expired", "block.expired",
                  "Proposition expirée après 10 minutes sans accord." if action.state == "proposed"
                  else "Accord expiré après 10 minutes sans exécution.")


def propose(sessions, config, incident_id, seen, actor, own_address=None):
    expire(sessions)
    with sessions.begin() as db:
        incident = current(db, incident_id, seen)
        reason = obstacle(config, incident, own_address)
        if reason:
            raise HTTPException(409, reason)
        key, seconds = "ip_block:" + incident.source_ip, duration(config)
        action = ActionRequest(id=str(uuid.uuid4()), incident_id=incident_id, kind="ip_block", target=incident.source_ip,
                               seconds=seconds, context=context(incident, incident.source_ip, seconds), state="proposed",
                               open_key=key, proposed_by=actor, proposed_at=utcnow(), expires_at=after(APPROVAL),
                               attempts=0, message="En attente du mainteneur.")
        try:
            with db.begin_nested():
                db.add(action)
                db.flush()
        except IntegrityError:
            existing = db.scalar(select(ActionRequest).where(ActionRequest.open_key == key))
            if existing and existing.incident_id == incident_id:
                return as_dict(existing)
            raise HTTPException(409, "Un blocage est déjà ouvert pour cette adresse, sur un autre incident.")
        record(db, incident, "block.proposed", actor, f"Bloquer {action.target} pendant {spelled(seconds)}.", action=action)
        return as_dict(action)


def requested(db, action_id):
    action = db.get(ActionRequest, action_id)
    if action is None:
        raise HTTPException(404, "Action inconnue")
    return action


def approve(sessions, config, action_id, seen, actor, own_address=None):
    expire(sessions)
    with sessions.begin() as db:
        action = requested(db, action_id)
        incident = find(db, action.incident_id)
        if action.state in ("approved", "running", "active", "uncertain"):
            return as_dict(action)  # Double click: the first approval stands, nothing is sent twice.
        if action.state != "proposed":
            raise HTTPException(409, "Cette proposition n’est plus valable. " + action.message)
        reason = obstacle(config, incident, own_address)
        if reason or not seen == action.context == context(incident, action.target, action.seconds):
            raise HTTPException(409, reason or "Le contexte a changé depuis la proposition. Relire le dossier.")
        if advance(db, action, "approved", decided_by=actor, decided_at=utcnow(), expires_at=after(APPROVAL),
                   message="Accord enregistré, envoi à l’application."):
            record(db, incident, "block.approved", actor, f"Accord pour bloquer {action.target} pendant {spelled(action.seconds)}.",
                   action=action)
        return as_dict(action)


def refuse(sessions, action_id, actor):
    with sessions.begin() as db:
        action = requested(db, action_id)
        if action.state == "refused":
            return as_dict(action)
        if action.state not in ("proposed", "approved") or not close(
                db, action, "refused", "block.refused", "Refusé par le mainteneur.", actor, decided_by=actor, decided_at=utcnow()):
            raise HTTPException(409, "Cette proposition n’est plus en attente.")
        return as_dict(action)


def revoke(sessions, action_id, actor):
    with sessions.begin() as db:
        action = requested(db, action_id)
        if action.state in ("lifting", "lifted"):
            return as_dict(action)
        if action.state not in ("running", "uncertain", "active") or not advance(
                db, action, "lifting", message="Levée anticipée demandée."):
            raise HTTPException(409, "Aucun blocage à lever.")
        record(db, find(db, action.incident_id), "block.revoked", actor, "Levée anticipée demandée.", action=action)
        return as_dict(action)


class Executor:
    """Bounded adapter: it can only add, read or lift one entry of the deny list of the test application."""

    def __init__(self, sessions, config, app, client):
        self.sessions, self.config, self.app, self.client = sessions, config, app, client

    def cycle(self):
        expire(self.sessions)
        steps = {"approved": self.start, "running": self.send, "active": self.watch, "uncertain": self.watch, "lifting": self.lift}
        with self.sessions() as db:
            actions = db.scalars(select(ActionRequest).where(ActionRequest.state.in_(steps))).all()
        for action in actions:
            steps[action.state](action)

    def start(self, action):
        with self.sessions.begin() as db:
            action = db.get(ActionRequest, action.id)
            incident = db.get(Incident, action.incident_id)
            if obstacle(self.config, incident) or action.context != context(incident, action.target, action.seconds):
                close(db, action, "cancelled", "block.cancelled", "Annulé : le contexte a changé depuis l’accord.")
                return
            if not advance(db, incident, "in_progress"):
                return
            # The end is fixed before the first call, so that sending again can never extend the block.
            if not advance(db, action, "running", ends_at=after(timedelta(seconds=action.seconds)), message="Envoi à l’application."):
                advance(db, incident, "confirmed")
                return
            record(db, incident, "block.sent", SYSTEM, "Demande envoyée à l’application de test.", "confirmed", "in_progress", action)
        self.send(action)

    def ask(self, method, action, **content):
        """(HTTP status, block in force), or None when the application gives no usable answer."""
        try:
            answer = self.app.request(method, f"/internal/blocks/{action.id}", **content)
            if answer.status_code >= 500:
                return None
            return answer.status_code, answer.is_success and answer.json()["active"] is True
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return None

    def send(self, action):
        answer = self.ask("PUT", action, json={"address": action.target, "expires_at": action.ends_at})
        if answer:
            status, active = answer
            if active:
                self.confirm(action)
            else:
                reason = "heure de fin déjà passée" if status == 200 else f"HTTP {status}"
                self.finish(action, "failed", "block.failed", f"Échec : l’application n’a pas appliqué le blocage ({reason}).")
            return
        with self.sessions.begin() as db:
            action = db.get(ActionRequest, action.id)
            if action.attempts + 1 < ATTEMPTS:
                advance(db, action, "running", attempts=action.attempts + 1, message="L’application ne répond pas, nouvel essai.")
            elif advance(db, action, "uncertain", attempts=action.attempts + 1,
                         message="Résultat inconnu : l’application ne répond pas. Vérification en cours."):
                record(db, db.get(Incident, action.incident_id), "block.uncertain", SYSTEM, "Résultat inconnu après trois essais.", action=action)

    def confirm(self, action):
        status = self.probe(action.target)
        message = {403: f"Blocage actif. Refus {CLIENT} (HTTP 403).",
                   None: "Blocage actif selon l’application. Refus non vérifié depuis cette adresse."}.get(
                       status, f"Blocage enregistré, mais le poste client de test accède encore à l’application (HTTP {status}).")
        with self.sessions.begin() as db:
            action = db.get(ActionRequest, action.id)
            if action.state in ("running", "uncertain") and advance(db, action, "active", message=message):
                record(db, db.get(Incident, action.incident_id), "block.active", SYSTEM, message, action=action)

    def watch(self, action):
        if action.state == "active" and action.ends_at > utcnow():
            return
        status, active = self.ask("GET", action) or (None, False)
        if status not in (200, 404):
            return  # The application drops the block by itself at the planned time; the record waits for its answer.
        if action.state == "active" and not active:
            self.finish(action, "ended", "block.ended", "Blocage levé automatiquement à l’heure prévue. " + self.access(action.target))
        elif action.state == "uncertain" and active:
            self.confirm(action)
        elif action.state == "uncertain":
            self.finish(action, "failed", "block.failed", "Échec : aucun blocage actif dans l’application.")

    def lift(self, action):
        status, active = self.ask("DELETE", action) or (None, False)
        if status in (200, 404) and not active:
            self.finish(action, "lifted", "block.lifted", "Blocage levé avant l’heure prévue. " + self.access(action.target))

    def finish(self, action, state, kind, message):
        with self.sessions.begin() as db:
            action = db.get(ActionRequest, action.id)
            if action.open_key:
                close(db, action, state, kind, message)

    def probe(self, address):
        """HTTP status received by the test client, or None when it does not answer or uses another address."""
        try:
            answer = self.client.get("/health")
        except httpx.HTTPError:
            return None
        return answer.status_code if answer.headers.get("x-client-address") == address else None

    def access(self, address):
        status = self.probe(address)
        if status is None:
            return "Accès non vérifié depuis cette adresse."
        return f"Accès de nouveau possible, {CLIENT} (HTTP 200)." if status == 200 else f"Le poste client de test reçoit encore HTTP {status}."


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    config = settings()
    engine, sessions = database(config["database_url"])
    app = httpx.Client(base_url=os.environ.get("DEVSEC_DEMO_INTERNAL", config["demo_url"]), trust_env=False, timeout=5,
                       headers={"Authorization": "Bearer " + config["action_token"]})
    client = httpx.Client(base_url=os.environ.get("DEVSEC_CLIENT_INTERNAL", config["client_url"]), trust_env=False, timeout=5)
    executor = Executor(sessions, config, app, client)
    try:
        while True:
            try:
                executor.cycle()
            except Exception:
                logging.exception("Actions : cycle interrompu, reprise au prochain cycle")
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
