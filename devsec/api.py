from typing import Literal
import httpx
from . import blocking, ci_source, incidents as followup, modes, reruns
from .database import RerunDecision
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs
from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, IPvAnyAddress, ValidationError
from sqlalchemy import select, func, text, delete, cast, type_coerce, JSON
from sqlalchemy.exc import IntegrityError
from .config import settings, password_hash
from .ci_diagnosis import DESCRIPTIONS
from .ci_corrections import propose
from . import ci_meaning, ci_model, explanations
from .database import TrafficWindow, Deployment, CICorrection, CIDiagnosis, CIExcerpt, CIExplanation, CIHint, CIIncident, CIOtherJobs, database, Event, LoginSession, SessionRole, CollectorStatus, LoginAttempt, Incident, IncidentEvidence, utcnow
from .schemas import Batch, event_adapter, Heartbeat

HERE = Path(__file__).parent


class ModeChoice(BaseModel):
    mode: Literal["laboratoire", "reelles"]


def last_healthy_sha(db):
    return db.scalars(select(Deployment.sha).where(Deployment.state == "success")
                      .order_by(Deployment.updated.desc(), Deployment.id.desc()).limit(1)).first()


def ci_proposal(db, row, category):
    """The correction read in the whole log when it was imported, else the one that the stored line allows."""
    stored = db.get(CICorrection, (row.run_id, row.attempt))
    if stored and stored.text:
        return {"text": stored.text, "command": stored.command or None, "precise": True}
    if ci_source.is_home(row.repo):
        return propose(category, row.test, row.evidence, last_healthy_sha(db))
    return propose(category, row.test, row.evidence, root=None)


def create_app(config=None):
    config = config or settings()
    from .schedules import Schedules
    schedules = Schedules(config)
    engine, sessions = database(config["database_url"])
    app = FastAPI(title="Agent DevSec — collecte", docs_url=None, redoc_url=None)
    app.state.engine, app.state.sessions = engine, sessions
    # A tab left open across a restart would show the header of one mode above the figures of another: it reloads instead.
    start_id = secrets.token_hex(8)
    mode = "laboratoire" if config["demo_url"] else "reelles"
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.globals.update(mode=mode, modes=modes.NAMES)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    @app.middleware("http")
    async def limits(request, call_next):
        # Enforce limit while reading the stream, including chunked transfers.
        if request.method == "POST":
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 1_048_576:
                    return JSONResponse({"detail": "Lot trop volumineux"}, status_code=413)
            request._body = bytes(body)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self'"
        return response

    def collector_auth(request: Request):
        supplied = request.headers.get("authorization", "")
        if not hmac.compare_digest(supplied, "Bearer " + config["collector_token"]):
            raise HTTPException(401, "Collecteur non autorisé")

    # The maintainer alone approves actions (cahier des charges §7, §9); the operator reads and analyses.
    accounts = [(config["admin_username"], config["password_salt"], config["password_hash"], "mainteneur")]
    if config.get("operator_username"):
        accounts.append((config["operator_username"], config["operator_salt"], config["operator_hash"], "operateur"))

    def account_for(username, password):
        found = None
        for name, salt, digest, role in accounts:
            same_name = hmac.compare_digest(username.encode(), name.encode())
            if hmac.compare_digest(password_hash(password, salt), digest) and same_name:
                found = (name, role)
        return found

    def current_user(request):
        """Return (username, role) of a valid session, or None. A session without role is an operator."""
        token_hash = hashlib.sha256(request.cookies.get("devsec_session", "").encode()).hexdigest()
        with sessions() as db:
            row = db.get(LoginSession, token_hash)
            if row is None or row.expires_at <= utcnow():
                return None
            role = db.get(SessionRole, token_hash)
            return (role.username, role.role) if role else ("session sans rôle", "operateur")

    def authenticated(request):
        return current_user(request) is not None

    def viewer(request: Request):
        if not authenticated(request):
            raise HTTPException(401, "Connexion requise")

    def analyst(request: Request):
        """Operator or maintainer: both classify incidents (cahier des charges §7)."""
        user = current_user(request)
        if user is None:
            raise HTTPException(401, "Connexion requise")
        return user[0]

    def maintainer(request: Request):
        user = current_user(request)
        if user is None:
            raise HTTPException(401, "Connexion requise")
        if user[1] != "mainteneur":
            raise HTTPException(403, "Décision réservée au mainteneur.")
        return user[0]

    def check_origin(request):
        if request.headers.get("origin") != config["api_url"]:
            raise HTTPException(403, "Origine non autorisée")

    @app.get("/health")
    def health():
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"status": "ok", "component": "agent-api"}

    @app.get("/login")
    def login_page(request: Request):
        return templates.TemplateResponse(request=request, name="login.html", context={"error": None})

    @app.post("/login")
    async def login(request: Request):
        check_origin(request)
        fields = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        username, password = fields.get("username", [""])[0], fields.get("password", [""])[0]
        key = hashlib.sha256((request.client.host if request.client else "unknown").encode()).hexdigest()
        now = datetime.now(timezone.utc)
        with sessions.begin() as db:
            attempt = db.get(LoginAttempt, key)
            if not attempt:
                attempt = LoginAttempt(key=key, count=0, window_start=now.isoformat())
                db.add(attempt)
            if now - datetime.fromisoformat(attempt.window_start) > timedelta(minutes=5):
                attempt.count, attempt.window_start = 0, now.isoformat()
            blocked = attempt.count >= 10
            if not blocked:
                attempt.count += 1
        if blocked:
            return templates.TemplateResponse(request=request, name="login.html", context={"error": "Trop de tentatives. Réessaie dans 5 minutes."}, status_code=429)
        account = account_for(username, password) if len(password) <= 256 else None
        if account is None:
            return templates.TemplateResponse(request=request, name="login.html", context={"error": "Identifiants incorrects."}, status_code=401)
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with sessions.begin() as db:
            expired = select(LoginSession.token_hash).where(LoginSession.expires_at <= now.isoformat())
            db.execute(delete(SessionRole).where(SessionRole.token_hash.in_(expired)))
            db.execute(delete(LoginSession).where(LoginSession.expires_at <= now.isoformat()))
            db.add(LoginSession(token_hash=token_hash, expires_at=(now + timedelta(hours=8)).isoformat()))
            db.add(SessionRole(token_hash=token_hash, username=account[0], role=account[1]))
            db.get(LoginAttempt, key).count = 0
        response = RedirectResponse("/", status_code=303)
        response.set_cookie("devsec_session", token, httponly=True, samesite="strict", secure=config["api_url"].startswith("https"), max_age=28800)
        return response

    @app.post("/logout")
    def logout(request: Request):
        check_origin(request)
        token_hash = hashlib.sha256(request.cookies.get("devsec_session", "").encode()).hexdigest()
        with sessions.begin() as db:
            db.execute(delete(SessionRole).where(SessionRole.token_hash == token_hash))
            db.execute(delete(LoginSession).where(LoginSession.token_hash == token_hash))
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie("devsec_session")
        return response

    @app.get("/")
    def dashboard(request: Request):
        user = current_user(request)
        if user is None:
            return RedirectResponse("/login", status_code=303)
        return templates.TemplateResponse(request=request, name="dashboard.html",
                                          context={"demo_url": config["demo_url"], "client_url": config.get("client_url"), "username": user[0], "role": user[1], "start_id": start_id,
                                                   "can_switch": bool(config.get("switch_file")) and user[1] == "mainteneur", "notice": config.get("notice")})

    @app.post("/mode", status_code=202)
    def change_mode(choice: ModeChoice, request: Request, username: str = Depends(maintainer)):
        """Leave the request to the supervisor, which restarts the services on the other database."""
        check_origin(request)
        if not config.get("switch_file"):
            raise HTTPException(409, "Cette installation ne change pas de mode depuis le tableau de bord.")
        if choice.mode == mode:
            raise HTTPException(409, f"DevSec est déjà en mode « {modes.NAMES[mode]} ».")
        modes.ask(config["switch_file"], choice.mode)
        return {"mode": choice.mode, "start_id": start_id}

    def event_detail(row):
        payload = json.loads(row.payload)
        if row.event_type == "auth.success":
            payload["schedule"] = schedules.assess(payload)
        return payload

    @app.get("/events", dependencies=[Depends(viewer)])
    def events(event_type: str = "", before: int | None = None, source_ip: IPvAnyAddress | None = None):
        if event_type not in ("", "auth.failure", "auth.success", "http.access", "audit.task_granted", "audit.task_action", "audit.role_change", "audit.sensitive_action",
                              "session.command", "audit.rights_change", "audit.privileged_operation", "api.call"):
            raise HTTPException(422, "Type inconnu")
        with sessions() as db:
            query = select(Event)
            if source_ip is not None:
                payload = cast(Event.payload, JSON) if engine.dialect.name == "postgresql" else type_coerce(Event.payload, JSON)
                query = query.where(payload["source_ip"].as_string() == str(source_ip))
            if event_type:
                query = query.where(Event.event_type == event_type)
            if before is not None:
                query = query.where(Event.id < before)
            rows = db.scalars(query.order_by(Event.id.desc()).limit(51)).all()
            return {"items": [{"id": r.id, "received_at": r.received_at, **event_detail(r)} for r in rows[:50]], "next_cursor": rows[49].id if len(rows) > 50 else None}

    @app.get("/stats", dependencies=[Depends(viewer)])
    def stats():
        with sessions() as db:
            total = db.scalar(select(func.count()).select_from(Event))
            failures = db.scalar(select(func.count()).select_from(Event).where(Event.outcome == "failure"))
            successes = db.scalar(select(func.count()).select_from(Event).where(Event.event_type == "auth.success"))
            row = db.get(CollectorStatus, "demo-auth")
            return {"start_id": start_id, "total": total, "failures": failures, "successes": successes, "incidents": db.scalar(select(func.count()).select_from(Incident)), "storage": engine.dialect.name,
                    "collector": {"last_seen_at": row.last_seen_at, "pending": row.pending, "quarantined": row.quarantined} if row else None}

    @app.get("/traffic/windows", dependencies=[Depends(viewer)])
    def traffic_windows():
        with sessions() as db:
            rows = db.scalars(select(TrafficWindow).order_by(TrafficWindow.minute.desc(), TrafficWindow.id.desc()).limit(50))
            return {"items": [{**{c.name: getattr(row, c.name) for c in TrafficWindow.__table__.columns
                                  if c.name != "evidence"}, "atypical": row.score < 0} for row in rows]}

    @app.get("/traffic/windows/{window_id}/events", dependencies=[Depends(viewer)])
    def traffic_evidence(window_id: int, after: int = 0):
        with sessions() as db:
            row = db.get(TrafficWindow, window_id)
            if row is None:
                raise HTTPException(404, "Fenêtre inconnue")
            ids = [i for i in json.loads(row.evidence) if i > after]
            events = db.scalars(select(Event).where(Event.id.in_(ids[:100])).order_by(Event.id))
            return {"items": [{"id": event.id, **event_detail(event)} for event in events],
                    "next_cursor": ids[99] if len(ids) > 100 else None}

    @app.get("/deployments", dependencies=[Depends(viewer)])
    def deployments():
        ordered = select(Deployment).order_by(Deployment.updated.desc(), Deployment.id.desc())
        with sessions() as db:
            last = db.scalars(ordered.where(Deployment.state == "success").limit(1)).first()
            rows = db.scalars(ordered.limit(50))
            return {"last_healthy_sha": last.sha if last else None,
                    "items": [{"id": row.id, "sha": row.sha, "environment": row.environment,
                               "updated": row.updated, "state": row.state,
                               "incident": row.state in ("error", "failure")} for row in rows]}

    @app.get("/ci/incidents", dependencies=[Depends(viewer)])
    def ci_incidents():
        with sessions() as db:
            source = ci_source.as_dict(db)
            rows = db.execute(select(CIIncident, CIDiagnosis.category).outerjoin(CIDiagnosis)
                              .where(func.lower(CIIncident.repo) == source["repo"].lower()).order_by(CIIncident.updated.desc()).limit(50))
            items = []
            for row, category in rows:
                decision = db.get(RerunDecision, (row.run_id, row.attempt))
                category = category or ("test" if row.test else "unknown")
                proposal = ci_proposal(db, row, category)
                hint = db.get(CIHint, (row.run_id, row.attempt))
                others = db.get(CIOtherJobs, (row.run_id, row.attempt))
                family = hint.family if hint and hint.family_confidence >= ci_model.FAMILY_THRESHOLD else ""
                items.append({**{c.name: getattr(row, c.name) for c in CIIncident.__table__.columns},
                              "decision": reruns.as_dict(decision) if decision else None,
                              "rerunnable": row.repo == reruns.REPO,
                              "category": category, "cause": DESCRIPTIONS[category][0],
                              "correction": proposal["text"], "command": proposal["command"],
                              "precise": proposal["precise"], "meaning": ci_meaning.meaning(category, row.evidence),
                              "others": [{**job, "cause": DESCRIPTIONS[job["category"]][0] if job["category"] in DESCRIPTIONS else ""}
                                         for job in json.loads(others.jobs)] if others else [],
                              "hint": {"line": hint.line, "excerpt": hint.excerpt, "family": family, "model": hint.model} if hint else None,
                              "url": f"https://github.com/{row.repo}/actions/runs/{row.run_id}/attempts/{row.attempt}"})
            return {"source": source, "items": items}

    @app.post("/ci/source")
    def follow_repository(choice: ci_source.Choice, request: Request, username: str = Depends(maintainer)):
        check_origin(request)
        try:
            ci_source.follow(sessions, choice, username)
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        with sessions() as db:
            return ci_source.as_dict(db)

    @app.post("/ci/source/read", status_code=202)
    def read_again(request: Request, username: str = Depends(analyst)):
        """Ask the CI service for a reading now, absent logs included. It only sends GET requests to GitHub."""
        check_origin(request)
        ci_source.ask_reading(sessions, username)
        return {"message": "Relecture demandée."}

    @app.post("/ci/incidents/{run_id}/{attempt}/rerun/{decision}")
    def rerun_decision(run_id: int, attempt: int, decision: Literal["approve", "refuse"], request: Request,
                       username: str = Depends(maintainer)):
        check_origin(request)
        with httpx.Client(timeout=15, trust_env=False) as client:
            return reruns.decide(sessions, run_id, attempt, username, decision == "approve", client)

    def incident_json(row):
        return {column.name: getattr(row, column.name) for column in Incident.__table__.columns}

    @app.get('/incidents', dependencies=[Depends(viewer)])
    def incidents(before: int | None = None, state: Literal["", "new", "to_review", "confirmed", "in_progress", "false_positive", "resolved", "unresolved"] = ""):
        with sessions() as db:
            query = select(Incident)
            if state:
                query = query.where(Incident.state == state)
            if before is not None:
                query = query.where(Incident.id < before)
            rows = db.scalars(query.order_by(Incident.id.desc()).limit(51)).all()
            follow = followup.summaries(db, [row.id for row in rows[:50]])
            return {'items': [{**incident_json(row), **follow[row.id]} for row in rows[:50]], 'next_cursor': rows[49].id if len(rows)>50 else None}

    @app.get('/incidents/{incident_id}', dependencies=[Depends(viewer)])
    def incident_detail(incident_id: int):
        with sessions() as db:
            row = db.get(Incident, incident_id)
            if row is None:
                raise HTTPException(404, 'Incident inconnu')
            proofs = db.scalars(select(Event).join(IncidentEvidence, IncidentEvidence.event_id == Event.id).where(IncidentEvidence.incident_id == incident_id).order_by(Event.event_time, Event.id)).all()
            kinds = {proof.event_type for proof in proofs}
            if row.rule == "C1":
                title = "Accès sensible après des échecs de connexion"
                access = "La session ouverte a ensuite consulté la page de statut protégée."
                if "session.command" in kinds:
                    access = "La session ouverte a ensuite exécuté des commandes."
                elif kinds & {"audit.rights_change", "audit.privileged_operation"}:
                    access = "La même adresse a ensuite administré le serveur. Lien faible : le journal ne nomme ni le compte ni la session."
                explanation = ("Au moins cinq refus puis une connexion acceptée sur le même compte depuis la même IP "
                               f"en cinq minutes. {access} "
                               "Vérifier que le titulaire reconnaît cette activité.")
            elif row.rule == "C2":
                title = "Accès sensible après une exploration"
                explanation = ("Au moins 20 routes ou appels d’API distincts en 60 secondes, avec au moins 50 % de refus, puis un accès "
                               "sensible réussi depuis la même origine en dix minutes."
                               + ("" if "api.call" in kinds else " Lien faible : seule l’adresse relie les deux étapes."))
            elif row.rule == "C3":
                title = "Privilèges suspects après une connexion atypique"
                explanation = ("Connexion hors planning ou depuis une adresse nouvelle pour ce compte, puis changement de droits, puis opération "
                               "privilégiée en dix minutes, hors maintenance déclarée. Vérifier s’il s’agit d’une intervention prévue."
                               + (" Lien faible : le journal ne nomme pas le compte, seule l’adresse relie les étapes."
                                  if row.environment == "replay" else ""))
            elif row.rule == "R3":
                title = "Action sensible après élévation de rôle"
                explanation = "Le même compte a obtenu le rôle admin puis modifié un paramètre sous 15 minutes, hors intervention autorisée couvrant la séquence."
                if row.environment == "replay":
                    explanation = "La même adresse a changé des droits puis mené une opération privilégiée sous 15 minutes. Lien faible : le journal ne nomme pas le compte."
                if any(p.event_type == "audit.task_action" for p in proofs):
                    title = "Action exécutée hors autorisation"
                    explanation = "Aucune délégation valide ne couvre cette opération sur cette ressource au moment de son exécution."
            elif row.rule == "R4":
                title = "Connexion réussie hors planning"
                explanation = "L’heure locale est en dehors des créneaux prévus. Signal de faible gravité."
            elif row.rule == "R2":
                title = "Scan HTTP possible"
                explanation = "Au moins 20 routes distinctes en 60 secondes, avec au moins 50 % de réponses 403 ou 404 pour cette IP et ce service."
                if "api.call" in kinds:
                    title = "Exploration d’API possible"
                    explanation = "Au moins 20 appels d’API distincts en 60 secondes, avec au moins 50 % de refus pour cette identité et cette IP."
            else:
                title = "Échecs de connexion répétés"
                explanation = "Au moins 5 échecs du même compte et de la même IP sur 5 minutes."
            return {**incident_json(row), "title": title, "explanation": explanation,
                    "evidence": [event_detail(event) for event in proofs]}

    def own_address(request):
        return request.client.host if request.client else None

    @app.get("/incidents/{incident_id}/decisions")
    def incident_followup(incident_id: int, request: Request, username: str = Depends(analyst)):
        with sessions() as db:
            row = followup.find(db, incident_id)
            return {**incident_json(row), **followup.summaries(db, [incident_id])[incident_id], "revision": followup.revision(row),
                    "choices": [{"state": state, "note_required": followup.note_required(row.state, state)} for state in followup.NEXT[row.state]],
                    "block": {"obstacle": blocking.obstacle(config, row, own_address(request)), "seconds": blocking.duration(config),
                              "action": blocking.latest(db, incident_id)},
                    "history": followup.history(db, incident_id)}

    @app.post("/incidents/{incident_id}/decisions")
    def decide_incident(incident_id: int, decision: followup.Decision, request: Request, username: str = Depends(analyst)):
        check_origin(request)
        followup.decide(sessions, incident_id, decision, username)
        return incident_followup(incident_id, request, username)

    @app.post("/incidents/{incident_id}/block", status_code=201)
    def propose_block(incident_id: int, proposal: blocking.Proposal, request: Request, username: str = Depends(analyst)):
        check_origin(request)
        return blocking.propose(sessions, config, incident_id, proposal.revision, username, own_address(request))

    @app.post("/actions/{action_id}/approve", status_code=202)
    def approve_action(action_id: str, approval: blocking.Approval, request: Request, username: str = Depends(maintainer)):
        check_origin(request)
        return blocking.approve(sessions, config, action_id, approval.context, username, own_address(request))

    @app.post("/actions/{action_id}/reject")
    def reject_action(action_id: str, request: Request, username: str = Depends(maintainer)):
        check_origin(request)
        return blocking.refuse(sessions, action_id, username)

    @app.post("/actions/{action_id}/revoke", status_code=202)
    def revoke_action(action_id: str, request: Request, username: str = Depends(maintainer)):
        check_origin(request)
        return blocking.revoke(sessions, action_id, username)

    @app.post("/incidents/{incident_id}/explanation", dependencies=[Depends(viewer)])
    def explain_incident(incident_id: int, request: Request):
        check_origin(request)
        detail = incident_detail(incident_id)
        facts = explanations.security_facts(detail)
        http = [event for event in detail["evidence"] if event["event_type"] == "http.access"]
        if http:
            # Include only scored windows whose saved snapshot actually contains incident evidence.
            with sessions() as db:
                ids = set(db.scalars(select(IncidentEvidence.event_id).where(IncidentEvidence.incident_id == incident_id)))
                minutes = [datetime.fromisoformat(e["event_time"].replace("Z", "+00:00")).replace(second=0, microsecond=0)
                           for e in http]
                windows = db.scalars(select(TrafficWindow).where(
                    TrafficWindow.minute.between(min(minutes).isoformat(), max(minutes).isoformat()),
                    TrafficWindow.service == detail["service"], TrafficWindow.environment == detail["environment"]
                ).order_by(TrafficWindow.minute.desc(), TrafficWindow.id.desc()))
                for window in windows:
                    if ids.intersection(json.loads(window.evidence)):
                        verdict = "atypique" if window.score < 0 else "normale"
                        facts["ML1"] = (f"Fenêtre HTTP #{window.id} du {window.minute} contenant une preuve de l’incident. "
                                        f"Isolation Forest : score {window.score:.4f}, fenêtre {verdict}. "
                                        "Ce score porte sur la minute entière.")
                        break
        return explanations.generate(facts,
                                     "Vérifier la chronologie et confirmer le contexte avec le responsable.")

    @app.post("/ci/incidents/{run_id}/{attempt}/explanation", dependencies=[Depends(viewer)])
    def explain_ci(run_id: int, attempt: int, request: Request):
        check_origin(request)
        with sessions() as db:
            row = db.get(CIIncident, (run_id, attempt))
            if row is None:
                raise HTTPException(404, "Tentative CI inconnue")
            diagnosis = db.get(CIDiagnosis, (run_id, attempt))
            category = diagnosis.category if diagnosis else ("test" if row.test else "unknown")
            cause = DESCRIPTIONS[category][0]
            proposal = ci_proposal(db, row, category)
            kept = db.get(CIExcerpt, (run_id, attempt))
            facts = explanations.ci_facts(row, cause, json.loads(kept.lines) if kept else [])
            plain = {"resume": ci_meaning.story(row.job, row.step, category, row.evidence), "hypothese": ci_meaning.meaning(category, row.evidence)}
            answered, asked = db.get(CIExplanation, (run_id, attempt)), explanations.question(facts, proposal["text"])
            if answered and answered.question == asked:
                return json.loads(answered.answer)
        if category == "unavailable":
            # Nothing was read: a model could only invent a cause.
            return explanations.fallback(facts, proposal["text"], plain, "Le journal de cet échec n’a pas été lu : il n’y a rien à expliquer pour l’instant.", proposal["command"])
        answer = explanations.explain_ci(facts, proposal["text"], plain, row.evidence, proposal["command"])
        if answer["source"] == "llm" and answer["model"] == explanations.wanted_model():  # The small model only stands in for it.
            with sessions.begin() as db:
                db.merge(CIExplanation(run_id=run_id, attempt=attempt, question=asked, answer=json.dumps(answer, ensure_ascii=False), written=utcnow()))
        return answer

    @app.post("/deployments/{deployment_id}/explanation", dependencies=[Depends(viewer)])
    def explain_deployment(deployment_id: int, request: Request):
        check_origin(request)
        with sessions() as db:
            row = db.get(Deployment, deployment_id)
            if row is None or row.state not in ("failure", "error"):
                raise HTTPException(404, "Incident de déploiement inconnu")
            facts = {"P1": f"Déploiement de test #{row.id} en échec.",
                     "P2": f"Statut GitHub {row.state} enregistré le {row.updated}."}
        return explanations.generate(facts, "Consulter le job de déploiement pour identifier l’étape en échec.")

    @app.post("/events/batch", status_code=202, dependencies=[Depends(collector_auth)])
    def ingest(batch: Batch):
        accepted, duplicates, rejected = [], [], []
        with sessions.begin() as db:
            for index, raw in enumerate(batch.events):
                try:
                    item = event_adapter.validate_python(raw)
                except (ValidationError, ValueError):
                    rejected.append({"index": index, "code": "invalid_event"})
                    continue
                payload = item.model_dump(mode="json")
                if payload.get("actor", "") is None:
                    payload.pop("actor")  # Preserve the canonical payload of historical HTTP events.
                outcome = getattr(item, "outcome", None) or item.event_type.split(".")[0]
                try:
                    with db.begin_nested():
                        db.add(Event(source=item.source, external_id=item.event_id, event_time=item.event_time.isoformat(), received_at=utcnow(), event_type=item.event_type, outcome=outcome, service=item.service, payload=json.dumps(payload)))
                        db.flush()
                    accepted.append(item.event_id)
                except IntegrityError:
                    old = db.scalar(select(Event).where(Event.source == item.source, Event.external_id == item.event_id))
                    if old is None:
                        raise
                    if json.loads(old.payload) != payload:
                        rejected.append({"index": index, "code": "event_id_conflict"})
                    else:
                        duplicates.append(item.event_id)
        return {"batch_id": batch.batch_id, "accepted": accepted, "duplicates": duplicates, "rejected": rejected}

    @app.post("/collectors/heartbeat", dependencies=[Depends(collector_auth)])
    def heartbeat(data: Heartbeat):
        with sessions.begin() as db:
            row = db.get(CollectorStatus, data.source)
            if row is None:
                row = CollectorStatus(source=data.source)
                db.add(row)
            row.last_seen_at, row.pending, row.quarantined = utcnow(), data.pending, data.quarantined
        return {"status": "ok"}

    return app
