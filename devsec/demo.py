from datetime import datetime, timedelta, timezone
from typing import Literal
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import threading
import uuid
from fastapi import FastAPI, Request, Response, HTTPException
from starlette.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from .schedules import Schedules, account_id
from .config import settings
from .database import utcnow
from .schemas import DEMO_SESSION_LIFETIME, SESSION_PATH


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


def create_demo(config=None):
    config = config or settings()
    app = FastAPI(title="Application de laboratoire", docs_url=None, redoc_url=None)
    schedules = Schedules(config)
    lock = threading.Lock()
    session_lock = threading.Lock()
    demo_sessions = {}
    templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")

    def write_event(event):
        path = Path(config["log_file"])
        path.parent.mkdir(parents=True, exist_ok=True)
        with lock, path.open("a", encoding="utf-8") as output:
            output.write(json.dumps(event, ensure_ascii=False) + "\n")
            output.flush()
            os.fsync(output.fileno())

    @app.middleware("http")
    async def access_log(request: Request, call_next):
        started = utcnow()
        request.state.request_id = str(uuid.uuid4())
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            path = request.scope["raw_path"].split(b"?", 1)[0].decode("ascii")
            await run_in_threadpool(write_event, {
                "schema_version": "1.0", "event_type": "http.access", "source": "demo-http",
                "event_id": str(uuid.uuid4()), "request_id": request.state.request_id,
                "event_time": started, "service": "demo-app", "environment": "lab",
                "source_ip": request.client.host, "method": request.method,
                "path": path, "status_code": status, "synthetic": True,
                **getattr(request.state, "access_context", {}),
            })

    @app.get("/")
    def home(request: Request):
        return templates.TemplateResponse(request=request, name="demo.html", context={"agent_url": config["api_url"]})

    @app.get("/health")
    def health():
        return {"status": "ok", "component": "demo-app"}

    @app.post("/auth/login")
    def login(data: Credentials, request: Request, response: Response):
        if request.headers.get("origin") != config["demo_url"]:
            raise HTTPException(403, "Origine non autorisée")
        success = hmac.compare_digest(data.username.encode(), b"etudiant") and hmac.compare_digest(data.password.encode(), b"demo-lab")
        now = datetime.now(timezone.utc)
        actor = None
        if success:
            token = secrets.token_urlsafe(32)
            actor = {"session_id": "sid-" + uuid.uuid4().hex, "user_id": account_id(config, data.username)}
            with session_lock:
                for key in [k for k, (_, expiry) in demo_sessions.items() if expiry <= now]:
                    del demo_sessions[key]
                demo_sessions[token] = (actor, now + DEMO_SESSION_LIFETIME)
            response.set_cookie("devsec_demo", token, path=SESSION_PATH, httponly=True, samesite="strict",
                                secure=config["demo_url"].startswith("https"), max_age=int(DEMO_SESSION_LIFETIME.total_seconds()))
        return log_auth(request, data.username, success, now.isoformat(), actor["session_id"] if actor else None)

    @app.get(SESSION_PATH)
    def read_admin_status(request: Request):
        with session_lock:
            session = demo_sessions.get(request.cookies.get("devsec_demo"))
        if session is None or datetime.now(timezone.utc) >= session[1]:
            raise HTTPException(403, "Connexion de test requise")
        request.state.access_context = {"actor": session[0]}
        return {"service": "demo-app", "statut": "opérationnel", "accès": "consultation"}


    def log_auth(request, username, success, event_time, session_id=None):
        event_id = str(uuid.uuid4())
        event = {"schema_version": "1.0", "event_id": event_id, "source": "demo-auth", "event_type": "auth.success" if success else "auth.failure",
                 "event_time": event_time, "service": "demo-app", "environment": "lab", "source_ip": request.client.host,
                 "user_id": account_id(config, username),
                 "session_id": session_id, "request_id": request.state.request_id, "outcome": "success" if success else "failure", "synthetic": True,
                 "raw_redacted": "authentication succeeded" if success else "authentication failed"}
        write_event(event)
        return {"success": success, "event_id": event_id, "message": "Connexion de test acceptée." if success else "Connexion de test refusée."}

    @app.post("/simulation/horaire")
    def simulate_schedule(request: Request, account: Literal["etudiant", "technicien", "stagiaire", "visiteur"]):
        if request.headers.get("origin") != config["demo_url"]:
            raise HTTPException(403, "Origine non autorisée")
        now = datetime.now(schedules.zone)
        tuesday = now - timedelta(days=(now.weekday() - 1) % 7)
        stamp = tuesday.replace(hour=23, minute=0, second=0, microsecond=0)
        if stamp > now:
            stamp -= timedelta(days=7)
        return log_auth(request, account, True, stamp.astimezone(timezone.utc).isoformat())

    @app.post("/simulation/privileges")
    def simulate_privileges(request: Request, scenario: Literal["authorized", "outside", "denied"] = "outside"):
        if request.headers.get("origin") != config["demo_url"]:
            raise HTTPException(403, "Origine non autorisée")
        # A fresh fictional account keeps independent classroom exercises separate.
        user = "usr-" + uuid.uuid4().hex[:24]
        common = {"schema_version": "1.0", "source": "demo-audit", "service": "demo-app",
                  "environment": "lab", "user_id": user, "synthetic": True,
                  "source_ip": request.client.host, "request_id": request.state.request_id}
        start = datetime.now(timezone.utc)
        principal = hmac.new(bytes.fromhex(config["pseudonym_key"]), b"lab-supervisor", hashlib.sha256)
        write_event({**common, "event_id": str(uuid.uuid4()), "event_time": start.isoformat(),
                     "event_type": "audit.task_granted", "granted_by": "usr-" + principal.hexdigest()[:24],
                     "operation": "service.restart", "resource": "demo-worker",
                     "expires_at": (start + timedelta(hours=1)).isoformat()})
        def record_action(operation, result):
            write_event({**common, "event_id": str(uuid.uuid4()), "event_time": utcnow(),
                         "event_type": "audit.task_action", "operation": operation,
                         "resource": "demo-worker", "result": result})

        record_action("service.restart", "executed")
        if scenario != "authorized":
            record_action("settings.update", "denied" if scenario == "denied" else "executed")
        return {"user_id": user}

    return app
