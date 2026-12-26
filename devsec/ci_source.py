"""Which GitHub repository DevSec follows. Any repository can be read; only the project's own can be acted on.

The choice is made on the dashboard by the maintainer, or with DEVSEC_GITHUB_REPO and DEVSEC_GITHUB_WORKFLOW before any choice.
Following a repository only sends GET requests to the GitHub API.
"""
from collections import namedtuple
import logging
import os
import re

from pydantic import BaseModel, Field
from sqlalchemy import func, select

from .database import CIReadRequest, CISource, CISourceStatus, utcnow

HOME, HOME_WORKFLOW = "elwafiZiad/devsec-agent", "tests.yml"
Source = namedtuple("Source", "repo workflow")
OWNER, NAME = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", r"[A-Za-z0-9_.-]{1,100}"
ADDRESS = re.compile(rf"(?:https?://(?:www\.)?github\.com/)?({OWNER})/({NAME})(?:/[\w./-]*)?")
WORKFLOW = re.compile(r"[A-Za-z0-9_][\w.-]{0,98}\.ya?ml")


class Choice(BaseModel):
    repo: str = Field(max_length=300)
    workflow: str = Field(default="", max_length=110)


def parse(repo, workflow=""):
    """The source for « owner/name » or an address of github.com, or a ValueError that says what to write."""
    found = ADDRESS.fullmatch(repo.strip().rstrip("/"))
    name = found[2].removesuffix(".git") if found else ""
    if not name or not name.strip("."):
        raise ValueError("Dépôt attendu sous la forme propriétaire/nom, ou l'adresse de sa page GitHub.")
    workflow = workflow.strip().removeprefix(".github/workflows/")
    if workflow and not WORKFLOW.fullmatch(workflow):
        raise ValueError("Workflow attendu : le nom de son fichier, par exemple tests.yml, ou rien pour les suivre tous.")
    if f"{found[1]}/{name}".lower() == HOME.lower():
        return Source(HOME, workflow or HOME_WORKFLOW)
    return Source(f"{found[1]}/{name}", workflow)


def default():
    try:
        return parse(os.environ.get("DEVSEC_GITHUB_REPO") or HOME, os.environ.get("DEVSEC_GITHUB_WORKFLOW", ""))
    except ValueError as exc:
        logging.warning("DEVSEC_GITHUB_REPO ignoré : %s", exc)
        return Source(HOME, HOME_WORKFLOW)


def current(db):
    row = db.scalars(select(CISource).order_by(CISource.id.desc()).limit(1)).first()
    return Source(row.repo, row.workflow) if row else default()


def is_home(repo):
    return repo.lower() == HOME.lower()


def follow(sessions, choice, operator):
    source = parse(choice.repo, choice.workflow)
    with sessions.begin() as db:
        if current(db) != source:
            db.add(CISource(repo=source.repo, workflow=source.workflow, changed=utcnow(), operator=operator))
    return source


def ask_reading(sessions, operator):
    """The CI service sees the request within a few seconds."""
    with sessions.begin() as db:
        db.add(CIReadRequest(repo=current(db).repo, asked=utcnow(), operator=operator))


def last_request(db):
    return db.scalar(select(func.max(CIReadRequest.id))) or 0


def report(sessions, repo, ok, message):
    with sessions.begin() as db:
        db.merge(CISourceStatus(repo=repo, checked=utcnow(), ok=int(ok), message=message))


def as_dict(db):
    source = current(db)
    row = db.scalars(select(CISource).order_by(CISource.id.desc()).limit(1)).first()
    status = db.get(CISourceStatus, source.repo)
    return {"repo": source.repo, "workflow": source.workflow, "home": is_home(source.repo),
            "changed": row.changed if row else None, "operator": row.operator if row else None,
            "checked": status.checked if status else None, "ok": bool(status.ok) if status else None,
            "message": status.message if status else "Première lecture en cours (une minute au plus)."}
