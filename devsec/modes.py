"""Two modes, each with its own database: the laboratory, or real public logs replayed with their real dates.

The supervisor (devsec.run) does the switch; the API only leaves it a request, in a file of .local.
"""
import os
from pathlib import Path

from sqlalchemy import delete, select

from .config import LOCAL
from .database import LoginSession, SessionRole, database, utcnow

NAMES = {"laboratoire": "Laboratoire", "reelles": "Données réelles"}
REQUEST = LOCAL / "changement-de-mode"


def ask(path, mode):
    """Written whole then renamed: the supervisor never reads half a request."""
    part = Path(str(path) + ".part")
    part.write_text(mode, encoding="utf-8")
    os.replace(part, path)


def asked(path):
    """The mode asked for, once; None without a valid request."""
    try:
        mode = Path(path).read_text(encoding="utf-8")
        Path(path).unlink()
    except (OSError, UnicodeDecodeError):
        return None
    return mode if mode in NAMES else None


def carry_sessions(source, target):
    """People signed in stay signed in, with the same role; whoever signed out of the mode left is out of the other too."""
    now = utcnow()
    origin, read = database(source)
    destination, write = database(target)
    try:
        with read() as db:
            kept = db.execute(select(LoginSession, SessionRole)
                              .outerjoin(SessionRole, SessionRole.token_hash == LoginSession.token_hash)
                              .where(LoginSession.expires_at > now)).all()
        with write.begin() as db:
            db.execute(delete(SessionRole))
            db.execute(delete(LoginSession))
            for session, role in kept:
                db.add(LoginSession(token_hash=session.token_hash, expires_at=session.expires_at))
                if role:
                    db.add(SessionRole(token_hash=role.token_hash, username=role.username, role=role.role))
    finally:
        origin.dispose()
        destination.dispose()
