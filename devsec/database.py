from datetime import datetime, timezone
from sqlalchemy import Float, BigInteger, create_engine, Column, String, Integer, Text, UniqueConstraint, ForeignKey, ForeignKeyConstraint, event
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc).isoformat()


class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    source = Column(String(64), nullable=False)
    external_id = Column(String(128), nullable=False)
    event_time = Column(String(40), nullable=False, index=True)
    received_at = Column(String(40), nullable=False)
    event_type = Column(String(64), nullable=False, index=True)
    outcome = Column(String(16), nullable=False)
    service = Column(String(64), nullable=False)
    payload = Column(Text, nullable=False)
    __table_args__ = (UniqueConstraint("source", "external_id", name="uq_source_event"),)


class TrafficWindow(Base):
    __tablename__ = "traffic_windows"
    id = Column(Integer, primary_key=True)
    minute = Column(String(40), nullable=False, index=True)
    service = Column(String(64), nullable=False)
    environment = Column(String(32), nullable=False)
    source_ip = Column(String(64), nullable=False)
    requests = Column(Integer, nullable=False)
    routes = Column(Integer, nullable=False)
    errors = Column(Integer, nullable=False)
    model_run = Column(String(32), nullable=False)
    score = Column(Float, nullable=False)
    evidence = Column(Text, nullable=False)
    __table_args__ = (UniqueConstraint("minute", "service", "environment", "source_ip"),)


class Deployment(Base):
    __tablename__ = "deployments"
    id = Column(BigInteger, primary_key=True)
    sha = Column(String(64), nullable=False)
    environment = Column(Text, nullable=False)
    state = Column(String(24), nullable=False)
    updated = Column(String(40), nullable=False)
    status_id = Column(BigInteger, nullable=False)


class CIIncident(Base):
    __tablename__ = "ci_incidents"
    run_id = Column(BigInteger, primary_key=True)
    attempt = Column(Integer, primary_key=True)
    repo = Column(Text, nullable=False)
    branch = Column(Text, nullable=False)
    sha = Column(String(64), nullable=False)
    job = Column(Text, nullable=False)
    step = Column(Text, nullable=False)
    test = Column(Text, nullable=False)
    evidence = Column(Text, nullable=False)
    updated = Column(String(40), nullable=False)


class RerunDecision(Base):
    __tablename__ = "rerun_decisions"
    run_id = Column(BigInteger, primary_key=True)
    attempt = Column(Integer, primary_key=True)
    operator = Column(Text, nullable=False)
    decided = Column(String(40), nullable=False)
    state = Column(String(32), nullable=False)
    message = Column(Text, nullable=False)
    conclusion = Column(String(32))


class CIDiagnosis(Base):
    __tablename__ = "ci_diagnoses"
    run_id = Column(BigInteger, primary_key=True)
    attempt = Column(Integer, primary_key=True)
    category = Column(String(32), nullable=False)
    checked_at = Column(BigInteger, nullable=False)
    __table_args__ = (ForeignKeyConstraint(["run_id", "attempt"],
                                           ["ci_incidents.run_id", "ci_incidents.attempt"]),)


class LoginSession(Base):
    __tablename__ = "sessions"
    token_hash = Column(String(64), primary_key=True)
    expires_at = Column(String(40), nullable=False)


class SessionRole(Base):
    # Separate additive table: sessions opened before roles existed have no row and get least privilege.
    __tablename__ = "session_roles"
    token_hash = Column(String(64), primary_key=True)
    username = Column(Text, nullable=False)
    role = Column(String(16), nullable=False)


class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True)
    rule = Column(String(16), nullable=False, index=True)
    entity_key = Column(String(64), nullable=False, index=True)
    user_id = Column(String(64), nullable=False)
    source_ip = Column(String(64), nullable=False)
    service = Column(String(64), nullable=False)
    environment = Column(String(32), nullable=False)
    severity = Column(String(16), nullable=False, default="medium")
    state = Column(String(24), nullable=False, default="new")
    started_at = Column(String(40), nullable=False)
    last_event_at = Column(String(40), nullable=False)
    detected_at = Column(String(40), nullable=False)
    updated_at = Column(String(40), nullable=False)
    peak_count = Column(Integer, nullable=False)


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"
    incident_id = Column(Integer, ForeignKey("incidents.id"), primary_key=True)
    event_id = Column(Integer, ForeignKey("events.id"), primary_key=True)


class CollectorStatus(Base):
    __tablename__ = "collector_status"
    source = Column(String(64), primary_key=True)
    last_seen_at = Column(String(40), nullable=False)
    pending = Column(Integer, nullable=False, default=0)
    quarantined = Column(Integer, nullable=False, default=0)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    key = Column(String(64), primary_key=True)
    count = Column(Integer, nullable=False, default=0)
    window_start = Column(String(40), nullable=False)


def database(url):
    engine = create_engine(url, connect_args={"check_same_thread": False} if url.startswith("sqlite") else {}, pool_pre_ping=True)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def configure(connection, _):
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=5000")
    # Initial schema only; future evolution requires migrations, never drop_all.
    Base.metadata.create_all(engine)
    return engine, sessionmaker(engine, expire_on_commit=False)
