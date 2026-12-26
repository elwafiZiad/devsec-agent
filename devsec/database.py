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


class CIHint(Base):
    # Additive: what the fine-tuned model read in the log. Kept apart from the diagnosis, which stays deterministic.
    __tablename__ = "ci_hints"
    run_id = Column(BigInteger, primary_key=True)
    attempt = Column(Integer, primary_key=True)
    line = Column(Integer, nullable=False)
    excerpt = Column(Text, nullable=False)
    line_confidence = Column(Float, nullable=False)
    family = Column(String(64), nullable=False)
    family_confidence = Column(Float, nullable=False)
    model = Column(String(64), nullable=False)
    __table_args__ = (ForeignKeyConstraint(["run_id", "attempt"],
                                           ["ci_incidents.run_id", "ci_incidents.attempt"]),)


class CIExcerpt(Base):
    # Additive: redacted lines of the failed step, given to the local model that explains the error.
    __tablename__ = "ci_excerpts"
    run_id = Column(BigInteger, primary_key=True)
    attempt = Column(Integer, primary_key=True)
    lines = Column(Text, nullable=False)
    __table_args__ = (ForeignKeyConstraint(["run_id", "attempt"],
                                           ["ci_incidents.run_id", "ci_incidents.attempt"]),)


class CICorrection(Base):
    # Additive: correction read in the whole log when the failure was imported. An empty text means that no rule applied.
    __tablename__ = "ci_corrections"
    run_id = Column(BigInteger, primary_key=True)
    attempt = Column(Integer, primary_key=True)
    text = Column(Text, nullable=False)
    command = Column(Text, nullable=False)
    rules = Column(Integer, nullable=False)
    __table_args__ = (ForeignKeyConstraint(["run_id", "attempt"],
                                           ["ci_incidents.run_id", "ci_incidents.attempt"]),)


class CIOtherJobs(Base):
    # Additive: the other failed jobs of the same run, as a JSON list. The incident describes the first one.
    __tablename__ = "ci_other_jobs"
    run_id = Column(BigInteger, primary_key=True)
    attempt = Column(Integer, primary_key=True)
    jobs = Column(Text, nullable=False)
    __table_args__ = (ForeignKeyConstraint(["run_id", "attempt"],
                                           ["ci_incidents.run_id", "ci_incidents.attempt"]),)


class CIExplanation(Base):
    # Additive: last answer of the local model for a failure, reused as long as what it was asked is the same.
    __tablename__ = "ci_explanations"
    run_id = Column(BigInteger, primary_key=True)
    attempt = Column(Integer, primary_key=True)
    question = Column(String(64), nullable=False)
    answer = Column(Text, nullable=False)
    written = Column(String(40), nullable=False)
    __table_args__ = (ForeignKeyConstraint(["run_id", "attempt"],
                                           ["ci_incidents.run_id", "ci_incidents.attempt"]),)


class CIReadRequest(Base):
    # Additive and append-only: somebody asked for a new reading of the followed repository, without waiting.
    __tablename__ = "ci_read_requests"
    id = Column(Integer, primary_key=True)
    repo = Column(Text, nullable=False)
    asked = Column(String(40), nullable=False)
    operator = Column(Text, nullable=False)


class CISource(Base):
    # Additive and append-only: the repository to follow is the last row, the others say who changed it and when.
    __tablename__ = "ci_sources"
    id = Column(Integer, primary_key=True)
    repo = Column(Text, nullable=False)
    workflow = Column(Text, nullable=False)
    changed = Column(String(40), nullable=False)
    operator = Column(Text, nullable=False)


class CISourceStatus(Base):
    # Additive: last reading of a followed repository, shown to explain an empty list.
    __tablename__ = "ci_source_status"
    repo = Column(Text, primary_key=True)
    checked = Column(String(40), nullable=False)
    ok = Column(Integer, nullable=False)
    message = Column(Text, nullable=False)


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


class ActionRequest(Base):
    # Additive. One open action per target: open_key is unique while the action is open, then NULL.
    __tablename__ = "action_requests"
    id = Column(String(36), primary_key=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    kind = Column(String(32), nullable=False)
    target = Column(String(64), nullable=False)
    seconds = Column(Integer, nullable=False)
    context = Column(String(64), nullable=False)
    state = Column(String(16), nullable=False, index=True)
    open_key = Column(String(100), unique=True)
    proposed_by = Column(Text, nullable=False)
    proposed_at = Column(String(40), nullable=False)
    expires_at = Column(String(40), nullable=False)
    decided_by = Column(Text)
    decided_at = Column(String(40))
    ends_at = Column(String(40))
    closed_at = Column(String(40))
    attempts = Column(Integer, nullable=False, default=0)
    message = Column(Text, nullable=False, default="")


class AuditEntry(Base):
    # Additive and append-only: who did what on an incident, when, and on which versions the decision relied.
    __tablename__ = "audit_entries"
    id = Column(Integer, primary_key=True)
    at = Column(String(40), nullable=False)
    actor = Column(Text, nullable=False)
    kind = Column(String(32), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    action_id = Column(String(36), ForeignKey("action_requests.id"))
    before = Column(String(24), nullable=False)
    after = Column(String(24), nullable=False)
    note = Column(Text, nullable=False)
    evidence_count = Column(Integer, nullable=False)
    context = Column(String(64), nullable=False)
    rules_version = Column(String(32), nullable=False)
    model_version = Column(String(64), nullable=False)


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
            # Four processes write here. While the local model answers, the processor is so busy that a write can take several seconds.
            connection.execute("PRAGMA busy_timeout=30000")
            connection.execute("PRAGMA journal_mode=WAL")
    # Initial schema only; future evolution requires migrations, never drop_all.
    Base.metadata.create_all(engine)
    return engine, sessionmaker(engine, expire_on_commit=False)
