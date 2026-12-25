"""Rules R1 to R4 and correlations C1 to C3: event-time windows, deterministic reconciliation, single worker."""
from collections import Counter, defaultdict, deque
from itertools import groupby
from urllib.parse import unquote
import re
from datetime import datetime, timedelta
import hashlib
import json
import logging
import time
from sqlalchemy import select, delete
from .schemas import DEMO_SESSION_LIFETIME, SESSION_PATH
from .config import settings
from .database import database, Event, Incident, IncidentEvidence, utcnow

# Stored with every human decision: change it with any threshold, window or sequence below.
RULES_VERSION = "devsec-regles v3"
WINDOW = timedelta(minutes=5)
CORRELATION = timedelta(minutes=10)
NEW_ADDRESS = timedelta(hours=24)
RIGHTS = ("audit.role_change", "audit.rights_change")
PRIVILEGED = ("audit.sensitive_action", "audit.privileged_operation")


def episodes(events):
    """Group qualifying windows; a gap > 5 min starts a new episode.

    Only events belonging to a qualifying window become evidence.
    A successful login does not cancel already-observed failed attempts.
    """
    groups = defaultdict(list)
    for row in events:
        data = json.loads(row.payload)
        key = (row.service, data['environment'], data['user_id'] or "", data['source_ip'])
        groups[key].append((datetime.fromisoformat(row.event_time), row.id))
    result = []
    for key, items in groups.items():
        queue, current, previous = deque(), None, None
        for stamp, event_id in sorted(items):
            if previous is not None and stamp - previous > WINDOW:
                queue.clear()
                current = None
            previous = stamp
            queue.append((stamp, event_id))
            while queue and stamp - queue[0][0] > WINDOW:
                queue.popleft()
            if len(queue) < 5:
                continue
            if current is None:
                current = {'key': key, 'evidence': {}, 'peak': 0}
                result.append(current)
            current['evidence'].update({identifier: at for at, identifier in queue})
            current['peak'] = max(current['peak'], len(queue))
    return result


# The demo has no route registry for unmatched requests. Generalise common ID segments.
ID_SEGMENT = re.compile(r"(?:[0-9]+|[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})", re.I)
HTTP_WINDOW = timedelta(seconds=60)


def normalized_route(path):
    parts = [unquote(part) for part in path.split("/") if part]
    return tuple("{id}" if ID_SEGMENT.fullmatch(part) else part for part in parts)


def explored(data):
    """Route and refusal of one access: an HTTP request, or a call to a cloud API."""
    if data["event_type"] == "api.call":
        return data["api"], data["result"] == "denied"
    return normalized_route(data["path"]), data["status_code"] in (403, 404)


def http_episodes(events):
    groups = defaultdict(list)
    for row in events:
        data = json.loads(row.payload)
        account = data["user_id"] if row.event_type == "api.call" else ""
        key = (row.service, data["environment"], account, data["source_ip"])
        groups[key].append((datetime.fromisoformat(row.event_time), row.id, *explored(data)))

    results = []
    for key, items in groups.items():
        window = deque()
        routes = Counter()
        errors = 0
        current = previous_hit = None
        for stamp, arrivals in groupby(sorted(items), key=lambda item: item[0]):
            while window and stamp - window[0][0] > HTTP_WINDOW:
                _, _, route, failed = window.popleft()
                errors -= failed
                routes[route] -= 1
                if not routes[route]:
                    del routes[route]
            for entry in arrivals:
                window.append(entry)
                routes[entry[2]] += 1
                errors += entry[3]
            if len(routes) < 20 or 2 * errors < len(window):
                continue
            if previous_hit is None or previous_hit < window[0][0]:
                current = {"key": key, "evidence": {}, "peak": 0, "since": stamp}
                results.append(current)
            previous_hit = current["until"] = stamp
            current["peak"] = max(current["peak"], len(routes))
            current["evidence"].update((identifier, at) for at, identifier, _, _ in window)
    return results


def actor(row, data):
    """Who acts: the account in the lab, the address in replayed logs whose administration lines name no account."""
    if data["environment"] == "replay":
        return (row.service, "replay", "", data["source_ip"]) if data["source_ip"] else None
    return row.service, data["environment"], data["user_id"]


def under_maintenance(maintenance, account, start, end):
    return any((w.service, w.environment, w.user_id) == account[:3] and w.start <= start and end < w.end for w in maintenance)


def privilege_episodes(events, maintenance):
    groups = defaultdict(list)
    for row in events:
        data = json.loads(row.payload)
        account = actor(row, data)
        if account:
            groups[account].append((datetime.fromisoformat(row.event_time), row.id, data))

    results = []
    for account, entries in groups.items():
        promotion = incident = None
        for stamp, identifier, data in sorted(entries, key=lambda entry: entry[:2]):
            if data["event_type"] in RIGHTS:
                promotion = (stamp, identifier) if data.get("new_role") != "user" else None
                incident = None
                continue
            if promotion is None:
                continue
            start, role_id = promotion
            if not start < stamp <= start + timedelta(minutes=15):
                continue
            if under_maintenance(maintenance, account, start, stamp):
                continue
            if incident is None:
                incident = {"key": (*account[:3], data["source_ip"]), "evidence": {role_id: start}, "peak": 0}
                results.append(incident)
            incident["evidence"][identifier] = stamp
            incident["peak"] += 1
    return results


def task_violations(events):
    """The latest delegation replaces the previous one for this account and service."""
    grants = {}
    incidents = []
    for row in events:
        data = json.loads(row.payload)
        key = (row.service, data["environment"], data["user_id"])
        stamp = datetime.fromisoformat(row.event_time)
        if row.event_type == "audit.task_granted":
            grants[key] = (row.id, stamp, data)
            continue
        if row.event_type == "audit.role_change":
            if data["new_role"] == "user":
                grants.pop(key, None)
            continue
        if data["result"] == "denied":
            continue

        evidence = {row.id: stamp}
        grant = grants.get(key)
        if grant:
            grant_id, granted_at, scope = grant
            if (scope["resource"] == data["resource"] and scope["operation"] == data["operation"]
                    and stamp < datetime.fromisoformat(scope["expires_at"].replace("Z", "+00:00"))):
                continue
            evidence[grant_id] = granted_at
        incidents.append({"key": (*key, data["source_ip"]), "identity": ("task", row.external_id),
                          "peak": 1, "evidence": evidence})
    return incidents


def missed_schedules(events, schedules):
    results = []
    for row in events:
        data = json.loads(row.payload)
        if schedules.assess(data)["status"] == "Hors planning":
            results.append({"key": (row.service, data["environment"], data["user_id"], data["source_ip"]),
                            "identity": (row.source, row.external_id), "severity": "low", "peak": 1,
                            "evidence": {row.id: datetime.fromisoformat(row.event_time)}})
    return results


def protected_read(data):
    return (bool(data.get("actor")) and data["method"] == "GET" and data["path"] == SESSION_PATH
            and data["status_code"] == 200)


def accessed_session(row, data):
    """Session used by a sensitive access and how long the link holds, or None for any other event."""
    scope = (row.service, data["environment"])
    if row.event_type == "session.command":
        return (*scope, data["user_id"], data["session_id"]), DEMO_SESSION_LIFETIME
    if row.event_type == "http.access" and protected_read(data):
        return (*scope, data["actor"]["user_id"], data["actor"]["session_id"]), DEMO_SESSION_LIFETIME
    if data["environment"] == "replay" and row.event_type in RIGHTS + PRIVILEGED:
        # These logs name no session: the address alone links the operation to the login, so the delay is short.
        return (*scope, "", data["source_ip"]), CORRELATION
    return None


def session_incidents(events):
    """C1: replay logins and sensitive accesses in event order, one incident per login."""
    failures = defaultdict(deque)
    logins = {}
    incidents = []
    for row in events:
        data = json.loads(row.payload)
        stamp = datetime.fromisoformat(row.event_time)
        scope = (row.service, data["environment"])
        if not row.event_type.startswith("auth."):
            session, lifetime = accessed_session(row, data) or (None, None)
            login = logins.get(session)
            if login and login["opened"] < stamp < login["opened"] + lifetime:
                if not login["peak"]:
                    incidents.append(login)
                login["evidence"][row.id] = stamp
                login["peak"] += 1
            continue

        key = (*scope, data["user_id"] or "", data["source_ip"])
        recent = failures[key]
        while recent and stamp - recent[0][1] > WINDOW:
            recent.popleft()
        if row.event_type == "auth.failure":
            recent.append((row.id, stamp))
            continue
        prior = {i: t for i, t in recent if t < stamp}
        recent.clear()
        session = (*scope, data["user_id"], data["session_id"]) if data.get("session_id") else None
        if session is None and data["environment"] == "replay":
            session = (*scope, "", data["source_ip"])
        if len(prior) >= 5 and session:
            prior[row.id] = stamp
            logins[session] = {"identity": session, "key": key, "severity": "high", "peak": 0,
                               "evidence": prior, "opened": stamp}
    return incidents


def sensitive_success(data):
    kind = data["event_type"]
    if kind == "http.access":
        return protected_read(data)
    if kind == "api.call":
        return data["sensitive"] and data["result"] == "allowed"
    if kind == "auth.success":
        return data.get("privileged", False)
    return kind in RIGHTS + PRIVILEGED


def reconnaissance_incidents(events):
    """C2: an exploration full of refusals, then a sensitive success from the same origin within ten minutes."""
    rows = list(events)
    explorations = defaultdict(list)
    for found in http_episodes(row for row in rows if row.event_type in ("http.access", "api.call")):
        explorations[found["key"]].append(found)
    results = {}
    for row in rows:
        data = json.loads(row.payload)
        if not explorations or not sensitive_success(data):
            continue
        account = data["user_id"] if row.event_type == "api.call" else ""
        stamp = datetime.fromisoformat(row.event_time)
        before = [found for found in explorations.get((row.service, data["environment"], account, data["source_ip"]), ())
                  if found["since"] < stamp <= found["until"] + CORRELATION]
        if before:
            # One success belongs to the latest exploration only, so it never opens two alerts.
            incident = results.setdefault(id(before[-1]), {"key": before[-1]["key"], "severity": "high", "peak": 0,
                                                           "evidence": before[-1]["evidence"].copy()})
            incident["evidence"][row.id] = stamp
            incident["peak"] += 1
    return list(results.values())


def privilege_sequences(events, maintenance, schedules):
    """C3: an atypical login, a rights change, then a privileged operation by the same actor within ten minutes."""
    addresses = defaultdict(dict)
    recent = defaultdict(deque)
    latest = {}
    results = []
    for row in events:
        data = json.loads(row.payload)
        who = actor(row, data)
        if who is None:
            continue
        stamp = datetime.fromisoformat(row.event_time)
        steps = recent[who]
        while steps and stamp - steps[0][0] > CORRELATION:
            steps.popleft()
        if row.event_type == "auth.success":
            known = addresses[row.service, data["environment"], data["user_id"]]
            first = known.setdefault(data["source_ip"], stamp)
            unusual = min(known.values()) < first and stamp - first < NEW_ADDRESS
            if unusual or schedules is not None and schedules.assess(data)["status"] == "Hors planning":
                steps.append((stamp, row.id))
        elif row.event_type in RIGHTS:
            # A rights change only counts after an atypical login; losing the role closes the sequence.
            if data.get("new_role") == "user":
                steps.clear()
            elif steps:
                steps.append((stamp, row.id, "rights"))
        else:
            changes = [step[0] for step in steps if len(step) == 3]
            while steps and len(steps[0]) == 3:
                changes.pop(0)
                steps.popleft()
            if not changes or changes[0] >= stamp or under_maintenance(maintenance, who, changes[0], stamp):
                continue
            proof = {step[1]: step[0] for step in steps}
            incident = latest.get(who)
            if incident is None or not proof.keys() & incident["evidence"].keys():
                incident = latest[who] = {"key": (*who[:3], data["source_ip"]), "severity": "high", "peak": 0, "evidence": {}}
                results.append(incident)
            incident["evidence"].update(proof | {row.id: stamp})
            incident["peak"] += 1
    return results


def evaluate(sessions, maintenance=(), schedules=None):
    # One worker only in this increment. The transaction reconciles late arrivals
    # and batch reordering; raw events are immutable and never deleted here.
    with sessions.begin() as db:
        if db.bind.dialect.name == 'postgresql':
            from sqlalchemy import text
            db.execute(text('SELECT pg_advisory_xact_lock(138001)'))
        else:
            from sqlalchemy import text
            db.execute(text('BEGIN IMMEDIATE'))
        links = defaultdict(set)
        for link in db.scalars(select(IncidentEvidence)).all():
            links[link.incident_id].add(link.event_id)
        total = 0
        for rule, kinds, detect in (("R1", ("auth.failure",), episodes), ("R2", ("http.access", "api.call"), http_episodes)):
            events = db.scalars(select(Event).where(Event.event_type.in_(kinds)))
            candidates = detect(events)
            reconcile(db, rule, candidates, links)
            total += len(candidates)
        audit = db.scalars(select(Event).where(Event.event_type.in_(RIGHTS + PRIVILEGED)))
        candidates = privilege_episodes(audit, maintenance)
        tasks = select(Event).where(Event.event_type.in_(("audit.task_granted", "audit.task_action", "audit.role_change")))
        candidates.extend(task_violations(db.scalars(tasks.order_by(Event.event_time, Event.id))))
        reconcile(db, "R3", candidates, links)
        total += len(candidates)
        for rule, kinds, detect in (
                ("C1", ("auth.failure", "auth.success", "http.access", "session.command", *RIGHTS, *PRIVILEGED), session_incidents),
                ("C2", ("auth.success", "http.access", "api.call", *RIGHTS, *PRIVILEGED), reconnaissance_incidents),
                ("C3", ("auth.success", *RIGHTS, *PRIVILEGED), lambda rows: privilege_sequences(rows, maintenance, schedules))):
            events = db.scalars(select(Event).where(Event.event_type.in_(kinds)).order_by(Event.event_time, Event.id))
            candidates = detect(events)
            reconcile(db, rule, candidates, links)
            total += len(candidates)
        if schedules is not None:
            successes = db.scalars(select(Event).where(Event.event_type == "auth.success"))
            candidates = missed_schedules(successes, schedules)
            reconcile(db, "R4", candidates, links)
            total += len(candidates)
        return total


def reconcile(db, rule, candidates, links):
    # Locked (PostgreSQL) so that no decision lands on an incident while it is being retired below.
    old = db.scalars(select(Incident).where(Incident.rule == rule).with_for_update()).all()
    used = set()
    for candidate in candidates:
        key = candidate['key']
        entity = hashlib.sha256(json.dumps(candidate.get("identity", key)).encode()).hexdigest()
        proof = set(candidate['evidence'])
        matching = [r for r in old if r.id not in used and r.entity_key == entity and links[r.id] & proof]
        # An incident that somebody already classified survives a merge; otherwise the oldest one does.
        row = min(matching, key=lambda r: (r.state == "new", r.id)) if matching else Incident(rule=rule, entity_key=entity, detected_at=utcnow())
        stamps = candidate['evidence'].values()
        start, end = min(stamps).isoformat(), max(stamps).isoformat()
        unchanged = row.id is not None and links[row.id] == proof and row.peak_count == candidate['peak']
        row.service, row.environment, row.user_id, row.source_ip = key
        row.severity = candidate.get("severity", "medium")
        row.started_at, row.last_event_at, row.peak_count = start, end, candidate['peak']
        if not unchanged:
            row.updated_at = utcnow()
        db.add(row)
        db.flush()
        used.add(row.id)
        if not unchanged:
            db.execute(delete(IncidentEvidence).where(IncidentEvidence.incident_id == row.id))
            db.add_all([IncidentEvidence(incident_id=row.id, event_id=identifier) for identifier in sorted(proof)])
    # Late events may merge formerly separated episodes. Keep the oldest
    # matching identifier, retire only redundant generated incidents.
    # A human decision is never erased: such an incident stays, with its history.
    for row in old:
        if row.id not in used and row.state == "new":
            db.execute(delete(IncidentEvidence).where(IncidentEvidence.incident_id == row.id))
            db.delete(row)


def main():
    logging.basicConfig(level=logging.INFO)
    from .schemas import MaintenanceWindow
    from .schedules import Schedules
    config = settings()
    schedules = Schedules(config)
    maintenance = [MaintenanceWindow.model_validate(w) for w in config.get("maintenance_windows", [])]
    engine, sessions = database(config["database_url"])
    try:
        while True:
            try:
                evaluate(sessions, maintenance, schedules)
            except Exception:
                logging.exception('Règles : évaluation interrompue, reprise au prochain cycle')
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        engine.dispose()


if __name__ == '__main__':
    main()
