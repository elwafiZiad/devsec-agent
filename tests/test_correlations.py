"""C1 à C3 et R2 à R3 sur les événements rejoués, et C3 dans l'application de test."""
from datetime import datetime, timedelta, timezone

import pytest

from devsec.rules import evaluate
from devsec.schemas import MaintenanceWindow
from devsec.sources import event, login
from test_pipeline import config, send
from test_r1 import events, setup

START = datetime(2025, 4, 29, 6, tzinfo=timezone.utc)
IP, OTHER, USER = "192.0.2.7", "192.0.2.8", "usr-" + "a" * 24


def at(seconds):
    return START + timedelta(seconds=seconds)


def api_calls(count=20, denied=10, ip=IP):
    return [event("api.call", "compte-aws", "cloudtrail", at(i), ip, f"api:{i}:{ip}", user_id=USER, api=f"ec2:Describe{i}",
                  result="denied" if i < denied else "allowed", sensitive=False) for i in range(count)]


def sensitive(second, ip=IP, user=USER, result="allowed"):
    return event("api.call", "compte-aws", "cloudtrail", at(second), ip, f"lecture:{second}:{ip}", user_id=user,
                 api="ec2:DescribeInstanceAttribute", result=result, sensitive=True)


def rights(second, ip=IP, operation="account.create"):
    return event("audit.rights_change", "serveur", "systeme", at(second), ip, f"droits:{second}", operation=operation, link="session")


def operation(second, ip=IP):
    return event("audit.privileged_operation", "serveur", "panneau", at(second), ip, f"operation:{second}", operation="site.delete", link="journal")


def ssh(second, ip=IP, outcome="success", user=USER):
    return login("serveur", "sshd", at(second), ip, f"ssh:{second}:{ip}", outcome, user, True)


def found(config, items, rule, maintenance=()):
    app, api = setup(config)
    assert not send(api, config, items).json()["rejected"]
    evaluate(app.state.sessions, maintenance)
    rows = [row for row in api.get("/incidents").json()["items"] if row["rule"] == rule]
    return [api.get(f"/incidents/{row['id']}").json() for row in rows]


@pytest.mark.parametrize("items,count", [
    (api_calls(), 1), (api_calls(19), 0), (api_calls(20, 9), 0)], ids=["seuil", "19 appels distincts", "moins de 50 % de refus"])
def test_r2_on_cloud_calls(config, items, count):
    incidents = found(config, items, "R2")
    assert len(incidents) == count
    if count:
        assert incidents[0]["title"] == "Exploration d’API possible" and incidents[0]["user_id"] == USER


@pytest.mark.parametrize("last,count", [
    (sensitive(30), 1), (sensitive(19 + 600), 1), (sensitive(19 + 601), 0), (sensitive(5), 0),
    (sensitive(30, ip=OTHER), 0), (sensitive(30, user="usr-" + "b" * 24), 0), (sensitive(30, result="denied"), 0)],
    ids=["ensuite", "dix minutes", "trop tard", "avant l'exploration", "autre adresse", "autre identité", "refusée"])
def test_c2(config, last, count):
    incidents = found(config, api_calls() + [last], "C2")
    assert len(incidents) == count
    if count:
        incident, = incidents
        assert (incident["severity"], incident["peak_count"], len(incident["evidence"])) == ("high", 1, 21)
        assert "Lien faible" not in incident["explanation"]


def test_c2_web_scan_then_privileged_login(config):
    scan = [event("http.access", "serveur", "acces-web", at(i), IP, f"web:{i}", method="GET", path=f"/page-{'x' * i}", status_code=404)
            for i in range(20)]
    incident, = found(config, scan + [ssh(60)], "C2")
    assert "Lien faible" in incident["explanation"]


C3 = [ssh(-3600, OTHER), ssh(0), rights(60), operation(120)]


@pytest.mark.parametrize("items,count", [
    (C3, 1), (C3[1:], 0), ([ssh(-90000), *C3], 0), ([C3[0], ssh(0), operation(60), rights(120)], 0),
    ([*C3[:3], operation(601)], 0), ([*C3[:3], operation(120, OTHER)], 0), ([C3[0], rights(60), operation(120)], 0)],
    ids=["suite complète", "première adresse connue", "adresse connue depuis un jour", "ordre inverse", "au-delà de dix minutes",
         "autre adresse", "sans connexion"])
def test_c3_on_replay(config, items, count):
    incidents = found(config, items, "C3")
    assert len(incidents) == count
    if count:
        assert [e["event_type"] for e in incidents[0]["evidence"]] == ["auth.success", "audit.rights_change", "audit.privileged_operation"]


@pytest.mark.parametrize("case,count", [("suspect", 1), ("maintenance", 0), ("rôle retiré", 0)])
def test_c3_in_the_lab(config, case, count):
    first, second = events([0], prefix="a", ip=OTHER)[0], events([3600], prefix="b", ip=IP)[0]
    for item in (first, second):
        item.update(event_type="auth.success", outcome="success", session_id="sid-" + "c" * 32, raw_redacted="authentication succeeded")
    start = datetime.fromisoformat(second["event_time"])
    common = dict(schema_version="1.0", source="demo-audit", service="demo-app", environment="lab", synthetic=True, source_ip=IP,
                  user_id=second["user_id"], request_id="r")
    role = lambda name, seconds, old, new: dict(common, event_id=name, event_type="audit.role_change", old_role=old, new_role=new,
                                                event_time=(start + timedelta(seconds=seconds)).isoformat())
    items = [first, second, role("promotion", 60, "user", "admin"),
             dict(common, event_id="action", event_type="audit.sensitive_action", role="admin", operation="settings.update",
                  event_time=(start + timedelta(seconds=120)).isoformat())]
    if case == "rôle retiré":
        items.append(role("retrait", 90, "admin", "user"))
    window = MaintenanceWindow(service="demo-app", environment="lab", user_id=second["user_id"], start=start, end=start + timedelta(hours=1))
    assert len(found(config, items, "C3", [window] if case == "maintenance" else [])) == count


@pytest.mark.parametrize("delay,count", [(599, 1), (601, 0)])
def test_c1_weak_link_by_address(config, delay, count):
    tries = [ssh(i, outcome="failure") for i in range(5)]
    incidents = found(config, tries + [ssh(10), operation(10 + delay)], "C1")
    assert len(incidents) == count
    if count:
        assert "Lien faible" in incidents[0]["explanation"] and incidents[0]["severity"] == "high"


@pytest.mark.parametrize("ip,count", [(IP, 1), (OTHER, 0)])
def test_r3_on_replay_follows_the_address(config, ip, count):
    assert len(found(config, [rights(0), operation(60, ip)], "R3")) == count


def test_operation_without_address_opens_nothing(config):
    unknown = {**rights(0), "source_ip": None, "link": None}
    assert not found(config, [unknown, operation(60)], "R3")
