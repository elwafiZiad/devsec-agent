from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from devsec import modes, run
from devsec.api import create_app
from devsec.config import password_hash
from devsec.database import Event, LoginSession, SessionRole
from test_pipeline import config, login, sample, send
from test_roles import login_operator

ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture
def supervised(config, tmp_path):
    config.update(switch_file=str(tmp_path / "demande"), notice="", operator_username="operateur", operator_salt="ef" * 16,
                  operator_hash=password_hash("operator-password", "ef" * 16))
    return config


def test_maintainer_asks_for_the_other_mode(supervised):
    api = TestClient(create_app(supervised))
    login(api)
    page = api.get("/").text
    assert 'data-mode="laboratoire" aria-pressed="true"' in page and 'data-mode="reelles" aria-pressed="false"' in page
    answer = api.post("/mode", headers=ORIGIN, json={"mode": "reelles"})
    assert answer.status_code == 202
    assert modes.asked(supervised["switch_file"]) == "reelles"
    assert modes.asked(supervised["switch_file"]) is None  # A request is served once.


def test_mode_changes_only_for_the_maintainer_of_a_supervised_installation(supervised):
    app = create_app(supervised)
    visitor, operator, maintainer = TestClient(app), TestClient(app), TestClient(app)
    login_operator(operator)
    login(maintainer)
    real = {"mode": "reelles"}
    assert visitor.post("/mode", headers=ORIGIN, json=real).status_code == 401
    assert operator.post("/mode", headers=ORIGIN, json=real).status_code == 403
    assert maintainer.post("/mode", headers={"Origin": "http://ailleurs"}, json=real).status_code == 403
    assert maintainer.post("/mode", json=real).status_code == 403
    assert maintainer.post("/mode", headers=ORIGIN, json={"mode": "../autre"}).status_code == 422
    assert maintainer.post("/mode", headers=ORIGIN, json={"mode": "laboratoire"}).status_code == 409
    assert modes.asked(supervised["switch_file"]) is None
    page = operator.get("/").text
    assert "<span>Mode : Laboratoire</span>" in page and "aria-pressed" not in page and "Données réelles" not in page


def test_no_change_of_mode_without_supervisor(config):
    api = TestClient(create_app(config))
    login(api)
    assert "aria-pressed" not in api.get("/").text and "<span>Mode : Laboratoire</span>" in api.get("/").text
    assert api.post("/mode", headers=ORIGIN, json={"mode": "reelles"}).status_code == 409


def test_every_page_names_the_mode(supervised):
    for demo_url, name in (("http://testserver", "Laboratoire"), ("", "Données réelles")):
        api = TestClient(create_app({**supervised, "demo_url": demo_url, "notice": "Retour <b>forcé</b>"}))
        assert f"Mode : {name}." in api.get("/login").text
        login(api)
        page = api.get("/").text
        assert f'<strong class="mode-name">{name}</strong>' in page and f"Incidents de sécurité · {name} · DevSec" in page
        assert "Retour &lt;b&gt;forcé&lt;/b&gt;" in page


def test_unknown_or_broken_request_is_ignored(tmp_path):
    path = tmp_path / "demande"
    assert modes.asked(path) is None
    for content in (b"", b"autre", b"\xff\xfe"):
        path.write_bytes(content)
        assert modes.asked(path) is None
    modes.ask(path, "reelles")
    assert [p.name for p in tmp_path.iterdir()] == ["demande"]
    assert modes.asked(path) == "reelles" and not path.exists()


def test_signed_in_people_stay_signed_in_and_events_stay_apart(supervised, tmp_path):
    other = {**supervised, "database_url": "sqlite:///" + (tmp_path / "autre.db").as_posix(), "demo_url": ""}
    left, joined = create_app(supervised), create_app(other)
    admin, operator, gone = TestClient(left), TestClient(left), TestClient(joined)
    login(admin)
    login_operator(operator)
    login(gone)  # Signed in on the other mode only, earlier: no longer valid once people come from this one.
    send(admin, supervised, [sample()])
    with left.state.sessions.begin() as db:
        db.add(LoginSession(token_hash="e" * 64, expires_at=(datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()))
        db.add(LoginSession(token_hash="f" * 64, expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()))

    modes.carry_sessions(supervised["database_url"], other["database_url"])

    for before, role in ((admin, "mainteneur"), (operator, "operateur")):
        after = TestClient(joined, cookies={"devsec_session": before.cookies["devsec_session"]})
        assert f'data-role="{role}"' in after.get("/").text
        assert after.get("/stats").json()["total"] == 0
        assert before.get("/stats").json()["total"] == 1
    assert gone.get("/stats").status_code == 401
    with joined.state.sessions() as db:
        hashes = set(db.scalars(select(LoginSession.token_hash)))
        assert len(hashes) == 3 and "e" * 64 not in hashes
        assert db.get(SessionRole, "f" * 64) is None  # Still no role: least privilege.
        assert db.scalars(select(Event)).all() == []


@pytest.fixture
def supervisor(monkeypatch, tmp_path):
    """The supervisor with its own files, and starts recorded instead of real processes."""
    monkeypatch.setattr(run, "LOCAL", tmp_path)
    monkeypatch.setattr(run, "LAB_DATABASE", tmp_path / "base-laboratoire")
    monkeypatch.setattr(modes, "REQUEST", tmp_path / "demande")
    monkeypatch.setattr(run, "initialize", lambda: None)
    monkeypatch.setattr(run, "PORTS", {"laboratoire": (), "reelles": ()})
    monkeypatch.setattr(run.time, "sleep", lambda seconds: None)
    seen = SimpleNamespace(starts=[], stops=0, refuse=(), steps=[], storage=None)

    def start(self, mode, notice="", sessions_from=None):
        seen.starts.append((mode, notice, sessions_from))
        seen.storage = self.lab_database
        if mode in seen.refuse:
            raise seen.error
        self.mode, self.database_url = mode, "base-" + mode

    def check(self):
        if not seen.steps:
            raise KeyboardInterrupt
        seen.steps.pop(0)()

    def stop(self):
        seen.stops += 1

    for method in (start, check, stop):
        monkeypatch.setattr(run.Services, method.__name__, method)
    seen.ask = lambda mode: seen.steps.append(lambda: modes.ask(modes.REQUEST, mode))
    seen.run = lambda *args: (monkeypatch.setattr(run.sys, "argv", ["run", *args]), run.main())
    return seen


def test_supervisor_goes_to_the_other_mode_and_back(supervisor):
    modes.ask(modes.REQUEST, "reelles")  # Left by an earlier run: must not count.
    supervisor.steps.append(lambda: None)
    for mode in ("laboratoire", "reelles", "laboratoire"):
        supervisor.ask(mode)
    supervisor.run("--database", "sqlite")
    assert supervisor.starts == [("laboratoire", "", None), ("reelles", "", "base-laboratoire"), ("laboratoire", "", "base-reelles")]
    assert supervisor.stops == 3


def test_a_mode_that_does_not_start_gives_way_to_the_previous_one(supervisor):
    supervisor.refuse, supervisor.error = ("reelles",), RuntimeError("Démarrage incomplet.")
    supervisor.ask("reelles")
    supervisor.run("--database", "sqlite")
    back = supervisor.starts[-1]
    assert [start[0] for start in supervisor.starts] == ["laboratoire", "reelles", "laboratoire"]
    assert "« Données réelles » n’a pas démarré" in back[1] and "« Laboratoire »" in back[1] and "Démarrage incomplet." in back[1]


def test_unexpected_error_during_the_change_also_gives_way(supervisor):
    supervisor.refuse, supervisor.error = ("reelles",), PermissionError("C:/secret")
    supervisor.ask("reelles")
    supervisor.run("--database", "sqlite")
    assert "Erreur inattendue (PermissionError)." in supervisor.starts[-1][1] and "secret" not in supervisor.starts[-1][1]


def test_supervisor_stops_when_neither_mode_starts(supervisor):
    supervisor.ask("reelles")
    supervisor.steps.insert(0, lambda: setattr(supervisor, "refuse", ("laboratoire", "reelles")))
    supervisor.error = RuntimeError("Démarrage incomplet.")
    with pytest.raises(SystemExit, match="Démarrage incomplet."):
        supervisor.run("--database", "sqlite")
    assert len(supervisor.starts) == 3 and supervisor.stops == 3


@pytest.mark.parametrize("arguments, remembered, expected", [
    ((), "sqlite", "postgres"),
    (("--donnees", "reelles"), None, "sqlite"),
    (("--donnees", "reelles"), "postgres", "postgres"),
    (("--donnees", "reelles"), "illisible", "sqlite"),
    (("--donnees", "reelles", "--database", "postgres"), "sqlite", "postgres"),
])
def test_the_laboratory_comes_back_on_the_database_it_last_used(supervisor, arguments, remembered, expected):
    if remembered:
        run.LAB_DATABASE.write_text(remembered, encoding="utf-8")
    supervisor.run(*arguments)
    assert supervisor.storage == expected
