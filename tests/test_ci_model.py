import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from devsec import ci_model
from devsec.api import create_app
from devsec.ci import read_hint
from devsec.ci_text import clean, windows
from devsec.database import CIHint, CIIncident, CISource
from evaluation.finetuning import construire_notebook
from test_pipeline import config, login

STEP = {"name": "Run pytest", "conclusion": "failure", "started_at": "2025-01-01T10:00:00Z", "completed_at": "2025-01-01T10:00:09Z"}
LOG = "\n".join(f"2025-01-01T10:00:0{second}.0000000Z {text}" for second, text in [
    (0, "##[group]Run pytest error-in-the-command"), (0, "pytest error-in-the-command"), (0, "##[endgroup]"),
    (1, "collected 2 items"), (2, "\x1b[31mE   KeyError: 'user'\x1b[0m"), (3, "password=motdepasse https://exemple.org/journal"),
    (4, "##[error]Process completed with exit code 1."), (5, "nettoyage après l'erreur")])


def test_step_reading_keeps_what_the_step_printed():
    lines = ci_model.readable(LOG, STEP)
    assert [number for number, _ in lines] == [4, 5, 6]
    assert [text for _, text in lines] == ["collected 2 items", "E KeyError: 'user'", "<secret> <ref>"]


def test_clean_masks_secrets_and_references():
    text = clean("2025-01-01T10:00:00.0Z  Authorization: Bearer abc ghp_0123456789abcdef a@b.example " + "f" * 40)
    assert text.startswith("<secret>") and not any(word in text for word in ("ghp_", "a@b", "ffff"))
    assert len(clean("x" * 1000)) == 300


def test_windows_cover_every_line_once_or_more():
    tokens = [[7] * size for size in (3, 1, 6, 2, 9, 1, 1, 4)]
    seen = []
    for block, places in windows(tokens, 14, 0, 2):
        assert len(block) <= 14 and block[0] == 0 and all(block[position] == 2 for position, _ in places)
        seen += [index for _, index in places]
    assert sorted(set(seen)) == list(range(len(tokens)))


def install(folder, **card):
    folder.mkdir()
    (folder / "tokenizer.json").write_text("{}", encoding="utf-8")
    digest = hashlib.sha256(b"{}").hexdigest()
    (folder / "fiche.json").write_text(json.dumps({"essai": False, "sha256": {"tokenizer.json": digest}, **card}), encoding="utf-8")


@pytest.mark.parametrize("card,reason", [({"essai": True}, "essai"), ({"sha256": {"tokenizer.json": "0" * 64}}, "empreinte")])
def test_trial_or_altered_model_is_refused(tmp_path, monkeypatch, caplog, card, reason):
    install(tmp_path / "ci-modele", **card)
    monkeypatch.setattr(ci_model, "FOLDER", tmp_path / "ci-modele")
    ci_model.current.cache_clear()
    try:
        assert ci_model.current() is None and reason in caplog.text
        assert read_hint(LOG, STEP, "tests") is None
    finally:
        ci_model.current.cache_clear()


def test_reading_failure_never_blocks_the_import(monkeypatch):
    class Broken:
        def read(self, *_):
            raise RuntimeError("modèle illisible")
    monkeypatch.setattr(ci_model, "current", Broken)
    assert read_hint(LOG, STEP, "tests") is None


@pytest.mark.parametrize("confidence,family", [(0.79, ""), (0.8, "Tests")])
def test_api_shows_the_family_only_when_it_is_sure(config, confidence, family):
    app = create_app(config)
    api = TestClient(app)
    with app.state.sessions.begin() as db:
        db.add(CISource(repo="autre/depot", workflow="", changed="2025-01-01T00:00:00Z", operator="admin"))
        db.add(CIIncident(run_id=1, attempt=1, repo="autre/depot", branch="", sha="", job="tests", step="pytest", test="",
                          evidence="Aucune signature", updated="2025-01-01T10:00:00Z"))
        db.flush()
        db.add(CIHint(run_id=1, attempt=1, line=5, excerpt="E KeyError: 'user'", line_confidence=0.4, family="Tests",
                      family_confidence=confidence, model="devsec-ci-1"))
    login(api)
    item, = api.get("/ci/incidents").json()["items"]
    assert item["hint"] == {"line": 5, "excerpt": "E KeyError: 'user'", "family": family, "model": "devsec-ci-1"}
    assert item["category"] == "unknown"  # The hypothesis never replaces the diagnosis.
    # A public repository only observed: neither the interface nor the server lets anyone re-run it.
    assert item["rerunnable"] is False
    refused = api.post("/ci/incidents/1/1/rerun/approve", headers={"Origin": config["api_url"]})
    assert refused.status_code == 404


def test_notebook_uses_the_text_code_of_the_agent():
    delivered = json.loads(construire_notebook.NOTEBOOK.read_text(encoding="utf-8"))
    assert delivered == construire_notebook.build()
