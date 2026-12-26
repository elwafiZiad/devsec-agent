import json
from pathlib import Path

import pytest
from sqlalchemy.engine import make_url

from devsec import config as config_module


@pytest.fixture
def folders(tmp_path, monkeypatch):
    monkeypatch.setattr(config_module, "ROOT", tmp_path)
    monkeypatch.setattr(config_module, "LOCAL", tmp_path / ".local")
    return tmp_path


def stored(folders):
    return json.loads((folders / ".local" / "config.json").read_text(encoding="utf-8"))


def test_postgres_port_is_outside_windows_dynamic_range():
    assert config_module.POSTGRES_PORT < 49152
    compose = (Path(config_module.__file__).parents[1] / "compose.yaml").read_text(encoding="utf-8")
    assert f'"127.0.0.1:{config_module.POSTGRES_PORT}:5432"' in compose


def test_new_installation_uses_new_port(folders):
    config_module.initialize()
    assert make_url(stored(folders)["postgres_url"]).port == config_module.POSTGRES_PORT


def test_legacy_port_is_moved_and_password_kept(folders):
    config_module.initialize()
    data = stored(folders)
    old = make_url(data["postgres_url"]).set(port=55432)
    data["postgres_url"] = old.render_as_string(hide_password=False)
    (folders / ".local" / "config.json").write_text(json.dumps(data), encoding="utf-8")

    assert config_module.initialize() == "upgraded"
    migrated = make_url(stored(folders)["postgres_url"])
    assert migrated.port == config_module.POSTGRES_PORT and migrated.password == old.password
    assert stored(folders)["password_hash"] == data["password_hash"]
    assert config_module.initialize() is None


def test_custom_database_address_is_left_alone(folders):
    config_module.initialize()
    data = stored(folders)
    data["postgres_url"] = "postgresql+psycopg://devsec:secret@db.lab.test:55432/devsec"
    (folders / ".local" / "config.json").write_text(json.dumps(data), encoding="utf-8")
    assert config_module.initialize() is None
    assert stored(folders)["postgres_url"].endswith("@db.lab.test:55432/devsec")


def test_older_installation_gains_the_action_key_once(folders):
    config_module.initialize()
    data = stored(folders)
    created = data.pop("action_token"), data.pop("client_url")
    (folders / ".local" / "config.json").write_text(json.dumps(data), encoding="utf-8")

    assert config_module.initialize() == "upgraded"
    upgraded = stored(folders)
    assert upgraded["action_token"] not in (created[0], upgraded["collector_token"]) and upgraded["client_url"] == created[1]
    assert {key: upgraded[key] for key in data} == data
    assert config_module.initialize() is None
