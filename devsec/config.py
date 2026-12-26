import hashlib
import json
import os
from pathlib import Path
import secrets

from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / ".local"
# Must match compose.yaml and stay below 49152 (Windows dynamic ports).
POSTGRES_PORT, LEGACY_POSTGRES_PORT = 15432, 55432


def password_hash(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 260000).hex()


def settings():
    path = Path(os.environ.get("DEVSEC_CONFIG", LOCAL / "config.json"))
    if not path.exists():
        raise RuntimeError("Configuration absente : python -m devsec.setup")
    config = json.loads(path.read_text(encoding="utf-8"))
    if os.environ.get("DEVSEC_STACK") == "1":
        config["database_url"] = make_url(config["postgres_url"]).set(host="db", port=5432).render_as_string(hide_password=False)
    for field in ("api_url", "demo_url", "client_url"):
        config[field] = os.environ.get("DEVSEC_" + field.upper(), config.get(field, ""))
    config["database_url"] = os.environ.get("DATABASE_URL", config["database_url"])
    # Set by devsec.run only: without a supervisor (Docker stack), the page offers no change of mode.
    config["switch_file"], config["notice"] = os.environ.get("DEVSEC_SWITCH_FILE", ""), os.environ.get("DEVSEC_NOTICE", "")
    return config


def action_settings():
    """Key of the actions, distinct from the collector's, and address of the test client."""
    return {"action_token": secrets.token_urlsafe(32), "client_url": "http://127.0.0.1:8012"}


def operator_account():
    """Read-and-analyse account: it classifies incidents but cannot approve actions."""
    password, salt = secrets.token_urlsafe(16), secrets.token_hex(16)
    fields = {"operator_username": "operateur", "operator_salt": salt, "operator_hash": password_hash(password, salt)}
    access = f"- Compte opérateur (consultation et classement des incidents, sans accord d’action) : operateur / `{password}`\n"
    return fields, access


def initialize():
    """Create the local configuration; return "created", "upgraded" or None when nothing changed."""
    LOCAL.mkdir(parents=True, exist_ok=True)
    (LOCAL / "logs").mkdir(exist_ok=True)
    path = LOCAL / "config.json"
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        changed = False
        if "operator_username" not in data:
            # Installation from before roles: add the operator, keep every existing secret.
            fields, access = operator_account()
            data.update(fields)
            for copy in (ROOT / "ACCESS_LOCAL.md", LOCAL / "ACCESS_LOCAL.md"):
                if copy.exists():
                    with copy.open("a", encoding="utf-8") as handle:
                        handle.write("\n" + access)
            changed = True
        postgres = make_url(data["postgres_url"])
        if postgres.host == "127.0.0.1" and postgres.port == LEGACY_POSTGRES_PORT:
            # 55432 falls in Windows' dynamic range, where Hyper-V/WSL reservations refuse the bind.
            data["postgres_url"] = postgres.set(port=POSTGRES_PORT).render_as_string(hide_password=False)
            changed = True
        if "action_token" not in data:
            # Installation from before the blocks.
            data.update(action_settings())
            changed = True
        if not changed:
            return None
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return "upgraded"
    password = secrets.token_urlsafe(16)
    salt = secrets.token_hex(16)
    dbpass = secrets.token_urlsafe(24)
    operator, operator_access = operator_account()
    data = {
        "database_url": "sqlite:///" + (LOCAL / "events.db").as_posix(),
        "postgres_url": f"postgresql+psycopg://devsec:{dbpass}@127.0.0.1:{POSTGRES_PORT}/devsec",
        "admin_username": "admin", "password_salt": salt,
        "password_hash": password_hash(password, salt), **operator,
        "collector_token": secrets.token_urlsafe(32), **action_settings(),
        "pseudonym_key": secrets.token_hex(32),
        "api_url": "http://127.0.0.1:8010",
        "demo_url": "http://127.0.0.1:8011",
        "log_file": str(LOCAL / "logs" / "demo.jsonl"),
        "collector_db": str(LOCAL / "collector.db"),
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    (ROOT / ".env").write_text(f"POSTGRES_PASSWORD={dbpass}\n", encoding="utf-8")
    (ROOT / "ACCESS_LOCAL.md").write_text(
        "# Accès au laboratoire local\n\n"
        "Ces identifiants sont propres à cette installation. Ne pas les publier.\n\n"
        "- Tableau de bord : http://127.0.0.1:8010\n"
        f"- Compte mainteneur (seul autorisé à approuver une relance ou un blocage) : admin / `{password}`\n"
        f"{operator_access}\n"
        "- Application observée : http://127.0.0.1:8011\n"
        "- Poste client de test : http://127.0.0.1:8012\n"
        "- Compte fictif de démonstration : `etudiant` / `demo-lab`\n",
        encoding="utf-8",
    )
    return "created"
