"""Initialize credentials once in named volumes for the isolated Compose stack."""
from pathlib import Path
from sqlalchemy.engine import make_url

from .config import LOCAL, ROOT, initialize, settings

if __name__ == "__main__":
    # An upgrade appends the operator to the existing copy itself; only a new install copies the file.
    if initialize() == "created":
        access = (ROOT / "ACCESS_LOCAL.md").read_text(encoding="utf8")
        config = settings()
        for port, url in [(8010, config["api_url"]), (8011, config["demo_url"]), (8012, config["client_url"])]:
            access = access.replace(f"http://127.0.0.1:{port}", url)
        local_access = LOCAL / "ACCESS_LOCAL.md"
        local_access.write_text(access, encoding="utf8")
        local_access.chmod(0o600)
    Path("/app/db-bootstrap/password").write_text(make_url(settings()["postgres_url"]).password, encoding="utf8")
