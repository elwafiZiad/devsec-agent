"""Real-data mode: real public logs go through the normal chain (JSONL file, collector, API, rules, model).

Events keep their real dates. The mode has its own configuration, file and database under .local/reel.
"""
import gzip
import json
import os
from pathlib import Path

from .config import LOCAL

EXTRACTS = Path(__file__).with_name("replays")
REAL = LOCAL / "reel"
# Built on this computer from sources that may not be redistributed (evaluation/reel/extraits.py).
LOCAL_EXTRACTS = REAL / "extraits"


def configure(config):
    """Configuration of the real-data mode: same accounts and secrets, separate storage, no test application."""
    REAL.mkdir(parents=True, exist_ok=True)
    data = {**config, "database_url": "sqlite:///" + (REAL / "events.db").as_posix(), "demo_url": "", "client_url": "",
            "log_file": str(REAL / "journaux.jsonl"), "collector_db": str(REAL / "collector.db")}
    path = REAL / "config.json"
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path, data


def feed(log_file, folders=(EXTRACTS, LOCAL_EXTRACTS)):
    """Append every extract not yet written to the log file read by the collector; return the number of lines."""
    done = Path(str(log_file) + "-replayed")  # No dot after the name: the collector reads every « name.* » archive.
    written = set(done.read_text(encoding="utf-8").splitlines()) if done.exists() else set()
    count = 0
    for path in (path for folder in folders for path in sorted(folder.glob("*.jsonl.gz"))):
        if path.name in written:
            continue
        lines = gzip.decompress(path.read_bytes())
        with open(log_file, "ab") as log:
            log.write(lines)
            log.flush()
            os.fsync(log.fileno())
        with done.open("a", encoding="utf-8") as names:
            names.write(path.name + "\n")
        count += lines.count(b"\n")
    return count
