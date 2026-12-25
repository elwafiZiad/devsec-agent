"""Temporary deny list of the test application. It never touches the firewall of the computer."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import threading

LONGEST = timedelta(minutes=5)
# In a native run, this address serves the maintainer's browser, the health check and the agent itself.
ALWAYS_PROTECTED = ("127.0.0.1", "::1")


def protected(config, address):
    return address in ALWAYS_PROTECTED or address in config.get("protected_ips", ())


class DenyList:
    """One small file: blocks survive a restart, and an expired one is ignored even if nobody cleans it up."""

    def __init__(self, path):
        self.path, self.lock = Path(path), threading.Lock()
        self.entries = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def add(self, block_id, address, expires_at):
        with self.lock:
            # Sent twice, a block keeps its first end; once lifted, it never comes back.
            if block_id not in self.entries:
                self.save({**self.entries, block_id: {"address": address, "expires_at": expires_at.isoformat(), "lifted": False}})
            return self.describe(block_id)

    def lift(self, block_id):
        with self.lock:
            if block_id in self.entries:
                self.save({**self.entries, block_id: {**self.entries[block_id], "lifted": True}})
            return self.describe(block_id)

    def describe(self, block_id):
        entry = self.entries.get(block_id)
        return entry and {**entry, "active": self.active(entry)}

    def refuses(self, address):
        return any(entry["address"] == address and self.active(entry) for entry in self.entries.values())

    @staticmethod
    def active(entry):
        return not entry["lifted"] and datetime.now(timezone.utc) < datetime.fromisoformat(entry["expires_at"])

    def save(self, entries):
        # Written aside then renamed: a stop in the middle leaves the previous list whole.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        draft = self.path.with_suffix(".tmp")
        draft.write_text(json.dumps(entries, indent=1), encoding="utf-8")
        os.replace(draft, self.path)
        self.entries = entries
