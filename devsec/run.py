"""Run all local processes; PostgreSQL mode also starts the database container.

One mode runs at a time. A maintainer may ask for the other from the dashboard: the processes stop, then start again
on the other database, without closing this window.
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time
from urllib.request import urlopen
from urllib.error import URLError
from . import modes, replay
from .config import ROOT, LOCAL, initialize, settings

PORTS = {"laboratoire": (8010, 8011, 8012), "reelles": (8010,)}
# Which database the laboratory last used, for a switch asked while the real data are on screen.
LAB_DATABASE = LOCAL / "base-laboratoire"


def last_lab_database():
    try:
        name = LAB_DATABASE.read_text(encoding="utf-8")
    except OSError:
        name = ""
    return name if name in ("sqlite", "postgres") else "sqlite"


def port_free(port):
    with socket.socket() as sock:
        if os.name != "nt":
            # Elsewhere than on Windows, connections just closed would hold the port for a minute.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


class Services:
    """The processes of the current mode."""

    def __init__(self, lab_database):
        self.lab_database = lab_database
        self.mode, self.database_url = None, None
        self.children, self.streams = [], []

    def prepare(self, mode, notice):
        """Configuration and environment of the processes; the database is created if needed."""
        config, env = settings(), dict(os.environ)
        storage = self.lab_database
        if mode == "reelles":
            # Public real logs in their own local database: they never mix with the events of the test application.
            storage = "sqlite"
            path, config = replay.configure(config)
            env["DEVSEC_CONFIG"], env["DATABASE_URL"] = str(path), config["database_url"]
        elif storage == "postgres":
            try:
                subprocess.run(["docker", "compose", "up", "-d", "--wait"], cwd=ROOT, check=True)
            except (OSError, subprocess.CalledProcessError):
                raise RuntimeError("PostgreSQL n’a pas démarré. Vérifier que Docker est lancé, ou utiliser -Database sqlite.")
            env["DATABASE_URL"] = config["postgres_url"]
        else:
            env["DATABASE_URL"] = "sqlite:///" + (LOCAL / "events.db").as_posix()
        env["DEVSEC_SWITCH_FILE"], env["DEVSEC_NOTICE"] = str(modes.REQUEST), notice
        from .database import database
        schema_engine, _ = database(env["DATABASE_URL"])
        schema_engine.dispose()
        return config, env, storage

    def commands(self, mode):
        commands = {
            "api": ["-m", "uvicorn", "devsec.api:create_app", "--factory", "--host", "127.0.0.1", "--port", "8010"],
            "demo": ["-m", "uvicorn", "devsec.demo:create_demo", "--factory", "--host", "127.0.0.1", "--port", "8011", "--no-access-log", "--no-proxy-headers"],
            "client": ["-m", "uvicorn", "devsec.client:create_client", "--factory", "--host", "127.0.0.1", "--port", "8012", "--no-access-log"],
            "collector": ["-m", "devsec.collector"],
            "rules": ["-m", "devsec.rules"],
            "ci": ["-m", "devsec.ci"],
            "anomalies": ["-m", "devsec.anomalies"],
            "blocking": ["-m", "devsec.blocking"],
        }
        if mode == "reelles":
            # Nothing to act on: the applications that wrote these logs are elsewhere.
            for name in ("demo", "client", "blocking"):
                del commands[name]
        return {name: [sys.executable, *command] for name, command in commands.items()}

    def start(self, mode, notice="", sessions_from=None):
        config, env, storage = self.prepare(mode, notice)
        if sessions_from and sessions_from != env["DATABASE_URL"]:
            modes.carry_sessions(sessions_from, env["DATABASE_URL"])
        deadline = time.monotonic() + 10
        while not all(port_free(port) for port in PORTS[mode]):
            if time.monotonic() > deadline:
                raise RuntimeError(f"Un des ports {', '.join(map(str, PORTS[mode]))} est déjà utilisé par un autre programme.")
            time.sleep(0.2)
        for name, command in self.commands(mode).items():
            stream = (LOCAL / f"{name}.log").open("a", encoding="utf-8")
            self.streams.append(stream)
            self.children.append(subprocess.Popen(command, cwd=ROOT, env=env, stdout=stream, stderr=stream))
        (LOCAL / "processes.json").write_text(json.dumps({"supervisor": os.getpid(), "children": [p.pid for p in self.children]}), encoding="utf-8")
        deadline = time.monotonic() + 30
        while True:
            try:
                for url in filter(None, (config["api_url"], config["demo_url"])):
                    with urlopen(url + "/health", timeout=2) as response:
                        if response.status != 200:
                            raise OSError("Service en cours de démarrage")
                break
            except (URLError, OSError):
                if time.monotonic() > deadline or any(p.poll() is not None for p in self.children):
                    raise RuntimeError("Démarrage incomplet. Consulter .local/*.log.")
                time.sleep(0.5)
        self.mode, self.database_url = mode, env["DATABASE_URL"]
        print(f"Mode : {modes.NAMES[mode]}", flush=True)
        print("Tableau de bord : http://127.0.0.1:8010", flush=True)
        if mode == "reelles":
            print(f"Journaux publics réels : {replay.feed(config['log_file'])} événements à rejouer, environ 100 par seconde.", flush=True)
        else:
            LAB_DATABASE.write_text(storage, encoding="utf-8")
            print("Application de test : http://127.0.0.1:8011", flush=True)
            print("Poste client de test : http://127.0.0.1:8012", flush=True)
        print(f"Stockage : {storage}. Accès dans ACCESS_LOCAL.md. Ctrl+C pour arrêter.", flush=True)

    def check(self):
        if any(process.poll() is not None for process in self.children):
            raise RuntimeError("Un service s’est arrêté. Consulter les fichiers .local/*.log.")

    def stop(self):
        for process in self.children:
            if process.poll() is None:
                process.terminate()
        for process in self.children:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for stream in self.streams:
            stream.close()
        self.children, self.streams = [], []

    def switch(self, mode):
        """Start the other mode; if it does not start, come back to the one just left and say why on the page."""
        previous, left = self.mode, self.database_url
        print(f"\nPassage au mode « {modes.NAMES[mode]} » demandé depuis le tableau de bord.", flush=True)
        self.stop()
        try:
            self.start(mode, sessions_from=left)
        except Exception as error:
            self.stop()
            reason = str(error) if isinstance(error, RuntimeError) else f"Erreur inattendue ({type(error).__name__})."
            notice = f"Le mode « {modes.NAMES[mode]} » n’a pas démarré, DevSec est revenu au mode « {modes.NAMES[previous]} ». {reason}"
            print(notice, flush=True)
            self.start(previous, notice)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--database", choices=["sqlite", "postgres"],
                        help="base du laboratoire ; par défaut postgres, ou la dernière utilisée si l’on démarre sur les données réelles")
    parser.add_argument("--donnees", choices=list(modes.NAMES), default="laboratoire")
    args = parser.parse_args()
    initialize()
    for port in PORTS[args.donnees]:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                raise SystemExit(f"Port {port} déjà utilisé. Arrêter l’instance existante avant de relancer.")
    services = Services(args.database or ("postgres" if args.donnees == "laboratoire" else last_lab_database()))
    modes.asked(modes.REQUEST)  # A request left by an earlier run is not for this one.
    try:
        services.start(args.donnees)
        while True:
            services.check()
            mode = modes.asked(modes.REQUEST)
            if mode and mode != services.mode:
                time.sleep(0.5)  # The page receives its answer before the API stops.
                services.switch(mode)
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    except RuntimeError as error:
        raise SystemExit(str(error))
    finally:
        services.stop()


if __name__ == "__main__":
    main()
