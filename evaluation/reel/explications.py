"""Qualité des explications de l'IA locale, notée avec la grille du dossier de conception (section 24).

    python -m evaluation.reel.donnees ghalogs
    python -m evaluation.reel.explications --feuille relecture-explications.html   page pour un second lecteur
    python -m evaluation.reel.explications relecture-explications.csv              accord entre les deux lecteurs
    python -m evaluation.reel.explications --produire nouvelles.json               explications du code et du modèle actuels

Les explications passent par les vraies routes de DevSec et par Ollama : 20 pannes de ci_reels_2.json, puis 10 incidents
du mode « données réelles ». Celles qui ont été notées, avec leurs notes, sont dans resultats/explications.json.
Les nouvelles explications ne sont pas notées : une note demande une personne qui lit le journal.
"""
import csv
import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path

from devsec import replay
from devsec.ci_diagnosis import step_lines, step_output
from devsec.ci_text import clean
from evaluation.reel.ci_reels import etape, execution, importer
from evaluation.reel.donnees import CAS_CI_2, lire_journal
from evaluation.reel.feuille_relecture import LIGNES, code

RESULTATS = Path(__file__).with_name("resultats") / "explications.json"
PAGE = Path(__file__).with_name("feuille_explications.html")
QUESTIONS = ("Cause juste : l'explication désigne la vraie cause de la panne, sans la contredire.",
             "Preuves pertinentes : les lignes citées existent et montrent ce qui est dit.",
             "Rien d'inventé : aucun fait, nom ou chiffre absent du journal, et rien de faux.",
             "Conseil adapté : le suivre mène à la vraie cause ou à sa correction.",
             "Erreur expliquée : sans ouvrir le journal, on sait quelle erreur précise s'est produite et ce qu'elle veut dire.")
SECURITE = (("C3", 1), ("R3", 2), ("R2", 3), ("C1", 2), ("R1", 2))


def coherente(notes):
    """Les quatre points du dossier de conception. Le cinquième, propre à ce projet, est compté à part."""
    return all(notes[:4])


def bilan(cas):
    return dict(cas=len(cas), coherentes=sum(coherente(c["notes"]) for c in cas), points=[sum(point) for point in zip(*(c["notes"] for c in cas))])


def produire(sortie):
    from fastapi.testclient import TestClient

    from devsec.anomalies import load_model, score_windows
    from devsec.api import create_app
    from devsec.collector import Collector
    from devsec.config import password_hash
    from devsec.rules import evaluate

    jeu, cas = json.loads(CAS_CI_2.read_text(encoding="utf-8")), []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as dossier:
        base, sel = Path(dossier).as_posix(), "ab" * 16
        config = {"database_url": f"sqlite:///{base}/events.db", "admin_username": "admin", "password_salt": sel,
                  "password_hash": password_hash("mesure", sel), "collector_token": "mesure", "pseudonym_key": "cd" * 32,
                  "api_url": "http://testserver", "demo_url": "", "client_url": "", "log_file": f"{base}/journaux.jsonl",
                  "collector_db": f"{base}/collector.db"}
        app = create_app(config)
        api, origine = TestClient(app), {"Origin": config["api_url"]}
        importer(jeu["cas"], app.state.sessions)
        lignes = replay.feed(config["log_file"], (replay.EXTRACTS,))
        collecteur = Collector(config, api)
        for _ in range(lignes // 200 + 2):
            collecteur.tick()
        collecteur.db.close()
        evaluate(app.state.sessions)
        score_windows(app.state.sessions, load_model())
        api.post("/login", data={"username": "admin", "password": "mesure"}, headers=origine)
        incidents = sorted(api.get("/incidents").json()["items"],
                           key=lambda i: hashlib.sha256(f"{i['rule']}|{i['started_at']}|{i['source_ip']}".encode()).hexdigest())
        routes = [(c["id"], f"/ci/incidents/{execution(c)}/1") for c in jeu["cas"]]
        for regle, nombre in SECURITE:
            routes += [(f"SEC-{regle}-{i['id']}", f"/incidents/{i['id']}") for i in [i for i in incidents if i["rule"] == regle][:nombre]]
        for nom, route in routes:
            debut = time.monotonic()
            reponse = api.post(route + "/explanation", headers=origine).json()
            cas.append(dict(id=nom, secondes=round(time.monotonic() - debut), **reponse))
            print(nom, reponse["model"] or "Ollama indisponible", cas[-1]["secondes"], "s", flush=True)
            Path(sortie).write_text(json.dumps(cas, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        app.state.sessions.kw["bind"].dispose()


def feuille(jeu, notees):
    montres = []
    for cas in jeu["cas"]:
        texte = notees[cas["id"]]
        lignes = [(n, clean(ligne)) for n, ligne in step_output(step_lines(lire_journal(cas), etape(cas, "failure")))]
        montres.append(dict(code=code(cas), depot=cas["depot"], job=cas["job"], commande=clean(cas["etape"]["commande"]),
                            lignes=[(n, ligne) for n, ligne in lignes if ligne][-LIGNES:],
                            citees=[int(r[1:]) for r in texte["references"] if r.startswith("L")],
                            **{champ: texte[champ] for champ in ("resume", "hypothese", "recommandation")}))
    donnees = json.dumps(dict(questions=QUESTIONS, cas=sorted(montres, key=lambda c: c["code"])), ensure_ascii=False)
    return PAGE.read_text(encoding="utf-8").replace("__DONNEES__", donnees.replace("<", "\\u003c"))


def accord(jeu, notees, chemin):
    """Compare les réponses d'un second lecteur aux notes publiées."""
    with open(chemin, encoding="utf-8-sig", newline="") as flux:
        reponses = {r["cas"]: [r[f"q{q}"] for q in range(1, 6)] for r in csv.DictReader(flux, delimiter=";")}
    paires = [(cas["id"], notees[cas["id"]]["notes"], [int(v) for v in reponses[code(cas)]])
              for cas in jeu["cas"] if all(reponses.get(code(cas), [""]))]
    if not paires:
        raise SystemExit("Aucune panne entièrement notée dans ce fichier.")
    return dict(cas=len(paires), coherentes_lecteur_1=sum(coherente(a) for _, a, _ in paires), coherentes_lecteur_2=sum(coherente(b) for _, _, b in paires),
                meme_avis_par_question=[sum(a[q] == b[q] for _, a, b in paires) / len(paires) for q in range(5)],
                desaccords=[nom for nom, a, b in paires if coherente(a) != coherente(b)])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if sys.argv[1:2] == ["--produire"] and len(sys.argv) == 3:
        produire(sys.argv[2])
        raise SystemExit
    jeu = json.loads(CAS_CI_2.read_text(encoding="utf-8"))
    publies = json.loads(RESULTATS.read_text(encoding="utf-8"))
    notees = {cas["id"]: cas for cas in publies["versions"]["livree"]["cas"]}
    if sys.argv[1:2] == ["--feuille"] and len(sys.argv) == 3:
        Path(sys.argv[2]).write_text(feuille(jeu, notees), encoding="utf-8")
        print("Page écrite :", sys.argv[2])
    elif len(sys.argv) == 2:
        print(json.dumps(accord(jeu, notees, sys.argv[1]), ensure_ascii=False, indent=2))
    else:
        for nom, version in publies["versions"].items():
            lots = {"pannes CI": [c for c in version["cas"] if not c["id"].startswith("SEC")], "sécurité": [c for c in version["cas"] if c["id"].startswith("SEC")],
                    "rapports mixtes": [c for c in version["cas"] if c["id"] in publies["rapports_mixtes"]]}
            for lot, cas in lots.items():
                if cas and (lot != "rapports mixtes" or lots["sécurité"]):
                    print(f"{nom} ({version['modele']}), {lot} : {bilan(cas)}")
