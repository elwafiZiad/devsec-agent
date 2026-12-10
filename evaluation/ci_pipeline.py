"""Rejoue le jeu figé evaluation/ci_cases.py à travers le vrai connecteur devsec.ci.

Chaque cas passe par synchronize() (choix du job et de l'étape, lecture du journal,
classification, enregistrement) avec une API GitHub simulée et une base SQLite
temporaire. Aucun appel réseau n'est effectué.

    .venv/Scripts/python -m evaluation.ci_pipeline
"""
import re
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import httpx

from devsec.ci import synchronize
from devsec.ci_diagnosis import DESCRIPTIONS
from devsec.database import CIDiagnosis, CIIncident, database
from evaluation.ci_cases import CASES, VERSION, materialize

FAMILIES = {"dependances": "Dépendances", "tests": "Tests / code", "docker": "Construction Docker",
            "deploiement_configuration": "Déploiement / configuration", "saines": "Exécutions saines"}


def github(runs, jobs, logs):
    """API GitHub simulée. Les exécutions saines sont aussi renvoyées par la liste des échecs :
    c'est plus strict que GitHub et vérifie que l'agent n'invente pas de diagnostic."""
    def respond(request):
        path = request.url.path
        if path.endswith("/actions/workflows/tests.yml/runs"):
            return httpx.Response(200, json={"workflow_runs": runs})
        match = re.search(r"/actions/runs/(\d+)/attempts/\d+/jobs$", path)
        if match:
            return httpx.Response(200, json={"jobs": jobs[int(match[1])]})
        match = re.search(r"/actions/jobs/(\d+)/logs$", path)
        if match:
            return httpx.Response(200, text=logs[int(match[1])])
        return httpx.Response(404)
    return httpx.MockTransport(respond)


def verdict(expected, incident, category):
    if expected is None:
        return incident is None, "aucun diagnostic" if incident is None else f"diagnostic inventé : {category}"
    if incident is None:
        return False, "aucun incident"
    checks = [category == expected["category"], incident.job == expected["job"],
              incident.step == expected["step"], expected["key"] in incident.evidence + " " + incident.test]
    reasons = [name for name, ok in zip(("catégorie", "job", "étape", "preuve"), checks) if not ok]
    return all(checks), "correct" if all(checks) else "erreur : " + ", ".join(reasons)


def evaluate():
    runs, jobs, logs, by_run = [], {}, {}, {}
    for index, case in enumerate(CASES):
        run, run_jobs, run_logs = materialize(index, case)
        runs.append(run)
        jobs[run["id"]] = run_jobs
        logs.update(run_logs)
        by_run[run["id"]] = case
    with tempfile.TemporaryDirectory() as folder:
        engine, sessions = database("sqlite:///" + (Path(folder) / "ci.db").as_posix())
        try:
            with httpx.Client(transport=github(runs, jobs, logs)) as client:
                synchronize(client, sessions, {})
            results = []
            with sessions() as db:
                for run_id, case in by_run.items():
                    incident = db.get(CIIncident, (run_id, 1))
                    diagnosis = db.get(CIDiagnosis, (run_id, 1))
                    category = diagnosis.category if diagnosis else None
                    ok, reason = verdict(case["expected"], incident, category)
                    results.append((case, incident, category, ok, reason))
        finally:
            engine.dispose()
    return results


def report(results):
    out = [f"Jeu {VERSION} · {len(results)} cas", "",
           "| Cas | Famille | Attendu | Obtenu | Étape retenue | Verdict |", "|---|---|---|---|---|---|"]
    totals = defaultdict(lambda: [0, 0])
    for case, incident, category, ok, reason in results:
        expected = case["expected"]["category"] if case["expected"] else "aucun"
        obtained = category or "aucun"
        step = f"{incident.job} › {incident.step}" if incident else "—"
        out.append(f"| {case['id']} | {FAMILIES[case['family']]} | {expected} | {obtained} | {step} | {reason} |")
        totals[case["family"]][0] += ok
        totals[case["family"]][1] += 1
    out += ["", "| Famille | Corrects |", "|---|---:|"]
    for family, label in FAMILIES.items():
        good, count = totals[family]
        out.append(f"| {label} | {good} / {count} |")
    failures = [r for r in results if r[0]["expected"]]
    exact = sum(r[3] for r in failures)
    healthy = sum(not r[3] for r in results if not r[0]["expected"])
    out += ["", f"Diagnostics exacts sur les échecs : {exact} / {len(failures)} (objectif : 16 / 20).",
            f"Diagnostics inventés sur les exécutions saines : {healthy} / {len(results) - len(failures)} (objectif : 0)."]
    out.append(f"Catégories connues du classifieur : {', '.join(DESCRIPTIONS)}.")
    return "\n".join(out)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print(report(evaluate()))
