"""Précision des corrections proposées (exigence D04) sur le jeu figé evaluation/ci_cases.py.

Pour chaque échec du jeu, on écrit les éléments qu'une correction juste doit nommer
(paquet et version publiée, test et valeurs, fichier et ligne, variable, conteneur…).
Une correction est « précise » si elle les nomme tous. Les cas eux-mêmes ne changent pas.

Cette mesure ne remplace pas l'efficacité demandée par le cahier des charges (7 corrections
sur 10 qui font repasser la CI au vert) : celle-ci se mesure sur de vrais échecs de demo-ci.

    .venv/Scripts/python -m evaluation.ci_corrections
"""
import sys

from devsec.ci_corrections import propose
from evaluation.ci_pipeline import evaluate

VERSION = "corrections-2026-12-10"
LAST_HEALTHY = "ec5caad" + "0" * 33
EXPECTED = {
    "DEP-1": ["fastapi", "0.115.1"],          # une version publiée parmi celles listées par pip
    "DEP-2": ["PyJWT", "requirements.txt"],   # le module jwt vient du paquet PyJWT
    "DEP-3": ["pydantic", "fastapi", "<3.0.0"],
    "DEP-4": ["scikit-learn"],
    "DEP-5": ["scikit-learn", "requirements.txt"],
    "TST-1": ["tests/test_r1.py::test_threshold", "4", "5", "pytest tests/test_r1.py::test_threshold"],
    "TST-2": ["tests/test_pipeline.py::test_login_rate_limit", "200", "429"],
    "TST-3": ["tests/test_ci.py::test_resync_enriches_existing_incident", "'unavailable'", "'dependency'"],
    "TST-4": ["devsec/deployments.py", "30", "KeyError", "'sha'"],
    "TST-5": ["tests/test_r4.py::test_night_shift_allowed"],
    "BLD-1": ["models/http-if-v3.pkl", "devsec/models/http-if-v2.pkl"],
    "BLD-2": ["numpy", "1.26.4"],
    "BLD-3": ["FROM", "python:3.10-slim"],
    "BLD-4": ["ligne 4", "RUN"],
    "BLD-5": ["evaluation", ".dockerignore"],
    "CFG-1": ["DEVSEC_LLM_MODEL", "env:", "devsec/explanations.py"],
    "CFG-2": ["PIP_MIRROR", "env:"],
    "DPL-1": ["docker logs devsec-stage", "ec5caad"],
    "DPL-2": ["docker rm -f devsec-stage"],
    "DPL-3": ["devsec-demo", "construction"],
}


def measure():
    rows = []
    for case, incident, category, _, _ in evaluate():
        if case["expected"] is None:
            continue
        proposal = propose(category, incident.test, incident.evidence, LAST_HEALTHY) if incident else None
        said = proposal["text"] + " " + (proposal["command"] or "") if proposal else ""
        missing = [element for element in EXPECTED[case["id"]] if element not in said]
        rows.append((case, proposal, missing))
    return rows


def report(rows):
    out = [f"Jeu {VERSION} · {len(rows)} échecs", "",
           "| Cas | Correction proposée | Vérification locale | Verdict |", "|---|---|---|---|"]
    for case, proposal, missing in rows:
        verdict = "précise" if not missing else "manque : " + ", ".join(missing)
        text = proposal["text"].replace("|", "\\|") if proposal else "—"
        command = f"`{proposal['command']}`" if proposal and proposal["command"] else "—"
        out.append(f"| {case['id']} | {text} | {command.replace('|', chr(92) + '|')} | {verdict} |")
    precise = sum(not missing for _, _, missing in rows)
    out += ["", f"Corrections précises : {precise} / {len(rows)}."]
    return "\n".join(out)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print(report(measure()))
