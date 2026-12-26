"""Mesure du diagnostic CI sur de vraies exécutions GitHub Actions tirées au hasard dans GHALogs.

    python -m evaluation.reel.donnees ghalogs
    python -m evaluation.reel.ci_reels --jeu 2        mesure sur le second jeu, jamais vu pendant l'amélioration
    python -m evaluation.reel.ci_reels --jeu 3        ligne de l'erreur, 20 échecs dans leur ordre naturel
    python -m evaluation.reel.ci_reels [réponses d'un second annotateur au format csv]
    python -m evaluation.reel.ci_reels --afficher     montre les 20 échecs dans le mode « données réelles »

Les étiquettes de ci_reels.json et ci_reels_2.json ont été écrites en lisant les journaux, avant de lancer l'agent. Chaque journal passe
par le vrai connecteur devsec.ci.synchronize, avec une API GitHub simulée. Les 5 exécutions saines sont aussi
présentées comme des échecs : l'agent ne doit rien en conclure. Le premier jeu a donné 5 familles justes sur 20
(resultats/ci.json, résultat gardé tel quel) ; ses réponses sont connues depuis, donc le relancer ne prouve plus rien.
Le second jeu contient aussi « autres » : tous les échecs lus pendant l'étiquetage, dans leur proportion naturelle.
Le troisième, ci_reels_3.json, note seulement si l'agent cite une ligne où la vraie erreur est écrite.
"""
import csv
import hashlib
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

import httpx

from devsec import ci_model
from devsec.ci import synchronize
from devsec.ci_diagnosis import classify
from devsec.database import CIDiagnosis, CIHint, CIIncident, database
from devsec.replay import REAL
from evaluation.ci_pipeline import github
from evaluation.reel.donnees import CAS_CI, CAS_CI_2, CAS_CI_3, lire_journal
from evaluation.reel.feuille_relecture import code

RESULTATS = Path(__file__).with_name("resultats") / "ci.json"
RESULTATS_2 = RESULTATS.with_name("ci_2.json")
RESULTATS_3 = RESULTATS.with_name("ci_3.json")
FAMILLES = {"dependances": "Dépendances", "tests": "Tests / code", "docker": "Construction Docker",
            "deploiement_configuration": "Déploiement / configuration"}
DE_L_AGENT = {"dependency": "dependances", "test": "tests", "code": "tests", "build": "docker", "deployment": "deploiement_configuration",
              "configuration": "deploiement_configuration"}
# Familles du modèle affiné, telles que nommées par le notebook.
DU_MODELE = {"Testing": "Tests", "Code Check": "Contrôle du code", "Compilation & Packaging": "Compilation et empaquetage",
             "Setup & Initialization": "Préparation de l'environnement"}
# Le réflexe habituel, comme dans le notebook : la dernière ligne d'erreur qui ne soit pas un message général.
# Il lit exactement les mêmes lignes que le modèle affiné.
ERREUR = re.compile(r"error|fail|exception|fatal|cannot|not found|traceback|panic", re.I)
GENERAL = re.compile(r"exited with|npm ERR!|lerna ERR!|Error \d+$|make(\[\d+\])?: \*\*\*|build failed|Command failed|Tests? failed"
                     r"|ELIFECYCLE|after_failure|failures?: 0|errors?: 0|0 fail", re.I)


def etape(cas, conclusion):
    return {"name": f"Run {cas['etape']['commande']}"[:200], "conclusion": conclusion,
            "started_at": cas["etape"]["debut"], "completed_at": cas["etape"]["fin"]}


def dans_le_passage(ligne, cas):
    return ligne is not None and any(debut <= ligne <= fin for debut, fin in cas["passages"])


def reflexe(journal, cas):
    lignes = [n for n, texte in ci_model.readable(journal, etape(cas, "failure")) if ERREUR.search(texte) and not GENERAL.search(texte)]
    return lignes[-1] if lignes else None


def importer(cas_lus, sessions):
    """Fait passer des cas par le vrai connecteur, comme si GitHub les renvoyait. Numéro d'exécution : celui de GitHub."""
    runs, jobs, journaux = [], {}, {}
    for cas in cas_lus:
        numero, conclusion = execution(cas), "failure" if "cause" in cas else "success"
        runs.append({"id": numero, "run_attempt": 1, "head_branch": "", "head_sha": "", "updated_at": cas["date"]})
        jobs[numero] = [{"id": numero, "name": cas["job"], "conclusion": conclusion, "steps": [etape(cas, conclusion)]}]
        journaux[numero] = lire_journal(cas)
    with httpx.Client(transport=github(runs, jobs, journaux)) as client:
        synchronize(client, sessions, {})
    return journaux


def execution(cas):
    return int(cas["execution"].rsplit("/", 1)[1])


def code_change(jeu):
    """Fichiers de l'agent modifiés depuis la mesure publiée : son résultat ne vaut plus pour eux."""
    dossier, modifies = Path(ci_model.__file__).parent, []
    for nom, attendue in jeu["code_fige"]["fichiers"].items():
        lu = (dossier / nom).read_bytes().replace(b"\r\n", b"\n")  # Git peut convertir les fins de ligne.
        if attendue not in {hashlib.sha256(octets).hexdigest() for octets in (lu, lu.replace(b"\n", b"\r\n"))}:
            modifies.append(nom)
    return modifies


def lire_les_autres(jeu):
    """Famille donnée par l'agent à chacun des échecs lus en plus des 20 cas."""
    return [dict(id=cas["id"], famille=cas["famille"], agent=DE_L_AGENT.get(classify(lire_journal(cas), etape(cas, "failure"), cas["job"])[0]))
            for cas in jeu["autres"]]


def mesurer(jeu):
    toutes, lignes = jeu["cas"] + jeu["sains"], []
    with tempfile.TemporaryDirectory() as dossier:
        moteur, sessions = database("sqlite:///" + (Path(dossier) / "ci.db").as_posix())
        try:
            journaux = importer(toutes, sessions)
            with sessions() as db:
                for cas in toutes:
                    numero = execution(cas)
                    incident, diagnostic, lecture = (db.get(table, (numero, 1)) for table in (CIIncident, CIDiagnosis, CIHint))
                    preuve = re.match(r"Ligne (\d+) ", incident.evidence) if incident else None
                    lignes.append(dict(
                        id=cas["id"], famille=cas["famille"], incident=incident is not None,
                        categorie=diagnostic.category if diagnostic else None,
                        agent=DE_L_AGENT.get(diagnostic.category) if diagnostic else None,
                        ligne_agent=int(preuve[1]) if preuve else None,
                        ligne_reflexe=reflexe(journaux[numero], cas) if cas in jeu["cas"] else None,
                        ligne_modele=lecture.line if lecture else None, confiance_ligne=lecture.line_confidence if lecture else None,
                        famille_modele=lecture.family if lecture else None,
                        confiance_famille=lecture.family_confidence if lecture else None))
        finally:
            moteur.dispose()
    # Contrôle plus sévère : lire l'étape de test des exécutions saines comme si elle avait échoué.
    lus = [classify(lire_journal(cas), etape(cas, "failure"), cas["job"])[0] for cas in jeu["sains"]]
    return lignes, lus


def mesurer_lignes(jeu):
    """Troisième jeu : la ligne citée par l'agent, et celle du modèle affiné, sont-elles dans un passage où l'erreur est écrite ?"""
    sortie = []
    with tempfile.TemporaryDirectory() as dossier:
        moteur, sessions = database("sqlite:///" + (Path(dossier) / "ci.db").as_posix())
        try:
            importer(jeu["cas"], sessions)
            with sessions() as db:
                for cas in jeu["cas"]:
                    incident, diagnostic, lecture = (db.get(table, (execution(cas), 1)) for table in (CIIncident, CIDiagnosis, CIHint))
                    preuve = re.match(r"Ligne (\d+) ", incident.evidence)
                    ligne = int(preuve[1]) if preuve else None
                    sortie.append(dict(id=cas["id"], categorie=diagnostic.category, ligne_agent=ligne, preuve=incident.evidence,
                                       ligne_juste=dans_le_passage(ligne, cas), ligne_modele=lecture.line if lecture else None,
                                       modele_juste=dans_le_passage(lecture.line if lecture else None, cas)))
        finally:
            moteur.dispose()
    return sortie


def afficher(jeu, url):
    """Ajoute les 20 échecs au tableau de bord du mode « données réelles », sous le nom de leur vrai dépôt."""
    moteur, sessions = database(url)
    try:
        importer(jeu["cas"], sessions)
        with sessions.begin() as db:
            for cas in jeu["cas"]:
                # Un dépôt autre que celui du projet : DevSec refuse toute relance le concernant.
                db.get(CIIncident, (execution(cas), 1)).repo = cas["depot"]
    finally:
        moteur.dispose()


def resumer(jeu, lignes, lus, source=CAS_CI):
    echecs = [(cas, ligne) for cas, ligne in zip(jeu["cas"], lignes)]
    modele = ci_model.current()
    bilan = dict(
        jeu=jeu["version"], etiquettes_sha256=hashlib.sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest(), echecs=len(echecs),
        agent=dict(
            incidents_crees=sum(l["incident"] for _, l in echecs),
            famille_juste=sum(l["agent"] == c["famille"] for c, l in echecs),
            famille_fausse=sum(l["agent"] not in (None, c["famille"]) for c, l in echecs),
            indeterminee=sum(l["agent"] is None for _, l in echecs),
            ligne_juste=sum(dans_le_passage(l["ligne_agent"], c) for c, l in echecs),
            par_famille={f: sum(l["agent"] == f for c, l in echecs if c["famille"] == f) for f in FAMILLES}),
        reflexe_ligne_juste=sum(dans_le_passage(l["ligne_reflexe"], c) for c, l in echecs),
        saines=dict(total=len(jeu["sains"]), incidents_inventes=sum(l["incident"] for l in lignes[len(echecs):]),
                    lues_comme_un_echec=dict(Counter(lus))),
        modele=None)
    if modele:
        etiquetes = [(c, l) for c, l in echecs if c["famille_figshare"]]
        bilan["modele"] = dict(
            version=modele.card["version"], ligne_juste=sum(dans_le_passage(l["ligne_modele"], c) for c, l in echecs),
            famille_juste=sum(DU_MODELE[c["famille_figshare"]] == l["famille_modele"] for c, l in etiquetes),
            famille_etiquetee=len(etiquetes))
    return bilan


def accord(jeu, chemin):
    """Compare les réponses d'un second annotateur : mêmes familles (kappa de Cohen), même endroit."""
    with open(chemin, encoding="utf-8-sig", newline="") as flux:
        reponses = {r["cas"]: r for r in csv.DictReader(flux, delimiter=";")}
    paires = [(cas, reponses[code(cas)]) for cas in jeu["cas"] if reponses.get(code(cas), {}).get("famille")]
    if not paires:
        raise SystemExit("Aucune réponse lisible dans ce fichier.")
    egales = sum(cas["famille"] == reponse["famille"] for cas, reponse in paires) / len(paires)
    a, b = Counter(cas["famille"] for cas, _ in paires), Counter(reponse["famille"] for _, reponse in paires)
    hasard = sum(a[f] * b[f] for f in a) / len(paires) ** 2
    lieux = [dans_le_passage(int(reponse["ligne"]), cas) for cas, reponse in paires if reponse.get("ligne", "").isdigit()]
    return dict(cas=len(paires), meme_famille=egales, kappa=1.0 if hasard == 1 else (egales - hasard) / (1 - hasard),
                lignes_donnees=len(lieux), meme_endroit=sum(lieux) / len(lieux) if lieux else None,
                desaccords=[(cas["id"], cas["famille"], reponse["famille"]) for cas, reponse in paires if cas["famille"] != reponse["famille"]])


def rapport(jeu, lignes, bilan):
    sortie = ["| Cas | Dépôt | Famille | Agent | Ligne de la cause | Ligne de l'agent | Dernière erreur | Modèle affiné |", "|---|---|---|---|---:|---:|---:|---:|"]
    marque = lambda ligne, cas: "—" if ligne is None else f"{ligne}{' ✓' if dans_le_passage(ligne, cas) else ''}"
    for cas, ligne in zip(jeu["cas"], lignes):
        sortie.append(f"| {cas['id']} | {cas['depot']} | {FAMILLES[cas['famille']]} | {FAMILLES.get(ligne['agent'], 'indéterminée')} | {cas['ligne']} "
                      f"| {marque(ligne['ligne_agent'], cas)} | {marque(ligne['ligne_reflexe'], cas)} | {marque(ligne['ligne_modele'], cas)} |")
    a, n = bilan["agent"], bilan["echecs"]
    sortie += ["", f"Incidents créés : {a['incidents_crees']} / {n}.",
               f"Famille juste : {a['famille_juste']} / {n} (objectif : 16 / 20). Fausse : {a['famille_fausse']}. Indéterminée : {a['indeterminee']}.",
               f"Ligne de la cause montrée par l'agent : {a['ligne_juste']} / {n}. Par la dernière ligne d'erreur : {bilan['reflexe_ligne_juste']} / {n}.",
               f"Exécutions saines : {bilan['saines']['incidents_inventes']} incident inventé sur {bilan['saines']['total']}. "
               f"Lues comme un échec : {bilan['saines']['lues_comme_un_echec']}."]
    if bilan["modele"]:
        m = bilan["modele"]
        sortie.append(f"Modèle affiné {m['version']} : bonne ligne {m['ligne_juste']} / {n}, famille Figshare {m['famille_juste']} / {m['famille_etiquetee']}.")
    return "\n".join(sortie)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    jeu = json.loads(CAS_CI.read_text(encoding="utf-8"))
    if sys.argv[1:] == ["--jeu", "2"]:
        jeu = json.loads(CAS_CI_2.read_text(encoding="utf-8"))
        if code_change(jeu):
            print("Attention, code modifié depuis la mesure publiée :", ", ".join(code_change(jeu)), "\nLes réponses de ce jeu étant connues, "
                  "ce nouveau résultat ne prouve rien : il faut tirer et étiqueter un nouveau jeu. resultats/ci_2.json n'est pas remplacé.")
        lignes, lus = mesurer(jeu)
        bilan, autres = resumer(jeu, lignes, lus, CAS_CI_2), lire_les_autres(jeu)
        ensemble = [(ligne["famille"], ligne["agent"]) for ligne in lignes[:len(jeu["cas"])] + autres]
        bilan["proportion_naturelle"] = dict(
            echecs=len(ensemble), famille_juste=sum(a == f for f, a in ensemble), indeterminee=sum(a is None for _, a in ensemble),
            famille_fausse=sum(a not in (None, f) for f, a in ensemble))
        if not code_change(jeu):
            RESULTATS_2.write_text(json.dumps({**bilan, "cas": lignes, "autres": autres}, ensure_ascii=False, indent=2) + "\n",
                                   encoding="utf-8")
        print(rapport(jeu, lignes, bilan))
        print("Tous les échecs étiquetés, dans leur proportion naturelle :", bilan["proportion_naturelle"])
    elif sys.argv[1:] == ["--jeu", "3"]:
        jeu = json.loads(CAS_CI_3.read_text(encoding="utf-8"))
        if code_change(jeu):
            print("Attention, code modifié depuis la mesure publiée :", ", ".join(code_change(jeu)))
        lignes = mesurer_lignes(jeu)
        for cas, ligne in zip(jeu["cas"], lignes):
            print("oui" if ligne["ligne_juste"] else "non", cas["id"], cas["depot"], "|", ligne["preuve"][:160])
        print(f"Bonne ligne : agent {sum(l['ligne_juste'] for l in lignes)} / {len(lignes)}, modèle affiné {sum(l['modele_juste'] for l in lignes)} / {len(lignes)}.",
              "Résultat publié : resultats/ci_3.json.")
    elif sys.argv[1:] == ["--afficher"]:
        REAL.mkdir(parents=True, exist_ok=True)
        print("Lecture des 20 journaux. Avec le modèle affiné, compter environ cinq minutes sur processeur.", flush=True)
        afficher(jeu, "sqlite:///" + (REAL / "events.db").as_posix())
        print("Les 20 échecs sont dans le tableau de bord, vue « CI et déploiements ».")
    elif len(sys.argv) > 1:
        print(json.dumps(accord(jeu, sys.argv[1]), ensure_ascii=False, indent=2))
    else:
        lignes, lus = mesurer(jeu)
        bilan = resumer(jeu, lignes, lus)
        print("Réponses de ce jeu connues depuis le 24 décembre 2026 : resultats/ci.json garde le résultat de la première mesure.\n")
        print(rapport(jeu, lignes, bilan))
