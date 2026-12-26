"""Entraîne et fige l'Isolation Forest HTTP sur un mois réel de la bibliothèque de l'université de Thessalonique.

python -m evaluation.reel.entrainer_http
Journées entières : 1 au 14 mars 2018 pour l'apprentissage, 15 au 21 pour le réglage, 22 au 31 pour le test final.
"""
import hashlib
import json
import pickle
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

from devsec.anomalies import FEATURES

from . import donnees
from .mesurer import RESULTATS, ecrire, fenetres, web_fichier

MODELES = Path(__file__).resolve().parents[2] / "devsec" / "models"
VERSION = "devsec-http v3"
GRAINE = 42
CONTAMINATIONS = (0.005, 0.01, 0.02, 0.03, 0.05)
PLAFOND = 0.05  # Cahier des charges, §33 : au plus 5 % des fenêtres normales signalées.
COUPURE = "2025-04-15"  # Sondages du serveur : avant pour le réglage, à partir de cette date pour le test.


def compter(bornes):
    groupes, ecartees = {}, 0
    for _, r in donnees.lire_bibliotheque(*bornes):
        if not r.get("resource", "").startswith("/") or not r.get("response", "").isdigit() or "method" not in r:
            ecartees += 1
            continue
        g = groupes.setdefault((r["timestamp"][:16], r["ip"]), [0, set(), 0])
        g[0] += 1
        g[1].add(hashlib.blake2b(r["resource"].split("?", 1)[0].encode(), digest_size=8).digest())
        g[2] += r["response"][0] in "45"
    return groupes, ecartees


def bibliotheque():
    taille = (donnees.DOSSIER / "bibliotheque" / "public_v2.json").stat().st_size
    parts = [(taille * i // 64, taille * (i + 1) // 64) for i in range(64)]
    tout, ecartees = {}, 0
    with Pool(4) as groupe:
        for groupes, rejet in groupe.imap_unordered(compter, parts):
            ecartees += rejet
            for cle, (n, routes, erreurs) in groupes.items():
                g = tout.setdefault(cle, [0, set(), 0])
                g[0] += n
                g[1] |= routes
                g[2] += erreurs
    lignes = [(minute, ip, n, len(routes), erreurs) for (minute, ip), (n, routes, erreurs) in sorted(tout.items())]
    f = pd.DataFrame(lignes, columns=["minute", "ip", *FEATURES])
    f["jour"] = pd.to_datetime(f.minute, utc=True).dt.tz_convert("Europe/Athens").dt.day
    return f, ecartees


def serveur():
    evenements = []
    with Pool(4) as groupe:
        for lus in groupe.imap_unordered(web_fichier, donnees.fichiers_web()):
            evenements += lus
    f = pd.DataFrame([(minute, ip, *valeurs) for (minute, ip), valeurs in sorted(fenetres(evenements).items())],
                     columns=["minute", "ip", *FEATURES, "sondages"])
    return f[f.sondages > 0]


def entrainer(f, sondages):
    apprentissage, reglage, test = f[f.jour <= 14], f[(f.jour > 14) & (f.jour <= 21)], f[f.jour > 21]
    avant, apres = sondages[sondages.minute < COUPURE], sondages[sondages.minute >= COUPURE]
    signalees = lambda modele, g: modele.decision_function(g[FEATURES]) < 0
    essais, modeles = [], {}
    for contamination in CONTAMINATIONS:
        modele = IsolationForest(contamination=contamination, random_state=GRAINE).fit(apprentissage[FEATURES])
        pire = pd.Series(signalees(modele, reglage), index=reglage.jour).groupby(level=0).mean().max()
        essais.append(dict(contamination=contamination, reglage_signalees=float(signalees(modele, reglage).mean()),
                           reglage_pire_jour=float(pire), sondages_vus=float(signalees(modele, avant).mean())))
        modeles[contamination] = modele
    # Règle fixée d'avance : chaque jour de réglage sous le plafond, puis le plus de sondages vus, puis le moins d'alertes.
    admis = [e for e in essais if e["reglage_pire_jour"] <= PLAFOND]
    choix = max(admis, key=lambda e: (round(e["sondages_vus"], 2), -e["reglage_signalees"]))
    modele = modeles[choix["contamination"]]
    jours = pd.Series(signalees(modele, test), index=test.jour).groupby(level=0).mean()
    ancien = pickle.loads((MODELES / "http-if-v2.pkl").read_bytes())
    resultat = dict(
        fenetres=dict(apprentissage=len(apprentissage), reglage=len(reglage), test=len(test)),
        essais=essais, contamination=choix["contamination"],
        ancien_modele_v2_du_laboratoire=dict(fenetres_signalees=float(signalees(ancien, test).mean())),
        test_final=dict(fenetres_signalees=float(signalees(modele, test).mean()), pire_jour=float(jours.max()),
                        sondages_vus=float(signalees(modele, apres).mean()), sondages=len(apres),
                        sondages_d_au_moins_5_requetes_vus=float(signalees(modele, apres[apres.requests >= 5]).mean()),
                        sondages_d_au_moins_5_requetes=int((apres.requests >= 5).sum())))
    return modele, resultat, apprentissage


if __name__ == "__main__":
    f, ecartees = bibliotheque()
    sondages = serveur()
    modele, resultat, apprentissage = entrainer(f, sondages)
    contenu = pickle.dumps(modele, protocol=5)
    (MODELES / "http-bibliotheque.pkl").write_bytes(contenu)
    empreinte = hashlib.sha256(contenu).hexdigest()
    fiche = dict(version=VERSION, variables=FEATURES, seuil="decision_function < 0",
                 parametres=dict(contamination=resultat["contamination"], random_state=GRAINE, n_estimators=100, max_samples=256),
                 donnees=dict(source="Zenodo 3477932, CC BY 4.0", fichier="public_v2.json", md5=donnees.FICHIERS["bibliotheque"][3],
                              requetes_ecartees=ecartees, journees="1 au 14 mars 2018 (heure d'Athènes)",
                              sha256_fenetres=hashlib.sha256(np.ascontiguousarray(apprentissage[FEATURES].to_numpy("int64")).tobytes()).hexdigest()),
                 volume_appris=dict(mediane=float(apprentissage.requests.median()), centile_99=float(apprentissage.requests.quantile(.99)),
                                    maximum=int(apprentissage.requests.max())),
                 sklearn=sklearn.__version__, sha256=empreinte)
    (MODELES / "http-bibliotheque.json").write_text(json.dumps(fiche, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    ecrire("modele", dict(requetes=int(f.requests.sum()), **resultat))
    print("SHA-256 du modèle :", empreinte, "·", len(contenu) // 1024, "Ko ·", RESULTATS)
