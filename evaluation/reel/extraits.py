"""Fabrique les extraits réels rejoués par le mode « données réelles » du tableau de bord.

    python -m evaluation.reel.extraits                 extraits livrés avec le projet (devsec/replays)
    python -m evaluation.reel.extraits serveur         un seul de ces extraits
    python -m evaluation.reel.extraits aws             extrait local de flaws.cloud, jeu sans licence : ne pas le publier

Chaque extrait garde tous les événements lisibles de ses tranches horaires, sans tri ni retouche. Seuls les comptes
sont pseudonymisés, avec une clé jetable.
"""
import gzip
import json
import secrets
import sys

from devsec.replay import EXTRACTS, LOCAL_EXTRACTS
from devsec.schemas import event_adapter
from devsec.sources import library_record

from . import donnees

CLE = {"pseudonym_key": secrets.token_hex(32)}
# Pots de miel visités le 27 juin 2025 par une même adresse, entre 12:08 et 12:33.
POTS = {f"pot-de-miel-{n}" for n in ("040", "069", "073", "133", "141", "151")}


def tranche(evenements, *bornes):
    return [e for e in evenements if any(debut <= e["event_time"] < fin for debut, fin in bornes)]


def bibliotheque():
    """Vingt minutes du 27 mars 2018, journée de test du modèle : le trafic normal, et un vrai scan à 18:34 UTC."""
    chemin = donnees.DOSSIER / "bibliotheque" / "public_v2.json"
    debut, fin, bas, haut = "2018-03-27T18:20", "2018-03-27T18:40", 0, chemin.stat().st_size
    while haut - bas > 1 << 20:  # Le fichier est trié par date : recherche par dichotomie.
        milieu = (bas + haut) // 2
        _, enregistrement = next(donnees.lire_bibliotheque(milieu, haut))
        bas, haut = (milieu, haut) if enregistrement["timestamp"] < debut else (bas, milieu)
    for reference, enregistrement in donnees.lire_bibliotheque(bas, chemin.stat().st_size):
        if enregistrement["timestamp"] >= fin:
            return
        if enregistrement["timestamp"] >= debut:
            evenement = library_record(reference, enregistrement, CLE)
            if evenement:
                yield evenement


def serveur():
    """L'intrusion du 29 avril 2025, les connexions acceptées des neuf jours précédents et deux scans web du même jour."""
    ssh = [e for nom in donnees.SSH for e in donnees.lire_ssh(nom, CLE)]
    panneau = list(donnees.lire_panneau())
    sites = [e for chemin in donnees.fichiers_web() for e in donnees.lire_web(chemin)]
    neuf_jours = [e for e in ssh + panneau if e["event_type"] not in ("auth.failure", "http.access")]
    choisis = (tranche(neuf_jours, ("2025-04-20", "2025-04-29T07:15"))
               + tranche(ssh + panneau, ("2025-04-29T05:55", "2025-04-29T06:20"))
               + tranche(sites, ("2025-04-29T09:00", "2025-04-29T09:30"), ("2025-04-29T12:10", "2025-04-29T12:25")))
    return {e["event_id"]: e for e in choisis}.values()


def pots_de_miel():
    """Six pots de miel SSH pendant quarante minutes : la même adresse force un mot de passe puis agit."""
    return [e for e in tranche(donnees.lire_pots(CLE), ("2025-06-27T12:00", "2025-06-27T12:40")) if e["service"] in POTS]


def aws():
    """Un quart d'heure du compte flaws.cloud : une exploration presque toute refusée, puis la lecture d'un script de démarrage."""
    for membre in donnees.membres_aws():
        for evenement in tranche(donnees.lire_aws(membre, CLE), ("2020-10-07T08:05", "2020-10-07T08:20")):
            yield evenement


def ecrire(nom, evenements, dossier):
    lignes = []
    for evenement in sorted(evenements, key=lambda e: (e["event_time"], e["event_id"])):
        lignes.append(json.dumps(event_adapter.validate_python(evenement).model_dump(mode="json"), ensure_ascii=False) + "\n")
    dossier.mkdir(parents=True, exist_ok=True)
    (dossier / f"{nom}.jsonl.gz").write_bytes(gzip.compress("".join(lignes).encode(), mtime=0))
    print(f"{nom} : {len(lignes)} événements")


LIVRES = {"bibliotheque": bibliotheque, "serveur": serveur, "pots-de-miel": pots_de_miel}
if __name__ == "__main__":
    for nom in sys.argv[1:] or LIVRES:
        ecrire(nom, *((LIVRES[nom](), EXTRACTS) if nom in LIVRES else (aws(), LOCAL_EXTRACTS)))
