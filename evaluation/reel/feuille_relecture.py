"""Prépare la page où une seconde personne étiquette les 20 échecs CI réels, sans voir les réponses de la première.

    python -m evaluation.reel.feuille_relecture relecture-ci.html
    python -m evaluation.reel.ci_reels relecture-ci.csv      accord entre les deux annotateurs
"""
import hashlib
import json
import sys
from pathlib import Path

from devsec.ci_diagnosis import step_lines
from devsec.ci_model import step_output
from devsec.ci_text import clean

from .donnees import CAS_CI, lire_journal

PAGE = Path(__file__).with_name("feuille_relecture.html")
LIGNES = 600  # Fin de l'étape en échec. La cause des vingt cas se trouve dans les 500 dernières lignes.


def code(cas):
    """Nom neutre : l'identifiant du jeu (DEP-R1) donnerait la réponse."""
    return "echec-" + hashlib.sha256(cas["execution"].encode()).hexdigest()[:8]


def page(jeu, familles):
    from .ci_reels import etape
    cas_montres = []
    for cas in jeu["cas"]:
        lignes = [(n, clean(ligne)) for n, ligne in step_output(step_lines(lire_journal(cas), etape(cas, "failure")))]
        cas_montres.append(dict(code=code(cas), depot=cas["depot"], job=cas["job"], commande=clean(cas["etape"]["commande"]),
                                lignes=[(n, texte) for n, texte in lignes if texte][-LIGNES:]))
    donnees = dict(familles={cle: (nom, jeu["definitions"][cle]) for cle, nom in familles.items()},
                   cas=sorted(cas_montres, key=lambda c: c["code"]))  # Ordre du code : les familles sont mélangées.
    texte = json.dumps(donnees, ensure_ascii=False).replace("<", "\\u003c")
    return PAGE.read_text(encoding="utf-8").replace("__DONNEES__", texte)


if __name__ == "__main__":
    from .ci_reels import FAMILLES
    sortie = Path(sys.argv[1] if len(sys.argv) > 1 else "relecture-ci.html")
    sortie.write_text(page(json.loads(CAS_CI.read_text(encoding="utf-8")), FAMILLES), encoding="utf-8")
    print(f"{sortie} : {sortie.stat().st_size / 1e6:.1f} Mo")
