"""Données publiques réelles : les télécharger, les vérifier, les lire.

python -m evaluation.reel.donnees bibliotheque serveur pots-de-miel aws ghalogs
Dossier : .local/donnees, ou celui de la variable DEVSEC_DONNEES.
"""
import gzip
import hashlib
import json
import os
import struct
import sys
import tarfile
import urllib.request
import zipfile
import zlib
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from devsec import sources
from devsec.config import LOCAL

DOSSIER = Path(os.environ.get("DEVSEC_DONNEES", LOCAL / "donnees"))
ZENODO = "https://zenodo.org/api/records/{}/files/{}/content"
FICHIERS = {
    "bibliotheque": ("public_v2.json", ZENODO.format(3477932, "public_v2.json"), "md5", "2f126f1f33a8cb7851c2863094998788"),
    "serveur": ("organization-y.zip", ZENODO.format(20001206, "organization-y.zip"), "md5", "b1925ff7f043c391d501cfd404e0df10"),
    # Zenodo ne publie que l'empreinte de l'archive entière (19 Go) : la journée est contrôlée par la somme CRC32 du zip.
    "pots-de-miel": ("2025-06-27.json.gz", ZENODO.format(21260400, "data_all.zip"), "crc32", "3ecfedb3"),
    # Aucune empreinte publiée pour ce jeu : celle-ci a été relevée le 24 décembre 2026.
    "aws": ("flaws_cloudtrail_logs.tar", "https://summitroute.com/downloads/flaws_cloudtrail_logs.tar", "sha256",
            "f26c2b8da56bb00d695a57f00f86208117582b9216bb52424d68e718ca2a96aa"),
}
GHALOGS = ZENODO.format(14796970, "github_run_logs.zip")  # 142 Go : seuls les journaux choisis sont lus.
CAS_CI = Path(__file__).with_name("ci_reels.json")
# Second jeu : tiré et étiqueté après l'amélioration de l'agent, sur d'autres dépôts.
CAS_CI_2 = Path(__file__).with_name("ci_reels_2.json")
# Troisième jeu : les échecs dans leur ordre naturel, sans quota par famille.
CAS_CI_3 = Path(__file__).with_name("ci_reels_3.json")
PREMIERE_JOURNEE = 135519861  # Octets à lire au début de data_all.zip pour obtenir la première journée.
# Deux adresses du serveur sont des relais : elles portent 98 % des lignes web et cachent le vrai client.
RELAIS = {"71.34.77.255", "71.237.203.193"}
SSH = ("auth.log.4.gz", "auth.log.3.gz", "auth.log.2.gz", "auth.log.1", "auth.log")
ANNEE = 2025
Ligne = namedtuple("Ligne", "id event_type service event_time payload source external_id")


def empreinte(chemin, methode):
    calcul, crc = (hashlib.new(methode) if methode != "crc32" else None), 0
    with open(chemin, "rb") as flux:
        for bloc in iter(lambda: flux.read(1 << 20), b""):
            if calcul:
                calcul.update(bloc)
            else:
                crc = zlib.crc32(bloc, crc)
    return calcul.hexdigest() if calcul else f"{crc:08x}"


def extrait_distant(url, debut, longueur):
    demande = urllib.request.Request(url, headers={"Range": f"bytes={debut}-{debut + longueur - 1}"})
    with urllib.request.urlopen(demande) as reponse:
        return reponse.read(longueur)


def membre_zip(octets, taille=None):
    """Contenu d'un membre d'archive zip lu sans l'archive : entête local, puis données compressées."""
    methode, noms = struct.unpack("<H", octets[8:10])[0], struct.unpack("<HH", octets[26:30])
    donnees = octets[30 + sum(noms):][:taille]
    return zlib.decompressobj(-15).decompress(donnees) if methode == 8 else donnees


def telecharger_ghalogs():
    """Les journaux des deux jeux, un par un, contrôlés par l'empreinte relevée à l'étiquetage."""
    jeux = [json.loads(chemin.read_text(encoding="utf-8")) for chemin in (CAS_CI, CAS_CI_2, CAS_CI_3)]
    choisis = [cas for jeu in jeux for cas in jeu["cas"] + jeu.get("sains", []) + jeu.get("autres", [])]
    (DOSSIER / "ghalogs").mkdir(parents=True, exist_ok=True)

    def obtenir(cas):
        journal, chemin = cas["journal"], DOSSIER / "ghalogs" / f"{cas['id']}.tar.gz"
        if not chemin.exists():
            chemin.write_bytes(membre_zip(extrait_distant(GHALOGS, journal["position"], journal["taille"] + 1000), journal["taille"]))
        return chemin, empreinte(chemin, "sha256") == journal["sha256"]

    with ThreadPoolExecutor(6) as equipe:
        for chemin, valide in equipe.map(obtenir, choisis):
            if not valide:
                raise SystemExit(f"{chemin} : empreinte inattendue, supprimer le fichier et recommencer.")
    print(f"ghalogs : {len(choisis)} journaux vérifiés")


def lire_journal(cas):
    """Journal du job, tel que GitHub le renvoie."""
    with tarfile.open(DOSSIER / "ghalogs" / f"{cas['id']}.tar.gz") as archive:
        return archive.extractfile(cas["journal"]["fichier"]).read().decode("utf-8", "replace")


def telecharger(source):
    if source == "ghalogs":
        return telecharger_ghalogs()
    nom, url, methode, attendu = FICHIERS[source]
    chemin = DOSSIER / source / nom
    chemin.parent.mkdir(parents=True, exist_ok=True)
    if not chemin.exists():
        print(f"{source} : téléchargement de {nom}", flush=True)
        if methode == "crc32":
            chemin.write_bytes(membre_zip(extrait_distant(url, 0, PREMIERE_JOURNEE)))
        else:
            urllib.request.urlretrieve(url, chemin)
    if empreinte(chemin, methode) != attendu:
        raise SystemExit(f"{chemin} : empreinte inattendue, supprimer le fichier et recommencer.")
    if source == "serveur" and not (chemin.parent / "organization-y").exists():
        with zipfile.ZipFile(chemin) as archive:
            archive.extractall(chemin.parent)
    print(f"{source} : {nom} vérifié")


def ouvrir(chemin):
    return (gzip.open if str(chemin).endswith(".gz") else open)(chemin, "rt", errors="replace")


def racine_serveur():
    return DOSSIER / "serveur" / "organization-y" / "log"


def fichiers_web():
    """Journaux des sites du serveur, sans ceux du panneau d'administration."""
    return sorted(chemin for chemin in racine_serveur().rglob("*access*") if chemin.is_file()
                  and "cyberpanel/logs" not in chemin.as_posix() and "lscp/logs" not in chemin.as_posix())


def lire_web(chemin):
    nom = chemin.relative_to(racine_serveur()).as_posix()
    with ouvrir(chemin) as flux:
        for numero, ligne in enumerate(flux, 1):
            if any(relais in ligne[:200] for relais in RELAIS):
                continue
            acces = sources.web_line(ligne, "serveur", f"{nom}:{numero}")
            if acces:
                yield acces


def lire_panneau():
    chemin = racine_serveur() / "usr/local/lscp/cyberpanel/logs/access.log"
    with ouvrir(chemin) as flux:
        for numero, ligne in enumerate(flux, 1):
            yield from sources.panel_line(ligne, "serveur", f"panneau:{numero}")


def lire_ssh(nom, cle):
    with ouvrir(racine_serveur() / "var/log" / nom) as flux:
        yield from sources.auth_log(flux, "serveur", ANNEE, cle, nom)


def lire_pots(cle, jour="2025-06-27"):
    with gzip.open(DOSSIER / "pots-de-miel" / f"{jour}.json.gz", "rb") as flux:
        yield from sources.cowrie_day(flux, cle)


def membres_aws():
    with tarfile.open(DOSSIER / "aws" / "flaws_cloudtrail_logs.tar") as archive:
        return [membre.name for membre in archive if membre.isfile()]


def lire_aws(membre, cle):
    with tarfile.open(DOSSIER / "aws" / "flaws_cloudtrail_logs.tar") as archive:
        for appel in json.load(gzip.open(archive.extractfile(membre)))["Records"]:
            evenement = sources.cloudtrail_record(appel, cle)
            if evenement:
                yield evenement


def lire_bibliotheque(debut, fin):
    """Enregistrements bruts dont la ligne commence entre ces deux positions du fichier JSON de 3,2 Go."""
    with open(DOSSIER / "bibliotheque" / "public_v2.json", "rb") as flux:
        if debut:
            flux.seek(debut - 1)
            flux.readline()
        while flux.tell() < fin:
            ligne = flux.readline()
            if not ligne:
                break
            position = ligne.find(b'":{')
            if position > 0:
                yield ligne[:position].strip(b'" ').decode(), json.loads(ligne[position + 2:].strip().rstrip(b",").decode("utf-8", "replace"))


def lignes(evenements):
    """Donne aux événements la forme lue par devsec/rules.py, dans l'ordre de leur date."""
    rangees = sorted(evenements, key=lambda e: e["event_time"])
    return [Ligne(i, e["event_type"], e["service"], e["event_time"], json.dumps(e), e["source"], e["event_id"])
            for i, e in enumerate(rangees, 1)]


if __name__ == "__main__":
    for demandee in sys.argv[1:] or [*FICHIERS, "ghalogs"]:
        telecharger(demandee)
