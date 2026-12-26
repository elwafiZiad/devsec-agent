"""Jeux de 20 échecs GitHub Actions réels : étiquettes figées, résultats publiés et comparaison avec un second annotateur."""
import hashlib
import json
from collections import Counter

import pytest

from evaluation.reel import ci_reels, feuille_relecture
from evaluation.reel.donnees import CAS_CI, CAS_CI_2, CAS_CI_3

JEU = json.loads(CAS_CI.read_text(encoding="utf-8"))


def test_labels_are_those_written_before_the_first_measure():
    lu = CAS_CI.read_bytes().replace(b"\r\n", b"\n")  # Git peut convertir les fins de ligne sous Windows.
    assert hashlib.sha256(lu).hexdigest() == "7ddd932e6cdcb7201dda87996d5c1b6103a755c83aa3b27753c0157bb1775bb8"
    assert Counter(cas["famille"] for cas in JEU["cas"]) == dict.fromkeys(ci_reels.FAMILLES, 5)
    assert len(JEU["sains"]) == 5 and len({cas["depot"] for cas in JEU["cas"]}) == 20
    for cas in JEU["cas"]:
        assert ci_reels.dans_le_passage(cas["ligne"], cas)


def test_published_result_matches_the_labels():
    bilan = json.loads(ci_reels.RESULTATS.read_text(encoding="utf-8"))
    lignes, cas = bilan["cas"], JEU["cas"]
    assert [ligne["id"] for ligne in lignes[:20]] == [c["id"] for c in cas]
    assert bilan["agent"]["famille_juste"] == sum(l["agent"] == c["famille"] for l, c in zip(lignes, cas)) == 5
    assert bilan["agent"]["famille_fausse"] == 0
    assert bilan["modele"]["ligne_juste"] == sum(ci_reels.dans_le_passage(l["ligne_modele"], c) for l, c in zip(lignes, cas)) == 11


def repondre(chemin, reponses):
    chemin.write_text("cas;famille;ligne\n" + "".join(f"{feuille_relecture.code(cas)};{famille};{ligne}\n" for cas, famille, ligne in reponses),
                      encoding="utf-8")
    return ci_reels.accord(JEU, chemin)


def test_agreement_with_a_second_annotator(tmp_path):
    pareil = repondre(tmp_path / "a.csv", [(cas, cas["famille"], cas["ligne"]) for cas in JEU["cas"]])
    assert (pareil["cas"], pareil["kappa"], pareil["meme_endroit"], pareil["desaccords"]) == (20, 1.0, 1.0, [])
    # Toujours la même réponse : 25 % d'accord, soit ce que donne le hasard.
    constant = repondre(tmp_path / "b.csv", [(cas, "tests", "") for cas in JEU["cas"]])
    assert (constant["meme_famille"], constant["kappa"], constant["meme_endroit"]) == (0.25, 0.0, None)
    with pytest.raises(SystemExit):
        repondre(tmp_path / "c.csv", [(cas, "", "") for cas in JEU["cas"]])


def test_blind_sheet_does_not_give_the_answers(monkeypatch):
    journal = "2025-01-01T10:00:00.0Z ligne </script><b>\n2025-01-01T10:00:01.0Z ##[error]perdu"
    monkeypatch.setattr(feuille_relecture, "lire_journal", lambda cas: journal)
    monkeypatch.setattr(feuille_relecture, "step_lines", lambda log, step: list(enumerate(log.splitlines(), 1)))
    page = feuille_relecture.page(JEU, ci_reels.FAMILLES)
    assert page.count("</script>") == 2 and "__DONNEES__" not in page
    donnees = json.loads(page.split('id="donnees">')[1].split("</script>")[0])
    assert len(donnees["cas"]) == 20 and set(donnees["cas"][0]) == {"code", "depot", "job", "commande", "lignes"}
    for cas in JEU["cas"]:
        assert cas["id"] not in page and cas["cause"] not in page


def test_second_set_was_labelled_before_its_only_measure():
    lu = CAS_CI_2.read_bytes().replace(b"\r\n", b"\n")
    jeu, bilan = json.loads(lu), json.loads(ci_reels.RESULTATS_2.read_text(encoding="utf-8"))
    assert hashlib.sha256(lu).hexdigest() == bilan["etiquettes_sha256"] == "29ff40ba56abd478e881cda21fe6d2a1c66859f5a9b04d297f5a372c6f058b1c"
    assert Counter(cas["famille"] for cas in jeu["cas"]) == dict.fromkeys(ci_reels.FAMILLES, 5) and len(jeu["sains"]) == 5
    # Aucun propriétaire de dépôt en commun avec le premier jeu, dont les réponses étaient connues.
    anciens = {cas["depot"].split("/")[0].lower() for cas in JEU["cas"] + JEU["sains"]}
    assert not anciens & {cas["depot"].split("/")[0].lower() for cas in jeu["cas"] + jeu["sains"] + jeu["autres"]}
    agent = bilan["agent"]
    assert (agent["famille_juste"], agent["famille_fausse"], agent["indeterminee"]) == (15, 3, 2)
    assert agent["famille_juste"] == sum(l["agent"] == c["famille"] for l, c in zip(bilan["cas"], jeu["cas"]))
    assert agent["ligne_juste"] == sum(ci_reels.dans_le_passage(l["ligne_agent"], c) for l, c in zip(bilan["cas"], jeu["cas"])) == 15
    assert [a["id"] for a in bilan["autres"]] == [c["id"] for c in jeu["autres"]]


def test_third_set_follows_the_order_of_the_draw():
    """Troisième jeu : vingt échecs de suite, sans choix par famille, et les fichiers modifiés après la mesure sont nommés."""
    jeu, bilan = (json.loads(chemin.read_text(encoding="utf-8")) for chemin in (CAS_CI_3, ci_reels.RESULTATS_3))
    rangs = [cas["rang"] for cas in jeu["cas"]]
    assert rangs == sorted(rangs) and len(rangs) == 20 and rangs[0] == 1165 and "1169" in jeu["protocole"]
    for champ, juste in (("ligne_agent", "ligne_juste"), ("ligne_modele", "modele_juste")):
        assert all(ligne[juste] == ci_reels.dans_le_passage(ligne[champ], cas) for ligne, cas in zip(bilan["cas"], jeu["cas"]))
    assert bilan["agent"]["ligne_juste"] == sum(ligne["ligne_juste"] for ligne in bilan["cas"]) == 18
    assert bilan["version_precedente"]["ligne_juste"] == sum(ligne["avant"]["ligne_juste"] for ligne in bilan["cas"]) == 14
    notes = [ligne["explication"]["notes"] for ligne in bilan["cas"]]
    assert bilan["explications"]["points"]["expliquee"] == sum(note["expliquee"] for note in notes) == 14
    # Le code a changé depuis, sans changer aucune réponse sur ces cas : les fichiers concernés sont publiés avec les résultats.
    assert set(ci_reels.code_change(jeu)) <= set(bilan["apres_la_mesure"]["fichiers"])


def test_published_corrections():
    essais = json.loads(ci_reels.RESULTATS.with_name("corrections.json").read_text(encoding="utf-8"))["cas"]
    assert len(essais) == 10 and sum(essai["reussie"] for essai in essais) == 3


def test_second_published_corrections():
    """Second jeu : dix autres échecs, code figé avant que la liste soit arrêtée."""
    premier = json.loads(ci_reels.RESULTATS.with_name("corrections.json").read_text(encoding="utf-8"))["cas"]
    mesure = json.loads(ci_reels.RESULTATS.with_name("corrections_2.json").read_text(encoding="utf-8"))
    essais = mesure["cas"]
    assert len(essais) == 10 and sum(essai["reussie"] for essai in essais) == 5
    assert sum(essai["ancienne_version_reussie"] for essai in essais) == 4
    assert not {essai["rang"] for essai in essais} & {essai["rang"] for essai in premier}
    assert mesure["code_fige_le"] < mesure["liste_arretee_le"]
