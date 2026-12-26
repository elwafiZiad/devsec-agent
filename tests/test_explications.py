import json

import pytest

from evaluation.reel import explications
from evaluation.reel.feuille_relecture import code

CAS = {"id": "X-1", "execution": "https://github.com/a/b/actions/runs/1", "depot": "a/b", "job": "test", "etape": {"commande": "pytest", "debut": "2026-12-01T12:00:00Z", "fin": "2026-12-01T12:09:00Z"}}
TEXTE = {"notes": [1, 1, 1, 1, 0], "references": ["P1", "L2"], "resume": "</script><b>numpy manque", "hypothese": "h", "recommandation": "c"}


def test_coherent_needs_the_four_points_of_the_grid():
    assert explications.coherente([1, 1, 1, 1, 0]) and not explications.coherente([1, 1, 0, 1, 1])
    assert explications.bilan([{"notes": [1, 1, 1, 1, 0]}, {"notes": [1, 0, 1, 1, 1]}]) == {"cas": 2, "coherentes": 1, "points": [2, 1, 2, 2, 1]}


def test_second_reader_page_and_agreement(monkeypatch, tmp_path):
    monkeypatch.setattr(explications, "lire_journal", lambda cas: "2026-12-01T12:01:00.0Z ##[group]Run pytest\n2026-12-01T12:01:01.0Z ModuleNotFoundError: numpy\n2026-12-01T12:01:02.0Z ##[error]Process completed with exit code 1.")
    page = explications.feuille({"cas": [CAS]}, {"X-1": TEXTE})
    data = json.loads(page.split('id="donnees">')[1].split("</script>")[0])  # The text of the model cannot close the block.
    assert data["cas"][0]["citees"] == [2] and data["cas"][0]["resume"] == TEXTE["resume"] and "notes" not in data["cas"][0]
    answers = tmp_path / "r.csv"
    answers.write_text(f"cas;q1;q2;q3;q4;q5\r\n{code(CAS)};1;1;0;1;0\r\n", encoding="utf-8")
    assert explications.accord({"cas": [CAS]}, {"X-1": TEXTE}, answers) == {
        "cas": 1, "coherentes_lecteur_1": 1, "coherentes_lecteur_2": 0, "meme_avis_par_question": [1.0, 1.0, 0.0, 1.0, 1.0], "desaccords": ["X-1"]}
    answers.write_text("cas;q1;q2;q3;q4;q5\r\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        explications.accord({"cas": [CAS]}, {"X-1": TEXTE}, answers)
