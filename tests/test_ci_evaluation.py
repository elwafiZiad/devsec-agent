from evaluation.ci_cases import CASES
from evaluation.ci_pipeline import evaluate


def test_frozen_ci_set_shape():
    families = [case["family"] for case in CASES]
    assert len(CASES) == 25 and len({case["id"] for case in CASES}) == 25
    assert all(families.count(f) == 5 for f in ("dependances", "tests", "docker", "deploiement_configuration", "saines"))


def test_frozen_ci_set_has_no_regression():
    wrong = [(case["id"], reason) for case, _, _, ok, reason in evaluate() if not ok]
    assert wrong == []
