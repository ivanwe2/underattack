import numpy as np
import pytest

from detector_ml.metrics import binary_report, fpr_at_recall, rate_by_type

# Four rows: two benign (0), two attacks (1). Scores rank one benign row (0.6) above one attack (0.4).
Y = [0, 0, 1, 1]
S = [0.1, 0.6, 0.4, 0.9]


@pytest.mark.parametrize(
    "y, scores, target, want_fpr, want_thr",
    [
        pytest.param([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9], 1.0, 0.0, 0.8, id="perfect ranking"),
        pytest.param(Y, S, 0.5, 0.0, 0.9, id="half the attacks: only the 0.9 row"),
        pytest.param(Y, S, 1.0, 0.5, 0.4, id="all attacks: threshold 0.4 also flags the 0.6 benign row"),
    ],
)
def test_fpr_at_recall(y, scores, target, want_fpr, want_thr):
    fpr, thr = fpr_at_recall(y, scores, target)
    assert fpr == pytest.approx(want_fpr)
    assert thr == pytest.approx(want_thr)


def test_fpr_at_recall_keeps_collinear_points():
    # Three thresholds on one straight ROC line: (1/3, 1/3), (2/3, 2/3), (1, 1). roc_curve's default
    # drop_intermediate=True drops the middle point (checked with sklearn 1.10), which would report
    # FPR 1.0 instead of 2/3 for recall 2/3.
    fpr, _ = fpr_at_recall([1, 0, 1, 0, 1, 0], [0.9, 0.9, 0.5, 0.5, 0.1, 0.1], 2 / 3)
    assert fpr == pytest.approx(2 / 3)


@pytest.mark.parametrize("y, target", [([1, 1, 1], 0.9), ([0, 1], 0.0), ([0, 1], 1.5)])
def test_fpr_at_recall_rejects_bad_input(y, target):
    with pytest.raises(ValueError):
        fpr_at_recall(y, np.linspace(0, 1, len(y)), target)


def test_binary_report():
    r = binary_report(Y, S, threshold=0.5, target_recall=1.0)
    # At 0.5: flagged rows are 0.6 (benign) and 0.9 (attack).
    assert r["n"] == 4 and r["n_attack"] == 2
    assert r["precision"] == pytest.approx(0.5)
    assert r["recall"] == pytest.approx(0.5)
    assert r["f1"] == pytest.approx(0.5)
    assert r["fpr"] == pytest.approx(0.5)
    # Average precision: ranks 0.9 (attack, P=1), 0.6 (benign), 0.4 (attack, P=2/3) -> (1 + 2/3) / 2.
    assert r["pr_auc"] == pytest.approx(5 / 6)
    assert r["fpr_at_recall_1"] == pytest.approx(0.5)


def test_rate_by_type():
    t = rate_by_type(["BENIGN", "BENIGN", "DoS", "DoS", "DoS", "Scan"], [0.1, 0.7, 0.9, 0.8, 0.2, 0.6])
    assert t.loc["DoS", "rows"] == 3 and t.loc["DoS", "share_flagged"] == pytest.approx(2 / 3)
    assert t.loc["BENIGN", "share_flagged"] == pytest.approx(0.5)
    assert t.loc["BENIGN", "meaning"] == "false-positive rate"
    assert t.loc["Scan", "meaning"] == "recall"
    assert list(t.index) == ["DoS", "BENIGN", "Scan"]
