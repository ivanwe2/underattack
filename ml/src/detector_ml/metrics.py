"""Evaluation metrics required by CLAUDE.md: precision, recall, F1, PR-AUC and FPR at a fixed recall.

Shared by the P1 notebook and, from P3, by evaluate.py. Scores are P(attack) per row; labels are 1 = attack.
"""

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_curve


def fpr_at_recall(y_true, scores, target_recall: float = 0.95) -> tuple[float, float]:
    """Return the lowest false-positive rate that still catches `target_recall` of the attacks, and the
    score threshold that gives it (flag a row when its score is >= threshold).

    This answers "to catch 95% of attacks, what share of benign rows do I flag?", which is the alert load an
    operator would see. It depends only on how the scores rank the rows, not on a 0.5 threshold.
    """
    y_true = np.asarray(y_true)
    if not 0 < target_recall <= 1:
        raise ValueError(f"target_recall must be in (0, 1], got {target_recall}")
    if y_true.min() == y_true.max():
        raise ValueError("y_true needs both classes")
    # drop_intermediate=False: dropping collinear points could skip the threshold with the lowest FPR.
    fpr, tpr, thresholds = roc_curve(y_true, scores, drop_intermediate=False)
    i = int(np.argmax(tpr >= target_recall))  # first point (lowest FPR) that reaches the target recall
    return float(fpr[i]), float(thresholds[i])


def binary_report(y_true, scores, threshold: float = 0.5, target_recall: float = 0.95) -> dict:
    """Precision, recall and F1 at `threshold`, plus the threshold-free PR-AUC and FPR at `target_recall`."""
    y_true = np.asarray(y_true).astype(int)
    scores = np.asarray(scores, dtype=float)
    y_pred = (scores >= threshold).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )
    negatives = y_true == 0
    fpr_fixed, thr_fixed = fpr_at_recall(y_true, scores, target_recall)
    return {
        "n": int(len(y_true)),
        "n_attack": int(y_true.sum()),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "fpr": float(y_pred[negatives].mean()),
        "pr_auc": float(average_precision_score(y_true, scores)),
        f"fpr_at_recall_{target_recall:g}": fpr_fixed,
        f"threshold_at_recall_{target_recall:g}": thr_fixed,
    }


def rate_by_type(attack_type, scores, threshold: float = 0.5, benign: str = "BENIGN") -> pd.DataFrame:
    """Share of rows flagged as attacks, per attack type. For attack types that is their recall; for the
    benign row it is the false-positive rate. Sorted by row count."""
    flagged = np.asarray(scores, dtype=float) >= threshold
    out = (
        pd.DataFrame({"attack_type": np.asarray(attack_type), "flagged": flagged})
        .groupby("attack_type")["flagged"]
        .agg(rows="size", flagged="sum", share_flagged="mean")
        .sort_values("rows", ascending=False)
    )
    out["meaning"] = np.where(out.index == benign, "false-positive rate", "recall")
    return out
