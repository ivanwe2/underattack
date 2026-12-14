"""Model training for P3. Session 1: the random-forest baseline. Session 2 adds the fastai model and the
command line (`python -m detector_ml.train --config ...`)."""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import RandomForestClassifier


def fit_random_forest(
    X: np.ndarray, y: np.ndarray, seed: int, n_estimators: int = 300, min_samples_leaf: int = 1, n_jobs: int = 8
) -> RandomForestClassifier:
    """A random forest on the 37 features as they are (trees don't need scaling).

    300 trees on SR-BH's 290k training requests take about 6 s and 1.1 GB on ml-lab's 8 cores (2026-12-14).
    """
    model = RandomForestClassifier(
        n_estimators=n_estimators, min_samples_leaf=min_samples_leaf, n_jobs=n_jobs, random_state=seed
    )
    return model.fit(X, y)


def scores(model, X: np.ndarray) -> np.ndarray:
    """P(attack) per row: the probability of class 1."""
    return model.predict_proba(X)[:, 1]
