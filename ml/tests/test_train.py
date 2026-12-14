"""Tests for train.py: both models behind the same fit/score interface, on a tiny invented problem."""

import numpy as np

from detector_ml import train


def problem(n=400, seed=0):
    rng = np.random.default_rng(seed)
    X = rng.random((n, 5)).astype(np.float32) * 10
    y = (X[:, 0] > 5).astype(np.int64)  # the attack is "feature 0 is large"
    return X, y


def test_random_forest_learns_the_rule():
    X, y = problem()
    s = train.scores(train.fit_random_forest(X, y, seed=0, n_estimators=20, n_jobs=1), X)
    assert ((s >= 0.5) == y).mean() > 0.95


def test_tabular_learns_the_rule_and_is_reproducible():
    X, y = problem()
    config = train.TabularConfig(epochs=8, lr=1e-2, bs=64, layers=(16,), log1p=False)
    a = train.scores_tabular(train.fit_tabular(X, y, 0, config), X)
    b = train.scores_tabular(train.fit_tabular(X, y, 0, config), X)
    assert ((a >= 0.5) == y).mean() > 0.9
    assert np.array_equal(a, b)  # same seed, same scores (L7)
    assert a.shape == (len(y),) and 0 <= a.min() and a.max() <= 1


def test_tabular_log1p_is_remembered_for_scoring():
    X, y = problem(200)
    learn = train.fit_tabular(X, y, 0, train.TabularConfig(epochs=1, bs=64, layers=(8,)))
    assert learn.log1p is True
    assert train.scores_tabular(learn, X).shape == (200,)
