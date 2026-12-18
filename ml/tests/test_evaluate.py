"""Tests for evaluate.py on synthetic scores with a known answer."""

import numpy as np
import pytest

from detector_ml import evaluate, train


def calibrated(n=20000, seed=0):
    rng = np.random.default_rng(seed)
    p = rng.random(n)
    return (rng.random(n) < p).astype(int), p  # each request is an attack with exactly its score's probability


def test_reliability_bins_cover_every_row():
    y, p = calibrated(1000)
    r = evaluate.reliability(y, p)
    assert r["n"].sum() == 1000 and len(r) == 10
    assert evaluate.reliability([1], [1.0])["n"].tolist() == [1]  # a score of exactly 1 lands in the last bin


def test_ece_is_small_for_calibrated_scores_and_large_for_overconfident_ones():
    y, p = calibrated()
    assert evaluate.ece(y, p) < 0.02
    overconfident = np.where(p > 0.5, 0.99, 0.01)
    assert evaluate.ece(y, overconfident) > 0.2


def test_temperature_recovers_the_overconfidence():
    rng = np.random.default_rng(1)
    z_true = rng.normal(0, 2, 50000)
    y = (rng.random(len(z_true)) < 1 / (1 + np.exp(-z_true))).astype(int)
    t = evaluate.fit_temperature(3 * z_true, y)  # a model 3x too confident
    assert 2.7 < t.t < 3.3
    assert evaluate.ece(y, t(3 * z_true)) < 0.02


def test_isotonic_maps_into_zero_one_and_keeps_the_order():
    y, p = calibrated(5000)
    iso = evaluate.fit_isotonic(p ** 3, y)  # a distorted but correctly ordered score
    q = iso.predict(np.linspace(-1, 2, 50))  # outside the fitted range too
    assert (np.diff(q) >= 0).all() and q.min() >= 0 and q.max() <= 1
    assert evaluate.ece(y, iso.predict(p ** 3)) < 0.02


def test_logits_match_the_probabilities():
    rng = np.random.default_rng(0)
    X = rng.random((300, 4)).astype(np.float32) * 10
    y = (X[:, 0] > 5).astype(np.int64)
    learn = train.fit_tabular(X, y, 0, train.TabularConfig(epochs=2, bs=64, layers=(8,)))
    z = train.logits_tabular(learn, X)
    assert np.allclose(1 / (1 + np.exp(-z)), train.scores_tabular(learn, X), atol=1e-5)


def test_figures_are_written(tmp_path):
    y, p = calibrated(2000)
    evaluate.plot_reliability({"model": {"raw": (y, p), "squared": (y, p ** 2)}}, tmp_path / "r.png", "test")
    evaluate.plot_pr({"a": (y, p), "b": (y, p ** 2)}, tmp_path / "pr.png", "test")
    assert (tmp_path / "r.png").stat().st_size > 10_000 and (tmp_path / "pr.png").stat().st_size > 10_000


def test_recall_at_flag_rate():
    ordinary = np.linspace(0, 1, 101)  # 0.00, 0.01, ..., 1.00
    attacks = np.array([0.5, 0.92, 0.97, 0.99])
    recall, threshold = evaluate.recall_at_flag_rate(attacks, ordinary, 0.05)
    assert abs(threshold - 0.95) < 1e-9 and recall == 0.5


def test_tradeoff_figure_is_written(tmp_path):
    rng = np.random.default_rng(0)
    evaluate.plot_tradeoff({"a": (rng.random(200) ** 0.3, rng.random(500))}, tmp_path / "t.png", "test", "x", "y")
    assert (tmp_path / "t.png").stat().st_size > 10_000



def test_alarm_threshold_stays_clear_of_a_popular_page():
    """98 quiet requests, one page requested 4 times whose score wobbles in the 7th decimal, one loud request."""
    page = [0.21080676, 0.21080680, 0.21080686, 0.21080670]
    quiet = np.r_[np.linspace(0, 0.1, 95), page, 0.4]
    t = evaluate.alarm_threshold(quiet, 0.01)
    assert t == pytest.approx((0.2108 + 0.4) / 2, abs=1e-3)
    assert (quiet > t).mean() == 0.01  # only the loud one
    t5 = evaluate.alarm_threshold(quiet, 0.05)
    assert 0.1 < t5 < 0.21 and (quiet > t5).mean() == 0.05


def test_alarm_threshold_when_the_top_scores_are_all_the_same():
    assert evaluate.alarm_threshold([0.1, 1.0, 1.0, 1.0], 0.01) == 1.0  # nothing can be above it: no alarm, not all alarms
