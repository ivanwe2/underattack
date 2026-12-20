"""The window-model training (P8): labels, cut-offs, the folded weights and the mistyped logins."""

import numpy as np
import pandas as pd
import pytest

from detector_ml import windows as W


def frame(**cols):
    return pd.DataFrame(cols)


def test_cutoff_is_one_more_than_the_most_mistakes_in_a_normal_window():
    w = frame(attacks_1m=[0, 0, 0, 3, 40], flagged_1m=[0, 4, 1, 3, 38])
    assert W.cutoff(w, "1m") == 5  # the attack windows' flags don't count


def test_labels_leave_the_undecided_out():
    w = frame(attacks_1m=[0, 1, 4, 5, 90])
    got = W.labels(w, "1m", 5)
    assert got.iloc[[0, 3, 4]].tolist() == [0, 1, 1]
    assert got.iloc[[1, 2]].isna().all()


def test_folded_weights_reproduce_the_pipeline():
    rng = np.random.default_rng(1)
    X = np.column_stack([rng.exponential(2, 400), rng.exponential(1, 400), np.zeros(400)])  # a constant column, too
    y = (X[:, 0] + X[:, 1] + rng.normal(0, 1, 400) > 3).astype(float)
    m = W.fit(X, y)  # raises if the folding is wrong
    assert len(m["weights"]) == 3 and np.isfinite(m["bias"])
    assert W.probability({"weights": [0, 0, 0], "bias": 0}, [[5, 5, 5]])[0] == pytest.approx(0.5)


def test_mistyped_logins(tmp_path):
    events = tmp_path / "events.csv"
    times = pd.date_range("2026-12-20T12:00:00Z", periods=14, freq="min")
    pd.DataFrame({"time": times.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "source": "trafficgen", "attack": 0, "p_attack": 0.01,
                  "flagged": 0, "failed_login": 0}).to_csv(events, index=False)
    out = pd.read_csv(W.with_mistyped_logins(events, tmp_path / "out.csv", 0.02, False))
    added = out[out.source == "mistyped"]
    assert len(added) == 3 * 2  # at 12:01 and 12:07; 12:13 is the last request, so nothing after it
    assert (added.failed_login == 1).all() and (added.attack == 0).all() and (added.flagged == 0).all()
    first = pd.to_datetime(added.time.iloc[:3], format="ISO8601")
    assert (first.diff().dropna() == pd.Timedelta(seconds=8)).all()
    assert first.iloc[0] == pd.Timestamp("2026-12-20T12:01:00Z")
