"""Tests for experiments.py on small invented frames."""

import pandas as pd

from detector_ml import experiments as ex


def fake(n_benign, n_attack, prefix, days=("2020-07-17", "2020-07-18", "2020-07-19")):
    rows = []
    for label, n in ((0, n_benign), (1, n_attack)):
        for i in range(n):
            rows.append({"f1": float(i), "label": label, "method": "GET", "path": f"/{prefix}{label}-{i}", "query": "",
                         "first_seen": pd.Timestamp(days[i % len(days)], tz="UTC")})
    return pd.DataFrame(rows)


def test_every_experiment_builds_and_never_tests_on_its_training_data():
    prepared = {"csic": fake(100, 100, "c", days=("2010-01-01",)), "srbh": fake(150, 150, "s")}
    p = ex.parts(prepared, seed=0)
    for key, experiment in ex.EXPERIMENTS.items():
        sets = ex.build(experiment, p)
        train = set(sets["train"]["path"]) | set(sets["valid"]["path"])
        assert len(sets["train"]) and len(sets["valid"]), key
        for name, test in sets["tests"].items():
            assert len(test), (key, name)
            if key not in ("E4", "E5"):  # cross-dataset: the test set is the other dataset
                assert not train & set(test["path"]), (key, name)


def test_by_day_test_set_holds_only_the_test_days():
    prepared = {"csic": fake(50, 50, "c"), "srbh": fake(90, 90, "s")}
    test = ex.build(ex.EXPERIMENTS["E3"], ex.parts(prepared, seed=0))["tests"]["SR-BH 19 Jul"]
    assert (test["first_seen"] >= pd.Timestamp(ex.TEST_FROM, tz="UTC")).all()
    assert len(test) == 60


def test_combined_training_uses_both_datasets():
    prepared = {"csic": fake(50, 50, "c"), "srbh": fake(90, 90, "s")}
    train = ex.build(ex.EXPERIMENTS["E6"], ex.parts(prepared, seed=0))["train"]
    assert train["path"].str.startswith("/c").any() and train["path"].str.startswith("/s").any()


def test_audited_variant_removes_only_flagged_srbh_benign():
    srbh = pd.DataFrame({"method": ["GET"] * 3, "path": ["/etc/passwd", "/etc/passwd/x", "/home"], "query": [""] * 3,
                         "label": [0, 1, 0]})
    out = ex.with_variant({"csic": srbh.iloc[:0], "srbh": srbh}, "audited")
    assert out["srbh"]["path"].tolist() == ["/etc/passwd/x", "/home"]


def test_uses_srbh():
    assert not ex.EXPERIMENTS["E1"].uses_srbh
    assert all(ex.EXPERIMENTS[k].uses_srbh for k in ("E2", "E3", "E4", "E5", "E6"))
