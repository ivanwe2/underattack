"""Tests for retrain.py on tiny hand-made runs: above all, that nothing from the test part is trained on."""

import numpy as np
import pandas as pd
import pytest

from detector_ml import data, lab, retrain

NAMES = ["f1", "f2"]


def lab_rows():
    """Benign pages in every run, ffuf in d1 and g1 (the same requests again), sqlmap in b1, and the login loop."""
    out = []

    def add(run, tool, label, path, f1, minute=0):
        out.append({"run": run, "tool": tool, "label": label, "method": "GET", "path": path, "query": "",
                    "f1": float(f1), "f2": 0.0, "time": f"2026-12-17T10:{minute:02d}:00Z"})

    for run in ("s1", "a1", "b1", "c1", "d1", "e1", "f1", "g1"):
        for minute in range(3):
            add(run, "trafficgen", 0, "/", 1, minute)
        add(run, "trafficgen", 0, "/login", 2)
    for run in ("d1", "g1"):
        for i in range(40):
            add(run, "ffuf", 1, f"/word{i}", 100 + i // 2)  # two requests per vector
        add(run, "ffuf", 1, "/looks-like-home", 1)  # the same vector as the benign "/"
    for i in range(10):
        add("b1", "sqlmap", 1, f"/q{i}", 115 + i)  # its first five vectors are ffuf's too
    for i in range(5):
        add("c1", "nikto", 1, f"/n{i}", 200 + i)
        add("f1", "xss-replay", 1, f"/x{i}", 300 + i)
    add("e1", "hydra", 1, "/login", 2)
    return pd.DataFrame(out)


@pytest.mark.parametrize("seed", [0, 1, 2])
def test_split_never_shares_attack_vectors_between_parts(seed):
    s = retrain.split(lab_rows(), NAMES, seed)
    train, valid, test = (set(p["vector"]) for p in (s.attacks_train, s.attacks_valid, s.attacks_test))
    assert not train & valid and not train & test and not valid & test
    assert train and valid and test


def test_split_keeps_runs_apart_and_tests_the_login():
    s = retrain.split(lab_rows(), NAMES, 0)
    assert set(s.benign_train["run"]) == {"a1", "b1", "c1", "d1", "f1"}  # no smoke run
    assert set(s.benign_valid["run"]) == {"e1"} and set(s.benign_test["run"]) == {"g1"}
    assert len(s.benign_test) == 4  # every request of the traffic, repeats included
    assert retrain.LOGIN in set(s.attacks_test["tool"])
    assert retrain.LOGIN not in {*s.attacks_train["tool"], *s.attacks_valid["tool"]}


def test_take_vectors_is_nested():
    attacks = retrain.split(lab_rows(), NAMES, 0).attacks_train
    small, large = (set(retrain.take_vectors(attacks, share, 0)["path"]) for share in (0.25, 0.5))
    assert small < large < set(attacks["path"])
    assert set(retrain.take_vectors(attacks, 1.0, 0)["path"]) == set(attacks["path"])


def test_first_minutes_uses_run_a_only():
    benign = lab_rows().query("label == 0")
    first = retrain.first_minutes(benign, 1)
    assert set(first["run"]) == {"a1"} and len(first) == 2  # "/" at minute 0 and "/login"


def test_combine_dedupes_and_lets_the_apps_own_pages_win():
    rows = lab_rows()
    rows["vector"] = rows.groupby(NAMES).ngroup()
    benign, attacks = rows[rows.label == 0], rows[rows.label == 1]
    out = retrain.combine(None, benign, attacks, by_traffic=False)
    assert sorted(out.loc[out.label == 0, "path"]) == ["/", "/login"]
    assert not {"/login", "/looks-like-home"} & set(out.loc[out.label == 1, "path"])
    assert len(retrain.combine(None, benign, None)) == len(benign)  # by traffic: repeats count


def test_leave_one_tool_out_drops_its_look_alikes_too():
    rows = lab_rows()
    attacks = rows[rows.label == 1].assign(vector=rows.groupby(NAMES, sort=False).ngroup())
    left = retrain._without(rows, NAMES, attacks, "sqlmap")
    assert "sqlmap" not in set(left["tool"])
    assert not set(left["f1"]) & set(rows.loc[rows.tool == "sqlmap", "f1"])


def test_evaluate_scores_takes_the_threshold_from_validation_traffic():
    valid = np.arange(100) / 100  # 1% budget: the threshold sits between 0.98 and 0.99
    test_benign, seen = np.array([0.1, 0.2, 0.995, 0.5]), np.array([True, True, False, True])
    attacks, tools = np.array([0.999, 0.3, 0.995, 0.4]), pd.Series(["ffuf", "ffuf", "sqlmap", "hydra"])
    row = retrain.evaluate_scores(valid, test_benign, attacks, tools, seen)
    assert 0.98 <= row["threshold@1%"] < 0.99
    assert row["fpr@1%"] == 0.25 and row["fpr_new_pages@1%"] == 1.0  # what it flags on the test traffic, not 1%
    assert row["ffuf@1%"] == 0.5 and row["sqlmap@1%"] == 1.0 and row["hydra@1%"] == 0.0
    assert row["mean@1%"] == 0.75  # the login is shown on its own, not in the mean


def test_grid_on_synthetic_data():
    rows = lab_rows().assign(has_body=0)
    public = pd.DataFrame({"f1": [1.0, 200.0] * 5, "f2": 0.0, "label": [0, 1] * 5, "method": "GET",
                           "path": [f"/p{i}" for i in range(10)], "query": ""})
    fit, score = retrain.models("forest")
    out = retrain.grid(fit, score, {"audited": public, "relabelled": public}, rows, NAMES, None, seeds=(0,),
                       log=lambda *a, **k: None)
    assert out["variant"].tolist()[0] == "R0 public" and len(out) == 15
    assert out.filter(like="mean@").notna().all(axis=None)
    assert data.REQUEST == ["method", "path", "query"]


def test_area_is_the_first_two_segments():
    df = pd.DataFrame({"path": ["/", "/main.js", "/api/Products/24", "/assets/public/images/a.png", "/socket.io/"]})
    assert retrain.area(df).tolist() == ["/", "/main.js", "/api/Products", "/assets/public", "/socket.io/"]


def test_new_pages_hides_each_page_once_and_flags_what_it_has_not_seen():
    rows = lab_rows()
    public = pd.DataFrame({"f1": [1.5, 200.0] * 5, "f2": 0.0, "label": [0, 1] * 5, "method": "GET",
                           "path": [f"/p{i}" for i in range(10)], "query": ""})
    seen = []

    class Remember:  # a stand-in model: an attack is any vector it wasn't trained on as benign
        def __init__(self, X, y):
            self.known = set(X[y == 0][:, 0])

    def fit(X, y, seed):
        seen.append(Remember(X, y))
        return seen[-1]

    summary, pages = retrain.new_pages(fit, lambda m, X: np.array([float(x not in m.known) for x in X[:, 0]]), public, rows,
                                       NAMES, folds=2, log=lambda *a, **k: None)
    by = pages.groupby(["training", "level"])
    assert (by["path"].nunique() == by.size()).all()  # hidden exactly once
    assert summary["requests"].eq(4).all()  # all of run G's benign traffic
    with_lab = summary[summary.training != "R0 public"]
    assert with_lab["known threshold: flagged@1%"].eq(1).all()  # never seen, so always flagged
    assert with_lab["best threshold: mean@1%"].eq(0).all()  # a pure memory can't tell new pages from attacks
    assert with_lab["auc: nikto"].eq(0.5).all()


def test_allow_list():
    out = retrain.allow_list(lab_rows(), NAMES)
    assert (out["benign traffic flagged"] == 0).all()
    assert out.loc["same page", "hydra"] == 0 and out.loc["same page", "xss-replay"] == 1


def test_train_bundle_with_lab_attacks_trains_on_the_training_half_only(tmp_path, monkeypatch):
    import json

    from detector_ml import train

    rows = lab_rows()
    processed = tmp_path / "processed"
    processed.mkdir()
    (processed / "features.json").write_text(json.dumps({"schema_version": data.SCHEMA_VERSION, "names": NAMES}))
    for run, d in rows.groupby("run"):
        d.assign(attack_type="", has_body=0, source=f"lab-{run}-" + d["tool"])[[*NAMES, *data.META_COLUMNS]].to_csv(
            processed / f"lab-{run}.features.csv.gz", index=False)
    public = pd.DataFrame({"f1": [1.0, 400.0] * 50, "f2": 0.0, "label": [0, 1] * 50, "attack_type": "", "source": "t", "has_body": 0,
                           "time": "", "method": "GET", "path": [f"/p{i}" for i in range(100)], "query": ""})
    public[[*NAMES, *data.META_COLUMNS]].to_csv(processed / data.DATASETS["csic"].file, index=False)
    config = tmp_path / "c.toml"
    config.write_text('name = "t"\nmodel = "forest"\ndatasets = ["csic"]\nvariant = "original"\nseed = 0\nvalid_size = 0.2\n'
                      '[forest]\nn_estimators = 5\n[lab]\nbenign_runs = ["a1", "b1", "c1", "d1", "f1"]\nthreshold_run = "e1"\n'
                      'attack_split_seed = 0\nfalse_alarm_budget = 0.01\n')
    seen = []
    fit = train.fit_random_forest
    monkeypatch.setattr(train, "fit_random_forest", lambda X, y, seed, **k: seen.append((X, y)) or fit(X, y, seed, **k))
    meta = json.loads((train.train_bundle(config, tmp_path / "models", processed) / "meta.json").read_text())
    test = retrain.split(lab.load_runs(processed=processed)[0], NAMES, 0).attacks_test
    trained_attacks = {x for X, y in seen for x in X[y == 1][:, 0]}
    assert meta["training"]["lab"]["attacks"] > 0
    assert not trained_attacks & set(test["f1"])
