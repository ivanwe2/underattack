"""Export and load round trips for both model kinds on tiny invented data (no datasets in CI)."""

import json

import numpy as np
import pandas as pd
import pytest

from detector_ml import bundle, data, train

NAMES = ["f1", "f2", "f3"]


def problem(n=300):
    rng = np.random.default_rng(0)
    X = (rng.random((n, 3)) * 10).astype(np.float32)
    return X, (X[:, 0] > 5).astype(np.int64)


@pytest.fixture
def files(tmp_path):
    (tmp_path / "features.json").write_text(json.dumps({"schema_version": data.SCHEMA_VERSION, "names": NAMES}))
    (tmp_path / "config.toml").write_text('name = "t"\n')
    return tmp_path


@pytest.mark.parametrize("kind", ["forest", "fastai"])
def test_round_trip_gives_identical_scores(files, kind):
    X, y = problem()
    if kind == "forest":
        model = train.fit_random_forest(X, y, 0, n_estimators=10, n_jobs=1)
        before = train.scores(model, X)
    else:
        model = train.fit_tabular(X, y, 0, train.TabularConfig(epochs=2, bs=64, layers=(8,)))
        before = train.scores_tabular(model, X)
    folder = bundle.save(files / "models" / f"m-{kind}", model, kind, files / "config.toml", files / "features.json",
                         {"name": "m"})
    loaded = bundle.load(folder, expected_names=NAMES)
    assert loaded.kind == kind and loaded.names == NAMES
    assert np.array_equal(loaded.scores(X), before)
    assert not (folder.parent / f"m-{kind}.tmp").exists()


def test_load_refuses_another_schema(files):
    X, y = problem()
    folder = bundle.save(files / "b", train.fit_random_forest(X, y, 0, n_estimators=5, n_jobs=1), "forest",
                         files / "config.toml", files / "features.json", {})
    with pytest.raises(data.SchemaError, match="other feature names"):
        bundle.load(folder, expected_names=["f2", "f1", "f3"])
    (folder / "features.json").write_text(json.dumps({"schema_version": "2", "names": NAMES}))
    with pytest.raises(data.SchemaError, match="schema"):
        bundle.load(folder)


def test_scores_refuse_the_wrong_width(files):
    X, y = problem()
    folder = bundle.save(files / "b", train.fit_random_forest(X, y, 0, n_estimators=5, n_jobs=1), "forest",
                         files / "config.toml", files / "features.json", {})
    with pytest.raises(data.SchemaError, match="3 features"):
        bundle.load(folder).scores(X[:, :2])


def test_train_bundle_end_to_end(tmp_path):
    """The command-line path on a tiny invented feature file: config -> bundle -> load -> scores."""
    rng = np.random.default_rng(0)
    rows = []
    for i in range(400):
        label = i % 2
        rows.append({"f1": float(label * 5 + rng.random()), "f2": float(rng.random()), "label": label, "attack_type": "",
                     "source": "t", "has_body": 0, "time": "", "method": "GET", "path": f"/p{i}", "query": ""})
    processed = tmp_path / "processed"
    processed.mkdir()
    pd.DataFrame(rows).to_csv(processed / data.DATASETS["csic"].file, index=False)
    (processed / "features.json").write_text(json.dumps({"schema_version": data.SCHEMA_VERSION, "names": ["f1", "f2"]}))
    config = tmp_path / "c.toml"
    config.write_text('name = "tiny"\nmodel = "forest"\ndatasets = ["csic"]\nvariant = "original"\nseed = 0\n'
                      'valid_size = 0.2\n[forest]\nn_estimators = 5\nmin_samples_leaf = 1\n')
    folder = train.train_bundle(config, tmp_path / "models", processed)
    meta = json.loads((folder / "meta.json").read_text())
    assert meta["training"]["rows"] == 400 and meta["in_distribution_check"]["pr_auc"] > 0.95
    assert meta["scoring"]["calibration"] is None
    loaded = bundle.load(folder, expected_names=["f1", "f2"])
    assert loaded.scores(np.array([[6.0, 0.5], [0.2, 0.5]])).tolist()[0] > 0.5


def test_git_commit_falls_back_to_the_image_build(tmp_path, monkeypatch):
    """No .git (as in the training image): the commit comes from UNDERATTACK_GIT_COMMIT, or is left out."""
    monkeypatch.setenv("UNDERATTACK_GIT_COMMIT", "abc123")
    assert train._git(tmp_path) == {"commit": "abc123", "dirty": None, "from": "image build"}
    monkeypatch.delenv("UNDERATTACK_GIT_COMMIT")
    assert train._git(tmp_path) == {}
