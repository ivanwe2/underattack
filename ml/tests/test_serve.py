"""The model service on a tiny invented model: scores pass through unchanged, wrong input is refused."""

import json
import tarfile

import numpy as np
import pytest
from fastapi.testclient import TestClient

from detector_ml import bundle, data, release, serve, train

NAMES = ["f1", "f2", "f3"]


@pytest.fixture
def model(tmp_path):
    rng = np.random.default_rng(0)
    X = (rng.random((300, 3)) * 10).astype(np.float32)
    learn = train.fit_tabular(X, (X[:, 0] > 5).astype(np.int64), 0, train.TabularConfig(epochs=2, bs=64, layers=(8,)))
    (tmp_path / "features.json").write_text(json.dumps({"schema_version": data.SCHEMA_VERSION, "names": NAMES}))
    (tmp_path / "config.toml").write_text('name = "t"\n')
    folder = bundle.save(tmp_path / "models" / "tiny", learn, "fastai", tmp_path / "config.toml", tmp_path / "features.json",
                         {"name": "tiny", "scoring": {"threshold": {"value": 0.25}}})
    return bundle.load(folder)


@pytest.fixture
def client(model):
    return TestClient(serve.create_app(model))


def body(rows, version=data.SCHEMA_VERSION):
    return {"schema_version": version, "rows": rows}


def test_predict_returns_the_offline_scores_in_order(model, client):
    X = (np.random.default_rng(1).random((50, 3)) * 10).astype(np.float32)
    r = client.post("/predict", json=body(X.tolist()))
    assert r.status_code == 200
    assert r.json()["model"] == "tiny" and r.json()["threshold"] == 0.25
    assert r.json()["p_attack"] == model.scores(X).tolist()  # bit for bit through JSON


def test_model_info_and_health(client):
    info = client.get("/model").json()
    assert info["feature_names"] == NAMES and info["schema_version"] == data.SCHEMA_VERSION
    assert client.get("/healthz").status_code == 200


def test_another_schema_version_is_a_conflict(client):
    r = client.post("/predict", json=body([[1, 2, 3]], version="0"))
    assert r.status_code == 409 and "schema" in r.json()["detail"]


@pytest.mark.parametrize("rows", [[], [[1, 2]], [[1, 2, 3, 4]], [[1, 2, 3], [1, 2]], [[1, 2, 3]] * (serve.MAX_ROWS + 1),
                                  [[-1, 2, 3]], [[1e300, 2, 3]], [["x", 2, 3]], [[None, 2, 3]]])
def test_wrong_rows_are_refused(client, rows):
    assert client.post("/predict", json=body(rows)).status_code == 422


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_numbers_are_refused(client, value):
    """Not valid JSON, but Python's parser accepts them."""
    r = client.post("/predict", content=f'{{"schema_version": "1", "rows": [[{value}, 2, 3]]}}', headers={"Content-Type": "application/json"})
    assert r.status_code == 422


def test_parallel_calls_get_their_own_answers(model, client):
    from concurrent.futures import ThreadPoolExecutor

    batches = [(np.random.default_rng(i).random((20, 3)) * 10).astype(np.float32) for i in range(40)]
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda X: client.post("/predict", json=body(X.tolist())).json()["p_attack"], batches))
    for X, got in zip(batches, answers):
        assert np.allclose(got, model.scores(X), rtol=0, atol=1e-6)


def test_self_check_notices_swapped_features(model):
    X = [[9.0, 1.0, 0.5], [0.5, 9.0, 1.0]]
    known = [{"vector": v, "p_attack": float(p)} for v, p in zip(X, model.scores(np.array(X)))]
    serve.self_check(model, known)
    with pytest.raises(ValueError, match="known scores"):
        serve.self_check(model, [{**k, "vector": k["vector"][::-1]} for k in known])
    with pytest.raises(ValueError, match="empty"):
        serve.self_check(model, [])


def test_known_requests_use_the_models_feature_order(model, tmp_path):
    golden = tmp_path / "golden.json"
    golden.write_text(json.dumps([{"f3": 3, "f1": 1, "f2": 2}]))
    assert release.known_requests(model, golden)[0]["vector"] == [1, 2, 3]
    golden.write_text(json.dumps([{"f1": 1, "f2": 2}]))
    with pytest.raises(data.SchemaError):
        release.known_requests(model, golden)


def test_packing_twice_gives_the_same_bytes(tmp_path):
    folder = tmp_path / "m"
    folder.mkdir()
    (folder / "b.txt").write_text("b")
    (folder / "a.txt").write_text("a")
    first, digest = release.pack(folder, tmp_path / "one")
    (folder / "a.txt").touch()
    assert release.pack(folder, tmp_path / "two")[1] == digest
    with tarfile.open(first) as tar:
        assert [(m.name, m.uid, m.uname, m.mtime) for m in tar] == [("a.txt", 0, "", 0), ("b.txt", 0, "", 0)]
