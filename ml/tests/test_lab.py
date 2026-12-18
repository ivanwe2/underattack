"""Tests for lab.py on tiny hand-made runs (no real datasets: CI has none)."""

import json

import numpy as np
import pandas as pd
import pytest

from detector_ml import data, lab

NAMES = ["f1", "f2"]


def rows(run, items):
    """Feature-CSV rows from (tool, label, path, f1) tuples."""
    return pd.DataFrame([
        {"f1": f1, "f2": 0.0, "label": label, "attack_type": tool if label else "", "source": f"lab-{run}-{tool}",
         "has_body": 0, "time": "2026-12-17T10:00:00Z", "method": "GET", "path": path, "query": ""}
        for tool, label, path, f1 in items
    ])


def write(tmp_path, runs):
    (tmp_path / "features.json").write_text(json.dumps({"schema_version": data.SCHEMA_VERSION, "names": NAMES}))
    for run, df in runs.items():
        df.to_csv(tmp_path / f"lab-{run}.features.csv.gz", index=False)


def test_load_runs_adds_run_and_tool(tmp_path):
    write(tmp_path, {"f1": rows("f1", [("trafficgen", 0, "/", 1), ("xss-replay", 1, "/x", 2)]),
                     "g1": rows("g1", [("trafficgen", 0, "/", 1)])})
    df, names = lab.load_runs(["f1", "g1"], tmp_path)
    assert names == NAMES
    assert df["run"].tolist() == ["f1", "f1", "g1"]
    assert df["tool"].tolist() == ["trafficgen", "xss-replay", "trafficgen"]  # the tool name keeps its own dash


def test_load_runs_refuses_a_file_from_another_run(tmp_path):
    write(tmp_path, {"b1": rows("c1", [("nikto", 1, "/", 1)])})
    with pytest.raises(data.SchemaError, match="lab-b1-"):
        lab.load_runs(["b1"], tmp_path)


def test_vector_ids_group_requests_the_model_cannot_tell_apart():
    df = rows("d1", [("ffuf", 1, "/abcd", 5), ("ffuf", 1, "/wxyz", 5), ("ffuf", 1, "/abc", 4)])
    ids = lab.vector_ids(df, NAMES)
    assert ids[0] == ids[1] != ids[2]


def test_distinct_counts_a_request_once_per_tool():
    df = pd.concat([rows("c1", [("nikto", 1, "/a", 1), ("ffuf", 1, "/a", 1)]), rows("g1", [("nikto", 1, "/a", 1)])])
    df["tool"] = df["attack_type"]
    assert lab.distinct(df)["tool"].tolist() == ["nikto", "ffuf"]


def test_page_kind():
    df = pd.DataFrame({"path": ["/", "/socket.io/", "/rest/products/search", "/rest/user/login", "/api/Users", "/main.js"]})
    assert lab.page_kind(df).tolist() == ["home page", "socket.io polling", "product search", "API call", "API call", "static file"]


def test_overlap_counts_requests_and_vectors_seen_in_other_runs():
    df = pd.concat([
        rows("d1", [("ffuf", 1, "/abcd", 5), ("ffuf", 1, "/a", 2)]).assign(run="d1", tool="ffuf"),
        rows("g1", [("ffuf", 1, "/abcd", 5), ("ffuf", 1, "/wxyz", 5), ("ffuf", 1, "/new", 9), ("ffuf", 1, "/new", 9)])
        .assign(run="g1", tool="ffuf"),
        rows("g1", [("sqlmap", 1, "/q", 1)]).assign(run="g1", tool="sqlmap"),  # in no other run: nothing to compare
    ], ignore_index=True)
    out = lab.overlap(df, NAMES, "g1")
    assert out.index.tolist() == ["ffuf"]
    assert out.loc["ffuf", "distinct requests"] == 3
    assert out.loc["ffuf", "request in another run"] == pytest.approx(1 / 3)  # /abcd
    assert out.loc["ffuf", "vector in another run"] == pytest.approx(2 / 3)  # /abcd and its look-alike /wxyz


def test_share_flagged_includes_the_threshold_itself():
    df = pd.DataFrame({"tool": ["a", "a", "b"], "m": [0.5, 0.4, 0.9]})
    out = lab.share_flagged(df, "tool", ["m"])
    assert out["m ≥ 0.5"].to_dict() == {"a": 0.5, "b": 1.0}


def test_recall_by_tool_weighs_tools_equally_and_counts_attacks_once():
    benign = [("trafficgen", 0, f"/{i}", 0) for i in range(100)]
    attacks = [("ffuf", 1, "/a", 0), ("ffuf", 1, "/a", 0), ("ffuf", 1, "/b", 0), ("sqlmap", 1, "/c", 0)]
    df = rows("g1", benign + attacks)
    df["tool"] = df["source"].str.removeprefix("lab-g1-")
    # benign scores 0.00 .. 0.99; ffuf's /a (sent twice) is caught, its /b and sqlmap are below most benign traffic
    df["m"] = [i / 100 for i in range(100)] + [0.999, 0.999, 0.1, 0.97]
    out = lab.recall_by_tool(df, "m", [0.01, 0.05])
    assert out["1% of benign flagged"].to_dict() == {"ffuf": 0.5, "sqlmap": 0.0, "mean of tools": 0.25}
    assert out["5% of benign flagged"].to_dict() == {"ffuf": 0.5, "sqlmap": 1.0, "mean of tools": 0.75}


def test_masked_target_hides_ips_and_random_values():
    df = pd.DataFrame({"path": ["/192.0.2.7.zip", "/socket.io/", "/rest/products/search"],
                       "query": ["", "EIO=4&transport=polling&t=abc&sid=x", "q=apple"]})
    assert lab.masked_target(df).tolist() == [
        "/<ip>.zip", "/socket.io/?EIO=4&transport=polling&t=…", "/rest/products/search?q=apple"]


def test_push_per_feature_recovers_an_additive_model():
    background = np.zeros((5, 3), dtype=np.float32)
    X = np.array([[1, 1, 1], [3, 0, 1]], dtype=np.float32)
    push = lab.push_per_feature(lambda Z: 0.2 * Z[:, 0] - 0.1 * Z[:, 1], X, background, ["a", "b", "c"], rounds=3)
    assert push.to_dict() == pytest.approx({"a": 0.4, "b": -0.05, "c": 0.0})  # means over the two requests


def test_push_per_feature_adds_up_for_a_model_with_interactions():
    rng = np.random.default_rng(0)
    X, background = rng.random((20, 4)), np.full((1, 4), 0.5)
    score = lambda Z: Z[:, 0] * Z[:, 1] + (Z[:, 2] > 0.5)  # noqa: E731
    push = lab.push_per_feature(score, X, background, list("abcd"), rounds=5)
    assert push.sum() == pytest.approx(score(X).mean() - score(background).mean())
    assert push["d"] == pytest.approx(0)
