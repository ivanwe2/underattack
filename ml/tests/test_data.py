"""Tests for data.py on tiny hand-made frames and files (no real datasets: CI has none)."""

import json

import pandas as pd
import pytest

from detector_ml import data

NAMES = ["f1", "f2"]


def frame(rows):
    """A feature-CSV-shaped frame from (method, path, query, label, has_body, time) tuples."""
    out = []
    for i, (method, path, query, label, has_body, time) in enumerate(rows):
        out.append({"f1": float(i), "f2": 0.0, "label": label, "attack_type": "", "source": "t",
                    "has_body": has_body, "time": time, "method": method, "path": path, "query": query})
    return pd.DataFrame(out)


def write_dataset(tmp_path, df, version=data.SCHEMA_VERSION, names=NAMES):
    (tmp_path / "features.json").write_text(json.dumps({"schema_version": version, "names": names}))
    df.to_csv(tmp_path / data.DATASETS["csic"].file, index=False)


def test_load_reads_text_columns_as_text(tmp_path):
    # "NA" and "" must survive: pandas' default would turn both into NaN.
    write_dataset(tmp_path, frame([("GET", "/NA", "", 0, 0, ""), ("GET", "/a", "null", 1, 0, "")]))
    df, names = data.load("csic", tmp_path)
    assert names == NAMES
    assert df["path"].tolist() == ["/NA", "/a"]
    assert df["query"].tolist() == ["", "null"]
    assert df["f1"].dtype == "float32"


def test_load_refuses_another_schema_version(tmp_path):
    write_dataset(tmp_path, frame([("GET", "/", "", 0, 0, "")]), version="2")
    with pytest.raises(data.SchemaError, match="schema version"):
        data.load("csic", tmp_path)


def test_load_refuses_columns_that_dont_match_features_json(tmp_path):
    write_dataset(tmp_path, frame([("GET", "/", "", 0, 0, "")]), names=["f2", "f1"])  # wrong order
    with pytest.raises(data.SchemaError, match="columns"):
        data.load("csic", tmp_path)


def test_prepare_drops_empty_and_body_rows_only_when_asked():
    df = frame([("", "", "", 0, 0, ""), ("POST", "/a", "", 0, 1, ""), ("GET", "/b", "", 1, 0, "")])
    with_body = data.prepare(df, data.DatasetSpec("x", drop_body=False))
    without_body = data.prepare(df, data.DatasetSpec("x", drop_body=True))
    assert with_body["path"].tolist() == ["/a", "/b"]
    assert without_body["path"].tolist() == ["/b"]


def test_prepare_keeps_the_first_seen_copy():
    df = frame([
        ("GET", "/a", "x=1", 1, 0, "2020-07-19T10:00:00Z"),
        ("GET", "/a", "x=1", 1, 0, "2020-07-17T10:00:00Z"),  # the same request, two days earlier
        ("GET", "/b", "", 0, 0, "2020-07-18T10:00:00Z"),
    ])
    out = data.prepare(df, data.DatasetSpec("x"))
    assert len(out) == 2
    a = out[out["path"] == "/a"].iloc[0]
    assert a["first_seen"] == pd.Timestamp("2020-07-17T10:00:00Z")
    assert a["f1"] == 1.0  # the second row of the input: the earlier one


def test_prepare_keeps_file_order_without_times():
    df = frame([("GET", "/a", "", 0, 0, ""), ("GET", "/a", "", 0, 0, ""), ("GET", "/b", "", 0, 0, "")])
    out = data.prepare(df, data.DatasetSpec("x"))
    assert out["f1"].tolist() == [0.0, 2.0]


def test_prepare_drops_a_request_seen_with_both_labels():
    df = frame([("GET", "/", "", 0, 0, ""), ("GET", "/", "", 1, 0, ""), ("GET", "/ok", "", 0, 0, "")])
    report = data.Report()
    out = data.prepare(df, data.DatasetSpec("x"), report)
    assert out["path"].tolist() == ["/ok"]
    assert report.table().loc["drop requests with both labels", "rows"] == 1


def many(n_benign, n_attack, day="2020-07-17"):
    rows = [("GET", f"/b{i}", "", 0, 0, f"{day}T00:00:00Z") for i in range(n_benign)]
    rows += [("GET", f"/a{i}", "", 1, 0, f"{day}T00:00:00Z") for i in range(n_attack)]
    return rows


def test_stratified_split_is_disjoint_complete_and_keeps_the_class_share():
    df = data.prepare(frame(many(600, 400)), data.DatasetSpec("x"))
    parts = data.split(df, data.DatasetSpec("x", split="stratified"))
    paths = [set(p["path"]) for p in parts.values()]
    assert not (paths[0] & paths[1] or paths[0] & paths[2] or paths[1] & paths[2])
    assert sum(len(p) for p in parts.values()) == len(df)
    assert len(parts["test"]) == 200 and parts["test"]["label"].mean() == pytest.approx(0.4)


def test_first_seen_day_split_puts_requests_on_their_first_day():
    rows = many(100, 100, "2020-07-17") + many(0, 50, "2020-07-19")
    rows = [(m, p + ("-19" if t.startswith("2020-07-19") else ""), q, lab, b, t) for m, p, q, lab, b, t in rows]
    rows.append(("GET", "/a0", "", 1, 0, "2020-07-19T00:00:00Z"))  # a repeat: first seen on the 17th
    df = data.prepare(frame(rows), data.DatasetSpec("x"))
    parts = data.split(df, data.DatasetSpec("x", split="first_seen_day"), test_from="2020-07-19")
    assert len(parts["test"]) == 50
    assert (parts["test"]["first_seen"] >= pd.Timestamp("2020-07-19", tz="UTC")).all()
    assert len(parts["train"]) + len(parts["valid"]) == 200


def test_test_only_split():
    df = data.prepare(frame(many(0, 10)), data.DatasetSpec("x"))
    parts = data.split(df, data.DatasetSpec("x", split="test_only"))
    assert len(parts["test"]) == 10 and len(parts["train"]) == 0


def test_registry_entries_are_valid():
    for name, spec in data.DATASETS.items():
        assert spec.file == f"{name}.features.csv.gz"
        assert spec.split in {"stratified", "first_seen_day", "partition", "test_only"}


def test_first_seen_day_split_with_a_validation_day():
    rows = many(30, 30, "2020-07-17") + [(m, p + "-18", q, lab, b, "2020-07-18T00:00:00Z") for m, p, q, lab, b, _ in many(10, 10)]
    rows += [(m, p + "-19", q, lab, b, "2020-07-19T00:00:00Z") for m, p, q, lab, b, _ in many(5, 5)]
    df = data.prepare(frame(rows), data.DatasetSpec("x"))
    parts = data.split(df, data.DatasetSpec("x", split="first_seen_day"), test_from="2020-07-19", valid_from="2020-07-18")
    assert [len(parts[k]) for k in ("train", "valid", "test")] == [60, 20, 10]
    assert parts["valid"]["path"].str.endswith("-18").all()
