"""Load the Go featurizer's output and prepare it for training (P3 plan, sections 4 and 9a).

The pipeline, in this order (the order matters: dedupe and the audit come before the split):

    load (schema check) -> drop empty -> drop bodies (D25) -> dedupe -> drop requests with both labels
        -> audit (audit.py, audited variant only) -> split -> train / valid / test

Features are never computed here (D6): the 37 columns come from `cmd/featurize`, and `features.json` names
them. Datasets are pluggable (D29): a new one is a Go parser, a `featurize` entry and one `DatasetSpec` below.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

# The feature schema this code was written for (internal/features.SchemaVersion).
SCHEMA_VERSION = "1"

# Columns after the features in every feature CSV (cmd/featurize/write.go, metaColumns). Never features.
META_COLUMNS = ["label", "attack_type", "source", "has_body", "time", "method", "path", "query"]
TEXT_COLUMNS = ["attack_type", "source", "time", "method", "path", "query"]
REQUEST = ["method", "path", "query"]  # what identifies a request: the dedupe key (D27)

REPO = Path(__file__).resolve().parents[3]  # ml/src/detector_ml/data.py -> the repo root
PROCESSED = REPO / "data" / "processed"


@dataclass(frozen=True)
class DatasetSpec:
    """How one dataset is prepared. C#: a record with init-only properties (frozen = immutable)."""

    file: str  # the feature CSV in data/processed/
    drop_body: bool = False  # D25: drop requests that carried a body (their attack may be in the body)
    split: str = "stratified"  # stratified | first_seen_day | partition | test_only
    audit: str | None = None  # the rule set in audit.py for the audited variant (D28), if any


# The dataset registry (D29). Biblio-US17 plugs in here once access arrives.
DATASETS: dict[str, DatasetSpec] = {
    "csic": DatasetSpec("csic.features.csv.gz", drop_body=True, split="stratified"),
    "srbh": DatasetSpec("srbh.features.csv.gz", split="first_seen_day", audit="srbh"),
    "modsec": DatasetSpec("modsec.features.csv.gz", split="test_only"),
    # "biblio": DatasetSpec("biblio.features.csv.gz", split="partition"),
}


class SchemaError(ValueError):
    """The feature files don't match the schema this code (or a saved model) expects."""


def load_schema(processed: Path = PROCESSED) -> list[str]:
    """Read features.json and return the feature names, refusing any other schema version (D6)."""
    schema = json.loads((processed / "features.json").read_text())
    if schema["schema_version"] != SCHEMA_VERSION:
        raise SchemaError(
            f"features.json has schema version {schema['schema_version']!r}, this code expects {SCHEMA_VERSION!r}"
        )
    return list(schema["names"])


def load(name: str, processed: Path = PROCESSED) -> tuple[pd.DataFrame, list[str]]:
    """Load one registered dataset's feature CSV. Returns the frame and the feature names (from features.json)."""
    return load_file(DATASETS[name].file, processed)


def load_file(file: str, processed: Path = PROCESSED) -> tuple[pd.DataFrame, list[str]]:
    """Load a feature CSV by file name (the lab runs, lab.py, are one file per run).

    Text columns stay text: `keep_default_na=False` stops pandas from turning empty strings (and values like
    "NA" or "null", which do occur in paths) into NaN.
    """
    names = load_schema(processed)
    df = pd.read_csv(processed / file, dtype={c: str for c in TEXT_COLUMNS}, keep_default_na=False)
    if list(df.columns) != names + META_COLUMNS:
        raise SchemaError(f"{file}: the columns don't match features.json + the metadata columns")
    df[names] = df[names].astype("float32")
    return df, names


class Report:
    """Row counts after each step, so every number in the results can be traced back (D16)."""

    def __init__(self) -> None:
        self.steps: list[dict] = []

    def add(self, step: str, df: pd.DataFrame) -> pd.DataFrame:
        attack = int(df["label"].sum())
        self.steps.append({"step": step, "rows": len(df), "benign": len(df) - attack, "attack": attack})
        return df

    def table(self) -> pd.DataFrame:
        return pd.DataFrame(self.steps).set_index("step")


def prepare(df: pd.DataFrame, spec: DatasetSpec, report: Report | None = None) -> pd.DataFrame:
    """Filter, dedupe and drop conflicting requests (P3 plan, section 4). Returns a new frame.

    Dedupe keeps the first-seen copy of each (request, label): sorted by time where the dataset has times,
    in file order otherwise (a stable sort keeps the order of equal keys). A request seen with both labels is
    dropped completely: there is no right answer to learn from it (D27).
    """
    report = report or Report()
    report.add("loaded", df)

    empty = (df["method"] == "") & (df["path"] == "") & (df["query"] == "")
    df = report.add("drop empty requests", df[~empty])

    if spec.drop_body:
        df = report.add("drop requests with a body (D25)", df[df["has_body"] == 0])

    first_seen = pd.to_datetime(df["time"].where(df["time"] != ""), utc=True)  # "" -> NaT (no time)
    df = df.assign(first_seen=first_seen).sort_values("first_seen", kind="stable", na_position="last")
    df = report.add("dedupe (method, path, query, label)", df.drop_duplicates(REQUEST + ["label"], keep="first"))

    labels_per_request = df.groupby(REQUEST)["label"].transform("nunique")
    df = report.add("drop requests with both labels", df[labels_per_request == 1])
    return df.reset_index(drop=True)


def split(
    df: pd.DataFrame,
    spec: DatasetSpec,
    *,
    seed: int = 0,
    test_size: float = 0.2,
    valid_size: float = 0.1,
    test_from: str | None = None,
    valid_from: str | None = None,
) -> dict[str, pd.DataFrame]:
    """Split a prepared frame into train, valid and test (P3 plan, section 6).

    - stratified: a random test part with the same attack share as the whole.
    - first_seen_day: test = requests first seen on or after `test_from` (a date, UTC); train = before it.
      With `valid_from`, valid = requests first seen from `valid_from` to `test_from` (D31: a separate day
      predicts the next day far better than a random sample of the training days does).
    - test_only: everything is test (attacks-only sets like ModSecurity).
    Otherwise valid is a stratified `valid_size` share of train. Valid is for choices (threshold, calibration,
    epochs); the test part is used once per model, at the end.
    """
    if spec.split == "test_only":
        return {"train": df.iloc[:0], "valid": df.iloc[:0], "test": df}
    if spec.split == "stratified":
        train, test = train_test_split(df, test_size=test_size, stratify=df["label"], random_state=seed)
    elif spec.split == "first_seen_day":
        if test_from is None:
            raise ValueError("split 'first_seen_day' needs test_from, e.g. '2020-07-19'")
        in_test = df["first_seen"] >= pd.Timestamp(test_from, tz="UTC")
        train, test = df[~in_test], df[in_test]
        if valid_from is not None:
            in_valid = train["first_seen"] >= pd.Timestamp(valid_from, tz="UTC")
            return {"train": train[~in_valid], "valid": train[in_valid], "test": test}
    elif spec.split == "partition":
        raise NotImplementedError("split 'partition' arrives with the first dataset that ships partitions (Biblio-US17)")
    else:
        raise ValueError(f"unknown split {spec.split!r}")
    train, valid = train_test_split(train, test_size=valid_size, stratify=train["label"], random_state=seed)
    return {"train": train, "valid": valid, "test": test}


def xy(df: pd.DataFrame, names: list[str]) -> tuple[np.ndarray, np.ndarray]:
    """The feature matrix (float32, in features.json order) and the labels (0 benign, 1 attack)."""
    return df[names].to_numpy(dtype=np.float32), df["label"].to_numpy(dtype=np.int64)
