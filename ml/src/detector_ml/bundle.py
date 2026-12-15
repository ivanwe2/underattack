"""A trained model as a folder, `models/<name>/`: the model file plus what is needed to use it safely (D6, D32).

    model.joblib | export.pkl   the forest (joblib) or the fastai Learner (learn.export)
    features.json               the feature schema it was trained on: version and ordered names (from cmd/featurize)
    config.toml                 the training config, as used
    meta.json                   training data, validation check, library versions, git commit, scoring contract

`load` refuses a bundle whose feature schema differs from the one this code expects: the Python side of the
featurizer contract (D6). The model service in P7 loads bundles with it.

Both model files are pickles: loading one runs code from it. Only load bundles this project built.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from detector_ml import data

MODEL_FILES = {"forest": "model.joblib", "fastai": "export.pkl"}


def save(folder: Path, model, kind: str, config_path: Path, features_path: Path, meta: dict) -> Path:
    """Write a bundle. Writes into `<folder>.tmp` first and renames, so a failed export leaves no half bundle."""
    folder = Path(folder)
    tmp = folder.with_name(folder.name + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    if kind == "forest":
        import joblib

        joblib.dump(model, tmp / MODEL_FILES[kind], compress=3)
    elif kind == "fastai":
        model.export(tmp / MODEL_FILES[kind])
    else:
        raise ValueError(f"unknown model kind {kind!r}")
    shutil.copyfile(features_path, tmp / "features.json")
    shutil.copyfile(config_path, tmp / "config.toml")
    (tmp / "meta.json").write_text(json.dumps({"kind": kind, **meta}, indent=2) + "\n")
    shutil.rmtree(folder, ignore_errors=True)
    tmp.rename(folder)
    return folder


@dataclass
class Bundle:
    kind: str
    model: object
    names: list[str]
    meta: dict

    def scores(self, X: np.ndarray) -> np.ndarray:
        """P(attack) per row (uncalibrated, D32). X: the features in `names` order, as cmd/featurize writes them."""
        from detector_ml import train

        X = np.asarray(X, dtype=np.float32)
        if X.ndim != 2 or X.shape[1] != len(self.names):
            raise data.SchemaError(f"expected {len(self.names)} features per row, got shape {X.shape}")
        if self.kind == "forest":
            return train.scores(self.model, X)
        return train.scores_tabular(self.model, X)


def load(folder: Path, expected_names: list[str] | None = None) -> Bundle:
    """Load a bundle, refusing another feature schema version, or other feature names than `expected_names`
    (typically the current data/processed/features.json)."""
    folder = Path(folder)
    schema = json.loads((folder / "features.json").read_text())
    if schema["schema_version"] != data.SCHEMA_VERSION:
        raise data.SchemaError(
            f"bundle {folder.name} uses feature schema {schema['schema_version']!r}, this code expects {data.SCHEMA_VERSION!r}"
        )
    names = list(schema["names"])
    if expected_names is not None and names != list(expected_names):
        raise data.SchemaError(f"bundle {folder.name} was trained on other feature names or another order")
    meta = json.loads((folder / "meta.json").read_text())
    kind = meta["kind"]
    if kind == "forest":
        import joblib

        model = joblib.load(folder / MODEL_FILES[kind])
    elif kind == "fastai":
        from detector_ml import train

        train._quiet_fastai()
        import warnings

        from fastai.learner import load_learner

        with warnings.catch_warnings():  # the pickle warning: true, and covered by this module's docstring
            warnings.filterwarnings("ignore", message=".*insecure pickle.*")
            model = load_learner(folder / MODEL_FILES[kind], cpu=True)
    else:
        raise data.SchemaError(f"unknown model kind {kind!r} in {folder / 'meta.json'}")
    return Bundle(kind, model, names, meta)
