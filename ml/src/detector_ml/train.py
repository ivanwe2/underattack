"""Model training for P3: the random-forest baseline and the fastai tabular model, behind the same two
functions each: `fit(X, y, seed) -> model` and `score(model, X) -> P(attack)`. experiments.run takes any such pair.

The command line trains a lab model from a config and exports it as a bundle (bundle.py, D32):

    cd ml && uv run python -m detector_ml.train --config configs/lab-forest.toml
"""

from __future__ import annotations

import os

# Before torch starts cuBLAS: lets torch.use_deterministic_algorithms run matrix products in a fixed order (L7).
os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")

import warnings  # noqa: E402
from dataclasses import dataclass  # noqa: E402

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402


def fit_random_forest(
    X: np.ndarray, y: np.ndarray, seed: int, n_estimators: int = 300, min_samples_leaf: int = 1, n_jobs: int = 8
) -> RandomForestClassifier:
    """A random forest on the 37 features as they are (trees don't need scaling).

    300 trees on SR-BH's 290k training requests take about 6 s and 1.1 GB on ml-lab's 8 cores (2026-12-14).
    """
    model = RandomForestClassifier(
        n_estimators=n_estimators, min_samples_leaf=min_samples_leaf, n_jobs=n_jobs, random_state=seed
    )
    return model.fit(X, y)


def scores(model, X: np.ndarray) -> np.ndarray:
    """P(attack) per row: the probability of class 1. Rounded to 6 decimals: the trees are summed in whatever order the
    threads finish, so the last digits differ between runs, and a score equal to a threshold could fall either way."""
    return model.predict_proba(X)[:, 1].round(6)


@dataclass(frozen=True)
class TabularConfig:
    """Settings of the fastai model. C#: a record; `replace(config, epochs=10)` is like `config with { Epochs = 10 }`."""

    layers: tuple[int, ...] = (200, 100)  # fastai's default; a wider [1000, 500] was worse on validation
    epochs: int = 10  # chosen on the 17 -> 18 Jul fold over 3 seeds (notebook section 5), 2026-12-14
    lr: float = 1e-3  # lr_find on E3 suggested 8e-4 (raw) and 1.2e-3 (log1p), 2026-12-14
    bs: int = 1024
    log1p: bool = True  # log(1 + x) on every feature before fastai normalizes them (heavy tails); validation
    # PR-AUC 0.70-0.76 without it, 0.81-0.85 with it
    wd: float | None = None  # weight decay; None: fastai's default (0.01)
    device: str = "cpu"  # the GPUs are shared with the LLM: "cuda" only after unloading it (CLAUDE.md)
    threads: int = 4  # CPU threads: 8 gave 3.5-11.7 s per fit (contention), 4 a steady 3.7 s (2026-12-14)


def _frame(X: np.ndarray, log1p: bool) -> pd.DataFrame:
    """The feature matrix as the frame fastai expects. Columns are positions: the order is features.json's."""
    values = np.log1p(X) if log1p else X
    return pd.DataFrame(values, columns=[f"f{i}" for i in range(X.shape[1])])


def _quiet_fastai():
    """Import fastai without its harmless warnings: they print absolute local paths into notebook outputs."""
    warnings.filterwarnings("ignore", message=".*torch.jit.script.*", category=FutureWarning)
    warnings.filterwarnings("ignore", message=".*mode.chained_assignment.*")
    warnings.filterwarnings("ignore", message=".*NumPy array is not writable.*")
    import fastai.tabular.all as fa

    return fa


def fit_tabular(X: np.ndarray, y: np.ndarray, seed: int, config: TabularConfig = TabularConfig()):
    """Train fastai's tabular_learner (an MLP on the normalized features) and return the Learner.

    fastai insists on a validation set during training. Choices are made outside, on our own validation set
    (experiments.run, D31), so fastai gets 1,000 training rows as a stand-in and its numbers are ignored.
    """
    import torch

    fa = _quiet_fastai()
    torch.use_deterministic_algorithms(True)  # same seed, same model, on the GPU too (L7)
    torch.set_num_threads(config.threads)
    df = _frame(X, config.log1p)
    df["y"] = y
    n_stand_in = min(1000, len(df))
    rows = pd.concat([df, df.iloc[:n_stand_in]], ignore_index=True)
    splits = (list(range(len(df))), list(range(len(df), len(rows))))
    to = fa.TabularPandas(rows, procs=[fa.Normalize], cont_names=list(df.columns[:-1]), y_names="y",
                          y_block=fa.CategoryBlock(), splits=splits)
    dls = to.dataloaders(bs=config.bs, device=config.device)
    fa.set_seed(seed, reproducible=True)
    learn = fa.tabular_learner(dls, layers=list(config.layers))
    with learn.no_bar(), learn.no_logging():
        learn.fit_one_cycle(config.epochs, config.lr, wd=config.wd)
    learn.log1p = config.log1p  # remembered for scoring
    return learn


def scores_tabular(learn, X: np.ndarray) -> np.ndarray:
    """P(attack) per row from a fastai Learner. `test_dl` applies the training set's normalization."""
    assert list(learn.dls.vocab) == [0, 1], learn.dls.vocab  # column 1 of the predictions is the attack class
    with learn.no_bar():
        probs, _ = learn.get_preds(dl=learn.dls.test_dl(_frame(X, learn.log1p)))
    return probs[:, 1].numpy()


def logits_tabular(learn, X: np.ndarray) -> np.ndarray:
    """The network's raw output for the attack class, before the softmax: z = output[attack] - output[benign],
    so P(attack) = sigmoid(z). Temperature scaling (evaluate.py) divides z by T."""
    from fastcore.basics import noop

    assert list(learn.dls.vocab) == [0, 1], learn.dls.vocab
    with learn.no_bar():
        out, _ = learn.get_preds(dl=learn.dls.test_dl(_frame(X, learn.log1p)), act=noop)
    return (out[:, 1] - out[:, 0]).numpy()


def _versions() -> dict:
    import platform

    import fastai
    import sklearn
    import torch

    return {"python": platform.python_version(), "numpy": np.__version__, "pandas": pd.__version__,
            "scikit-learn": sklearn.__version__, "torch": torch.__version__, "fastai": fastai.__version__,
            "torch_cuda": torch.version.cuda}


def _git(repo) -> dict:
    """The commit the code came from, and whether the working tree had changes (then the commit isn't the whole
    story). In the training image there is no .git: the commit comes from UNDERATTACK_GIT_COMMIT, set at build time
    (ml/Dockerfile), and "dirty" is unknown. Empty when neither is available."""
    import subprocess

    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True, check=True).stdout != ""
        return {"commit": commit, "dirty": dirty}
    except (OSError, subprocess.CalledProcessError):
        commit = os.environ.get("UNDERATTACK_GIT_COMMIT", "")
        return {"commit": commit, "dirty": None, "from": "image build"} if commit else {}


def train_bundle(config_path, out_dir=None, processed=None):
    """Train the model a TOML config describes and export it as models/<name>/ (bundle.py). Returns the folder.

    1. Load and prepare the configured datasets (data.py), with the configured label variant (D28).
    2. Hold out a random `valid_size` share: a selection fit on the rest is scored on it, an in-distribution
       sanity check recorded in meta.json (not an estimate of lab performance: D31, D32).
    3. The final fit uses every row.

    With a `[lab]` table (P6), the benign traffic of its `benign_runs` joins every fit, counted as often as it was sent,
    and the alarm threshold is set on the benign traffic of `threshold_run`, which is never trained on. With
    `attack_split_seed`, the training half of the lab's attack vectors joins too (retrain.split with that seed), so the
    other half stays an honest test.
    """
    import tomllib
    from datetime import datetime, timezone
    from functools import partial
    from pathlib import Path

    from sklearn.model_selection import train_test_split

    from detector_ml import bundle, data, evaluate, experiments, lab, metrics

    config_path = Path(config_path)
    cfg = tomllib.loads(config_path.read_text())
    processed = Path(processed) if processed else data.PROCESSED
    out_dir = Path(out_dir) if out_dir else data.REPO / "models"
    kind, seed = cfg["model"], cfg["seed"]

    names = data.load_schema(processed)
    frames = {}
    for name in cfg["datasets"]:
        df, _ = data.load(name, processed)
        frames[name] = data.prepare(df, data.DATASETS[name])
    frames = experiments.with_variant(frames, cfg["variant"]) if "srbh" in frames else frames
    rows = pd.concat([frames[name] for name in cfg["datasets"]], ignore_index=True)

    lab_cfg, lab_benign = cfg.get("lab"), None
    if lab_cfg:
        if lab_cfg["threshold_run"] in lab_cfg["benign_runs"]:
            raise ValueError(f"{config_path}: threshold_run {lab_cfg['threshold_run']!r} is also trained on")
        runs, _ = lab.load_runs([*lab_cfg["benign_runs"], lab_cfg["threshold_run"]], processed)
        runs = runs[runs["label"] == 0]
        lab_benign, lab_attacks = runs[runs["run"] != lab_cfg["threshold_run"]], None
        if "attack_split_seed" in lab_cfg:
            from detector_ml import retrain

            if (set(lab_cfg["benign_runs"]), lab_cfg["threshold_run"]) != (set(retrain.TRAIN_RUNS), retrain.VALID_RUN):
                raise ValueError(f"{config_path}: lab attacks need the runs of retrain.py's split")
            parts = retrain.split(lab.load_runs(processed=processed)[0], names, lab_cfg["attack_split_seed"])
            lab_benign = parts.benign_train
            lab_attacks = retrain.combine(None, lab_benign, parts.attacks_train).query("label == 1")
        lab_rows = pd.concat([lab_benign, lab_attacks], ignore_index=True)

    def training_set(public):
        return data.xy(pd.concat([public, lab_rows], ignore_index=True) if lab_cfg else public, names)

    if kind == "forest":
        fit, score = partial(fit_random_forest, **cfg["forest"]), scores
    elif kind == "fastai":
        c = cfg["fastai"]
        config = TabularConfig(layers=tuple(c["layers"]), epochs=c["epochs"], lr=c["lr"], bs=c["bs"],
                               log1p=c["log1p"], device=c.get("device", "cpu"))
        fit, score = partial(fit_tabular, config=config), scores_tabular
    else:
        raise ValueError(f"unknown model {kind!r} in {config_path}")

    train_part, valid_part = train_test_split(rows, test_size=cfg["valid_size"], stratify=rows["label"], random_state=seed)
    selection = fit(*training_set(train_part), seed)
    X_valid, y_valid = data.xy(valid_part, names)
    check = metrics.binary_report(y_valid, score(selection, X_valid))
    del selection

    final = fit(*training_set(rows), seed)
    threshold = None
    if lab_cfg:
        quiet = score(final, data.xy(runs[runs["run"] == lab_cfg["threshold_run"]], names)[0])
        threshold = {"value": evaluate.alarm_threshold(quiet, lab_cfg["false_alarm_budget"]), "flag_when": "score > value",
                     "set_on": f"benign traffic of lab run {lab_cfg['threshold_run']}",
                     "false_alarm_budget": lab_cfg["false_alarm_budget"],
                     "valid_for": "pages that were in the lab traffic; on new pages it raises false alarms (P6)"}
    meta = {
        "name": cfg["name"],
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "schema_version": data.SCHEMA_VERSION,
        "training": {
            "datasets": {name: {"rows": len(frames[name]), "attacks": int(frames[name]["label"].sum())} for name in cfg["datasets"]},
            "variant": cfg["variant"], "rows": len(rows), "attacks": int(rows["label"].sum()), "seed": seed,
            "lab": None if lab_cfg is None else {"benign_runs": lab_cfg["benign_runs"], "rows": len(lab_rows), "attacks": int(lab_rows["label"].sum()),
                                                     "attack_split_seed": lab_cfg.get("attack_split_seed")},
        },
        "in_distribution_check": {"note": "random held-out share of the public training data; not an estimate of lab performance",
                                  "valid_size": cfg["valid_size"], **check},
        "scoring": {"input": "the features in features.json order, as cmd/featurize computes them",
                    "output": "P(attack) per request, uncalibrated (D32)",
                    "log1p_before_model": bool(cfg.get("fastai", {}).get("log1p", False)),
                    "calibration": None, "threshold": threshold},
        "versions": _versions(),
        "git": _git(data.REPO),
    }
    return bundle.save(out_dir / cfg["name"], final, kind, config_path, processed / "features.json", meta)


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Train a lab model from a TOML config and export it as models/<name>/.")
    parser.add_argument("--config", required=True, help="e.g. configs/lab-forest.toml")
    parser.add_argument("--out", help="parent folder for the bundle (default: <repo>/models)")
    args = parser.parse_args(argv)
    folder = train_bundle(args.config, args.out)
    import json

    meta = json.loads((folder / "meta.json").read_text())
    size = sum(f.stat().st_size for f in folder.iterdir()) / 2**20
    check = meta["in_distribution_check"]
    print(f"{meta['name']}: {meta['training']['rows']:,} requests ({meta['training']['attacks']:,} attacks), "
          f"in-distribution PR-AUC {check['pr_auc']:.4f}, bundle {size:.1f} MB -> {folder.relative_to(folder.parents[1])}")


if __name__ == "__main__":
    main()
