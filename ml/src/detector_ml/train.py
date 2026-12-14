"""Model training for P3: the random-forest baseline and the fastai tabular model, behind the same two
functions each: `fit(X, y, seed) -> model` and `score(model, X) -> P(attack)`. experiments.run takes any such pair.
Session 2 adds the command line (`python -m detector_ml.train --config ...`) for the export.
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
    """P(attack) per row: the probability of class 1."""
    return model.predict_proba(X)[:, 1]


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
