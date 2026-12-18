"""The experiments of the P3 plan (section 6): which data trains a model, and which data tests it.

Each experiment names "parts" such as `csic:train` or `srbh_by_day:test`. `parts()` builds every part for one seed,
and `build()` puts an experiment's parts together. A model is trained on `train`, tuned on `valid` (from session 2),
and scored once on each `tests` entry.
"""

from __future__ import annotations

import gc
import time
from collections.abc import Callable
from dataclasses import dataclass, replace

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from detector_ml import audit, data, metrics

TEST_FROM = "2020-07-19"  # SR-BH by day: train on requests first seen 17-18 Jul 2020, test from 19 Jul (D27)
VALID_FROM = "2020-07-18"  # ... and choose the threshold on a fit to 17 Jul, validated on 18 Jul (D31)
VARIANTS = ["original", "audited"]  # SR-BH labels as published, or with flagged benign requests removed (D28)


@dataclass(frozen=True)
class Experiment:
    title: str
    train: tuple[str, ...]  # parts whose train and valid sets are combined
    tests: dict[str, str]  # name shown in the results -> part whose test set is used

    @property
    def uses_srbh(self) -> bool:
        """Only SR-BH has an audited variant: an experiment without it runs once."""
        return any(p.startswith("srbh") for p in (*self.train, *self.tests.values()))


EXPERIMENTS: dict[str, Experiment] = {
    "E1": Experiment("CSIC, random 80/20", ("csic:train",), {"CSIC": "csic:test"}),
    "E2": Experiment("SR-BH, random 80/20", ("srbh_random:train",), {"SR-BH": "srbh_random:test"}),
    "E3": Experiment("SR-BH, 17-18 Jul -> 19 Jul", ("srbh_by_day:train",), {"SR-BH 19 Jul": "srbh_by_day:test"}),
    "E4": Experiment("CSIC -> SR-BH", ("csic_all:train",), {"SR-BH": "srbh_all:test"}),
    "E5": Experiment("SR-BH -> CSIC", ("srbh_all:train",), {"CSIC": "csic_all:test"}),
    "E6": Experiment(
        "CSIC + SR-BH together",
        ("csic:train", "srbh_by_day:train"),
        {"CSIC": "csic:test", "SR-BH 19 Jul": "srbh_by_day:test"},
    ),
}


def prepare_all() -> tuple[dict[str, pd.DataFrame], list[str]]:
    """Load and prepare CSIC and SR-BH (data.py). Returns the frames and the feature names."""
    prepared = {}
    for name in ("csic", "srbh"):
        df, names = data.load(name)
        prepared[name] = data.prepare(df, data.DATASETS[name])
    return prepared, names


def with_variant(prepared: dict[str, pd.DataFrame], variant: str) -> dict[str, pd.DataFrame]:
    """The datasets for one label variant. "audited" removes SR-BH's flagged benign requests before any split,
    so they leave training and testing alike (D28). "relabelled" turns them into attacks instead (P6, R1)."""
    if variant == "original":
        return prepared
    if variant not in ("audited", "relabelled"):
        raise ValueError(f"unknown variant {variant!r}")
    change = audit.remove_flagged if variant == "audited" else audit.relabel_flagged
    srbh = prepared["srbh"]
    return {**prepared, "srbh": change(srbh, audit.flags(srbh, "srbh"), audit.KEPT["srbh"])}


def whole(df: pd.DataFrame, seed: int, valid_size: float = 0.1) -> dict[str, pd.DataFrame]:
    """A dataset used whole: train on 90% (10% valid), or test on all of it (the cross-dataset experiments)."""
    train, valid = train_test_split(df, test_size=valid_size, stratify=df["label"], random_state=seed)
    return {"train": train, "valid": valid, "test": df}


def parts(prepared: dict[str, pd.DataFrame], seed: int) -> dict[str, dict[str, pd.DataFrame]]:
    """Every split the experiments use, for one seed. The seed changes the random splits and the random
    validation sets; the by-day split (train 17 Jul, valid 18 Jul, test from 19 Jul) is the same for every seed."""
    csic, srbh = prepared["csic"], prepared["srbh"]
    spec = data.DATASETS["srbh"]
    return {
        "csic": data.split(csic, data.DATASETS["csic"], seed=seed),
        "srbh_random": data.split(srbh, replace(spec, split="stratified"), seed=seed),
        "srbh_by_day": data.split(srbh, spec, seed=seed, test_from=TEST_FROM, valid_from=VALID_FROM),
        "csic_all": whole(csic, seed),
        "srbh_all": whole(srbh, seed),
    }


def build(experiment: Experiment, p: dict[str, dict[str, pd.DataFrame]]) -> dict:
    """An experiment's training, validation and test sets from the parts of one seed."""

    def get(ref: str, part: str) -> pd.DataFrame:
        split_name, _ = ref.split(":")
        return p[split_name][part]

    return {
        "train": pd.concat([get(ref, "train") for ref in experiment.train], ignore_index=True),
        "valid": pd.concat([get(ref, "valid") for ref in experiment.train], ignore_index=True),
        "tests": {name: get(ref, ref.split(":")[1]) for name, ref in experiment.tests.items()},
    }


def run(
    fit: Callable,
    score: Callable,
    prepared: dict[str, pd.DataFrame],
    names: list[str],
    seeds=(0, 1, 2),
    variants=VARIANTS,
    only: list[str] | None = None,
    target_recall: float = 0.95,
    log: Callable = print,
) -> pd.DataFrame:
    """Train `fit(X, y, seed)` on every experiment, variant and seed; score with `score(model, X)` (D31).

    1. Selection fit on `train`, scored on `valid`: the threshold that reaches `target_recall` there.
    2. Final fit on `train` + `valid`, scored once on each test set: precision, recall and F1 at 0.5 and at the
       chosen threshold, plus the threshold-free PR-AUC and FPR at `target_recall`.
    One row per (experiment, test set, variant, seed). Experiments without SR-BH run only once (variant "-").
    """
    rows = []
    for variant in variants:
        datasets = with_variant(prepared, variant)
        for seed in seeds:
            p = parts(datasets, seed)
            for key, experiment in EXPERIMENTS.items():
                if (only and key not in only) or (variant != VARIANTS[0] and not experiment.uses_srbh):
                    continue
                sets = build(experiment, p)
                X, y = data.xy(sets["train"], names)
                Xv, yv = data.xy(sets["valid"], names)
                model = fit(X, y, seed)
                valid_scores = score(model, Xv)
                _, threshold = metrics.fpr_at_recall(yv, valid_scores, target_recall)
                valid_pr_auc = metrics.binary_report(yv, valid_scores)["pr_auc"]
                del model
                gc.collect()

                start = time.perf_counter()
                model = fit(np.concatenate([X, Xv]), np.concatenate([y, yv]), seed)
                fit_s = time.perf_counter() - start
                for test_name, test in sets["tests"].items():
                    Xt, yt = data.xy(test, names)
                    test_scores = score(model, Xt)
                    at_half = metrics.binary_report(yt, test_scores, target_recall=target_recall)
                    at_thr = metrics.binary_report(yt, test_scores, threshold=threshold, target_recall=target_recall)
                    rows.append({
                        "experiment": key, "test": test_name, "variant": variant if experiment.uses_srbh else "-",
                        "seed": seed, "n_train": len(y) + len(yv), "fit_s": round(fit_s, 2), **at_half,
                        "valid_pr_auc": valid_pr_auc, "threshold": threshold, "recall_at_threshold": at_thr["recall"],
                        "fpr_at_threshold": at_thr["fpr"], "precision_at_threshold": at_thr["precision"],
                    })
                log(f"{variant:8} seed {seed} {key}: final fit {fit_s:.1f}s")
                del model
                gc.collect()
    return pd.DataFrame(rows)


SUMMARY_COLUMNS = ("f1", "pr_auc", "fpr_at_recall_0.95", "valid_pr_auc", "threshold", "recall_at_threshold",
                   "fpr_at_threshold")


def summarize(results: pd.DataFrame, columns=SUMMARY_COLUMNS) -> pd.DataFrame:
    """Mean over seeds, with the largest distance of any seed from the mean (a quick read of seed variance)."""
    keys = ["experiment", "test", "variant"]
    grouped = results.groupby(keys, sort=False)
    out = grouped[list(columns)].mean().round(3)
    spread = grouped[list(columns)].agg(lambda c: (c - c.mean()).abs().max()).max(axis=1).round(3)
    out["max_seed_spread"] = spread
    out["n_test"] = grouped["n"].first()
    out["attack_share"] = (grouped["n_attack"].first() / grouped["n"].first()).round(3)
    return out
