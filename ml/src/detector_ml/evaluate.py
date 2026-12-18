"""Calibration and figures for P3 (plan section 8; primer B).

A model is calibrated if, among requests it scores near 0.8, about 80% are attacks. Measured with a reliability
table (scores in 10 equal-width bins: mean score vs observed attack share), the expected calibration error (ECE:
the gap, averaged over bins weighted by their size) and the Brier score (mean squared error of the score).

Two fixes, both fitted on validation scores only (D31):
- temperature scaling for the network: P = sigmoid(z / T), one number T fitted to the raw output z. It keeps the
  order of the scores, so PR-AUC doesn't change.
- isotonic regression for the forest: a non-decreasing step function from score to observed attack share.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.optimize import minimize_scalar
from scipy.special import expit
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import brier_score_loss, precision_recall_curve


def reliability(y, p, bins: int = 10) -> pd.DataFrame:
    """Per score bin: how many requests, their mean score, and the share that really are attacks."""
    y, p = np.asarray(y, dtype=float), np.asarray(p, dtype=float)
    edges = np.linspace(0, 1, bins + 1)
    which = np.clip(np.digitize(p, edges[1:-1]), 0, bins - 1)  # bin index 0..bins-1; a score of 1.0 is in the last
    rows = []
    for b in range(bins):
        mask = which == b
        if mask.any():
            rows.append({"low": edges[b], "high": edges[b + 1], "n": int(mask.sum()),
                         "mean_score": p[mask].mean(), "observed": y[mask].mean()})
    return pd.DataFrame(rows)


def ece(y, p, bins: int = 10) -> float:
    """Expected calibration error: |mean score - observed share| per bin, weighted by the bin's size."""
    r = reliability(y, p, bins)
    return float((r["n"] * (r["mean_score"] - r["observed"]).abs()).sum() / r["n"].sum())


def brier(y, p) -> float:
    return float(brier_score_loss(np.asarray(y), np.asarray(p, dtype=float)))


def _sigmoid(z):
    return expit(z)  # 1 / (1 + e^-z) without overflow for large |z| (the network's raw outputs reach the hundreds)


@dataclass(frozen=True)
class Temperature:
    """Temperature scaling: T > 1 softens an over-confident model, T < 1 sharpens an under-confident one."""

    t: float

    def __call__(self, z) -> np.ndarray:
        return _sigmoid(np.asarray(z, dtype=float) / self.t)


def fit_temperature(z, y) -> Temperature:
    """The T that minimizes the log loss of sigmoid(z / T) on (validation) data. Searched as log T in [-5, 5]."""
    z, y = np.asarray(z, dtype=float), np.asarray(y, dtype=float)

    def log_loss(log_t: float) -> float:
        p = np.clip(_sigmoid(z / np.exp(log_t)), 1e-12, 1 - 1e-12)
        return float(-(y * np.log(p) + (1 - y) * np.log(1 - p)).mean())

    best = minimize_scalar(log_loss, bounds=(-5, 5), method="bounded")
    return Temperature(float(np.exp(best.x)))


def fit_isotonic(p, y) -> IsotonicRegression:
    """A non-decreasing map from score to observed attack share; scores outside the fitted range are clipped."""
    return IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip").fit(np.asarray(p, dtype=float), y)


# Figures: static PNGs for the report, light mode. Colors are the dataviz reference palette's first two
# categorical slots (validated for colour-blind separation); reference lines are dashed in the secondary text color.
SERIES = ["#257de0", "#f47230"]
TEXT, TEXT_2, GRID = "#191919", "#666666", "#e6e6e6"


def _axes(ax, xlabel: str, ylabel: str):
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel(xlabel, color=TEXT_2)
    ax.set_ylabel(ylabel, color=TEXT_2)
    ax.grid(True, color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=TEXT_2)


def plot_reliability(panels: dict[str, dict[str, tuple]], path: Path, title: str, min_n: int = 30):
    """One panel per model; in each, one line per score version (e.g. raw, calibrated) from (y, p) pairs.
    Bins with fewer than `min_n` requests are left out of the lines (their share is noise); ECE uses every bin."""
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, len(panels), figsize=(5.2 * len(panels), 4.6), squeeze=False)
    for ax, (panel, lines) in zip(axes[0], panels.items()):
        _axes(ax, "mean score in the bin", "share of attacks in the bin")
        ax.plot([0, 1], [0, 1], linestyle=(0, (6, 4)), linewidth=1.5, color=TEXT_2, zorder=1,
                label="perfectly calibrated")
        for color, (name, (y, p)) in zip(SERIES, lines.items()):
            r = reliability(y, p)
            r = r[r["n"] >= min_n]
            ax.plot(r["mean_score"], r["observed"], color=color, linewidth=2, marker="o", markersize=5,
                    markeredgecolor="white", markeredgewidth=1.5, solid_capstyle="round", label=f"{name} (ECE {ece(y, p):.3f})",
                    zorder=3)
        ax.set_title(panel, color=TEXT, fontsize=11, loc="left")
        ax.legend(frameon=False, loc="upper left", fontsize=9, labelcolor=TEXT)
    fig.suptitle(f"{title} (bins with fewer than {min_n} requests left out)", color=TEXT, fontsize=12, x=0.01, ha="left")
    fig.tight_layout()
    fig.savefig(path, dpi=150, facecolor="white")
    plt.close(fig)


def plot_pr(curves: dict[str, tuple], path: Path, title: str):
    """Precision-recall curves from (y, p) pairs, with the attack share as the "flag everything" baseline."""
    import matplotlib.pyplot as plt

    from sklearn.metrics import average_precision_score

    fig, ax = plt.subplots(figsize=(6.4, 4.8))
    _axes(ax, "recall (share of attacks caught)", "precision (share of alerts that are attacks)")
    base = None
    for color, (name, (y, p)) in zip(SERIES, curves.items()):
        precision, recall, _ = precision_recall_curve(y, p)
        ax.plot(recall, precision, color=color, linewidth=2, label=f"{name} (PR-AUC {average_precision_score(y, p):.3f})",
                zorder=3)
        base = float(np.mean(y))
    ax.axhline(base, linestyle=(0, (6, 4)), linewidth=1.5, color=TEXT_2, zorder=1)
    ax.text(0.02, base + 0.015, f"flag everything: precision {base:.2f}", color=TEXT_2, fontsize=8)
    ax.axvline(0.95, linestyle=(0, (2, 3)), linewidth=1, color=TEXT_2, zorder=1)
    ax.text(0.94, 0.05, "95% recall", color=TEXT_2, fontsize=8, ha="right")
    ax.legend(frameon=False, loc="lower left", fontsize=9, labelcolor=TEXT)
    ax.set_title(title, color=TEXT, fontsize=11, loc="left")
    fig.tight_layout()
    fig.savefig(path, dpi=150, facecolor="white")
    plt.close(fig)


def calibrate_experiment(prepared, names, key: str, variant: str, test_name: str, seed: int = 0) -> dict:
    """Forest + isotonic and network + temperature on one experiment, the D31 way: each calibrator is fitted on
    the selection fit's validation scores and applied to the final fit's test scores (the final model never saw
    the validation scores it is calibrated with; the calibrator was fitted to a sibling model, an approximation).

    Returns the test labels, the four score versions and the temperature.
    """
    from detector_ml import data, experiments, train

    sets = experiments.build(experiments.EXPERIMENTS[key], experiments.parts(experiments.with_variant(prepared, variant), seed))
    X, y = data.xy(sets["train"], names)
    Xv, yv = data.xy(sets["valid"], names)
    X_all, y_all = np.concatenate([X, Xv]), np.concatenate([y, yv])
    Xt, yt = data.xy(sets["tests"][test_name], names)

    forest = train.fit_random_forest(X, y, seed)
    isotonic = fit_isotonic(train.scores(forest, Xv), yv)
    forest = train.fit_random_forest(X_all, y_all, seed)
    forest_raw = train.scores(forest, Xt)
    del forest

    learn = train.fit_tabular(X, y, seed)
    temperature = fit_temperature(train.logits_tabular(learn, Xv), yv)
    learn = train.fit_tabular(X_all, y_all, seed)
    z = train.logits_tabular(learn, Xt)
    del learn

    return {"y": yt, "forest raw": forest_raw, "forest isotonic": isotonic.predict(forest_raw),
            "fastai raw": _sigmoid(z), "fastai temperature": temperature(z), "temperature": temperature.t,
            "valid attack share": float(yv.mean())}


def recall_at_flag_rate(attacks, ordinary, flag_rate: float) -> tuple[float, float]:
    """The recall on `attacks` when the threshold flags `flag_rate` of the `ordinary` requests, and that threshold.
    Used on attacks-only data (E7), where the "ordinary" requests stand in for benign ones."""
    threshold = float(np.quantile(np.asarray(ordinary, dtype=float), 1 - flag_rate))
    return float((np.asarray(attacks) > threshold).mean()), threshold


def alarm_threshold(quiet, budget: float) -> float:
    """The alarm threshold (flag when score > threshold) that flags at most `budget` of the `quiet` requests' scores.

    It sits halfway between the highest score that must stay quiet and the next higher one, never on a score. A page
    that is requested often has one score, and a network's scores differ in the 7th decimal with the batch they are
    computed in: a threshold exactly on that score would flag the page or not by chance (P6, L21)."""
    quiet = np.sort(np.asarray(quiet, dtype=float))
    keep = quiet[int(np.ceil((1 - budget) * len(quiet))) - 1]
    above = quiet[quiet > keep + 1e-6]  # closer than that is the same score
    return float((keep + (above[0] if len(above) else 1.0)) / 2)


def plot_tradeoff(curves: dict[str, tuple], path: Path, title: str, xlabel: str, ylabel: str, marks=(0.5, 0.9)):
    """For each model, (scores on attacks, scores on ordinary requests): the share of attacks caught against the
    share of ordinary requests flagged, over every threshold; the `marks` thresholds are labelled on each line."""
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(6.4, 4.8))
    _axes(ax, xlabel, ylabel)
    for color, (name, (attacks, ordinary)) in zip(SERIES, curves.items()):
        attacks, ordinary = np.asarray(attacks, dtype=float), np.asarray(ordinary, dtype=float)
        thresholds = np.unique(np.concatenate([attacks, ordinary, [np.inf]]))[::-1]
        x = [(ordinary >= t).mean() for t in thresholds]
        y = [(attacks >= t).mean() for t in thresholds]
        ax.plot(x, y, color=color, linewidth=2, drawstyle="steps-post", label=name, zorder=3)
        for t in marks:
            px, py = (ordinary >= t).mean(), (attacks >= t).mean()
            ax.plot(px, py, "o", color=color, markersize=8, markeredgecolor="white", markeredgewidth=2, zorder=4)
            ax.annotate(f"{t:g}", (px, py), textcoords="offset points", xytext=(-7, 5), ha="right", color=TEXT_2, fontsize=8)
    ax.legend(frameon=False, loc="lower right", fontsize=9, labelcolor=TEXT,
              title="dots: score thresholds", title_fontsize=8)
    ax.set_title(title, color=TEXT, fontsize=11, loc="left")
    fig.tight_layout()
    fig.savefig(path, dpi=150, facecolor="white")
    plt.close(fig)


MODEL_NAMES = {"forest": "Random forest", "fastai": "fastai network"}


def plot_learning_curve(results: dict[str, pd.DataFrame], path: Path, steps: dict[str, str], rows: dict[str, str], title: str):
    """P6: one small panel per measure (`rows`: column -> panel title), the training data growing from left to right
    (`steps`: variant -> label), one line per model: the mean over seeds, with a thin bar from the lowest to the highest."""
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(len(rows), 1, figsize=(8.2, 2.7 * len(rows) + 0.7), sharex=True, squeeze=False)
    x = np.arange(len(steps))
    for ax, (column, name) in zip(axes[:, 0], rows.items()):
        _axes(ax, "", "share caught")
        ax.set_xlim(-0.3, len(steps) - 0.7)
        ax.grid(False, axis="x")
        for i, (color, (model, d)) in enumerate(zip(SERIES, results.items())):
            g = d.groupby("variant")[column].agg(["mean", "min", "max"]).loc[list(steps)]
            at = x + (i - 0.5) * 0.06
            ax.vlines(at, g["min"], g["max"], color=color, linewidth=1.5, zorder=2)
            ax.plot(at, g["mean"], color=color, linewidth=2, marker="o", markersize=7, markeredgecolor="white",
                    markeredgewidth=1.5, label=MODEL_NAMES[model], zorder=3)
        ax.set_title(name, color=TEXT, fontsize=10, loc="left")
    axes[-1, 0].set_xticks(x, steps.values(), fontsize=8)
    axes[0, 0].legend(frameon=False, loc="lower right", fontsize=9, labelcolor=TEXT)
    fig.suptitle(title, color=TEXT, fontsize=12, x=0.01, ha="left")
    fig.tight_layout()
    fig.savefig(path, dpi=150, facecolor="white")
    plt.close(fig)


def plot_bars(panels: dict[str, pd.DataFrame], path: Path, title: str, xlabel: str, note: str = ""):
    """P6: horizontal bars, one panel per model; in each, one group per index entry and one bar per column (at most
    two), from 0 to 1, with the value at the bar's end. `note`: a line under the figure, for what the numbers leave out."""
    import matplotlib.pyplot as plt

    n = max(len(d) for d in panels.values())
    fig, axes = plt.subplots(1, len(panels), figsize=(4.6 * len(panels), 0.62 * n + 1.7), sharey=True, squeeze=False)
    for ax, (model, d) in zip(axes[0], panels.items()):
        _axes(ax, xlabel, "")
        ax.grid(False, axis="y")
        ax.set_xlim(0, 1.14)
        ax.set_xticks([0, 0.25, 0.5, 0.75, 1], ["0%", "25%", "50%", "75%", "100%"])
        y = np.arange(len(d))
        height = 0.36
        for i, (color, column) in enumerate(zip(SERIES, d.columns)):
            at = y + (i - (len(d.columns) - 1) / 2) * (height + 0.03)
            ax.barh(at, d[column], height=height, color=color, label=column, zorder=3)
            for yy, v in zip(at, d[column]):
                ax.text(v + 0.012, yy, f"{v:.1%}" if 0 < v < 0.0995 or 0.995 <= v < 1 else f"{v:.0%}", va="center", fontsize=8, color=TEXT_2)
        ax.set_yticks(y, d.index, fontsize=9, color=TEXT)
        ax.set_ylim(len(d) - 0.5, -0.5)  # the first entry on top
        ax.set_title(MODEL_NAMES[model], color=TEXT, fontsize=10, loc="left")
    if len(d.columns) > 1:
        handles, labels = axes[0, 0].get_legend_handles_labels()
        fig.legend(handles, labels, frameon=False, loc="lower center", ncols=2, fontsize=9, labelcolor=TEXT)
    fig.suptitle(title, color=TEXT, fontsize=12, x=0.01, ha="left")
    legend = 0.06 if len(d.columns) > 1 else 0
    if note:
        fig.text(0.01, legend + 0.015, note, color=TEXT_2, fontsize=9, ha="left", va="bottom")
    fig.tight_layout(rect=(0, legend + (0.06 if note else 0), 1, 1))
    fig.savefig(path, dpi=150, facecolor="white")
    plt.close(fig)
