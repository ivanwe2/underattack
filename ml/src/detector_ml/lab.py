"""The lab dataset (P5) for P6: load the runs, and describe what a model does on them.

One feature file per run, `lab-<run>.features.csv.gz`, written by `cmd/featurize traefik`. Each row's `source` is
`lab-<run>-<tool>`: the pod that sent it, which is also where its label comes from (D10).

Two ways of counting, used on purpose:
- **benign requests by traffic** (every row): a page flagged 479 times is 479 false alarms for whoever reads them.
- **attacks by distinct request** (per tool): sending the same probe in two runs is not two things to catch.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import numpy as np
import pandas as pd

from detector_ml import data, evaluate

RUNS = ("s1", "a1", "b1", "c1", "d1", "e1", "f1", "g1")  # docs/datasets.md, "Lab dataset"


def load_runs(runs: Sequence[str] = RUNS, processed: Path = data.PROCESSED) -> tuple[pd.DataFrame, list[str]]:
    """All rows of the given runs, with two extra columns: `run` and `tool` (trafficgen, sqlmap, ...)."""
    frames = []
    for run in runs:
        file = f"lab-{run}.features.csv.gz"
        df, names = data.load_file(file, processed)
        prefix = f"lab-{run}-"
        if not df["source"].str.startswith(prefix).all():
            raise data.SchemaError(f"{file}: a source doesn't start with {prefix!r}")
        frames.append(df.assign(run=run, tool=df["source"].str.removeprefix(prefix)))
    return pd.concat(frames, ignore_index=True), names


def vector_ids(df: pd.DataFrame, names: list[str]) -> pd.Series:
    """One number per distinct feature vector. Requests that share a number look identical to the model:
    `/abcd` and `/wxyz` have the same length, depth and entropy, so the same 37 features."""
    return df.groupby(names, sort=False).ngroup()


def distinct(df: pd.DataFrame) -> pd.DataFrame:
    """One row per (tool, request), the first copy."""
    return df.drop_duplicates(["tool", *data.REQUEST])


def page_kind(df: pd.DataFrame) -> pd.Series:
    """What a benign Juice Shop request is for, from its path (for reading results, never a feature)."""
    path = df["path"]
    return pd.Series(
        np.select(
            [path == "/", path.str.startswith("/socket.io/"), path.str.startswith("/rest/products/search"),
             path.str.startswith(("/rest/", "/api/"))],
            ["home page", "socket.io polling", "product search", "API call"],
            default="static file",
        ),
        index=df.index,
    )


def overlap(df: pd.DataFrame, names: list[str], test_run: str) -> pd.DataFrame:
    """Per tool: how much of `test_run` the tool had already sent in the other runs. Splitting by run only gives an
    unseen test set if these shares are low."""
    df = df.assign(vector=vector_ids(df, names), request=df.groupby(data.REQUEST, sort=False).ngroup())
    rows = {}
    for tool, d in df.groupby("tool"):
        test, rest = d[d["run"] == test_run], d[d["run"] != test_run]
        if len(test) and len(rest):
            u = test.drop_duplicates("request")
            rows[tool] = {"distinct requests": len(u),
                          "request in another run": u["request"].isin(rest["request"]).mean(),
                          "vector in another run": u["vector"].isin(rest["vector"]).mean()}
    return pd.DataFrame(rows).T.astype({"distinct requests": int})


def share_flagged(df: pd.DataFrame, by: str, models: Sequence[str], threshold: float = 0.5) -> pd.DataFrame:
    """Per group in column `by`: rows, and the share each model scores at or above `threshold`. For an attack tool
    that share is its recall; for benign traffic it is the false-positive rate."""
    grouped = df.groupby(by)
    out = pd.DataFrame({"n": grouped.size()})
    for model in models:
        out[f"{model} ≥ {threshold:g}"] = (df[model] >= threshold).groupby(df[by]).mean()
    return out.sort_values("n", ascending=False)


def recall_by_tool(df: pd.DataFrame, model: str, benign_rates: Sequence[float]) -> pd.DataFrame:
    """Recall per tool (distinct requests) at the thresholds that flag at most each share of the benign traffic
    (rows), plus their plain mean over the tools, so ffuf's thousands of requests don't drown the others.

    The threshold is read off the same benign traffic it is judged on: an oracle, which shows how well the scores
    separate, not what an alarm would do."""
    benign = df.loc[df["label"] == 0, model]
    attacks = distinct(df[df["label"] == 1])
    columns = {}
    for rate in benign_rates:
        column = {tool: evaluate.recall_at_flag_rate(d[model], benign, rate)[0] for tool, d in attacks.groupby("tool")}
        columns[f"{rate:.0%} of benign flagged"] = {**column, "mean of tools": float(np.mean(list(column.values())))}
    return pd.DataFrame(columns)


def masked_target(df: pd.DataFrame) -> pd.Series:
    """Path and query for printing: the values that change on every request are cut (socket.io's `t=` and `sid=`),
    and IP addresses are masked, because notebook outputs get committed (nikto probes for `/<ip>.zip`)."""
    target = df["path"].where(df["query"] == "", df["path"] + "?" + df["query"])
    target = target.where(~df["path"].str.startswith("/socket.io/"), target.str.replace(r"&t=.*", "&t=…", regex=True))
    return target.str.replace(r"\d{1,3}(?:\.\d{1,3}){3}", "<ip>", regex=True)


def push_per_feature(score, X: np.ndarray, background: np.ndarray, names: list[str], rounds: int = 40,
                     seed: int = 0) -> pd.Series:
    """Which features lift the scores of `X` above those of ordinary `background` requests (sampled Shapley values).

    For each request: start from a random background request and change its features to the request's own values one at
    a time, in random order; each change of the score is credited to the feature just changed. Averaged over `rounds`
    orders and over the requests. The values add up to mean score(X) - mean score(background), for any model."""
    rng = np.random.default_rng(seed)
    n, k = X.shape
    total = np.zeros(k)
    for _ in range(rounds):
        order = rng.permuted(np.tile(np.arange(k), (n, 1)), axis=1)  # every request gets its own order
        current = background[rng.integers(len(background), size=n)].copy()
        steps = [current.copy()]
        for j in range(k):
            at = (np.arange(n), order[:, j])
            current[at] = X[at]
            steps.append(current.copy())
        s = np.asarray(score(np.concatenate(steps)), dtype=float).reshape(k + 1, n)
        np.add.at(total, order.T.ravel(), np.diff(s, axis=0).ravel())
    return pd.Series(total / (rounds * n), index=names).sort_values(ascending=False)
