"""P6 step 3: retrain with lab data and test on lab requests the model has not seen (docs/phases/P6-lab-eval.md, 6).

    cd ml && uv run python -m detector_ml.retrain --model forest    # -> reports/p6/retrain_forest.csv

The split (decisions 7.1 and 7.3):
- benign by run: train on A, B, C, D, F; validate on E; test on G. Counted by traffic when testing.
- attacks by feature vector: requests the model can't tell apart stay on the same side. Half of the vectors are for
  testing, a fifth of the rest for validation. By run this can't work: ffuf, xss-replay and the login loop sent the
  same requests in run G as in their own runs.
- an attack that looks exactly like a benign training request is left out of training: the app's own pages win.

Two checks on what the retrained model has learned (added after the first validation results looked too good):
- `--new-pages`: hide some of the app's pages from training and validation, then count the false alarms on them.
- `allow_list`: no model at all, just "have I seen this in benign training traffic?".
"""

from __future__ import annotations

import argparse
import gc
from collections.abc import Callable
from dataclasses import dataclass

import numpy as np
import pandas as pd

from detector_ml import audit, crs, data, evaluate, experiments, lab, train

TRAIN_RUNS, VALID_RUN, TEST_RUN = ("a1", "b1", "c1", "d1", "f1"), "e1", "g1"  # s1, the smoke run, stays out
TOOLS = ("sqlmap", "xss-replay", "nikto", "ffuf")  # the tools whose attacks show in the URL
LOGIN = "hydra"  # the login brute force: one request, also sent by benign users. Scored, never trained on
BUDGETS = (0.01, 0.05)  # share of the benign traffic that may be flagged (decision 7.2)


@dataclass(frozen=True)
class LabSplit:
    """Benign parts hold every request of their runs; attack parts hold each (tool, request) once."""

    benign_train: pd.DataFrame
    benign_valid: pd.DataFrame
    benign_test: pd.DataFrame
    attacks_train: pd.DataFrame
    attacks_valid: pd.DataFrame
    attacks_test: pd.DataFrame


def split(rows: pd.DataFrame, names: list[str], seed: int) -> LabSplit:
    """Split the lab rows. The seed changes which attack vectors are tested, never the benign runs.

    Always pass all runs as `lab.load_runs()` returns them: vectors are numbered by first appearance, so other rows or
    another order would draw other halves for the same seed."""
    rows = rows.assign(vector=lab.vector_ids(rows, names))
    benign, attacks = rows[rows["label"] == 0], lab.distinct(rows[rows["label"] == 1])
    vectors = np.random.default_rng(seed).permutation(np.sort(attacks.loc[attacks["tool"] != LOGIN, "vector"].unique()))
    n_test = len(vectors) // 2
    n_valid = (len(vectors) - n_test) // 5
    side = pd.Series("train", index=vectors)
    side.iloc[:n_test], side.iloc[n_test:n_test + n_valid] = "test", "valid"
    where = attacks["vector"].map(side).fillna("test")  # the login's vector is in no side: test only
    return LabSplit(
        benign[benign["run"].isin(TRAIN_RUNS)], benign[benign["run"] == VALID_RUN], benign[benign["run"] == TEST_RUN],
        attacks[where == "train"], attacks[where == "valid"], attacks[where == "test"],
    )


def take_vectors(attacks: pd.DataFrame, share: float, seed: int) -> pd.DataFrame:
    """The attacks of a random `share` of the vectors. Nested: the 10% are part of the 25%, and so on."""
    vectors = np.random.default_rng(seed).permutation(np.sort(attacks["vector"].unique()))
    return attacks[attacks["vector"].isin(vectors[: round(share * len(vectors))])]


def first_minutes(benign: pd.DataFrame, minutes: float) -> pd.DataFrame:
    """The benign traffic of the first `minutes` of run A."""
    a = benign[benign["run"] == "a1"]
    t = pd.to_datetime(a["time"], utc=True)
    return a[t < t.min() + pd.Timedelta(minutes=minutes)]


def combine(public: pd.DataFrame | None, benign: pd.DataFrame | None, attacks: pd.DataFrame | None,
            by_traffic: bool = True) -> pd.DataFrame:
    """A training set: public data + lab benign + lab attacks. Public data and attacks are distinct requests, as in P3
    (D27). The lab's benign requests count as often as they were sent (`by_traffic`, chosen on validation data: a page
    that occurs once among 310,000 rows is missing from a third of the forest's bootstrap samples). Attacks that look
    like a benign lab request go."""
    parts = [] if public is None else [public]
    if benign is not None:
        parts.append(benign if by_traffic else benign.drop_duplicates(data.REQUEST))
    if attacks is not None:
        if benign is not None:
            attacks = attacks[~attacks["vector"].isin(benign["vector"])]
        parts.append(attacks.drop_duplicates(data.REQUEST))
    return pd.concat(parts, ignore_index=True)


def evaluate_scores(valid_benign, test_benign, test_attacks, tools: pd.Series, seen: np.ndarray) -> dict:
    """The result row of one model, from its scores. For each budget: the threshold from the validation traffic (flag
    when score > threshold), what it really flags on the test traffic, and the recall per tool."""
    from sklearn.metrics import average_precision_score

    tools = np.asarray(tools)
    y = np.r_[np.zeros(len(test_benign)), np.ones(len(test_attacks))]
    row = {"pr_auc": average_precision_score(y, np.r_[test_benign, test_attacks]),
           "fpr_at_0.5": float((test_benign >= 0.5).mean())}
    for budget in BUDGETS:
        threshold = evaluate.alarm_threshold(valid_benign, budget)
        flagged = test_attacks > threshold
        name = f"{budget:.0%}"
        recall = {t: float(flagged[tools == t].mean()) for t in np.unique(tools)}
        row |= {f"threshold@{name}": threshold, f"fpr@{name}": float((test_benign > threshold).mean()),
                f"fpr_new_pages@{name}": float((test_benign[~seen] > threshold).mean()) if (~seen).any() else np.nan,
                **{f"{t}@{name}": r for t, r in recall.items()},
                f"mean@{name}": float(np.mean([recall[t] for t in TOOLS if t in recall]))}
    return row


def grid(fit: Callable, score: Callable, public: dict[str, pd.DataFrame], rows: pd.DataFrame, names: list[str],
         e7: pd.DataFrame | None, seeds=(0, 1, 2), only: list[str] | None = None, by_traffic: bool = True,
         on_valid: bool = False, log: Callable = print) -> pd.DataFrame:
    """Every variant of the plan's table for one model type. One row per (variant, seed).

    `on_valid` judges on the validation attacks and run E instead of the test part: for choosing settings."""
    out = []
    for seed in seeds:
        s = split(rows, names, seed)
        base, benign, attacks = public["audited"], s.benign_train, s.attacks_train
        sets: dict[str, Callable[[], pd.DataFrame]] = {
            "R0 public": lambda: combine(base, None, None),
            "R1 public, relabelled": lambda: combine(public["relabelled"], None, None),
            "R2 + benign, 1 min": lambda: combine(base, first_minutes(benign, 1), None, by_traffic),
            "R2 + benign, 5 min": lambda: combine(base, first_minutes(benign, 5), None, by_traffic),
            "R2 + benign, 30 min": lambda: combine(base, first_minutes(benign, 30), None, by_traffic),
            "R2 + benign, 90 min": lambda: combine(base, benign, None, by_traffic),
            **{f"R3 + benign + {share:.0%} attacks":
               (lambda share=share: combine(base, benign, take_vectors(attacks, share, seed), by_traffic))
               for share in (0.1, 0.25, 0.5, 1.0)},
            "R4 lab only": lambda: combine(None, benign, attacks, by_traffic),
            **{f"R5 without {tool}": (lambda tool=tool: combine(base, benign, _without(rows, names, attacks, tool), by_traffic))
               for tool in TOOLS},
        }
        for variant, build in sets.items():
            if only and not any(variant.startswith(o) for o in only):
                continue
            X, y = data.xy(build(), names)
            model = fit(X, y, seed)
            test_benign = s.benign_valid if on_valid else s.benign_test
            test_attacks = s.attacks_valid if on_valid else s.attacks_test
            if variant.startswith("R5"):  # the tool was never trained on: all its requests are test requests
                test_attacks = lab.distinct(rows[rows["tool"] == variant.removeprefix("R5 without ")])
            row = evaluate_scores(
                score(model, data.xy(s.benign_valid, names)[0]), score(model, data.xy(test_benign, names)[0]),
                score(model, data.xy(test_attacks, names)[0]), test_attacks["tool"],
                test_benign["vector"].isin(benign["vector"]).to_numpy())
            if e7 is not None:
                row["e7_recall@5%"] = _e7_recall(score(model, e7[names].to_numpy(np.float32)), e7)
            out.append({"variant": variant, "seed": seed, "n_train": len(y), **row})
            log(f"seed {seed} {variant}: mean recall@1% {row['mean@1%']:.3f}, fpr@1% {row['fpr@1%']:.4f}", flush=True)
            del model
            gc.collect()
    return pd.DataFrame(out)


def _without(rows: pd.DataFrame, names: list[str], attacks: pd.DataFrame, tool: str) -> pd.DataFrame:
    """The training attacks without `tool`, and without the other tools' requests that look the same as one of its."""
    look_alikes = lab.vector_ids(rows, names)[rows["tool"] == tool]
    return attacks[(attacks["tool"] != tool) & ~attacks["vector"].isin(look_alikes)]


def _e7_recall(scores: np.ndarray, e7: pd.DataFrame) -> float:
    """P3's outside check: recall on real 2025 attacks with 5% of that site's ordinary pages flagged (D33)."""
    attacks = (e7["group"] == crs.GROUPS[0]).to_numpy()
    ordinary = ((e7["group"] == crs.GROUPS[2]) & e7["anonymized"]).to_numpy()
    return evaluate.recall_at_flag_rate(scores[attacks], scores[ordinary], 0.05)[0]


def area(df: pd.DataFrame) -> pd.Series:
    """The part of the app a page belongs to: its first two path segments (`/api/Products`, `/assets/public`)."""
    return df["path"].str.extract(r"^(/[^/]*(?:/[^/]*)?)")[0]


def new_pages(fit: Callable, score: Callable, public: pd.DataFrame, rows: pd.DataFrame, names: list[str], seed: int = 0,
              folds: int = 5, log: Callable = print) -> tuple[pd.DataFrame, pd.DataFrame]:
    """What happens on parts of the app the model has never seen, as after a new release. Returns (summary, pages).

    The benign pages are dealt into `folds` groups, once by path (a new page next to known ones) and once by area (a
    new feature). Each group is hidden from training and from the validation traffic, then its requests in run G are
    scored, next to the test attacks. Two questions per training set and level:
    - "known threshold": with the threshold set on the pages the model knows, how many of the new ones raise an alarm?
    - "best threshold": if the threshold were set on new pages only (an oracle), how many attacks stay above it? And
      the ROC AUC per tool: how often an attack scores above a request to a new page (0.5 = a coin flip).
    """
    from sklearn.metrics import roc_auc_score

    s = split(rows, names, seed)
    trainings = {"R0 public": (False, None), "R2 + benign": (True, None), "R3 + benign + attacks": (True, s.attacks_train)}
    X_attacks, tools = data.xy(s.attacks_test, names)[0], s.attacks_test["tool"].to_numpy()
    summary, pages = [], []
    for level, key in (("page", lambda d: d["path"]), ("area", area)):
        groups = np.sort(key(pd.concat([s.benign_train, s.benign_test])).unique())
        fold_of = pd.Series(np.random.default_rng(seed).permutation(len(groups)) % folds, index=groups)
        for training, (with_lab, attacks) in trainings.items():
            benign_parts, attack_scores = [], []
            for fold in range(folds if with_lab else 1):  # without lab data every page is new: one model is enough
                hidden = set(fold_of.index[fold_of == fold]) if with_lab else set(groups)
                train_part, valid_part = (d[~key(d).isin(hidden)] for d in (s.benign_train, s.benign_valid))
                test = s.benign_test[key(s.benign_test).isin(hidden)]
                if test.empty:
                    continue
                X, y = data.xy(combine(public, train_part if with_lab else None, attacks), names)
                model = fit(X, y, seed)
                valid = score(model, data.xy(valid_part if with_lab else s.benign_valid, names)[0])
                scores = score(model, data.xy(test, names)[0])
                benign_parts.append(pd.DataFrame({
                    "path": test["path"], "kind": lab.page_kind(test), "score": scores,
                    **{f"flagged@{b:.0%}": scores > evaluate.alarm_threshold(valid, b) for b in BUDGETS}}))
                attack_scores.append(score(model, X_attacks))
                log(f"{training}, new {level}s, fold {fold}: {benign_parts[-1]['flagged@1%'].mean():.1%} of "
                    f"{len(test)} flagged", flush=True)
                del model
                gc.collect()
            benign, attack = pd.concat(benign_parts), np.concatenate(attack_scores)
            tool = np.tile(tools, len(attack_scores))
            row = {"level": level, "training": training, "requests": len(benign)}
            for b in BUDGETS:
                threshold = np.quantile(benign["score"], 1 - b)
                recall = {t: float((attack[tool == t] > threshold).mean()) for t in (*TOOLS, LOGIN)}
                row |= {f"known threshold: flagged@{b:.0%}": benign[f"flagged@{b:.0%}"].mean(),
                        **{f"best threshold: {t}@{b:.0%}": r for t, r in recall.items()},
                        f"best threshold: mean@{b:.0%}": float(np.mean([recall[t] for t in TOOLS]))}
            for t in TOOLS:
                a = attack[tool == t]
                row[f"auc: {t}"] = roc_auc_score(np.r_[np.zeros(len(benign)), np.ones(len(a))], np.r_[benign["score"], a])
            summary.append(row)
            pages.append(benign.groupby(["path", "kind"], as_index=False).agg(
                requests=("score", "size"), median_score=("score", "median"), flagged=("flagged@1%", "mean"))
                .assign(level=level, training=training))
    return pd.DataFrame(summary), pd.concat(pages, ignore_index=True)


def allow_list(rows: pd.DataFrame, names: list[str], seed: int = 0) -> pd.DataFrame:
    """The baseline without a model: flag a request unless benign training traffic had the same thing. "Thing" is the
    page (method and path), or the whole feature vector."""
    s = split(rows, names, seed)
    out = {}
    for label, key in (("same page", ["method", "path"]), ("same feature vector", ["vector"])):
        known = pd.MultiIndex.from_frame(s.benign_train[key].drop_duplicates())
        flag = lambda d: ~pd.MultiIndex.from_frame(d[key]).isin(known)  # noqa: E731
        caught = pd.Series(flag(s.attacks_test), index=s.attacks_test.index).groupby(s.attacks_test["tool"]).mean()
        out[label] = {"benign traffic flagged": flag(s.benign_test).mean(), **caught}
    return pd.DataFrame(out).T


def load_public() -> tuple[dict[str, pd.DataFrame], list[str]]:
    """CSIC + SR-BH as the P3 lab models used them (audited), and with the flagged probes relabelled (R1)."""
    prepared, names = experiments.prepare_all()
    return {v: pd.concat(experiments.with_variant(prepared, v).values(), ignore_index=True)
            for v in ("audited", "relabelled")}, names


def models(kind: str) -> tuple[Callable, Callable]:
    """The fit and score pair with the settings of the P3 lab models (D32)."""
    if kind == "forest":
        return (lambda X, y, seed: train.fit_random_forest(X, y, seed, n_estimators=100, n_jobs=4)), train.scores
    return train.fit_tabular, train.scores_tabular


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", choices=["forest", "fastai"], required=True)
    parser.add_argument("--distinct", action="store_true", help="count each lab benign request once, not as often as sent")
    parser.add_argument("--new-pages", action="store_true", help="the new-pages check instead of the variants")
    parser.add_argument("--on-valid", action="store_true", help="judge on validation data (for choosing settings)")
    parser.add_argument("--only", nargs="*", help="variant prefixes, e.g. R2 R3")
    parser.add_argument("--seeds", type=int, nargs="*", default=[0, 1, 2])
    parser.add_argument("--out", help="CSV path; default reports/p6/retrain_<model>.csv")
    args = parser.parse_args()
    public, names = load_public()
    rows, _ = lab.load_runs()
    e7 = crs.scope(data.load("modsec")[0], names)
    reports = data.REPO / "reports" / "p6"
    if args.new_pages:
        results, pages = new_pages(*models(args.model), public["audited"], rows, names, args.seeds[0])
        pages.round(4).to_csv(reports / f"new_pages_{args.model}_by_page.csv", index=False)
    else:
        results = grid(*models(args.model), public, rows, names, e7, args.seeds, args.only, not args.distinct, args.on_valid)
    out = args.out or reports / f"{'new_pages' if args.new_pages else 'retrain'}_{args.model}.csv"
    results.round(4).to_csv(out, index=False)


if __name__ == "__main__":
    main()
