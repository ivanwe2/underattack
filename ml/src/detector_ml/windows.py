"""The window models (P8): two logistic regressions on the three numbers Go computes per window (D12, D50-D53).

    uv run python -m detector_ml.windows train --model lab-fastai-v3
    uv run python -m detector_ml.windows test --model lab-fastai-v3     # runs G and I: once, at the end (D53)
    uv run python -m detector_ml.windows plot --model lab-fastai-v3     # the figure, from what test wrote
    uv run python -m detector_ml.windows demo --model lab-fastai-v3     # demo run J: live (Prometheus) against replay

Both read the scored requests that `tailer score` wrote (data/processed/lab-<run>.<model>.events.csv) and let
`tailer windows` (Go) cut them into windows, so the window numbers have one implementation, as the features do (D6).

train: the windows of the training runs (A-F, H) as recorded, with a user who mistypes their password (D55), plus
slowed-down copies of their attacks (5 and 10 times slower) for the five-minute model (D51); labels by D52; writes models/windows-<model>.json, which internal/window.Load
reads. test: replays runs G and I through Go with those models, checks D53's criteria, and reports the slowed-down
attacks; writes reports/p8/windows-<model>.json.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from datetime import date
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

REPO = Path(__file__).resolve().parents[3]
PROCESSED = REPO / "data" / "processed"
FEATURES = ["log_flagged", "log_flagged_pct", "log_failed_logins"]  # internal/window.FeatureNames, in order
LENGTHS = {"one_minute": "1m", "five_minutes": "5m"}  # JSON key -> column suffix of `tailer windows`
TRAIN_RUNS = ("a1", "b1", "c1", "d1", "e1", "f1", "h1")
TEST_RUNS = ("g1", "i1")  # read only by `test` (D53)
OWN_RUN = {"sqlmap": "b1", "nikto": "c1", "ffuf": "d1", "hydra": "e1", "xss-replay": "f1"}  # each tool's training run
TRAIN_STRETCHES = (5, 10)
REPORT_STRETCHES = (5, 10, 20)
REPORT_STARTS = ("2m", "9m", "20m")  # run I: quiet at first, then busier (the load changes every few minutes)
ALARM = 0.5
NOTICE_WITHIN_S = 120  # D53
# D55: the simulated users never mistype a password, so nothing in the lab says how many failed logins are normal. A user
# who fails 3 times within a minute, every 6 minutes, is added to the normal training traffic.
MISTYPED = {"failures": 3, "seconds_apart": 8, "every_minutes": 6}
FAILED_LOGINS = {"quiet": 3, "alarm": 10}  # D53: a few mistyped passwords stay quiet, a guessing attack doesn't
SEED = 0


def events_path(run: str, model: str) -> Path:
    return PROCESSED / f"lab-{run}.{model}.events.csv"


def with_mistyped_logins(events: Path, out: Path, login_score: float, flagged: bool) -> Path:
    """The run's scored requests plus a user who mistypes their password (D55): MISTYPED["failures"] failed logins,
    from a minute after the first request and every MISTYPED["every_minutes"] after it, until the run ends. A mistyped
    login is the same request as a correct one (the per-request model sees neither the password nor the answer), so it
    gets the score of a real failed login."""
    e = pd.read_csv(events, dtype=str)
    t = pd.to_datetime(e.time, format="ISO8601")
    rows, k = [], 0
    while (s := t.min() + pd.Timedelta(minutes=1 + k * MISTYPED["every_minutes"])) < t.max():
        for j in range(MISTYPED["failures"]):
            at = s + pd.Timedelta(seconds=j * MISTYPED["seconds_apart"])
            rows.append({"time": at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "source": "mistyped", "attack": "0",
                         "p_attack": repr(login_score), "flagged": "1" if flagged else "0", "failed_login": "1"})
        k += 1
    pd.concat([e, pd.DataFrame(rows)], ignore_index=True).to_csv(out, index=False)
    return out


def real_failed_login(model: str) -> tuple[float, bool]:
    """The score (and verdict) of the login attack's most common failed login in run E."""
    e = pd.read_csv(events_path(OWN_RUN["hydra"], model))
    login = e[(e.failed_login == 1) & (e.source == "hydra")]
    row = login.groupby(["p_attack", "flagged"]).size().idxmax()
    return float(row[0]), bool(row[1])


def go_windows(tailer: Path, out: Path, events: Path, *, models: Path | None = None, benign_only: bool = False,
               overlay: Path | None = None, tool: str | None = None, stretch: float = 1, start: str = "2m") -> pd.DataFrame:
    """Run `tailer windows` and read its CSV."""
    args = [str(tailer), "windows", "-events", str(events), "-out", str(out)]
    if models:
        args += ["-models", str(models)]
    if benign_only:
        args.append("-benign-only")
    if overlay:
        args += ["-overlay", str(overlay), "-tool", tool, "-stretch", str(stretch), "-start", start]
    subprocess.run(args, check=True, capture_output=True, text=True)
    return pd.read_csv(out, parse_dates=["end"])


def columns(length: str) -> list[str]:
    """The model inputs of one window length, as Go wrote them."""
    return [f"{length}_{name}" for name in FEATURES]


def cutoff(windows: pd.DataFrame, length: str) -> int:
    """D52: a window is an attack from one more attack request than the per-request model ever flagged by mistake in
    a normal training window of that length; with fewer, an attack window can look exactly like a normal one."""
    normal = windows[windows[f"attacks_{length}"] == 0]
    return int(normal[f"flagged_{length}"].max()) + 1


def labels(windows: pd.DataFrame, length: str, cut: int) -> pd.Series:
    """1 from `cut` attack requests, 0 without any, NaN (undecided, left out) in between (D52)."""
    attacks = windows[f"attacks_{length}"]
    return pd.Series(np.where(attacks >= cut, 1.0, np.where(attacks == 0, 0.0, np.nan)), index=windows.index)


def fit(X: np.ndarray, y: np.ndarray) -> dict:
    """A logistic regression on standardized inputs, folded into plain weights and a bias for Go:
    w * (x - mean) / scale + b  =  (w / scale) * x + (b - sum(w * mean / scale))."""
    pipe = make_pipeline(StandardScaler(), LogisticRegression(alpha=1.0, class_weight="balanced", max_iter=2000,
                                                              random_state=SEED))
    pipe.fit(X, y)
    scaler, lr = pipe[0], pipe[1]
    scale = np.where(scaler.scale_ > 0, scaler.scale_, 1.0)  # StandardScaler leaves a constant column unscaled
    w = lr.coef_[0] / scale
    b = float(lr.intercept_[0] - np.sum(lr.coef_[0] * scaler.mean_ / scale))
    model = {"weights": w.tolist(), "bias": b}
    if not np.allclose(probability(model, X), pipe.predict_proba(X)[:, 1], rtol=0, atol=1e-9):
        raise AssertionError("the folded weights don't reproduce the pipeline")
    return model


def probability(model: dict, X: np.ndarray) -> np.ndarray:
    """What internal/window.Model.P computes."""
    return 1 / (1 + np.exp(-(np.asarray(X, dtype=float) @ np.asarray(model["weights"]) + model["bias"])))


def train(model: str, tailer: Path, work: Path) -> Path:
    work.mkdir(parents=True, exist_ok=True)
    login_score, login_flagged = real_failed_login(model)
    recorded = pd.concat({
        r: go_windows(tailer, work / f"{r}.csv", with_mistyped_logins(events_path(r, model), work / f"{r}.events.csv",
                                                                      login_score, login_flagged))
        for r in TRAIN_RUNS}, names=["run", "i"])
    slowed = pd.concat({
        (tool, k): go_windows(tailer, work / f"{run}-{tool}-x{k}.csv", events_path(run, model), benign_only=True,
                              overlay=events_path(run, model), tool=tool, stretch=k, start="2m")
        for tool, run in OWN_RUN.items() for k in TRAIN_STRETCHES}, names=["tool", "stretch", "i"])

    cut = {length: cutoff(recorded, length) for length in LENGTHS.values()}
    out = {"features": FEATURES}
    summary = {}
    for key, length in LENGTHS.items():
        parts = [recorded]
        if length == "5m":  # D51: only the five-minute model learns the slow attacks
            parts.append(slowed[slowed[f"attacks_{length}"] >= cut[length]])
        data = pd.concat(parts, ignore_index=True)
        y = labels(data, length, cut[length])
        keep = y.notna().to_numpy()
        out[key] = fit(data.loc[keep, columns(length)].to_numpy(), y[keep].to_numpy())
        summary[key] = {"normal": int((y == 0).sum()), "attack": int((y == 1).sum()), "undecided": int(y.isna().sum())}
    out["trained"] = {
        "per_request_model": model, "runs": list(TRAIN_RUNS), "slowed_down": list(TRAIN_STRETCHES),
        "mistyped_logins": {**MISTYPED, "score": login_score, "flagged": login_flagged},
        "label_cutoffs": cut, "windows": summary, "sklearn": sklearn.__version__, "date": date.today().isoformat(),
        "note": "trained by detector_ml.windows (P8); Go reads features, one_minute and five_minutes and ignores the rest",
    }
    path = REPO / "models" / f"windows-{model}.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    return path


def attack_spans(events: pd.DataFrame) -> dict[str, tuple[pd.Timestamp, pd.Timestamp]]:
    """First and last request of each attack source."""
    a = events[events.attack == 1]
    return {tool: (g.time.min(), g.time.max()) for tool, g in a.groupby("source")}


def noticed(windows: pd.DataFrame, start: pd.Timestamp, end: pd.Timestamp) -> dict:
    """How one attack went: seconds from its first request to the first alarm, the share of the windows whose last
    minute holds its requests that had the alarm on, and how long the alarm stayed on after its last request."""
    during = windows[(windows.end > start) & (windows.end <= end + pd.Timedelta(minutes=1))]
    alarms = windows[(windows.end > start) & (windows.p > ALARM)]
    first = alarms.end.min() if len(alarms) else None
    after = windows[windows.end > end]
    quiet_again = after[after.p <= ALARM].end.min() if len(after) else None
    return {
        "seconds_to_alarm": None if first is None else (first - start).total_seconds(),
        "share_of_windows_on": float((during.p > ALARM).mean()) if len(during) else None,
        "minutes_on_after_end": None if quiet_again is None or pd.isna(quiet_again) else
        round(max((quiet_again - end).total_seconds(), 0) / 60, 2),
    }


def test(model: str, tailer: Path, work: Path) -> Path:
    models_path = REPO / "models" / f"windows-{model}.json"
    models = json.loads(models_path.read_text())
    work.mkdir(parents=True, exist_ok=True)
    report: dict = {"per_request_model": model, "window_models": models["trained"]}

    replay = {r: go_windows(tailer, work / f"test-{r}.csv", events_path(r, model), models=models_path) for r in TEST_RUNS}
    for r, w in replay.items():  # Go's P against the formula on Go's inputs: the JSON means the same on both sides
        for key, length in LENGTHS.items():
            diff = np.abs(probability(models[key], w[columns(length)].to_numpy()) - w[f"p_{length}"]).max()
            if diff > 1e-12:
                raise AssertionError(f"run {r}: Go's p_{length} differs from the model by {diff}")

    g = pd.read_csv(events_path("g1", model), parse_dates=["time"])
    spans = attack_spans(g)
    report["run_g_attacks"] = {tool: {"start": s.isoformat(), "end": e.isoformat(),
                                      "requests": int(((g.source == tool) & (g.attack == 1)).sum()),
                                      **noticed(replay["g1"], s, e)} for tool, (s, e) in sorted(spans.items(), key=lambda x: x[1][0])}
    gw = replay["g1"]
    report["false_alarms"] = {
        "run_i": {"windows": len(replay["i1"]), "alarms": int((replay["i1"].p > ALARM).sum()),
                  "highest_p": float(replay["i1"].p.max())},
        "run_g_without_attack_in_5m": {"windows": int((gw.attacks_5m == 0).sum()),
                                       "alarms": int(((gw.attacks_5m == 0) & (gw.p > ALARM)).sum())},
    }
    logins = {}
    for name, n in FAILED_LOGINS.items():
        x = np.array([[0.0, 0.0, np.log1p(n)]])  # n failed logins in one minute, nothing flagged: both windows see it
        logins[str(n)] = float(max(probability(models[k], x)[0] for k in LENGTHS))
    report["failed_logins_in_a_minute"] = logins

    a = report["run_g_attacks"]
    report["criteria"] = {
        "every_attack_in_run_g_noticed_within_2_minutes": all(
            v["seconds_to_alarm"] is not None and v["seconds_to_alarm"] <= NOTICE_WITHIN_S for v in a.values()),
        "no_alarm_in_run_i": report["false_alarms"]["run_i"]["alarms"] == 0,
        "3_failed_logins_stay_quiet": logins["3"] <= ALARM,
        "10_failed_logins_raise_the_alarm": logins["10"] > ALARM,
    }

    slowed = {}
    i_events = events_path("i1", model)
    for tool in sorted(spans):
        for k in REPORT_STRETCHES:
            for start in REPORT_STARTS:
                w = go_windows(tailer, work / f"slow-{tool}-x{k}-{start}.csv", i_events, models=models_path,
                               benign_only=True, overlay=events_path("g1", model), tool=tool, stretch=k, start=start)
                on = w[w.attacks_1m > 0]
                first_attack = on.end.min() - pd.Timedelta(seconds=10) if len(on) else None
                alarms = w[(w.p > ALARM) & (w.end > first_attack)] if first_attack is not None else w.iloc[:0]
                slowed[f"{tool} x{k} from {start}"] = {
                    "share_of_windows_on": float((on.p > ALARM).mean()) if len(on) else None,
                    "seconds_to_alarm": (alarms.end.min() - first_attack).total_seconds() if len(alarms) else None,
                }
    report["slowed_down_over_run_i"] = slowed

    path = REPO / "reports" / "p8" / f"windows-{model}.json"
    path.write_text(json.dumps(report, indent=2, default=str) + "\n")
    for r, w in replay.items():
        w.to_csv(work / f"test-{r}.csv", index=False)
    return path


def plot(model: str, tailer: Path, work: Path) -> Path:
    """P(under attack) over time in runs G and I, one panel each, from the windows that test wrote."""
    import matplotlib.pyplot as plt

    from detector_ml.evaluate import GRID, SERIES, TEXT, TEXT_2

    report = json.loads((REPO / "reports" / "p8" / f"windows-{model}.json").read_text())
    runs = {"g1": "Run G: five attacks, one after another", "i1": "Run I: normal traffic, changing load (never trained on)"}
    data = {r: pd.read_csv(work / f"test-{r}.csv", parse_dates=["end"]) for r in runs}
    longest = max((w.end.max() - w.end.min()).total_seconds() / 60 for w in data.values())
    fig, axes = plt.subplots(2, 1, figsize=(9, 5.6), sharey=True)
    for ax, (r, title) in zip(axes, runs.items()):
        w = data[r]
        t0 = w.end.min() - pd.Timedelta(seconds=10)
        minutes = (w.end - t0).dt.total_seconds() / 60
        if r == "g1":
            for tool, a in report["run_g_attacks"].items():
                s = (pd.Timestamp(a["start"]) - t0).total_seconds() / 60
                e = (pd.Timestamp(a["end"]) - t0).total_seconds() / 60
                ax.axvspan(s, e, color=GRID, zorder=1)
                ax.text(s + 0.1, 1.02, {"xss-replay": "XSS", "hydra": "login"}.get(tool, tool), color=TEXT_2,
                        fontsize=8, va="bottom", ha="left", transform=ax.get_xaxis_transform())
        ax.plot(minutes, w.p_1m, color=SERIES[0], linewidth=2, label="last minute", zorder=3)
        ax.plot(minutes, w.p_5m, color=SERIES[1], linewidth=2, label="last 5 minutes", zorder=3)
        ax.axhline(ALARM, color=TEXT_2, linewidth=1, linestyle=(0, (4, 3)), zorder=2)
        ax.text(longest, ALARM + 0.02, "alarm", color=TEXT_2, fontsize=8, ha="right", va="bottom")
        ax.set_xlim(0, longest)
        ax.set_ylim(0, 1)
        ax.set_title(title, color=TEXT, fontsize=10, loc="left", pad=14 if r == "g1" else 6)
        ax.set_ylabel("P(under attack)", color=TEXT_2, fontsize=9)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color(GRID)
        ax.tick_params(colors=TEXT_2, labelsize=8)
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
    axes[1].set_xlabel("minutes since the run started", color=TEXT_2, fontsize=9)
    axes[1].legend(frameon=False, loc="upper right", fontsize=8, labelcolor=TEXT)
    fig.suptitle(f"Window models on the test runs, per-request model {model}", color=TEXT, fontsize=11, x=0.01,
                 ha="left")
    fig.tight_layout()
    path = REPO / "reports" / "p8" / f"test-runs-{model}.png"
    fig.savefig(path, dpi=150, facecolor="white")
    plt.close(fig)
    return path


DEMO_RUN = "j1"
LIVE_SERIES = "p_under_attack|window_requests|window_flagged|window_failed_logins|last_score_timestamp_seconds"
PROMETHEUS = "/api/v1/namespaces/monitoring/services/monitoring-kube-prometheus-prometheus:9090/proxy/api/v1/"


def prometheus(path: str, **params) -> list:
    """A Prometheus API call through the Kubernetes API's service proxy (kubectl's credentials)."""
    from urllib.parse import urlencode

    out = subprocess.run(["kubectl", "get", "--raw", PROMETHEUS + path + "?" + urlencode(params)], capture_output=True,
                         text=True, check=True).stdout
    return json.loads(out)["data"]["result"]


def live_windows(start: pd.Timestamp, end: pd.Timestamp) -> pd.DataFrame:
    """What the live tailer exported, one row per scored window. All series come from one query: Prometheus runs two
    replicas that scrape at different moments, and the proxy may pick either for each call (L22). A window ends at
    the scoring time minus the tailer's 5-second lag, rounded down to a bucket edge, as Buckets.Sum does."""
    result = prometheus("query_range", query=f'{{__name__=~"underattack_({LIVE_SERIES})"}}', start=start.isoformat(),
                        end=end.isoformat(), step="10s")
    cols = {}
    for r in result:
        name = r["metric"]["__name__"].removeprefix("underattack_").removeprefix("window_").replace("_under_attack", "")
        key = name + ("_" + r["metric"]["window"] if "window" in r["metric"] else "")
        cols[key] = pd.Series({pd.Timestamp(t, unit="s", tz="UTC"): float(v) for t, v in r["values"]})
    live = pd.DataFrame(cols).dropna()
    live["end"] = pd.to_datetime(((live.last_score_timestamp_seconds - 5) // 10 * 10).astype("int64"), unit="s", utc=True)
    return live.drop_duplicates("end")


def demo(model: str, tailer: Path, work: Path) -> Path:
    """Demo run J: replays its capture through `tailer windows` and compares every window with what the live tailer
    exported to Prometheus while the run went on (P8's last criterion: replay reproduces the live scores)."""
    import matplotlib.pyplot as plt

    from detector_ml.evaluate import GRID, SERIES, TEXT, TEXT_2

    work.mkdir(parents=True, exist_ok=True)
    models_path = REPO / "deploy" / "detector" / f"windows-{model}.json"  # what the cluster runs (D56)
    replay = go_windows(tailer, work / f"demo-{DEMO_RUN}.csv", events_path(DEMO_RUN, model), models=models_path)
    events = pd.read_csv(events_path(DEMO_RUN, model), parse_dates=["time"])
    live = live_windows(events.time.min() - pd.Timedelta(minutes=1), events.time.max() + pd.Timedelta(minutes=2))
    m = live.merge(replay, on="end", suffixes=("_live", "_replay"))
    counts = ["requests", "flagged", "failed_logins"]
    report = {"run": DEMO_RUN, "per_request_model": model, "windows_compared": len(m),
              "identical_counts": {f"{c}_{w}": float((m[f"{c}_{w}_live"] == m[f"{c}_{w}_replay"]).mean())
                                   for c in counts for w in ("1m", "5m")},
              "largest_p_difference": float(max((m[f"p_{w}_live"] - m[f"p_{w}_replay"]).abs().max() for w in ("1m", "5m"))),
              "attacks": {}}
    live_p = m[["p_1m_live", "p_5m_live"]].max(axis=1)
    spans = attack_spans(events)
    for tool, (s, e) in spans.items():
        report["attacks"][tool] = {
            "start": s.isoformat(), "end": e.isoformat(),
            # the alarm may still be on from an earlier attack: the five-minute window remembers it
            "alarm_already_on": bool((live_p[m.end <= s].tail(1) > ALARM).any()),
            "seconds_to_live_alarm": (m[(live_p > ALARM) & (m.end > s)].end.min() - s).total_seconds(),
            "seconds_to_one_minute_alarm": (m[(m.p_1m_live > ALARM) & (m.end > s)].end.min() - s).total_seconds()}
    on = m[live_p > ALARM]
    report["live_alarm"] = {"from": on.end.min().isoformat(), "to": on.end.max().isoformat()}

    t0 = events.time.min().floor("10s")
    minutes = lambda t: (t - t0).total_seconds() / 60
    x = (m.end - t0).dt.total_seconds() / 60
    fig, axes = plt.subplots(2, 1, figsize=(9, 5.6), sharex=True, gridspec_kw={"height_ratios": [3, 2]})
    for ax in axes:
        for s, e in spans.values():
            ax.axvspan(minutes(s), minutes(e), color=GRID, zorder=1)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color(GRID)
        ax.tick_params(colors=TEXT_2, labelsize=8)
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
    for tool, (s, e) in spans.items():
        axes[0].text(minutes(s) + 0.1, 1.02, {"hydra": "login attack"}.get(tool, tool), color=TEXT_2, fontsize=8,
                     va="bottom", transform=axes[0].get_xaxis_transform())
    axes[0].plot(x, m.p_1m_live, color=SERIES[0], linewidth=2, label="last minute", zorder=3)
    axes[0].plot(x, m.p_5m_live, color=SERIES[1], linewidth=2, label="last 5 minutes", zorder=3)
    axes[0].axhline(ALARM, color=TEXT_2, linewidth=1, linestyle=(0, (4, 3)), zorder=2)
    axes[0].text(x.max(), ALARM + 0.02, "alarm", color=TEXT_2, fontsize=8, ha="right", va="bottom")
    axes[0].set_ylim(0, 1)
    axes[0].set_ylabel("P(under attack)", color=TEXT_2, fontsize=9)
    axes[0].legend(frameon=False, loc="center right", bbox_to_anchor=(1, 0.72), fontsize=8, labelcolor=TEXT)
    axes[0].set_title("P(under attack), as the live tailer exported it to Prometheus", color=TEXT, fontsize=10,
                      loc="left", pad=14)
    axes[1].plot(x, m.flagged_1m_live, color=SERIES[0], linewidth=2, label="flagged by the per-request model", zorder=3)
    axes[1].plot(x, m.failed_logins_1m_live, color=SERIES[1], linewidth=2, label="failed logins", zorder=3)
    axes[1].set_ylabel("in the last minute", color=TEXT_2, fontsize=9)
    axes[1].set_ylim(0, None)
    axes[1].legend(frameon=False, loc="upper right", fontsize=8, labelcolor=TEXT)
    axes[1].set_xlabel("minutes since the run started", color=TEXT_2, fontsize=9)
    axes[1].set_xlim(0, x.max())
    fig.suptitle("Demo run J in the cluster: sqlmap, then the login attack, over normal traffic", color=TEXT,
                 fontsize=11, x=0.01, ha="left")
    fig.tight_layout()
    fig.savefig(REPO / "reports" / "p8" / "demo-run-j.png", dpi=150, facecolor="white")
    plt.close(fig)
    path = REPO / "reports" / "p8" / "demo-run-j.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    return path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=["train", "test", "plot", "demo"])
    parser.add_argument("--model", required=True, help="the per-request model whose scores to use, e.g. lab-fastai-v3")
    parser.add_argument("--tailer", type=Path, default=REPO / "bin" / "tailer", help="the tailer binary (go build)")
    args = parser.parse_args(argv)
    work = PROCESSED / "windows" / args.model
    path = {"train": train, "test": test, "plot": plot, "demo": demo}[args.command](args.model, args.tailer, work)
    print(path.relative_to(REPO))


if __name__ == "__main__":
    main()
