"""Check a running model service against the model file on disk (P7's "done when").

    uv run python -m detector_ml.check_service --url http://localhost:8000 --model ../models/lab-fastai-v3

Sends every request of a lab run in batches and compares the scores with the offline ones, then checks that wrong
input is refused. Exit status 0 only if everything holds.
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

import numpy as np

from detector_ml import bundle, data, lab


def call(url: str, body=None, raw: bytes | None = None):
    """(status, parsed JSON). C#: HttpClient, with 4xx answers returned instead of thrown."""
    payload = raw if raw is not None else None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--run", default="g1")
    p.add_argument("--batch", type=int, default=300)
    a = p.parse_args(argv)
    ok = True

    def check(what: str, good: bool, detail=""):
        nonlocal ok
        ok &= bool(good)
        print(f"{'ok  ' if good else 'FAIL'} {what} {detail}")

    offline = bundle.load(a.model)
    threshold = offline.meta["scoring"]["threshold"]["value"]
    rows, names = lab.load_runs()
    X = data.xy(rows[rows["run"] == a.run], names)[0]
    status, info = call(f"{a.url}/model")
    check("the same model", status == 200 and info["model"] == offline.meta["name"] and info["threshold"] == threshold, info.get("model"))
    check("the same feature names in the same order", info["feature_names"] == names)

    scores, times = [], []
    for i in range(0, len(X), a.batch):
        start = time.perf_counter()
        status, answer = call(f"{a.url}/predict", {"schema_version": data.SCHEMA_VERSION, "rows": X[i : i + a.batch].tolist()})
        times.append((time.perf_counter() - start) * 1000)
        if status != 200:
            check("predict", False, f"{status} {answer}")
            return 1
        scores += answer["p_attack"]
    scores, expected = np.array(scores), offline.scores(X)
    difference = np.abs(scores - expected).max()
    changed = int(((scores > threshold) != (expected > threshold)).sum())
    check(f"run {a.run}: {len(X):,} requests", len(scores) == len(X) and difference < 1e-4 and changed == 0,
          f"largest difference {difference:.1e}, {changed} verdicts changed")
    print(f"     {len(times)} calls of {a.batch}: median {np.median(times):.1f} ms, slowest {max(times):.1f} ms")

    good = X[0].tolist()
    predict, v = f"{a.url}/predict", data.SCHEMA_VERSION
    for what, want, got in (
        ("another schema version", 409, call(predict, {"schema_version": "0", "rows": [good]})),
        ("36 features", 422, call(predict, {"schema_version": v, "rows": [good[:-1]]})),
        ("38 features", 422, call(predict, {"schema_version": v, "rows": [good + [0.0]]})),
        ("no rows", 422, call(predict, {"schema_version": v, "rows": []})),
        ("1,001 rows", 422, call(predict, {"schema_version": v, "rows": [good] * 1001})),
        ("a negative feature", 422, call(predict, {"schema_version": v, "rows": [[-1.0] + good[1:]]})),
        ("a number beyond float32", 422, call(predict, {"schema_version": v, "rows": [[1e300] + good[1:]]})),
        ("NaN", 422, call(predict, {"schema_version": v, "rows": [[float("nan")] + good[1:]]})),
        ("infinity", 422, call(predict, {"schema_version": v, "rows": [[float("inf")] + good[1:]]})),
        ("no JSON", 422, call(predict, raw=b"not json")),
    ):
        check(f"refuses {what}", got[0] == want, f"-> {got[0]}")
    check("healthy afterwards", call(f"{a.url}/healthz")[0] == 200)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
