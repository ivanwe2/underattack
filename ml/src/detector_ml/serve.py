"""The model service (P7): feature vectors in, P(attack) per request out.

    MODEL_DIR=../models/lab-fastai-v3 uv run python -m detector_ml.serve      # http://localhost:8000/docs

C#: FastAPI is a minimal API (`app.MapPost("/predict", ...)`), a pydantic `BaseModel` is the request DTO with its
validation attributes, and uvicorn is Kestrel.

The service never sees a URL or a log line. The Go tailer computes the features (D6) and sends plain numbers, so this
side can't notice that column 3 and column 4 were swapped: it would answer, only wrongly. Hence the checks:
- every call carries the feature schema version, and a different one is refused (409);
- `GET /model` gives the feature names in order, for the tailer to compare with its own;
- the process doesn't start listening before the model has reproduced its expected scores for known requests.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from detector_ml import bundle, data

KNOWN_FILE = "known_requests.json"  # written by release.py: vectors made by Go, with this model's scores
TOLERANCE = 1e-4  # another CPU may round the last digits differently; a wrong model or column order is far off
MAX_ROWS = 1000  # per call; scoring that many takes about 3 ms


class PredictRequest(BaseModel):
    schema_version: str
    rows: list[list[float]] = Field(min_length=1, max_length=MAX_ROWS)


class PredictResponse(BaseModel):
    model: str
    threshold: float | None  # flag a request when its score is above it; None: the bundle has no threshold
    p_attack: list[float]  # one per row, in the same order


class ModelInfo(BaseModel):
    model: str
    schema_version: str
    feature_names: list[str]
    threshold: float | None
    max_rows: int


def self_check(model: bundle.Bundle, known: list[dict]) -> None:
    """Score the known requests; raise if any score is not the expected one."""
    if not known:
        raise ValueError(f"{KNOWN_FILE} is empty: nothing to check the model with")
    expected = np.array([k["p_attack"] for k in known])
    got = model.scores(np.array([k["vector"] for k in known]))
    if not np.allclose(got, expected, rtol=0, atol=TOLERANCE):  # also False for NaN
        raise ValueError(f"the model doesn't reproduce its known scores: expected {expected.tolist()}, got {got.tolist()}")


def create_app(model: bundle.Bundle) -> FastAPI:
    app = FastAPI(title="underattack model service")
    name = model.meta["name"]
    threshold = (model.meta["scoring"].get("threshold") or {}).get("value")
    one_at_a_time = threading.Lock()  # FastAPI runs `def` handlers in parallel threads; a fastai Learner isn't thread-safe

    @app.post("/predict")
    def predict(request: PredictRequest) -> PredictResponse:
        if request.schema_version != data.SCHEMA_VERSION:
            raise HTTPException(409, f"feature schema {request.schema_version!r} sent, this model needs {data.SCHEMA_VERSION!r}")
        if any(len(row) != len(model.names) for row in request.rows):
            raise HTTPException(422, f"every row needs {len(model.names)} features")
        with np.errstate(over="ignore"):  # a number too big for float32 becomes infinity, refused below
            X = np.array(request.rows, dtype=np.float32)
        if not np.isfinite(X).all() or (X < 0).any():
            raise HTTPException(422, "features are finite and never negative")
        with one_at_a_time:
            scores = model.scores(X)
        return PredictResponse(model=name, threshold=threshold, p_attack=scores.tolist())

    @app.get("/model")
    def info() -> ModelInfo:
        return ModelInfo(model=name, schema_version=data.SCHEMA_VERSION, feature_names=model.names, threshold=threshold,
                         max_rows=MAX_ROWS)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}  # main() listens only after the self-check

    return app


def main() -> None:
    import torch
    import uvicorn

    torch.set_num_threads(1)  # measured: a second thread gains nothing at these batch sizes
    folder = Path(os.environ.get("MODEL_DIR", "/model"))
    model = bundle.load(folder)
    known = json.loads((folder / KNOWN_FILE).read_text())
    self_check(model, known)
    print(f"{model.meta['name']}: reproduces its {len(known)} known scores, listening", flush=True)
    # No access log: the health probes and one call a second would bury everything else.
    uvicorn.run(create_app(model), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), access_log=False)


if __name__ == "__main__":
    main()
