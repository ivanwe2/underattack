# detector-ml

The Python half of underattack: trains the per-request classifier with fastai, evaluates it, and
serves it. Features are never computed here: they come from the Go featurizer as
`features.csv.gz` plus `features.json` (D6).

```bash
cd ml
uv sync                                            # GPU machine: dev tools + CUDA 13.2 torch (default groups)
uv sync --no-default-groups --group dev --group cpu  # CPU only, as in CI
uv run pytest
uv run python -m detector_ml.gpu_check             # unload the LLM container's model first
```

The torch build is a pair of conflicting dependency groups, `cu132` (default) and `cpu`. Plain `uv sync`,
`uv run` and `uv add` keep the CUDA build. On a CPU-only setup, pass the groups explicitly every time, or
`uv run` will switch back to the defaults; after a CPU sync use `uv run --no-sync`.
