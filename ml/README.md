# detector-ml

The Python half of underattack: trains the per-request classifier with fastai, evaluates it, and
serves it. Features are never computed here: they come from the Go featurizer as
`features.csv.gz` plus `features.json` (D6).

```bash
cd ml
uv sync --extra cu132   # GPU machine (CUDA 13.2 wheels)
uv sync --extra cpu     # CPU only, as in CI
uv run pytest
```

Always pass one of the two extras. Without one, torch still comes in through fastai from PyPI as the
large CUDA build.
