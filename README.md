# underattack

[![CI](https://github.com/ivanwe2/underattack/actions/workflows/ci.yml/badge.svg)](https://github.com/ivanwe2/underattack/actions/workflows/ci.yml)

A web-app attack detector that reads HTTP access logs and answers one question: **what is the probability
that this app is under attack right now?**

> Work in progress. Results, figures and the architecture write-up arrive with the phases below.

## How it works

1. **Per-request classifier.** A tabular model scores each request (method, path and query only) as attack
   or benign. Two candidates go to the lab: a fastai network and a random forest (D32).
2. **Window scorer.** A small model turns one minute of request scores and traffic signals (request rate,
   4xx ratio) into **P(under attack)** per minute.
3. **Training data.** Public labeled HTTP datasets: CSIC 2010 and SR-BH 2020 (its benign labels audited, D28),
   after a fastai warm-up on the corrected CIC-IDS2017. Tested on real 2025 attacks from a ModSecurity
   dataset; Biblio-US17 plugs in when access arrives.
4. **Lab test.** OWASP Juice Shop on a home Kubernetes (k3s) cluster, with benign traffic from a Go
   generator and attacks from standard tools (sqlmap, nikto, ffuf, hydra, an XSS payload replay).
5. **Live demo.** A Go tailer streams the ingress controller's access logs, calls the model service and
   exports P(under attack) to Prometheus and Grafana.

Go owns feature extraction, traffic generation, log streaming and windowing; Python owns training,
evaluation and serving. Features are computed only in Go, so training and serving can't drift apart.
Details: [`docs/plan.md`](docs/plan.md), decisions: [`docs/decisions.md`](docs/decisions.md).

## Status

| Phase | What | Status |
|---|---|---|
| P0 | Setup: training container, repo, GPU check, dataset downloads | done |
| P1 | fastai warm-up on corrected CIC-IDS2017 | done |
| P2 | Go featurizer and dataset parsers | done |
| P3 | Train and evaluate on public data | done |
| P4 | Lab target on k3s (Juice Shop, JSON access logs) | not started |
| P5 | Go traffic generator and attack jobs, lab dataset | not started |
| P6 | Evaluate on lab data, retrain | not started |
| P7 | Model service | not started |
| P8 | Go tailer, windows, Prometheus, Grafana | not started |
| P9 | Wrap-up: README, results, report | not started |

Each finished phase has a note in [`docs/phases/`](docs/phases/); measured results are in
[`reports/results.md`](reports/results.md).

## Repository layout

```
cmd/         Go programs: featurize (offline), trafficgen (lab traffic), tailer (live detector)
internal/    Go packages shared by the programs: schema, parse, features, window
ml/          Python project (uv): training, evaluation, model service
docs/        plan, decisions, datasets, lessons learned, phase notes
.github/     CI: go vet / go test, and pytest with CPU-only PyTorch; a manual training-image build
reports/     measured results and figures
```

## Quick start

```bash
# Go (repo root), Go 1.27.5 or newer
go vet ./...
go test ./...

# Python (ml/), with uv
cd ml
uv sync                  # default: PyTorch for CUDA 13.2 (GPU machine)
# CPU only, as in CI: uv sync --no-default-groups --group dev --group cpu
uv run pytest
```

Data and models (both gitignored):

```bash
scripts/download_datasets.sh                       # datasets, with checksums
go run ./cmd/featurize csic                         # and srbh, modsec: feature files in data/processed/
cd ml && uv run python -m detector_ml.train --config configs/lab-forest.toml   # -> models/lab-forest-v1/
```

## Scope and safety

- Attack tools run **only against the project's own lab target**, an isolated Juice Shop instance on a
  private network. Never against third-party systems.
- Datasets and trained models are not in Git. They come from download scripts with checksums; sources,
  licenses and citations are in [`docs/datasets.md`](docs/datasets.md).

## Context

A master's course project at the Technical University of Sofia (two courses: deep learning with fast.ai,
and security), and a learning project in Go.

## License

Code: [MIT](LICENSE). The datasets keep their own licenses (see [`docs/datasets.md`](docs/datasets.md)).
