# underattack

[![CI](https://github.com/ivanwe2/underattack/actions/workflows/ci.yml/badge.svg)](https://github.com/ivanwe2/underattack/actions/workflows/ci.yml)

A web-app attack detector that reads HTTP access logs and answers one question: **what is the probability that this app
is under attack right now?** A fastai network scores every request; a small model over the last minute and the last five
minutes turns those scores into P(under attack); a Go service streams the live logs and shows that probability in Grafana.

![The Grafana dashboard during the demo run, at 40× speed](reports/p8/demo-run-j.gif)

*The live dashboard during a 20-minute demo run in the cluster, at 40× speed: sqlmap from minute 4, a login brute force
from minute 10, normal traffic throughout. The recording starts just after sqlmap did; the alarm (P above 0.5) had come
on 10 seconds after sqlmap's first request.*

## Results

Tested on an app the public training data had never seen (OWASP Juice Shop in my own lab), on runs held out from training:

| | |
|---|---|
| **Per request:** attack vectors the model never saw, caught | **97%** (sqlmap 100%, XSS 100%, nikto 89%, ffuf 97%) |
| ... normal requests flagged by mistake | 0.13% |
| **Per window:** each of the five attacks noticed after | **8–9 seconds** |
| ... alarms in 30 minutes of normal traffic with a changing load (181 windows) | **0** |
| ... a user who mistypes the password 3 times / a brute force of 10 tries a minute | quiet (0.09) / alarm (0.53) |
| **Live:** the cluster's scores against a replay of the same log | identical in all 121 windows |

![The demo run from Prometheus's data: P(under attack), flagged requests and failed logins](reports/p8/demo-run-j.png)

The story behind those numbers is the more useful part:

- **A model trained on public data failed on a new app.** It caught 97% of attacks on held-out public data, but only 35%
  in the lab, because it called most of the new app's normal traffic an attack. Ninety minutes of the lab's normal traffic
  brought it to 78% without a single attack example, half of the lab's attacks to 96%.
- **The best score belonged to the worse model.** A random forest reached 99.5%, but it had memorized the app: on pages
  hidden from training it caught 0% and flagged 85% of the normal traffic. The fastai network kept 66% there. That is
  why the network is the project's model (D46).
- **Some attacks can't be seen in one request.** A login brute force is 60 perfectly normal logins a minute: every
  per-request model catches 0% of it. The window level catches it through the failed logins.
- **Slow enough, an attack gets through.** Stretched to a twentieth of its speed, sqlmap, XSS and nikto stay below the
  alarm.

All numbers, with how each was measured: [`reports/results.md`](reports/results.md).

## How it works

```mermaid
flowchart LR
  subgraph offline["Offline: training"]
    D["Public datasets<br/>CSIC 2010, SR-BH 2020"] --> F["Go featurizer<br/>37 features per request"]
    L["Lab captures<br/>normal traffic + 5 attack tools"] --> F
    F --> TR["fastai training<br/>(Python)"]
    TR --> M["Model + features.json"]
  end
  subgraph live["Live: the k3s cluster"]
    U["Users and attack tools"] --> T["Traefik"] --> J["Juice Shop"]
    T -.->|"access log"| TL["Go tailer"]
    TL -->|"37 features"| MS["Model service<br/>(FastAPI)"]
    MS -->|"score per request"| TL
    TL -->|"P(under attack)"| P["Prometheus"] --> G["Grafana"]
  end
  M --> MS
```

1. **Features from the access log only:** method, path and query (no bodies, no User-Agent, no response fields, which
   leak the label in public data). They are computed only in Go, in `internal/features`, for training and serving alike,
   and the model service refuses a model built for another feature schema. So training and serving can't drift apart.
2. **Per-request classifier:** a fastai tabular network trained on CSIC 2010 and SR-BH 2020 (its labels audited, D28),
   then on the lab's normal traffic and half of its attacks. Served by a FastAPI service in the cluster.
3. **Window scorer:** every 10 seconds, over the last minute and the last five minutes, three numbers: how many requests
   the network flagged, what share of all requests that is, and how many logins failed. One logistic regression per
   window length, trained in Python and evaluated in Go (8 numbers in a JSON file). P(under attack) is the higher of the
   two: the minute reacts fast, the five minutes catch slower attacks.
4. **The lab:** OWASP Juice Shop on a three-node home k3s cluster, managed by Argo CD. Normal traffic from a Go
   generator replaying recorded browser sessions; attacks from sqlmap, nikto, ffuf, a login brute force and an XSS
   payload replay, all run as Kubernetes Jobs against the lab only.
5. **The live tailer** (Go): finds Traefik's pods, follows their logs with client-go, scores the requests in batches,
   counts them in 10-second buckets and exports P(under attack) to Prometheus. 21 MiB of memory at its peak.

Go owns feature extraction, traffic generation, log streaming and windowing; Python owns training, evaluation and serving.

## Run it yourself

You need Linux, [Go](https://go.dev/dl/) 1.27.5 or newer, [uv](https://docs.astral.sh/uv/), about 1 GB of disk for the
datasets and 8 GB of RAM. No GPU is needed for steps 1–3.

```bash
git clone https://github.com/ivanwe2/underattack && cd underattack

# 1. Tests
go vet ./... && go test ./...
cd ml && uv sync --no-default-groups --group dev --group cpu && uv run pytest && cd ..
# (with an NVIDIA GPU and CUDA 13.2 drivers: plain `uv sync` installs the CUDA build of PyTorch)

# 2. Public datasets (about 1 GB, SHA-256 checked) and their features
scripts/download_datasets.sh
go run ./cmd/featurize csic && go run ./cmd/featurize srbh && go run ./cmd/featurize modsec

# 3. Train on public data (CPU: seconds) and evaluate
cd ml
uv run python -m detector_ml.train --config configs/lab-forest.toml    # -> models/lab-forest-v1/
uv run python -m detector_ml.train --config configs/lab-fastai.toml    # -> models/lab-fastai-v1/
uv run --with nbclient jupyter execute --inplace notebooks/02_public_training.ipynb   # the P3 experiments
```

The lab dataset (every run's raw Traefik log, features and per-request scores, CC BY 4.0) is an asset of the
[`v1.0` release](https://github.com/ivanwe2/underattack/releases/tag/v1.0): `tar xzf underattack-lab-dataset-v1.tar.gz`
at the repo root puts it where the programs expect it.

The fastai warm-up on network flows (CIC-IDS2017, phase 1) is `ml/notebooks/01_warmup.ipynb`. Up to its first network
(section 5b) it runs on the CPU in about a minute; the bigger network (5d) and the CPU-against-GPU timing (8) want a GPU.
On the CPU the network's numbers differ slightly from the committed GPU run (the two draw different random numbers), within
the spread over seeds the notebook itself reports.
The lab and the live detector need a Kubernetes cluster with Traefik and kube-prometheus-stack: the manifests are in
[`deploy/`](deploy/), and how they were used is in the phase notes for [P4–P5](docs/phases/P4-P5-lab.md) and
[P7–P8](docs/phases/P7-P8-live.md). The served model is the release
[`model-lab-fastai-v3`](https://github.com/ivanwe2/underattack/releases/tag/model-lab-fastai-v3).

## Responsible use

The attack tools ran **only against this project's own lab target**, a Juice Shop instance reachable only from my home
network. The Jobs in [`deploy/attack-lab/`](deploy/attack-lab/) are pinned to that target. Don't point them at anything
you don't own or aren't allowed to test. This is a course project: it has been tested on one app and one traffic
generator, and it is not a replacement for a WAF.

## Documentation

| | |
|---|---|
| [`docs/plan.md`](docs/plan.md) | phases, estimates, what was cut, the parking lot |
| [`docs/decisions.md`](docs/decisions.md) | every design decision (D1–D58), with its reason |
| [`docs/lessons-learned.md`](docs/lessons-learned.md) | what broke, why, and how to prevent it |
| [`docs/datasets.md`](docs/datasets.md) | sources, licenses, label audits, citations |
| [`docs/threat-model.md`](docs/threat-model.md) | the attacks mapped to OWASP Top 10:2025 and CAPEC, and how the detector itself can be attacked |
| [`docs/features.md`](docs/features.md) | the 37 features and the schema version |
| [`docs/phases/`](docs/phases/) | one note per phase: what was built, results, what broke, handoff |

| Phase | What | Status |
|---|---|---|
| P0 | Setup: training container, repo, GPU check, dataset downloads | done |
| P1 | fastai warm-up on corrected CIC-IDS2017 | done |
| P2 | Go featurizer and dataset parsers | done |
| P3 | Train and evaluate on public data | done |
| P4 | Lab target on k3s (Juice Shop, JSON access logs) | done |
| P5 | Go traffic generator and attack jobs, lab dataset | done |
| P6 | Evaluate on lab data, retrain | done |
| P7 | Model service | done |
| P8 | Go tailer, windows, Prometheus, Grafana | done |
| P9 | Wrap-up: README, results, report outline, `v1.0` | done |

## Repository layout

```
cmd/         Go programs: featurize (offline), trafficgen (lab traffic), tailer (live detector and replay)
internal/    Go packages: schema, parse (csic, srbh, modsec, traefik, lab), features, window
ml/          Python project (uv): training, evaluation, window models, model service
deploy/      Kubernetes manifests for the lab and the detector (deployed by Argo CD)
images/      Dockerfiles: trafficgen, attack tools, model service, tailer
docs/        plan, decisions, datasets, features, lessons learned, phase notes
reports/     measured results and figures
.github/     CI (go vet, go test -race, pytest on CPU), image builds
```

## Context

A master's project at the Technical University of Sofia, for two courses: deep learning with fast.ai, and security. It is
also my first Go project, built with an AI pair programmer (Claude Code). I typed the core Go packages myself (the request
schema, the CSIC parser, the 37 features, the window scorer), each piece explained and reviewed as I went; the rest Claude
wrote and I reviewed. The decision log records who decided what.

## License

Code: [MIT](LICENSE). The datasets keep their own licenses (see [`docs/datasets.md`](docs/datasets.md)).
