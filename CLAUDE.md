# CLAUDE.md

Context for Claude Code (and any other agent in orkchestr8R) working in this repo.
Read this file, `CLAUDE.local.md` (homelab specifics, gitignored), `docs/plan.md`, and the newest
file in `docs/phases/` before doing anything.

## What this project is

A web-app attack detector that reads HTTP access logs and answers: "what is the probability that
this app is under attack right now?"

- **Layer 1:** a per-request classifier, trained with fastai, scores each HTTP request (attack or benign).
- **Layer 2:** a window scorer turns those scores and traffic signals (request rate, 4xx ratio) into
  P(under attack) per minute.
- **Trained** on public labeled HTTP datasets (CSIC 2010, SR-BH 2020; Biblio-US17 and ModSecurity 30-day
  added in P3, D22), after a fastai warm-up on the corrected CIC-IDS2017 (D23; the NSL-KDD reference run was cut, D24).
- **Tested** on a semi-real lab we build: OWASP Juice Shop on the homelab k3s cluster, benign traffic from
  a Go generator, attacks from sqlmap / nikto / ffuf / hydra / an XSS payload replay.
- **Live demo:** a Go tailer streams Traefik's access logs, calls the model service, and exports
  P(under attack) to Prometheus/Grafana.

It is a master's course project (TU Sofia, ФПМИ, ИСН) that counts for two courses:
- **АГДИН**: exercises based on fast.ai "Practical Deep Learning for Coders". Needs a classifier trained on a dataset.
- **ПАКП**: security course. The professor accepts a security classifier (tabular model on log data) for both.

Deadline: end of December 2026. Deliverable: the project with extensive docs, maybe a presentation.
It should also be a portfolio project for job applications.

## Who you are working with, and how

Ivan is a full-stack developer (.NET, React/TypeScript), comfortable with Linux, Proxmox, Kubernetes
(k3s, Argo CD) and CUDA from running a local LLM server. **His goal is to become a Go engineer.**
This project is a learning project first.

Working agreements (follow them strictly):

1. **Ivan writes the core code himself, by copy-writing** (since 2026-12-13). Files marked "Ivan writes"
   (or [Ivan]) in `docs/plan.md` are his. For those: explain the concept first, then show the code in chat
   in small pieces, explaining each new piece of syntax, the C# equivalent and the best practice. Ivan types
   it into the file himself; review what he typed and explain errors. Do not write those files directly.
   Scaffolding, boilerplate, manifests, plotting and glue code are fine for you to write.
2. **Small steps.** One concept or one component at a time. Say exactly which command to run and where
   (Windows PowerShell, `ml-lab` container, a k3s node, or the Proxmox host).
3. **Explain the why** behind every command and design choice. Repeat explanations of concepts that
   come up again; repetition is intended.
4. **Discussion time is part of the plan.** About a quarter of each session is for his questions.
   Don't rush past them to finish a task.
5. **Claude commits and pushes** with Conventional Commits messages (`docs:`, `feat:`, `fix:`, `chore:`,
   `ci:`), one commit per finished step. Files marked "Ivan writes" are committed only after Ivan has
   reviewed them. (Changed on 2026-12-12; before that Ivan made all commits.)
6. **Research before pinning versions.** Check the current release of any tool, image, chart or library
   before writing it into a file. Things changed after your training data.
7. **Empirical over theoretical.** Ivan tests limits directly and has caught wrong theoretical claims
   before. Say when something is an assumption, and propose a quick test.
8. **Scope discipline.** New ideas go to the "Parking lot" in `docs/plan.md`, not into the current phase.
   If a phase takes twice its estimate, stop and propose cuts (cut order is in the plan).
9. **Document at the end of every phase** (procedure below). Do not start the next phase until the
   phase note exists.

## Repo layout (target; created in Phase 0)

```
.
├── CLAUDE.md
├── CLAUDE.local.md             # gitignored: IPs, container IDs, host specifics (Claude Code loads it)
├── CLAUDE.local.example.md     # committed template for CLAUDE.local.md
├── README.md
├── go.mod                      # Go module at the repo root
├── cmd/
│   ├── featurize/              # raw dataset or log -> feature CSV (offline)
│   ├── trafficgen/             # benign traffic generator for Juice Shop
│   └── tailer/                 # live/replay detector: logs -> features -> model -> windows -> metrics
├── internal/
│   ├── schema/                 # common Request struct
│   ├── parse/                  # csic, srbh, traefik parsers
│   ├── features/               # feature extraction (Ivan writes)
│   └── window/                 # window aggregation + window model (Ivan writes)
├── ml/                         # Python project (uv)
│   ├── pyproject.toml
│   ├── notebooks/              # thin; logic lives in src/
│   ├── src/detector_ml/        # train.py, evaluate.py, serve.py
│   └── tests/
├── deploy/                     # k8s manifests for the lab (synced by Argo CD from homelab-k8s)
├── images/                     # Dockerfiles: trafficgen, attack-tools (D42), model-service (D47)
├── docs/
│   ├── plan.md                 # phases, tasks, estimates, cut order, parking lot
│   ├── decisions.md            # numbered decisions (D1, D2, ...)
│   ├── datasets.md             # sources, licenses, gotchas, citations
│   ├── features.md             # feature list + schema version (Phase 2)
│   ├── lessons-learned.md      # incidents: symptom, root cause, fix, prevention
│   └── phases/                 # one note per phase: P0-setup.md, P1-nslkdd.md, ...
├── reports/                    # results.md, figures, results.json
├── data/                       # gitignored: raw/, processed/, lab/
└── models/                     # gitignored: exported models
```

## Common commands

```bash
# Go (repo root)
go test ./...
go vet ./...
go run ./cmd/featurize --help

# Python (ml/)
cd ml && uv sync
uv run pytest
uv run python -m detector_ml.train --help

# GPU check (in ml-lab): must list sm_120
uv run python -c "import torch; print(torch.__version__, torch.cuda.is_available(), torch.cuda.get_arch_list())"
```

Before saying something is done, run the relevant tests (`go test ./...`, `go vet ./...`, `uv run pytest`).

## Environment (public summary)

Exact IPs, container IDs, node names, local paths and host-specific gotchas are in **`CLAUDE.local.md`**.
It is gitignored; Claude Code loads it automatically after this file. If it's missing (fresh clone, other
machine, worktree), ask Ivan for it instead of guessing. `CLAUDE.local.example.md` shows its shape.
Agents other than Claude Code must read `CLAUDE.local.md` explicitly.

**The cluster is documented in Ivan's public `homelab-k8s` repo** (github.com/ivanwe2/homelab-k8s):
what runs there, why, the decisions behind it, and lessons learned. For any cluster work, read its
README, `docs/decisions.md` and `docs/lessons-learned.md` from the local clone (path in
`CLAUDE.local.md`) instead of assuming. Changes to that repo go through pull requests that Ivan makes.

- **Host:** one Proxmox VE machine. Ryzen 9 9950X, 32 GB RAM, 2x RTX 5060 Ti 16 GB (Blackwell, sm_120).
  Gaming means a bare-metal Windows boot, which takes the whole stack offline.
- **LLM container:** llama.cpp behind llama-swap, using both GPUs, with almost no VRAM left free.
  **Before any GPU training, unload its model** (Ivan has approved this). This project does not use the
  LLM (D5).
- **ml-lab:** the training LXC (created in P0). It shares both GPUs with the LLM container through device
  nodes. No VFIO. Ivan works in it via VS Code Remote SSH from Windows.
- **k3s:** 3 small VMs (2 vCPU / 4 GB each), managed by Argo CD from `homelab-k8s`.
  - **Git is the source of truth: no `kubectl apply` by hand except to debug.** Validate with
    `kubectl apply --dry-run=server` first.
  - Sealed Secrets, cert-manager with a homelab CA, Traefik (2 replicas via the HelmChartConfig
    `traefik-config`), kube-prometheus-stack, local-path storage, CloudNativePG, Tailscale operator.
  - Node RAM is small: keep lab workloads light and always set requests and limits.

## Hard rules

- **Attack tools run only against the lab target** (Juice Shop in the `attack-lab` namespace).
  Never against Nextcloud, other homelab services, or anything on the internet.
  Juice Shop is LAN-only; never expose it through Tailscale Funnel or a public ingress.
- **No homelab specifics in committed files.** IPs, hostnames, container IDs, local paths and network
  ranges live only in `CLAUDE.local.md`. Committed files use placeholders or environment variables.
  One exception (D36): hostnames under `.homelab.internal` (e.g. the Juice Shop Ingress host), because Argo CD
  deploys from Git; they are already public in `homelab-k8s` and resolve only through Ivan's hosts file.
- **No secrets in the repo.** Never commit the llama-swap API key, Tailscale URLs, kubeconfigs, or
  Sealed Secrets keys. Use environment variables.
- **No datasets and no models in Git.** `data/` and `models/` are gitignored. Datasets come from download
  scripts with checksums (licenses and citations are in `docs/datasets.md`). Models bigger than a few MB
  go to GitHub Releases or the Hugging Face Hub, never into Git.
- **Features use only access-log fields:** method, path and query (D7). No request bodies, no response
  fields (status or message in SR-BH leak the label), and no User-Agent (D8).
  Labels and source markers must never become features.
- **Feature parity:** Go is the only implementation of feature extraction (D6). Python never re-implements
  features. The featurizer writes `features.json` (ordered names + schema version); the model stores it,
  and the model service rejects mismatched versions.
- **Evaluation:**
  - Report precision, recall, F1, PR-AUC and FPR at a fixed recall, never accuracy alone.
  - Remove duplicates before splitting.
  - Split by time or by run where possible.
  - Fix random seeds and log library versions.

## End-of-phase documentation (every phase, 30-45 min, planned in the estimates)

1. Create `docs/phases/P<n>-<name>.md` with these sections:
   - **Goal and outcome** (2-3 lines)
   - **What was built** (files, how to run it, exact commands)
   - **Decisions** (reference D-numbers; add new ones to `docs/decisions.md`)
   - **Results** (numbers, tables, figures in `reports/`)
   - **What broke and why** (each real incident also goes into `docs/lessons-learned.md`)
   - **Concepts learned**: Ivan writes this section himself, in his own words. Prompt him with questions
     instead of writing it for him.
   - **Open questions and parked ideas**
   - **Handoff:** what the next phase needs to know
2. Update `docs/decisions.md`, `docs/lessons-learned.md`, the phase table in `docs/plan.md`
   (tick it, note actual sessions), and the status table in `README.md`.
   New homelab specifics (an IP, a container ID) go into `CLAUDE.local.md`, not the phase note.
3. Draft from the session; Ivan reviews and edits; Claude commits.

## Session shape

1. **Recap (about 10 min):** read the plan and the newest phase note; state today's goal and steps.
2. **Concept primer** before any new concept (goroutines, client-go, TabularPandas, calibration, ...).
3. **Build in small steps.** Ivan writes the "Ivan writes" parts; you review.
4. **Discussion slot (about a quarter of the session):** the topics listed for the phase plus Ivan's questions.
5. **Close:** what is done, what is next, the commits made.

## Out of scope (do not start these; see the Parking lot)

- LLMs in the detection path
- Rust
- A GPU node in k3s (planned for January)
- Moving llama.cpp into k8s
- A raw-request text model
- Alertmanager routing
- ONNX / all-Go inference
