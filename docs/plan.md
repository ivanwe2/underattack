# Plan: web-app attack detector (АГДИН + ПАКП)

Status: planned 2026-12-10. Target: done by 2026-12-31.
Working repo name: `attack-detector` (rename freely).

## 1. Goal

Build and evaluate a detector that reads web-server access logs and reports the probability that an app is
under attack. The project should:

- Satisfy **АГДИН**: a classifier trained with fastai on a dataset, using the course's tabular workflow
  (lessons 5-6, book chapter 9).
- Satisfy **ПАКП**: a security-focused detector with a threat model, attack lab, and honest evaluation of
  false positives and blind spots.
- Be a **portfolio project** for a Go-engineer career: Go services on the critical path, a clear README,
  reproducible results.
- Teach: Go (concurrency, streaming, client-go, Prometheus instrumentation, testing), fastai tabular
  modelling, and ML evaluation.

**Headline result we're aiming for:** "A model trained on public datasets scored X on them, dropped to Y on
traffic from my own lab, and recovered to Z after adding N% lab data. Brute force was invisible per request
but caught at the window level."

## 2. Architecture

```
            OFFLINE (training)                                  ONLINE (lab / live)

 CSIC 2010 ─┐                                         Traefik pods (JSON access log on stdout)
 SR-BH 2020 ┼─> Go featurize ─> features.csv.gz              │  client-go log stream (2 pods, fan-in)
 lab logs  ─┘   (internal/features)   │                      ▼
                                      ▼               Go tailer: parse -> internal/features (same code)
                          Python (ml/): fastai                │  batches of feature vectors
                          tabular_learner + RF                ▼
                          calibrate, export ──────────> Python model service (FastAPI): p(attack) per request
                          model + features.json               │
                                                              ▼
                                                      Go tailer: 1-min windows (per app, per client)
                                                      window model (logistic regression, coefficients JSON)
                                                              │
                                                              ▼
                                                      Prometheus metrics -> Grafana panel
```

**Languages:**
- **Go** owns feature extraction, traffic generation, log streaming, windowing and metrics.
- **Python** owns training, evaluation and model serving, because fastai is Python-only.
- **YAML** for the lab manifests (synced by Argo CD).

## 3. Scope

**In:**
- fastai warm-up on the corrected CIC-IDS2017 (split by day, unseen attack types in test) (D23; the NSL-KDD
  reference run was cut, D24)
- Go featurizer
- Public-data training and evaluation
- Juice Shop lab
- Go traffic generator
- Attack Jobs
- Labeled lab dataset
- Lab evaluation and retraining
- Model service
- Go tailer with Prometheus and Grafana
- Per-phase docs and README

**Out:** see the Parking lot (section 9). Decisions behind the scope are in `docs/decisions.md`.

## 4. Budget and calendar

- About 14 sessions of 2-3 h over three weeks (about 4-5 sessions a week over the holidays).
- About a quarter of each build session is reserved for discussion.
- Each phase ends with a 30-45 min documentation block. P4 shares its block with P5, and P7 with P8.

| Week | Dates | Phases | Sessions (incl. docs) |
|---|---|---|---|
| 1 | Fri 11 – Thu 17 Dec | P0, P1, P2 | 4.75 |
| 2 | Fri 18 – Thu 24 Dec | P3, P4, P5 | 4.75 |
| 3 | Fri 25 – Thu 31 Dec | P6, P7, P8, P9 | 4.75 |

Total: about 14 sessions.

**Checkpoint, Thu 24 Dec:** if P5 isn't finished, apply cuts 1 and 2 (section 8) immediately.

## 5. Phase table

| # | Phase | Est. sessions (incl. docs) | Tier | Status | Actual |
|---|---|---|---|---|---|
| P0 | Setup: ml-lab, repo, GPU check, downloads | 1.25 | Must | ☑ | 2 (12–13 Dec) |
| P1 | fastai warm-up on corrected CIC-IDS2017 (NSL-KDD reference cut, D24) | 1.5 | Must (cut 4) | ☑ | 2 (13 Dec) |
| P2 | Go featurizer + dataset parsers | 2.25 | Must | ☑ | 2 (13–14 Dec) |
| P3 | Train and evaluate on public data | 2.5 (was 1.75; D22, D28) | Must | ☑ | 3 (14–15 Dec) |
| P4 | Lab target on k3s (Juice Shop, Traefik JSON logs) | 0.75 | Must | ☑ | 1 (15–16 Dec) |
| P5 | Go traffic generator + attack Jobs → lab dataset | 2.25 | Must | ☑ | 2.5 (16–17 Dec) |
| P6 | Evaluate on lab data, retrain | 1.25 | Must | ☑ | 1 (18 Dec) |
| P7 | Model service | 0.5 | Should (cut 2) | ☑ | 0.5 (18–19 Dec) |
| P8 | Go tailer, windows, Prometheus, Grafana | 2.25 | Should (cuts 1, 3) | ☑ | 2 (19–20 Dec) |
| P9 | Wrap-up: README, results, report outline | 0.75 | Must | ☑ | 1 (21–22 Dec) |
| P10 | Teardown after the presentation: archive, then remove the lab and retire ml-lab | 0.5 (outside the December budget) | Must | ☐ | |

---

## 6. Phases in detail

Each phase lists:
- **Goal**
- **Steps**, each tagged with an owner:
  - **[Claude]**: Claude scaffolds and explains.
  - **[Ivan]**: Ivan writes the code; Claude reviews.
  - **[Together]**: decided or run jointly.
- **Discussion topics**
- **Done when**
- **Document**

### P0: Setup (1.25 sessions)

**Goal:** a reproducible dev environment with a working GPU, an empty repo skeleton, and the datasets on disk.

1. **[Together] Create `ml-lab` LXC on Proxmox.**
   - **Pick IDs:** check `pct list` and `qm list` for the next free CT ID, and pick a free static IP in
     the static range (see `CLAUDE.local.md`; check with `ping` and `arp`). Record both in
     `CLAUDE.local.md`.
   - **Disk:** check thin-pool headroom first with `lvs` (see the disk note in `CLAUDE.local.md`).
     40 GB is enough: PyTorch with its CUDA libraries is several GB, and the datasets are under 1 GB.
   - **Size:** Debian 13, 8 vCPU, 8 GB RAM (raise later if needed; the host has 32 GB shared with k3s and
     the LLM container).
   - **GPU:** copy the LLM container's GPU device entries (`dev0:` ... syntax; the config path is in
     `CLAUDE.local.md`), placed above any snapshot marker. Install the same NVIDIA driver version as the
     host, userspace only (replicate the LLM container's method).
   - **Check:** `nvidia-smi` shows both GPUs inside the container.
2. **[Claude] Explain** LXC GPU sharing (device nodes, host kernel driver) vs VFIO passthrough, and why
   both containers can see the GPUs but must not both fill VRAM.
3. **[Together] Tooling in ml-lab:**
   - `uv`
   - Python 3.12
   - current stable Go (check go.dev)
   - git, `kubectl` with a copied kubeconfig
   - VS Code Remote SSH from Windows
4. **[Claude] Repo skeleton** as in CLAUDE.md:
   - `go mod init github.com/ivanwe2/<repo>`
   - `ml/pyproject.toml` with pinned fastai 2.8.x and a PyTorch CUDA 12.8+ (or 13.x) wheel index
   - `.gitignore` is already in the starter (`CLAUDE.local.md`, `data/`, `models/`, `.venv/`, kubeconfigs,
     `.env`). Check `git check-ignore -v CLAUDE.local.md` before the first commit.
   - Clone `homelab-k8s` next to this repo and launch Claude Code with `claude --add-dir ../homelab-k8s`
   - empty `docs/` files, `README.md` with a status table
   - a trivial test in Go and in Python
   - a GitHub Actions workflow running `go test`, `go vet` and `pytest`
5. **[Together] GPU check:**
   - Unload the llama-swap model.
   - Run the torch check from CLAUDE.md; `sm_120` must be in the arch list.
   - Run a 10-second matmul on `cuda:0` and `cuda:1`.
6. **[Claude] Download script** `scripts/download_datasets.sh`:
   - Fetches NSL-KDD, CSIC 2010 and SR-BH 2020 into `data/raw/` and writes SHA-256 checksums.
   - Sources are in `docs/datasets.md`; record the exact mirror and version used.
7. **[Ivan]** creates the public GitHub repo and makes the first commit.

**Discussion topics:**
- why uv and lockfiles
- Go module layout (`cmd/` vs `internal/`, why `internal/` is not importable from outside)
- monorepo with two toolchains

**Done when:**
- CI is green.
- The GPU check passes on both GPUs.
- All three datasets are in `data/raw/` with checksums recorded.

**Document:** `docs/phases/P0-setup.md` (include the exact LXC config and driver steps; they're
re-usable for the January GPU-node work).

### P1: fastai warm-up on the corrected CIC-IDS2017 (1.5 sessions)

**Goal:** learn the fastai tabular workflow on modern, real data, with honest evaluation, and get baseline
numbers to cite. Data choice: D23 (the corrected CIC-IDS2017, split by day so the test holds unseen attack
types; NSL-KDD as a reference run, later cut by D24; it supersedes D21, which picked UWF-ZeekData24). Step 0 was added on
2026-12-13 at Ivan's request: check data quality before training.

**Step 0: data quality review (about 0.25 session)**
- 0a. **[Together]** Review candidate datasets and decide (done: D21, D22; D21 revised as D23 after 0b).
- 0b. **[Claude]** Download UWF-ZeekData24 and inspect it before trusting it:
  - columns and types, size, time range;
  - class balance per ATT&CK tactic;
  - duplicates;
  - leakage candidates (IP addresses, ports, `uid`, timestamps).

  Then add it to `scripts/download_datasets.sh` with checksums, and fill in `docs/datasets.md`. If the
  data looks poor, fall back and record why. (Done: UWF-ZeekData24 failed the shortcut test; the
  corrected CIC-IDS2017 was checked as the fallback and chosen, D23.)
- 0c. **[Ivan]** Request Biblio-US17 through the repository's request form (needed for P3, not for P1).
- 0d. **[Claude]** Add ModSecurity 30-day 2025 to the download script (checked against Zenodo's MD5).

**Steps**
1. **[Claude] Concept primer** (20 min):
   - TabularPandas and its procs (Categorify, FillMissing, Normalize)
   - categorical embeddings
   - `tabular_learner`, `lr_find`, `fit_one_cycle`
   - why random forests are a strong tabular baseline
   - **leakage and shortcuts:** why an IP-address column would score about 99% and mean nothing; the
     UWF-ZeekData24 demo (a one-question tree at 97.5%, P1 step 0b)

   Reference: course lessons 5 and 6; fastbook chapter 9.
2. **[Claude] Notebook setup:**
   - add `ipykernel` and declare `scikit-learn` directly (both via `uv add`), then re-lock;
   - install the VS Code Jupyter extension in ml-lab and pick `ml/.venv` as the kernel;
   - set a rule on whether notebook outputs are committed.
Steps 3–6 and 9 are **[Together]** since 2026-12-13, at Ivan's request (Python isn't his main language):
Claude writes the notebook cells with explanations and C# comparisons, Ivan runs them, makes the
decisions, does the small "try it" exercises and answers the questions in the notebook. The Go code
from P2 on stays "Ivan writes".

3. **[Together] `ml/notebooks/01_warmup.ipynb`, load and clean:**
   - load the five day files from the zip with explicit types;
   - relabel "Attempted" flows as benign (the authors' advice);
   - drop identifier columns (`id`, `Flow ID`, IPs, ports, `Timestamp`) and say why each one goes;
   - dedupe (about 18% exact duplicates);
   - build a binary label and keep the attack type.
4. **[Together] Two splits, both explicit** (`valid_idx` / `splits=`, L5):
   - **random** (stratified), to see the "99%" number;
   - **by day:** train and validate on Mon–Wed (benign, FTP/SSH brute force, the DoS family), test on
     Thu–Fri (port scans, DDoS, botnet, web attacks, infiltration: all unseen in training). Validation is
     a held-out part of Mon–Wed.

   Record the row counts after each step.
5. **[Together] Random forest baseline** (scikit-learn). Use feature importance as a leakage check: if one
   column explains everything, find out why before going on.
6. **[Together] `tabular_learner`:** `lr_find`, `fit_one_cycle`, embeddings for the categorical columns. Same
   split as the random forest.
   - **6b. `Dst Port` experiment** (Ivan chose it, 2026-12-13): add `Dst Port` back as a categorical with
     an embedding, on the same rows, and compare both splits with and without it. Shows what an
     embedding learns about services, and whether the port is a shortcut.
7. **[Together] Evaluation** (CLAUDE.md rules): precision, recall, F1, PR-AUC, FPR at a fixed recall, and
   a confusion matrix per tactic. Random forest vs neural net.
8. **[Together] Training time on CPU vs GPU, measured** (unload the LLM container's model first). The
   prediction to test: a small tabular net gains little from the GPU.
9. **Cut on 2026-12-13 (D24).** ~~**[Together] NSL-KDD reference run:**~~ the same notebook steps on KDDTrain+ / KDDTest+ (the official test
   file, no random split).
   - Map attack names to binary and to 5 classes (normal, DoS, Probe, R2L, U2R).
   - Drop the difficulty column.
   - Explain why R2L/U2R are weak: few training examples, and KDDTest+ contains attack types that are
     absent from training.

   Cut first if P1 runs long. Cut: its lessons are covered by the by-day split (D24).

**Discussion topics:**
- why accuracy misleads on imbalanced data
- leakage and "design smells" in benchmark datasets (Flood et al. 2024)
- random vs time-based splits
- why simulated data (NSL-KDD) scores too well, and what the KDD'99 duplicate problem was

**Done when:** `reports/results.md` has the CIC-IDS2017 table for both splits, and the notebook runs top to
bottom. (The NSL-KDD reference numbers were dropped with step 9, D24.)

**Document:** `docs/phases/P1-warmup.md`. "Concepts learned" matters most here (fastai vocabulary).

### P2: Go featurizer + dataset parsers (2.25 sessions)

**Goal:** one Go implementation that turns any request source into the same feature vector. It is used
offline now and online in P8.

**How the Go code is written (Ivan, 2026-12-13): copy-writing.** For steps marked [Ivan], Claude shows the code
in chat in small pieces, each with the new syntax, the C# equivalent and the best practice behind it. Ivan types
it into the file himself, runs the tests, and Claude reviews what he typed. [Claude] steps are boilerplate that
Claude writes directly. Standard library only.

**Sessions:** (1) primer part 1, schema, parsers, a parse of every real file; (2) primer part 2,
`internal/features` with its tests and benchmark; (3) `cmd/featurize`, full runs, `docs/features.md`, phase docs.

**As built (2026-12-14, done in 2 sessions):** see `docs/phases/P2-featurizer.md` and `docs/features.md`. Differences from the list below: `Label` is a named type whose zero value is unknown; `Extract` takes only method, path and query (D7 enforced by the compiler); schema v1 has 37 features (D26), adding path entropy, command keywords `$(`, `/bin/`, `cmd.exe`, `wget`, `curl` (the plan's `;`, `|` and backtick are single-character counts), suspicious extensions and dotfiles.

1. **[Claude] Concept primer:**
   - Go packages and `internal/`
   - structs and interfaces
   - `bufio.Scanner`, `encoding/csv`, `net/url`
   - table-driven tests, golden files, `go test -bench`
2. **[Ivan] Common schema** in `internal/schema`:
   ```go
   type Request struct {
       Time       time.Time // zero if unknown
       Client     string    // IP or source id
       Method     string
       Path       string    // raw, not decoded; internal/features decodes
       Query      string    // raw query string, without '?'
       Status     int       // 0 if unknown; NOT a model feature (window layer only)
       HasBody    bool      // the request carried a body; NOT a feature (D7, D25)
       Label      int       // 0 benign, 1 attack, -1 unknown
       AttackType string    // dataset-specific class, optional
       Source     string    // dataset name or lab source id
   }
   ```
3. **Parsers**, each with golden-file tests, implementing a `Parser` interface
   (`Parse(r io.Reader) iter.Seq2[schema.Request, error]`). Paths and queries stay raw: split with
   `strings.Cut`, not `url.Parse`, which decodes, normalizes and rejects broken escapes.
   - **[Ivan] `internal/parse/csic`:** the raw HTTP request text files. Take the method plus path and query
     from the request line. Bodies are skipped, but `HasBody` is set (D25). `Source` names the file
     (`csic-train-normal`, `csic-test-normal`, `csic-test-anomalous`).
   - **[Claude] `internal/parse/srbh`:** CSV. Keep method/path/query and the label columns; drop all response
     fields (leakage, D7).
   - **[Claude] `internal/parse/traefik`:** JSON access-log lines. Used in P5; stub it now with a test fixture.
   - **[Together]** Parse every real file and compare the counts with `docs/datasets.md`.
   - Test fixtures are small samples written by us in each format, never copied dataset rows.
4. **[Ivan] `internal/features`**, the core of the project:
   - **Decoding:** URL-decode once and count double encodings separately.
   - **Lengths:** path, query, total; number of parameters; path depth.
   - **Character classes:** counts and ratios of digits, uppercase, non-alphanumerics, and specific
     characters (`' " < > ; ( ) % = & | \``), plus percent-encoded sequences.
   - **Entropy:** Shannon entropy of the query.
   - **Keyword hits** (case-insensitive, after decoding):
     - SQL: `union`, `select`, `or 1=1`, `sleep(`, `--`, `/*`
     - XSS: `<script`, `onerror=`, `javascript:`, `<iframe`
     - traversal: `../`, `/etc/passwd`, `win.ini`
     - command: `;`, `|`, backticks, `$(`
   - **Method:** one-hot (GET, POST, PUT, DELETE, other).
   - **Determinism:** same input, same output; no maps iterated in output order.
   - Write `features.json` with ordered names and a `schema_version`.
   - Claude shows the signatures, the table-driven tests and the code piece by piece; Ivan types them.
5. **[Claude] `cmd/featurize`:** subcommands per source (`csic`, `srbh`, `traefik`), writing
   `data/processed/<source>.features.csv.gz` with label columns at the end.
6. **[Together]** Benchmark the featurizer on SR-BH (`go test -bench` plus a full-file timing) and record it.
7. **[Claude]** Write `docs/features.md`: every feature with a one-line rationale and the attack class it
   targets.

**Discussion topics:**
- interfaces in Go vs C#
- error handling style
- why one feature implementation matters (training-serving skew)
- which features are easy for an attacker to evade (ПАКП material)

**Done when:**
- Feature files exist for CSIC and SR-BH.
- `go test ./...` and `go vet ./...` are green.
- `docs/features.md` and `features.json` exist.

**Document:** `docs/phases/P2-featurizer.md`.

### P3: Train and evaluate on public data (1.75 sessions)

**Detailed plan:** `docs/phases/P3-public-training.md` (2026-12-14), with decisions D27–D29. The estimate grew to 2.5 sessions with the SR-BH label audit and the ModSecurity recall test (D22). The list below is the original outline.

**Goal:** the best per-request model on public data, with honest metrics and a cross-dataset result.

1. **[Claude] Concept primer:**
   - dedupe-then-split
   - stratified vs time splits
   - PR-AUC
   - choosing a threshold
   - calibration (reliability diagram; temperature scaling for the NN, isotonic for the RF)
2. **[Together] Splits:**
   - **CSIC:** its official training file has only normal traffic (it was built for anomaly detection).
     Combine all files, dedupe, then do a stratified 80/20 split.
   - **SR-BH:** dedupe; split by day if a timestamp column exists (verify in P2), otherwise stratified.
   - Record row counts after each step.
3. **[Ivan] `ml/src/detector_ml/train.py`** (command-line program with a YAML/CLI config):
   - Load the feature CSV and build TabularPandas (all features continuous, plus the method one-hot).
   - Train a random forest and `tabular_learner`.
   - Save each model with `features.json` and library versions into `models/<name>/`.
4. **[Claude] `evaluate.py`:** metrics table, PR curve, reliability diagram, results in
   `reports/results.json` and `reports/results.md`.
5. **[Together] Experiments:**
   - train CSIC → test CSIC
   - train SR-BH → test SR-BH
   - train CSIC → test SR-BH
   - train SR-BH → test CSIC
   - train both → test each

   Optional: SR-BH attack-type (CAPEC) multi-class.
6. **[Together]** Pick the model for the lab (expected: the RF or NN trained on both) and calibrate it.
7. **[Claude]** A `Dockerfile` for training, so the same image can run as a k8s GPU Job in January (D14).
   Build only; no cluster work.

**Discussion topics:**
- why cross-dataset scores drop (dataset artifacts, different apps)
- false-positive cost in a SOC
- what calibration means for "% probability"

**Done when:**
- The results table covers all five experiments.
- The chosen model is exported with `features.json`.
- CPU vs GPU training time is recorded.

**Document:** `docs/phases/P3-public-training.md`.

### P4: Lab target on k3s (0.75 sessions; documented together with P5)

**Goal:** a deliberately vulnerable app reachable only on the LAN, with Traefik writing JSON access logs.

1. **[Claude] Manifests in `deploy/`:**
   - namespace `attack-lab`
   - OWASP Juice Shop Deployment (pinned image tag; resource requests and limits), Service, Ingress with a
     homelab-CA certificate (follow the hostname pattern used in homelab-k8s)
   - NetworkPolicy: Juice Shop gets no egress except DNS (k3s ships a network-policy controller)
2. **[Together] In homelab-k8s,** through a pull request (Git is the source of truth):
   - an Argo CD Application pointing at this repo's `deploy/` path
   - access logs enabled in the existing `traefik-config` HelmChartConfig: JSON format, default field mode
     keep, headers dropped except `User-Agent` (kept for analysis only, never a feature)

   Verify the Helm value names against the Traefik chart version k3s ships.
3. **[Together] Verify:**
   - **JSON fields:** a request produces a JSON line in `kubectl logs -n kube-system -l app.kubernetes.io/name=traefik`
     with `RequestMethod`, `RequestPath`, `DownstreamStatus`, `ClientHost`, `RequestHost`, `StartUTC`.
   - **Query string:** check whether `RequestPath` includes it (the docs are ambiguous). If it doesn't,
     configure query parameters to be logged.
   - **Client IP:** a pod calling Traefik's ClusterIP service (`traefik.kube-system.svc`) with the Juice
     Shop `Host` header shows up with its **pod IP** in `ClientHost`. This is how we label (D10).

**Discussion topics:**
- why an intentionally vulnerable app needs network isolation
- ingress vs Service traffic paths
- source-IP preservation (ClusterIP vs ServiceLB/NodePort)

**Done when:** Juice Shop loads on the LAN, JSON access-log lines appear, and the pod-IP check passes.

### P5: Go traffic generator + attack Jobs → lab dataset (2.25 sessions)

**Goal:** a labeled lab dataset of realistic benign traffic mixed with five attack types.

1. **[Claude] Concept primer:**
   - goroutines, channels, `sync.WaitGroup`
   - `context` cancellation and graceful shutdown
   - `net/http` client with cookie jar, `time.Ticker` rate limiting
   - `log/slog`
   - multi-stage Dockerfile to a static or distroless image
2. **[Ivan] `cmd/trafficgen`.** N virtual users (goroutines), each running randomized Juice Shop journeys:
   - **Journeys:** browse the product list, search (`/rest/products/search?q=...`), open a product,
     register/log in (`/rest/user/login`), add to basket, leave feedback.
   - **Hard benign queries:** apostrophes ("O'Neil"), hyphens, Cyrillic, long phrases. These measure false
     positives.
   - **Flags:** users, rate, duration, target base URL, Host header.
   - **Output:** per-user stats on shutdown.
   - **Target:** Traefik's ClusterIP service with the Juice Shop Host header (P4 check).
   - Image built by GitHub Actions to ghcr.io; runs as a Deployment or Job in `attack-lab`.
3. **[Claude] Attack Jobs in `deploy/attacks/`:**
   - **Image:** one pinned `attack-tools` image (for example based on `kalilinux/kali-rolling` with
     sqlmap, nikto, ffuf, hydra and curl), built by GitHub Actions.
   - **One Job per tool**, all targeting only the Juice Shop host via Traefik's ClusterIP service:

   | Job | Target | Visible in access log? |
   |---|---|---|
   | sqlmap | `q` parameter of the search endpoint | yes (query) |
   | nikto | whole app | yes (paths, many 404s) |
   | ffuf | directory and file fuzzing, small wordlist | yes (paths, 404 bursts) |
   | hydra | login brute force (POST) | per request: **no** (body). Window level: yes (401 rate) |
   | xss-replay | curl loop over an XSS payload list in the `q` parameter (list from a ConfigMap) | yes (query) |

4. **[Together] Run protocol:**

   | Run | Traffic | Length |
   |---|---|---|
   | A | benign only | 30 min |
   | B–F | benign + one attack tool each | 10–20 min each |
   | G | benign + all tools staggered | 20 min |

   - Before each run, record pod IP → source in `data/lab/<run>/sources.csv` (`kubectl get pod -o wide`).
   - Capture with `kubectl logs -f -n kube-system -l app.kubernetes.io/name=traefik --prefix --max-log-requests 2 > data/lab/<run>/traefik.log`.
5. **[Claude] `featurize traefik --sources sources.csv`:**
   - Filters the Juice Shop host, joins `ClientHost` to sources for labels, writes lab feature files.
   - Keeps run id and source as non-feature columns.
6. **[Together]** Dataset card in `docs/datasets.md`: counts per run and source, label method, known blind
   spots (POST bodies).

**Discussion topics:**
- concurrency patterns (worker pool vs one goroutine per user)
- backpressure and rate limiting
- why labels come from sources, not payload inspection
- ethics and legality of attack tooling (own lab only)

**Done when:**
- All runs are captured and labeled.
- Lab feature files exist.
- The dataset card is written.

**Document:** `docs/phases/P4-P5-lab.md`.

### P6: Evaluate on lab data and retrain (1.25 sessions)

**Goal:** the headline result.

1. **[Together]** Run the P3 model on all lab runs. Metrics overall and per tool.
2. **[Ivan] Error analysis:** the top false negatives per tool and the top false positives (are the hard
   benign queries flagged?).
3. **[Together] Retraining experiments:**
   - **Learning curve:** add 10%, 25% and 50% of lab runs to the training data. Test on held-out runs.
     **Split by run, never by row.** *(Changed by D45: run G repeats runs B–F, so attacks are split by feature
     vector.)*
   - **Leave-one-tool-out:** train without tool X, test on run X. Answers "does it generalize to an
     unseen attack tool?"
4. **[Claude]** Figures (learning curve, per-tool recall) and an updated `reports/results.md`.
5. **[Ivan]** Write the headline sentence into the README.

**Discussion topics:**
- domain shift
- what the hydra result says about per-request vs behavioral detection
- how an attacker would evade these features

**Done when:** results and figures are in `reports/` and the headline sentence is in the README.

**Document:** `docs/phases/P6-lab-eval.md`.

### P7: Model service (0.5 sessions; documented together with P8)

**Goal:** the chosen model served over HTTP inside the cluster. Detailed plan: `docs/phases/P7-P8-live.md`.

1. **[Claude] `ml/src/detector_ml/serve.py`** (FastAPI):
   - `POST /predict` takes a batch of feature vectors plus `schema_version` and returns `p_attack` per row.
   - `GET /healthz`.
   - Rejects a mismatched `schema_version`.
   - Loads the model from a mounted volume or from a URL at startup.
2. **[Claude]** Dockerfile (CPU), GitHub Actions build to ghcr.io, Deployment and Service in `attack-lab`
   with resource limits.
3. **[Together]** Test with `curl` using a feature row from the lab dataset.

**Done when:** the service is healthy in the cluster and returns probabilities that match offline
predictions for the same rows.

### P8: Go tailer, windows, Prometheus, Grafana (2.25 sessions)

**Goal:** a live P(under attack) in Grafana during an attack run.

**As built (2026-12-20), where it differs from the steps below:** three numbers per window instead of the list in step 3
(D50), a one-minute and a five-minute window (D51), per app only; Claude wrote `cmd/tailer`, Ivan `internal/window` (D54);
Traefik's pods are found through EndpointSlices, so the Role has no access to pod specs; metrics are named `underattack_*`.
Both "done when" items met: `docs/phases/P7-P8-live.md`.

1. **[Claude] Concept primer:**
   - client-go (in-cluster config, `Pods().GetLogs(...).Stream` with Follow)
   - RBAC (ServiceAccount, Role on `pods` and `pods/log` in kube-system)
   - the fan-in pattern
   - `prometheus/client_golang`
2. **[Ivan] `cmd/tailer`, live mode:**
   - Discover Traefik pods by label and stream each pod's logs in its own goroutine, fanning in to one
     channel.
   - Handle pod restarts (re-list or watch).
   - Parse with `internal/parse/traefik`, filter the Juice Shop host, compute features with
     `internal/features`.
   - Send batches (by size or every 1 s) to the model service.
3. **[Ivan] `internal/window`:**
   - Sliding 1-minute windows with a 10 s step, per app and per client.
   - Window features: request count and rate, mean/p95/max `p_attack`, count with `p_attack` above the
     threshold, 4xx ratio, 401 count on the login path, distinct paths.
4. **[Claude] Replay mode** `tailer --file traefik.log`: same pipeline from a saved log, writes window
   features plus labels to CSV. This is also the cut-3 fallback.
5. **[Together] Window model:**
   - Replay the lab runs and label each window as attack if it contains at least k attack requests.
   - Fit a logistic regression in Python on the window CSV and export the coefficients to JSON.
   - Go evaluates `sigmoid(w·x + b)` natively. That number is P(under attack).
6. **[Claude] Metrics and dashboard:**
   - **Metrics:**
     - `attackdetector_requests_total{verdict}`
     - `attackdetector_attack_probability{app}` (gauge)
     - `attackdetector_model_latency_seconds` (histogram)
     - `attackdetector_window_requests`
   - **Scraping:** a ServiceMonitor matching the kube-prometheus-stack selector used in homelab-k8s.
   - **Grafana:** a panel with a threshold line, provisioned as a dashboard ConfigMap.
7. **[Together] Demo run:** start trafficgen, then a sqlmap Job, and watch the panel. Record a GIF for
   the README.

**Discussion topics:**
- channel pipelines and backpressure
- what happens when the model service is slow (bounded queues, dropping vs blocking)
- metrics naming and cardinality (why not label by client IP)

**Done when:**
- The panel crosses the threshold within about 2 minutes of the sqlmap Job starting and falls back after
  it ends.
- Replay mode reproduces the window scores from a saved log.

**Document:** `docs/phases/P7-P8-live.md`.

### P9: Wrap-up (0.75 sessions)

1. **[Together] README:**
   - pitch and headline result
   - architecture diagram
   - results table and the Grafana GIF
   - "run it yourself" steps
   - responsible-use note
   - links to the phase notes
2. **[Claude]** Report outline for АГДИН / ПАКП built from the phase notes (the content mostly exists by
   now).
3. **[Ivan]** Tag `v1.0`.

**Done when:** a stranger could reproduce P1-P3 from the README alone.

### P10: Teardown (0.5 sessions, after the presentation; outside the December budget)

**When:** once the courses are graded and the live demo is no longer needed (added 2026-12-16, Ivan). Order
matters: some things exist only on ml-lab or in the cluster and can't be recreated, so **nothing is deleted before
step 1 is done and checked**.

1. **[Together] Preserve first:**
   - **Git:** both repos committed and pushed; nothing left only in ml-lab (`git status`, `git stash list`,
     `git log origin/main..HEAD`). Tag `v1.0` (P9) before anything else.
   - **The lab dataset `data/lab/` is the only copy that can't be recreated** (the public datasets come back from
     the download scripts and their checksums). Archive it as a GitHub Release asset and/or on the homelab's S3
     backup, with checksums. Before publishing, review it: no LAN addresses or other homelab specifics in the raw
     captures; pick a license.
   - **Models** (`models/`, gitignored): the P3 lab models, the P6 models and the window model go to the GitHub
     Release (CLAUDE.md: models bigger than a few MB never go into Git), with checksums.
   - **Demo evidence**, because the live demo disappears: the Grafana GIF or a short video, dashboard screenshots,
     the dashboard JSON (committed in P8), example tailer output. The README's portfolio story relies on these.
   - **Outside Git:** the `CLAUDE.local.md` backup in the claude.ai project; Claude Code's memory folder for this
     project, if it's still wanted.
   - **Check:** download the release assets on another machine and verify the checksums.
2. **[Together] Remove from the cluster, through `homelab-k8s` pull requests** (dry run and chart-schema check
   before merging, L15):
   - delete `apps/attack-lab.yaml` and the P7/P8 Applications (model service, tailer): Argo CD's finalizer deletes
     their resources. Argo CD doesn't delete a namespace it made with `CreateNamespace`, so `attack-lab` is
     deleted once by hand afterwards (to verify at the time);
   - `traefik-config`: remove the access-log block, the `lab` entry point and the `traefik-lab` Service. Decide
     whether to keep `asDefault` (keeps apps off the metrics entry point) and `failurePolicy: retry` (both useful
     on their own);
   - P8's monitoring objects (ServiceMonitor, dashboard, rules) if they live in `homelab-k8s`;
   - optional: prune cached lab images on the nodes; the Juice Shop line in the laptop's hosts file;
   - the lab images on ghcr.io: keep them public (cheap, keeps the project reproducible) or delete them.
3. **[Ivan] Retire ml-lab** (container ID and address in `CLAUDE.local.md`):
   - only after step 1's check;
   - revoke ml-lab's deploy key in the `underattack` repo settings (it has write access, and its purpose is gone);
   - stop and destroy the container on the Proxmox host (`pct destroy`): frees its disk on the nearly full thin
     pool, its memory and its share of the GPUs;
   - remove the `ml-lab` SSH alias on the laptop; mark the container ID and address as free in `CLAUDE.local.md`.

**Done when:** the release with the lab dataset, models and demo evidence is downloadable and verified, Argo CD
shows no lab Applications, Traefik writes no access logs, and ml-lab is gone.

---

## 7. What counts for which course

| АГДИН (deep learning) | ПАКП (security) |
|---|---|
| TabularPandas, `tabular_learner`, `lr_find`, `fit_one_cycle` | Threat model: attack classes mapped to OWASP Top 10 / CAPEC |
| Random forest baseline and feature importance | Lab with real attack tools; labeled dataset |
| Dedupe, splits, metrics, calibration | False positives on hard benign traffic; blind spots (POST bodies) |
| Cross-dataset generalization, learning curve | Evasion discussion (encodings); window-level detection of brute force |
| Model export and serving | Monitoring and alerting path (Prometheus, Grafana) |

## 8. Cut order (if behind)

1. The Grafana panel and dashboard. Metrics stay; check them in the Prometheus UI.
2. Model service in the cluster. Run it in ml-lab and point the tailer at it.
3. Live mode of the tailer. Replay mode only, which is still Go and still yields window results.
4. The P1 warm-up (first the NSL-KDD reference run, then CIC-IDS2017). *The NSL-KDD half was applied on
   2026-12-13 (D24).* Learn fastai directly on the HTTP
   features.

**Never cut:** the Go featurizer, the Go traffic generator, the lab dataset, P6 (headline result), and the
per-phase docs.

**Rule:** if a phase takes twice its estimate, stop and pick cuts before continuing.

## 9. Parking lot (not before 31 Dec)

- **GPU node in k3s** (January; start with a k3s agent in a privileged LXC sharing the GPUs, since VFIO
  passthrough of Blackwell cards is unreliable on current Proxmox). The P3 training image becomes its
  first GPU Job. Also relevant to the master's thesis (managing a GPU server on k8s).
- Moving llama.cpp from the LLM container into k8s.
- **All-Go inference:** export the per-request model to ONNX and run it from Go, removing Python from the
  live path.
- Rust (not aligned with the Go-engineer goal).
- A raw-request text model (course lesson 4 / book chapter 10).
- **Counters per attack type and per client** (Ivan, 2026-12-19): "3 failed logins or 2 injection attempts from one visitor
  within a rolling window", as fail2ban does. Per type it would also explain an alarm (the keyword features `kw_sql`, `kw_xss`,
  ... hint at the type). Not usable as an alarm in our lab: 6% of the normal minutes hold 2 or more flagged requests
  (`O'Neil`), and all simulated users share one address, so per-client numbers would look better than they are.
- Alertmanager routing (for example a "P(attack) > 0.8 for 2 min" alert to Telegram).
- An off-site copy of models and datasets in RustFS.
- SR-BH CAPEC multi-label classification.
- **Relabel the audited SR-BH probes as attacks** instead of removing them (D28). 87% of the network's E7 misses at
  5% false alarms are restricted-file probes (`/.git/...`, `/.env.save`), which the training data hardly shows as
  attacks. E7's labels come from ModSecurity, so it stays a fair test. **First experiment for P6** (Ivan, 2026-12-15).
  **Done in P6 (R1): it didn't help.** No better on the lab, and E7 recall fell (forest 50% → 37%; network 61% → 49%, within its seed spread).
- **A combined model** (average of the forest's and the network's ranks). On E7: 36% / 62% / 86% recall at 1% / 5% /
  10% of ordinary pages flagged, against 22 / 50 / 79 (forest) and 30 / 70 / 77 (network). Modest and mixed (P3).
- **Text-aware features** (for example hashed character n-grams computed in Go, feature schema v2), so the model sees
  names like `.env` rather than counts. The biggest model-side lever, but a new schema and a retrain of everything,
  and close to the raw-request text model above (P3).
- **Dependabot for GitHub Actions** (P0 step 4d): the actions are pinned to commit SHAs, which never
  update by themselves; a small `.github/dependabot.yml` would open pull requests for new versions.
- **actionlint** for the workflow files: catches expression and input mistakes that a YAML parse misses.
- **C compiler in ml-lab** (`sudo apt install build-essential`): only needed for `torch.compile` / Triton,
  which fastai tabular training doesn't use (P0 step 5).

## 10. Risks

| Risk | Mitigation |
|---|---|
| Christmas week eats sessions | Week 2 checkpoint; cut order |
| Host RAM pressure (k3s + LLM container + ml-lab on 32 GB) | ml-lab at 8 GB; keep the LLM model unloaded while training; watch `free -h` on the host |
| Pod IP labels break (source IP not preserved) | Verify in P4; fallback: run sources in separate time windows |
| Traefik log values differ from the docs (query string, header names) | Verify in P4 before writing the parser |
| The window model learns "not exactly 300 requests a minute" instead of attacks, because the lab's normal load never varies (found 2026-12-18) | Two more benign runs with a changing load before the window model is fitted (P8 plan, 3.1) |
| Dataset mirrors change or disappear | Record the exact mirror and checksums in P0 |
| Windows boot breaks k3s certificates | Known fix in the homelab-k8s gotchas |
