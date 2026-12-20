# P7 + P8: the live detector (model service, then the Go tailer and P(under attack))

**Status: P7 done** (18–19 Dec; D47–D49). **P8 done** (19–20 Dec; D50–D57). One note for both phases, as in `docs/plan.md`.

## The big picture

Until now the detector exists as files: a model that scores saved logs. After these two phases it runs.

```
someone opens Juice Shop ─> Traefik writes a log line
                              │  (P8) the Go tailer reads it and computes the 37 features
                              ▼
                    (P7) model service: "this request: 0.97"
                              │  (P8) the tailer looks at the last minute as a whole
                              ▼
                    P(under attack) = 0.99 ─> Prometheus ─> Grafana
```

**Why two levels?** The model judges one request. A login brute force is 60 perfectly normal logins a minute: no single
one is suspicious, the minute is. And one false alarm among 300 normal requests shouldn't alarm anybody.

## Goal and outcome

Goal: the detector running, not only scoring saved files: a model service in the cluster (P7), and a Go program that turns
Traefik's log into P(under attack) for the last minute and the last five minutes, live in Grafana (P8).

Outcome: both run in the cluster. On the test runs never used for training, the window models met all four success criteria
fixed beforehand (D53): every attack in run G noticed within 9 seconds, no alarm in 30 minutes of normal traffic with a changing
load (run I), 3 failed logins in a minute quiet and 10 an alarm. In a live demo run in the cluster, sqlmap raised the alarm
10 seconds after its first request, and the live scores matched the replay of the same run in every window.

## What was built

| What | Where | Who |
|---|---|---|
| Model service (FastAPI, `lab-fastai-v3` inside, refuses another feature schema) | `ml/src/detector_ml/serve.py`, `images/model-service/` | Claude |
| Window counting and the window models in Go | `internal/window/` (`window.go`, `buckets.go`, `model.go`) | **Ivan** |
| The tailer: `score` and `windows` (replay), `live` | `cmd/tailer/` | Claude, reviewed by Ivan (D54) |
| Lab labelling, shared by `featurize` and the tailer | `internal/parse/lab/` | Claude (moved from `cmd/featurize`) |
| Window-model training, the final test, the demo check | `ml/src/detector_ml/windows.py` | Claude |
| Manifests: model service, tailer, RBAC, NetworkPolicies, ServiceMonitor, dashboard | `deploy/detector/` | Claude; Argo CD Application in `homelab-k8s` by Ivan |
| Demo run J | `deploy/attack-lab/runs/j1/` | Claude, run with Ivan present |

```bash
# replay a captured run (ml-lab, repo root; the model service through kubectl port-forward on :8000)
go build -o bin/tailer ./cmd/tailer
bin/tailer score -run g1 -service http://localhost:8000          # -> data/processed/lab-g1.lab-fastai-v3.events.csv
bin/tailer windows -events data/processed/lab-g1.lab-fastai-v3.events.csv \
    -models deploy/detector/windows-lab-fastai-v3.json -out /tmp/g1-windows.csv
# the window models (ml/)
uv run python -m detector_ml.windows train --model lab-fastai-v3 --tailer ../bin/tailer
uv run python -m detector_ml.windows test  --model lab-fastai-v3 --tailer ../bin/tailer   # runs G and I: once (D53)
uv run python -m detector_ml.windows demo  --model lab-fastai-v3 --tailer ../bin/tailer   # live (Prometheus) vs replay
# live mode outside the cluster, for debugging
bin/tailer live -kubeconfig ~/.kube/config -models deploy/detector/windows-lab-fastai-v3.json \
    -service http://localhost:8000 -listen 127.0.0.1:9091
```

In the cluster: Grafana dashboard "underattack: is the lab under attack?" (`/d/underattack`); metrics `underattack_*`.

## Decisions

D46–D49 (P7: the network as the result, the release, the namespace, two benign runs), D50 (three numbers per window),
D51 (a one-minute and a five-minute window), D52 (labels from the most mistakes in normal traffic), D53 (success criteria
fixed before the test), D54 (Claude writes the tailer), D55 (mistyped logins in the training traffic), D56 (the window models
in Git), D57 (the tailer's API access by port).

## Results

**P7.** In the cluster, all 11,426 requests of run G get the offline scores (largest difference 4e-07, no verdict changed),
9 ms for a batch of 300, ten kinds of wrong input refused, 471 MiB of memory; only pods labelled as the tailer get in.

**P8, final test** (`reports/p8/windows-<model>.json`, `reports/p8/test-runs-<model>.png`):

| | `lab-fastai-v3` (the result) | `lab-fastai-v2` (never saw a lab attack) |
|---|---|---|
| Run G: each attack noticed after (sqlmap, nikto, ffuf, login, XSS) | 8, 9, 9, 9, 9 s | 8, 9, 9, 9, 9 s |
| Run I (30 min, changing load): windows with an alarm | **0 of 181** (highest P 0.07) | 0 of 181 (0.08) |
| 3 / 10 failed logins in a minute | 0.09 / 0.53 | 0.09 / 0.48 |
| D53 criteria met | **4 of 4** | 3 of 4 |
| Alarm falls back after the last attack | 1 min (one-minute window), 4.8 min (five-minute) | same |

Slowed-down attacks (run G's attacks laid over run I's traffic), share of the attack's windows with the alarm on, `v3`:
5× slower 69–99%, 10× slower 39–99%, 20× slower: sqlmap, XSS and nikto 0%, the login attack 52–83%, ffuf 97–99%.

**P8, demo run J in the cluster** (`reports/p8/demo-run-j.json`, `reports/p8/demo-run-j.png`): sqlmap raised the alarm 10 s
after its first request; the login attack moved the one-minute line over 0.5 after 12 s (the five-minute window still held
sqlmap, so the alarm was already on). All 121 windows: live counts and P identical to the replay of the capture. The tailer
peaked at 21 MiB and 0.002 CPU cores; a model call took 8 ms (p95); nothing dropped, no unreadable line.

## What broke and why

- **A success criterion failed on the model alone** (3 failed logins: P = 0.55), before the test runs were read. The
  training traffic had no failed logins at all, so the line between 0 and 59 a minute was left to chance. D55, L23.
- **Live and replay seemed 10 seconds apart** for some counts. They weren't: Prometheus runs two replicas that scrape at
  different moments, and each separate query could reach either. One query for all series: identical. L22.
- **My own slips, caught before they counted:** the window numbers were about to be recomputed in Python (against D6; Go
  now writes them); "login attack noticed after 2 s" in the demo was the earlier alarm still on (now reported separately).
- The tailer's first call to the model service was refused for a few seconds after it started, as k3s set up its new pod's
  network rules; the retry in `connect` covers it.
- ml-lab restarted at 21:45 UTC and emptied the scratch folder (tests waiting to be added); rewritten from the session.

## Concepts learned

*Ivan writes this section in his own words.* Prompts, from P7 and P8:
1. Why does the model service refuse another schema version, and where does the tailer check the same thing?
2. Why does `var c Counts` work without a constructor, while `Buckets` needs `NewBuckets`?
3. What would go wrong, silently, if `Add` had the receiver `(c Counts)` instead of `(c *Counts)`?
4. Why doesn't `b.counts[n].Add(e)` compile, and what is the same rule in C#?
5. In live mode, why do the buckets need no lock?
6. Why does the five-minute window catch slow attacks, and what does it cost on the dashboard?
7. Where does "5 attack requests" come from, and why not just pick a round number?
8. Why were the success criteria fixed before runs G and I were read? D55 changed the training after a criterion failed:
   why is that still a fair test, and what would have made it unfair?
9. At full speed v2 does almost as well as v3. Why, and where does the difference show?
10. Why EndpointSlices instead of listing the Traefik pods? What can the tailer's token do, and what not?
11. What did comparing live with replay prove, and what caused the 10-second shift?

## Open questions and parked ideas

- **Slow attacks get through:** at a twentieth of the speed, sqlmap, XSS and nikto aren't noticed. An honest limit for the
  report, and the evasion topic for ПАКП: going slowly works, at 20 times the attacker's time.
- **The mistyped-login rate is an assumption** (D55). A real site would measure how often its users fail to log in.
- **While the model service is down,** batches are dropped and counted, so P underestimates; the dashboard shows it. Holding
  them back would delay every window instead. Discussion topic.
- **Discussion slot not held yet** (P6 and P8): domain shift; per-request against behavioural detection; evasion; channel
  pipelines and backpressure; why metrics are not labelled by client IP (cardinality).
- **A demo GIF** for the README: Ivan's recording of the dashboard, if he made one; `reports/p8/demo-run-j.png` otherwise.
- Parked (`docs/plan.md`): counters per attack type and per client (Ivan's fail2ban idea); an alert rule.

## Handoff

- **P9:** the headline results are in `reports/results.md` (P6 per request, P8 per window) and the figures in `reports/p8/`.
  The README needs the two-level picture, the dashboard and the limits (login only through the window level, slow attacks).
- **Running in the cluster:** `attack-detector` (model service, tailer) and `attack-lab` (Juice Shop, no run). The tailer
  holds a Role in `kube-system`, deployed by the same Argo CD Application, so P10's deletion of the Application removes it.
- **Not in Git:** the scored requests and windows (`data/processed/`), the frozen window models' copies in `models/`.
  `deploy/detector/windows-lab-fastai-v3.json` is the one the cluster uses (sha256 `91d158d0...`).
- **A new per-request model** means: score the training runs with it, `windows train` (new cut-offs by D52), test once.

## P7 plan (2026-12-18)

### 1. What P7 delivers, and why

`lab-fastai-v3` behind a small HTTP service in the cluster: feature vectors in, scores out. The tailer is Go and the model
is Python (D12), so they need a border between them. It also is АГДИН's "model export and serving" part.

### 2. Who writes what

| Part | Who |
|---|---|
| `ml/src/detector_ml/serve.py` and tests, image, workflow, manifests | Claude, explained before each piece |
| The release with the model file, the `homelab-k8s` pull request, starting the image build | **Ivan** (GitHub, works from a phone) |
| The test with `curl`, the decisions in section 7 | together |

No Go from Ivan in P7; his part is P8.

### 3. Facts the design rests on (measured 2026-12-18)

| Fact | Value | Consequence |
|---|---|---|
| The CPU build of PyTorch gives the same scores | 11,426 requests of run G: largest difference 0.0, no verdict changes, 1 or 2 threads | Serve on the CPU; no GPU node needed (D14) |
| Speed | 2.4 ms for 1 request, 2.6 ms for 300, 3.2 ms for 1,000 | The time is overhead per call, not per request: send batches. One replica is plenty (ffuf's peak is 20 requests a second) |
| Memory | 390 MB after loading, CPU build (the GPU build: 680 MB); 458 MB as a running service after 11,426 requests (step 1); start takes 3.3 s | Request 512 MiB, limit 768 MiB; fits on either worker |
| Size | the Python environment is 1.3 GB, 744 MB of it PyTorch | Run on a worker (39 GB free), never on the control plane (9 GB free) |
| The model file is safe to publish | 0.36 MB; 0 rows of data inside; no paths, names or addresses; trained on CSIC, SR-BH (CC0) and our lab, not on Biblio-US17 | Decision 7.1 |
| ml-lab can't create a GitHub release | it has a deploy key for Git only, and no `gh` | Ivan uploads the file |
| Library versions | FastAPI 0.168.3 is one day old, its Starlette came out today | Pin the newest versions that are at least a week old |

### 4. Design

**The service** (`serve.py`):

| Endpoint | Does |
|---|---|
| `POST /predict` | `{"schema_version": "1", "rows": [[37 numbers], ...]}` → `{"model": "lab-fastai-v3", "threshold": 0.234, "p_attack": [...]}` |
| `GET /model` | name, schema version, the ordered feature names, the threshold. The tailer compares the names with its own at startup (D6) |
| `GET /healthz` | 200. The service starts listening only after the model gave the expected scores for a few known requests; if it doesn't, the program stops with an error |

- **Refuses instead of guessing:** another schema version → 409. A wrong number of features, negative numbers, NaN or
  infinity, no rows or more than 1,000 → 422. A model fed with shifted columns would still answer, only wrongly.
- **One prediction at a time** (a lock): a fastai Learner keeps state while it predicts, and FastAPI runs requests in
  parallel threads. At 3 ms a batch nobody waits.
- **The known requests:** the 11 invented ones of P2's golden test (a shop page, an SQL injection, `/.env`, ...). Go already
  writes their feature vectors to a file, and a Go test fails if the features ever change. Packing the model adds its
  scores for them; they are checked in the image build and at every start.

**The image** (`images/model-service/`): Python slim with the CPU build, non-root, read-only file system. The model is
fetched from the GitHub release while building, with its SHA-256 in the Dockerfile. That matters because the file is a
Python pickle: **loading it runs code from it**, so only the exact file we built may get in. Built by the existing
"Lab images" workflow, pushed to ghcr.io, referenced by digest (D42).

**In the cluster** (`deploy/detector/`, synced by Argo CD): one Deployment and one Service. No internet access, no
Kubernetes token, and only the tailer may connect (NetworkPolicy).

### 5. Steps

| # | Step | Who | Done when |
|---|---|---|---|
| 0 | Measure, write this plan | Claude | done |
| 1 | Known requests from Go, `serve.py`, tests | Claude | the tests pass, and the service gives the offline scores for all 11,426 requests of run G in ml-lab |
| 2 | The model release `model-lab-fastai-v3` | Claude packs it, **Ivan** uploads it | the download's checksum matches |
| 3 | Image, smoke test, workflow run | Claude; **Ivan** presses "Run workflow" | the image answers the known requests and is on ghcr.io |
| 4 | Manifests, Argo CD Application | Claude; **Ivan** opens the `homelab-k8s` pull request | dry run passes, Argo CD shows Healthy |
| 5 | Check in the cluster, then `curl` with Ivan | together | run G again gives the offline scores, through the cluster this time |

### 6. Checks

- Wrong schema version, 36 features, NaN and 1,001 rows are each refused, in the tests and in the cluster.
- From a pod in another namespace, the service can't be reached.
- Memory after the run G check is under the limit; no restarts.

### 7. Decisions for Ivan (both answered 2026-12-18, as recommended: D47, D48)

| # | Question | Options | Recommendation | Needed before |
|---|---|---|---|---|
| 7.1 | How does the model get into the cluster? | **public GitHub release, built into the image** / downloaded at every start / copied by hand to a volume | **Release and built in.** The running image then says exactly which model it is, and needs no internet. It makes the model public, which P10 plans anyway | step 2 |
| 7.2 | Where does the detector run? | in `attack-lab`, next to Juice Shop / **in its own namespace `attack-detector`** | **Its own.** P8's tailer gets a token that can read Traefik's logs; that shouldn't live beside an app that is vulnerable on purpose, and lab runs restart things there. Costs one `homelab-k8s` pull request | step 4 |

### 8. Risks and cuts

| Risk | Mitigation |
|---|---|
| The cluster step gets stuck | Cut 2 of `docs/plan.md`: run the service in ml-lab |
| A library update changes the scores | Versions locked in `uv.lock`; the known requests are checked at every start |
| P7 takes longer than one session | Stop and use cut 2 |

## P8 plan (step level, 2026-12-18)

### 1. What P8 delivers, and why

P(under attack) for the last minute, live in Grafana, from a Go program (`cmd/tailer`) that is mostly Ivan's. It is also the
only place where the login brute force can be caught.

### 2. Facts that already change the design (measured 2026-12-18 on the lab runs)

| Fact | Value | Consequence |
|---|---|---|
| **Normal traffic never varies** | exactly 300 requests in every full minute of every run (`-rate=5` is always the limit) | **A window model would learn "not 300 means attack"** and look perfect. A busy Monday would be an alarm. Decision 3.1 |
| Each tool has its own address; all 10 normal users share one | by design: labels come from the pod address (D10) | Scores per client would be too easy in the lab. The result that counts is per app; per client is only for looking |
| The login attack is visible in a minute | 44–59 login attempts a minute, against at most 6 from normal users | Count failed logins per minute |
| Attacks are short | sqlmap 2 minutes, XSS 2–3, login 3–4, ffuf 4–5, nikto 10–11 | Few independent windows. Report per attack: was it noticed, and after how long? |
| v3 trained on half of the lab's attacks | D46 | Report P8 with v3 (the result) and v2 (unknown tools) |

### 3. Decisions for Ivan (answered 2026-12-18, as recommended: D49)

| # | Question | Options | Recommendation |
|---|---|---|---|
| 3.1 | Normal traffic with a changing load | leave it and drop the request rate from the model / **record two more benign runs (quiet, busy, sudden peaks): one to train, one to test** | **Two runs, about 30 minutes each, no attack tools.** Dropping the rate isn't enough, because other counts follow it. Ivan has to be there for the runs |

### 4. Steps

| # | Step | Who |
|---|---|---|
| 0 | Finish this plan with Ivan: window features, how a window is labelled, what counts as success | together |
| 1 | Concept primer: goroutines, channels, context, fan-in; client-go and RBAC | Claude explains |
| 2 | `internal/window`: one-minute and five-minute windows every 10 seconds (D51) | **Ivan** (copy-writing), tests together |
| 3 | `cmd/tailer --file`: the pipeline from a saved log, calling the model service | **Ivan**; glue by Claude |
| 4 | Two benign runs with changing load (3.1); done 2026-12-18 by Claude | together |
| 5 | Window model: logistic regression in Python, coefficients to JSON, evaluated in Go; tested on run G and the second new run | together |
| 6 | Live mode: stream both Traefik pods, survive pod restarts | **Ivan** |
| 7 | Metrics, ServiceMonitor, Grafana panel | Claude |
| 8 | Demo run and GIF, documentation | together |

**Order on purpose:** the saved-log mode comes before the live mode. It gives the results even if live mode is cut (cut 3).

**Known traps for later:** the first Go dependencies add a `go.sum`, which the trafficgen image and the CI cache setting
don't expect yet. The tailer needs to reach the Kubernetes API; the NetworkPolicy has to allow it by port, because node
addresses don't belong in this repo.

### 5. Design (2026-12-19, after D50–D53)

```
log line ─> parse ─> 37 features ─> model service ─> Event ─> 10-second buckets ─> last 1 min ─┐
            (exists)  (exists)        (P7)          flagged?   (internal/window)     last 5 min ─┴─> the higher P
                                                    failed login?                                    ─> Prometheus
```

**`internal/window` (Ivan), no goroutines in it:**

| Piece | What | Why this way |
|---|---|---|
| W1 | `Event` (one scored request) and `Counts` (requests, flagged, failed logins, attacks) | Everything later is adding up `Counts` |
| W2 | `Buckets`: one `Counts` per 10 seconds; add an event, sum the last n buckets, forget old ones | Both windows are sums of the same buckets (6 and 30), so nothing is stored per request. Events from two Traefik pods may arrive out of order; each lands in its bucket by its own time |
| W3 | `Counts.Features()` and `Model` (weights from JSON, sigmoid); P is the higher of the two windows | The three numbers are computed in Go only, for training too (as D6) |

**`cmd/tailer`:**

| Piece | What | Who |
|---|---|---|
| T1 | Client for the model service: batches of feature vectors, checks name order and schema version at the start | Ivan |
| T2 | Replay: a saved run through the whole pipeline into a CSV with counts and labels per window; `-stretch` slows attacks down | Ivan the pipeline; Claude flags, labels (moved out of `cmd/featurize`), CSV |
| T3 | Live: one goroutine per Traefik pod, fan-in to one channel, one goroutine that owns the buckets | Ivan |
| T4 | Metrics and dashboard: both probabilities, the counts, model latency | Claude |

Decided when we get there: what live mode does while the model service is down (discussion topic), and how long a bucket waits
for late lines.

## Progress

| Step | Status | Date |
|---|---|---|
| P7.0 measurements and plan | ☑ | 2026-12-18 |
| P7.1 service and tests | ☑ | 2026-12-18 |
| P7.2 model release | ☑ | 2026-12-19 |
| P7.3 image | ☑ | 2026-12-19 |
| P7.4 manifests and Argo CD | ☑ | 2026-12-19 |
| P7.5 check in the cluster | ☑ (Ivan's own `curl` test open) | 2026-12-19 |
| P8.4 two benign runs with a changing load | ☑ | 2026-12-18 |
| P8.0 finish the plan with Ivan | ☑ (D50–D53) | 2026-12-19 |
| P8.2 `internal/window`: W1, `Event` and `Counts` | ☑ | 2026-12-20 |
| P8.2 W2, the buckets | ☑ | 2026-12-20 |
| P8.2 W3, the model | ☑ | 2026-12-20 |
| P8.3 replay: T1, T2 (Claude, D54) | ☑ | 2026-12-20 |
| P8.5 window model and the test on runs G and I | ☑ all four D53 criteria met with `v3` | 2026-12-20 |
| P8.6 live mode: T3 (Claude, D54) | ☑ | 2026-12-20 |
| P8.7 metrics and dashboard: T4 | ☑ | 2026-12-20 |
| P8.8 demo run J and documentation | ☑ (Concepts learned: Ivan) | 2026-12-20 |

## Running log

### 2026-12-18

**P7 step 0.** Built a CPU-only environment in a scratch folder and measured the exported `lab-fastai-v3` in it (section 3).
Looked inside `export.pkl` before planning to publish it: 28 entries, the weights plus fastai's training recorder, and an
empty table (0 rows). Cluster: all nodes Ready, all Argo CD apps Healthy, workers at 47% and 61% memory.

While checking what P8 can build on: the benign generator's rate cap makes every full minute exactly 300 requests, in all
runs. Found before any window model was trained, so it costs two extra benign runs instead of a wrong result.

**P7 step 1, the service.** `serve.py`, `release.py` (packs the model with its known requests; packing twice gives the same
bytes) and `check_service.py` (compares a running service with the model file), 19 tests. Run in the CPU-only environment,
as in the image: all 11,426 requests of run G get the offline scores (largest difference 4e-07, no verdict changes), 5.6 ms
per batch of 300 over HTTP, and ten kinds of wrong input are refused.

```bash
cd ml
uv run python -m detector_ml.release ../models/lab-fastai-v3 --out ../models/release
MODEL_DIR=../models/lab-fastai-v3 uv run python -m detector_ml.serve          # http://localhost:8000/docs
uv run python -m detector_ml.check_service --url http://localhost:8000 --model ../models/lab-fastai-v3
```

The comment at the top of `lab-fastai-v3.toml` named the wrong model as its base. The file goes public with the release, so it
was corrected and the model exported again (see step 2).

**P7 step 2, the release file.** Exported again from commit `11c74cf` with the corrected comment: identical scores on all
48,923 lab requests, identical threshold. `lab-fastai-v3.tar.gz`, 0.22 MB, SHA-256
`af4be1a511a02869e52a86e6548f38bf012b5734a4e49ffae56f7dd514571a1f`. Sent to Ivan for the release `model-lab-fastai-v3`.

**P7 steps 3 and 4, prepared.** `images/model-service/` (Dockerfile and a smoke test that runs the container without any
network), the "Lab images" workflow builds one chosen image per run, `deploy/detector/` with the network rules and the
Service. The Deployment follows once the image has a digest. Server dry runs pass, the Argo CD Application included.

**P8 step 4, brought forward: run H** (id `h1`, 30 minutes, normal traffic only, D49). The rate cap of 5 requests a second
was what made every minute the same; with a ceiling of 20 the simulated users set the pace themselves. One user all the
time, four more in minutes 8–16, ten more in minutes 20–24. Complete: 17,935 requests reported and captured. Full minutes
range from 159 to 1,425 requests, so the peak is as high as ffuf's. Run I (`i1`, for testing: other seeds, other numbers of
users, the peak first) started right after it.

First look at run H with the exported models: `lab-fastai-v3` flags 17 of the 17,935 normal requests (0.09%; run G: 0.13%),
`v2` 11. All are the hard cases (`O'Neil`, `kids' smoothie`, passwords in the URL), never more than 3 in a minute. So a
busier day doesn't raise the false alarms per request. New for P8: normal users also get errors, 37 answers with status 500
in run H (23 when adding to the basket, cause not checked; 14 searches with an apostrophe), so "an error appeared" can't mean attack by itself.

**Run I** (`i1`): complete, 23,646 requests, full minutes from 395 to 1,572. Juice Shop didn't restart in either run. This is the
window model's test run: only its load and completeness were looked at, no model was scored on it. Ended by commit.

### 2026-12-19

**P7 steps 2 and 3.** Ivan published the release `model-lab-fastai-v3`; the downloaded file has the expected checksum. He
started the image build from commit `2cf502b`: the build took 88 seconds, and the smoke test passed on GitHub's machine, with
no network, a read-only file system and 768 MB of memory. 498 MB compressed; pulls without credentials.
`underattack-model-service@sha256:be391316aa10118b502e037f309fa3ab122090df9a8fa09afc7983698a57e318`.

**P7 step 4.** Ivan added `apps/attack-detector.yaml` to `homelab-k8s`; Argo CD created the namespace and the service was ready
in under a minute, 35 seconds of it the image download. It runs on a worker node. The one failed startup probe in its events is
the probe asking while the model was still loading.

**P7 step 5, in the cluster** (through `kubectl port-forward`):

| Check | Result |
|---|---|
| Run G, 11,426 requests, against the model file on disk | largest difference 4e-07, **0 verdicts changed** |
| Time for a batch of 300, port-forward included | median 9.1 ms, slowest 14 ms |
| Ten kinds of wrong input | all refused (409 or 422), healthy afterwards |
| Memory after that | 471 MiB of 768 MiB, no restarts |
| A pod labelled as the tailer | reaches the service by name; can't reach Juice Shop |
| A pod without that label, same namespace | blocked |
| A pod in another namespace (with a working network) | blocked |

The last three were short-lived test pods, deleted afterwards. The tailer's own network rule was added for this test; P8 extends
it with the Kubernetes API.

```bash
kubectl port-forward -n attack-detector svc/model-service 8000:8000     # leave it open; http://localhost:8000/docs
uv run python -m detector_ml.check_service --url http://localhost:8000 --model ../models/lab-fastai-v3    # in ml/
```

**P8 step 0, question 1: what to measure in each minute.** One-minute windows every 10 seconds over the training runs (A–F and
H; G and I are the test and were not read). 652 normal windows, 109 with at least 10 attack requests.

| Per minute (median, highest) | Normal, 300/min | Normal, run H | sqlmap | XSS | nikto | ffuf | Login |
|---|---|---|---|---|---|---|---|
| Requests | 300, 300 | 290, 1,440 | 353 | 355 | 330 | 1,500 | 359 |
| Flagged by v3 | 0, 3 | 0, 4 | 53 | 59 | 29 | 1,170 | 0 |
| Share flagged | 0%, 1.0% | 0%, 1.3% | 15% | 16% | 9% | 78% | 0% |
| Failed logins | 0, 0 | 0, 0 | 0 | 0 | 0 | 0 | 59 |
| Share of 4xx answers | 0%, 1.0% | 0%, 0.6% | 0% | 0% | 0% | 0% | 16% |

- **The trap is real:** a model that sees only the number of requests is 98% right on runs A–F and calls 47% of run H's normal
  minutes an attack.
- **The planned 4xx ratio doesn't work here:** Juice Shop answers 200 to almost every path ffuf invents.
- **Share or count of flagged requests?** Each fails alone (trial model, logistic regression): with the share, nikto
  disappears in a busy minute (0–5% noticed). With the count, a site ten times bigger raises false alarms in 40% of its
  normal minutes. With both, neither happens.
- **Limits seen:** attacks five times slower get lost in a busy minute (all but ffuf and the login), nikto even in a quiet one.
  The normal users never mistype a password, so the training data can't teach how many failed logins are normal; the trial model
  gives 3 failed logins P = 0.06 and 10 of them P = 0.63. The login attack is in one training run only (E).

Ivan agreed to the three numbers (D50) and asked for a way to catch **slow attacks**. Measured with the recorded attacks
stretched in time (the same requests, 5, 10 or 20 times slower) laid over run H's normal traffic; trained on runs A–F only.
Share of the attack's windows with the alarm on, `v3`, sqlmap / XSS / nikto / login:

| | 1 minute only (the plan) | 1 minute, also trained on slow attacks | **1 + 5 minutes** | 1 + 10 minutes |
|---|---|---|---|---|
| 5× slower, busy | 100 / 100 / 73 / 100% | 100 / 100 / 100 / 100% | 100 / 100 / 100 / 100% | 100 / 100 / 95 / 100% |
| 5× slower, peak | 56 / 69 / 25 / 100% | 100 / 100 / 100 / 100% | 100 / 100 / 81 / 100% | 94 / 100 / 69 / 100% |
| 10× slower, busy | 3 / 3 / 3 / 100% | 100 / 100 / 89 / 100% | 92 / 100 / 89 / 100% | 84 / 92 / 70 / 100% |
| 10× slower, peak | 0 / 0 / 0 / 100% | 100 / 100 / 56 / 100% | 56 / 75 / 25 / 100% | 31 / 50 / 12 / 100% |
| 20× slower, busy | 0 / 0 / 0 / 46% | 30 / 32 / 22 / 100% | 73 / 89 / 30 / 100% | 30 / 59 / 22 / 100% |
| 20× slower, peak | 0 / 0 / 0 / 6% | 6 / 6 / 6 / 100% | 0 / 12 / 0 / 88% | 0 / 0 / 0 / 100% |
| Normal windows with an alarm, run H / run A | 0 / 0% | **1.7 / 3.4%** | 0 / 0% | 0 / 0% |
| The alarm stays on after an attack ends | 0.8 min | 4.5 min | 4.8 min | 9.6 min |

"1 + 5" is two small models, one per window length, and the higher of the two probabilities counts. ffuf is noticed at once in
every setting. The one-minute model trained on slow attacks is as good or better up to 10×, but pays with false alarms: one or
two flagged requests in a quiet minute are enough for it.

Ivan chose 1 + 5 minutes (D51).

**P8 step 0, question 2: when is a window "under attack"?** Only windows at the start and end of an attack are unclear: in the
recorded runs B–F, 8 of 420 one-minute windows and 6 of 420 five-minute windows hold 1–9 attack requests. Trained with
different definitions (windows with fewer attack requests than that left out):

| A window is an attack from ... attack requests | 1 | 3 | 5 | 10 |
|---|---|---|---|---|
| False alarms, runs A and H | 0% | 0% | 0% | 0% |
| sqlmap 10× slower in busy traffic, share of windows noticed | 89% | 92% | 92% | 92% |
| P(under attack) after **3 failed logins** in a minute | **0.80** | 0.20 | 0.20 | 0.19 |
| ... after 5 / 10 failed logins | 0.95 / 0.99 | 0.48 / 0.87 | 0.48 / 0.87 | 0.48 / 0.87 |

Ivan asked whether 5 isn't arbitrary. The data gives a reason: **a window counts as an attack when it holds more attack requests
than the network ever flagged by mistake in a normal window of that length.** With fewer, an attack can look exactly like a normal
window with a few false flags, so the numbers can't tell them apart.

| Training runs A–F and H, `v3` | 1 minute | 5 minutes |
|---|---|---|
| Normal windows | 768 | 768 |
| Most requests flagged by mistake in one of them | 4 (3 windows) | 6 (13 windows) |
| So: an attack from | **5** | **7** |

The result doesn't hang on it. With cut-offs from 4 to 10 the false alarms stay at 0%, attacks 5 and 10 times slower are noticed
equally well, and the failed-login answers stay the same. From 1 (3 failed logins raise an alarm) and from 15 up (slow attacks
are missed more often, 10 failed logins drop to 0.71) it gets worse.

### 2026-12-20

**P8 step 2, W1.** Ivan typed `internal/window/window.go` (`Event`, `Counts`, `Add`, `Plus`); two tests added. Concepts: zero
values instead of constructors, pointer and value receivers.

**W2.** Ivan typed `internal/window/buckets.go` (`Step`, `Buckets`, `Add`, `Sum`, `Forget`); tests for window edges,
out-of-order events and forgetting. Concepts: a map's zero value is `nil` (hence `make`), a missing key gives the zero value,
map values can't be changed in place (`cannot call pointer method Add on Counts`), deleting during `range` is allowed.
ml-lab and the cluster restarted around 21:30 UTC (pods show one restart); nodes Ready, Argo CD apps Synced and Healthy.

**W3.** Ivan typed `internal/window/model.go` (`FeatureNames`, `Counts.Features`, `Model.P`, `Models`, `Load`, `Score`);
tests for the features of an empty window (0, not NaN), the logistic function, five broken model files and the higher of the
two windows. Concepts: no implicit int to float conversion, struct tags, errors as return values and `%w`, Go's JSON reader
ignoring unknown and missing fields (so `Load` checks them), the built-in `max`. `internal/window` is done.

Ivan decided to finish P8 tonight (D54): Claude writes the tailer, Ivan reviews.

**Replay and window models (T1, T2, step 5).** `tailer score` sends a captured run through the parser, the features and the
model service; `tailer windows` cuts the scored requests into windows (and lays slowed-down attacks over other traffic);
`detector_ml.windows train` labels and fits. The lab labelling moved from `cmd/featurize` to `internal/parse/lab` (runs B and E
re-featurized byte for byte the same). Training runs scored with `v3` through the cluster's service (port-forward) and with
`v2` through a local service. Label cut-offs by D52: 5 and 7 (`v3`), 4 and 6 (`v2`), the same as derived in step 0.

D53's failed-login check failed on the trained model alone (3 failed logins: P = 0.55). Ivan chose to add a user who
mistypes (D55); then 3 give 0.09 and 10 give 0.53 with `v3`, 10 give 0.48 with `v2`.

**Frozen before runs G and I were read** (sha256 of the files in `models/`):
- `windows-lab-fastai-v3.json`: `91d158d0cab5e15290bfeb28c3c57fad5e01fc14aeb446ae92174abea5a786e2`
- `windows-lab-fastai-v2.json`: `4ecf8c6ed91adc0fe396c19068e5376dce40d03abcdb26e7c27f63b0651aba97`

**Final test (D53), once, with the frozen window models.** Runs G and I scored with `v3` (cluster) and `v2` (local), then
replayed through `tailer windows`; Go's P agrees with the formula on Go's inputs to 1e-12 in every window.
Results in `reports/p8/windows-<model>.json`, figure `reports/p8/test-runs-<model>.png`.

| | `v3` | `v2` |
|---|---|---|
| Run G: each attack noticed after (sqlmap, nikto, ffuf, login, XSS) | 8, 9, 9, 9, 9 s | 8, 9, 9, 9, 9 s |
| Run G: windows with the attack in the last minute, alarm on | 100% for each | 100% for each |
| Run I: windows with an alarm | **0 of 181** (highest P 0.07) | 0 of 181 (0.08) |
| 3 / 10 failed logins in a minute | 0.09 / **0.53** | 0.09 / **0.48** (misses the criterion) |
| **D53 criteria met** | **4 of 4** | 3 of 4 (reported only) |

- The alarm falls back about 5 minutes after the last attack (XSS: 4.8 minutes); the one-minute line after 1 minute. Earlier
  attacks are followed by the next one, so their "stays on" times (sqlmap 17 minutes) measure the next attack.
- Run G has only 8 windows without an attack in the last 5 minutes: the false-alarm result rests on run I.
- `v2` flags half as many ffuf requests (2,481 against 5,130) but the window counts are still far above the cut-offs: at full
  speed the window layer hides the difference between the two networks.
- Slowed down over run I's traffic (G's attacks, never trained on), share of windows with the attack in the last minute
  that had the alarm on, `v3`:

| | 5× slower | 10× slower | 20× slower |
|---|---|---|---|
| sqlmap | 69–88% | 52–81% | 0% |
| XSS | 75–92% | 56–84% | 0% |
| nikto | 70–77% | 39–48% | 0% |
| login | 94–98% | 89–94% | 52–83% |
| ffuf | 98–99% | 98–99% | 97–99% |

(range over three start times: 2, 9 and 20 minutes into run I). `v2`, with lower cut-offs (4 and 6), catches 12–34% at 20×.

**Live mode (T3).** `tailer live`: one goroutine per Traefik pod (found through the `traefik-lab` Service's EndpointSlices,
so the tailer never sees pod specs), fan-in to one channel, one goroutine that batches to the model service, one that owns
the buckets and scores every 10 seconds, 5 seconds behind (late lines). A restarted Traefik pod is read on from the last
line seen; a failing model service drops and counts the batch after retries; a bad line is counted and skipped. Tested with
a fake Kubernetes, and run from ml-lab against the cluster (kubeconfig, port-forward): both pods followed, windows scored,
clean stop on SIGTERM. First Go dependencies: `k8s.io/client-go` v0.36.8 (the cluster's 1.36), `client_golang` v1.25.0;
`go.sum` now goes into the trafficgen image too, CI caches on it and runs the race detector (ml-lab has no C compiler).
Image `images/tailer` (static, 28 MB).

**Deployed (T4).** Tailer image `underattack-tailer@sha256:8f77bcfc...` (built from `ca05072`, pulls without credentials),
manifests in `deploy/detector/` (D56, D57). Argo CD synced it; Prometheus scrapes it every 10 s; Grafana's sidecar loaded the
dashboard. 9 MiB of memory with no traffic.

**Demo run J** (`j1`, Ivan present): 20 minutes of normal traffic, sqlmap from minute 4, the login attack from minute 10.
Complete: sqlmap 92, login 150, trafficgen 5,992 captured. Ended by commit. Live against replay: identical in all 121 windows
(after L22). The tailer peaked at 21 MiB.
