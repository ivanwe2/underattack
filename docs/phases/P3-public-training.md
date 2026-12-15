# P3: Train and evaluate on public data

**Status: done** (2026-12-15, 3 sessions: 14–15 Dec; estimate 2.5 in `docs/plan.md`, 1.75 before D22 and D28).
*Concepts learned* is still open: Ivan writes it, together with P1's and P2's.

The standard sections come first. The plan as agreed on 2026-12-14 follows them, then the progress table and
the running log written as the work happened.

## Goal and outcome

Goal: the best per-request model on public data, with honest metrics and a cross-dataset result. It is the main
fastai deliverable for АГДИН and the model the lab uses from P6 on (plan section P3, D3, D16, D22).

Outcome:
- **A data pipeline with leakage controls:** dedupe on the raw request before any split (D27), a first-seen-day
  split for SR-BH, a separate validation day and two fits per experiment (D31). CSIC: 17,977 distinct requests
  (9,330 / 8,647). SR-BH: 358,273 (88,036 / 270,237).
- **SR-BH's benign labels are unusable:** 12 audit rules flag 76% of its distinct benign requests, mostly an
  OWASP ZAP scan, and 34 of 40 unflagged ones are still probes. The audited variant (D28, D30) is reported next
  to the original everywhere.
- **Six experiments, two models, two label variants.** Next-day SR-BH (E3), PR-AUC: forest 0.917 / network 0.836
  (original labels), 0.957 / 0.947 (audited). Random splits look much better (E2: 0.998); across datasets the
  models fail (E4 flags everything, E5 catches 2–24%). The forest is the more stable of the two.
- **Calibration only holds within one traffic mix:** fitted on 18 Jul, every calibrator made 19 Jul worse.
- **Two lab models exported** (D32): `lab-forest-v1` and `lab-fastai-v1`, all public data with audited labels,
  uncalibrated, no threshold, as bundles that refuse another feature schema.
- **E7, real 2025 attacks on an unseen site** (D33): 93% (forest) and 92% (network) of the attacks visible in the
  URL score above 0.5, but 0.5 also flags about 30% of the site's ordinary pages. At 5% of ordinary pages
  flagged, the network catches 70% and the forest 50%.
- **Go:** a ModSecurity audit-log parser that reads the dataset's zip directly (all 151,845 transactions in
  0.6 s). **Image:** a training image, built by a manual workflow (D34); the first build passed.

## What was built

| Path | What | Written by |
|---|---|---|
| `ml/src/detector_ml/data.py` | load with schema check, prepare (dedupe), splits, dataset registry (D29) | Claude |
| `ml/src/detector_ml/audit.py` | the 12 label-audit rules (D30), summaries, samples, Wilson interval | Claude; Ivan reviewed round 1 |
| `ml/src/detector_ml/experiments.py` | E1–E6, label variants, the two-fit protocol (D31) | Claude |
| `ml/src/detector_ml/train.py` | forest and fastai fit and score; `--config` command line and export | Claude |
| `ml/src/detector_ml/evaluate.py` | reliability, ECE, Brier, temperature scaling, isotonic; PR, reliability and trade-off figures | Claude |
| `ml/src/detector_ml/bundle.py` | model bundles: save, and load with the feature-schema check | Claude |
| `ml/src/detector_ml/crs.py` | E7's scope: CRS rule families and where they matched | Claude |
| `ml/configs/lab-*.toml` | the two lab model configs (D32) | Claude |
| `ml/tests/` | 93 tests: data, audit, experiments, train, evaluate, bundle, crs | Claude |
| `ml/notebooks/02_public_training.ipynb` | sections 0–8, run headless and committed with outputs | Claude writes; Ivan runs and decides |
| `internal/parse/modsec/` | ModSecurity audit-log parser, archive reader, golden and error tests | Claude (D29) |
| `cmd/featurize/` | the `modsec` source (reads `owasp.zip`); an optional `open` function per input | Claude |
| `ml/Dockerfile`, `ml/.dockerignore`, `.github/workflows/train-image.yml` | the training image and its manual build | Claude |
| `reports/p3/` | `rf_baselines.csv`, `nn_baselines.csv`, `device_timing.csv`, `e7_modsec.csv`, figures | generated |

```bash
# Feature files (gitignored), about 5 s in total
go run ./cmd/featurize csic && go run ./cmd/featurize srbh && go run ./cmd/featurize modsec

cd ml
uv run pytest                                                          # 93 tests
uv run python -m detector_ml.train --config configs/lab-forest.toml    # -> models/lab-forest-v1/ (9 s)
uv run python -m detector_ml.train --config configs/lab-fastai.toml    # -> models/lab-fastai-v1/ (24 s, CPU)
uv run --with nbclient jupyter execute --inplace notebooks/02_public_training.ipynb   # about 25 min; section 8 needs both models
```

The image: GitHub, Actions, "Train image", "Run workflow" (`cu132` or `cpu`).

## Decisions

- **D27:** dedupe on the raw request (method, path, query); SR-BH's headline split is by first-seen day.
- **D28:** the audited variant removes flagged benign requests, never relabels them; both variants are reported.
- **D29:** no Biblio-US17 for now, datasets are pluggable (section 9a); Claude writes the ModSecurity parser.
- **D30:** an attack is a request sent to find or exploit a weakness, reconnaissance included; the audit rules
  stop at signatures and fingerprints, and the rest is estimated by sampling.
- **D31:** for time splits, validation is a separate day, and every experiment fits twice (selection fit on
  train, scored on validation; final fit on train + validation, scored once on test).
- **D32:** two lab models, all public data with audited labels, no calibration and no threshold (Ivan).
- **D33:** E7 measures recall only where a CRS attack rule matched the URL, with the site's ordinary pages as a
  false-alarm proxy.
- **D34:** the training image is built by a separate, manually started workflow (Ivan).

## Results

Full numbers, figures and findings: `reports/results.md` (P3 section) and `reports/p3/`.

| Experiment (mean of seeds 0–2) | Forest PR-AUC | Network PR-AUC | Forest FPR at 95% recall | Network FPR at 95% recall |
|---|---|---|---|---|
| E1 CSIC, random split | 0.959 | 0.950 | 0.31 | 0.34 |
| E2 SR-BH, random split (audited) | 0.998 (1.000) | 0.999 (1.000) | 0.005 (0.005) | 0.003 (0.001) |
| **E3 SR-BH, 17–18 Jul → 19 Jul** (audited) | **0.917 (0.957)** | **0.836 (0.947)** | 0.70 (0.50) | 0.96 (0.81) |
| E4 CSIC → SR-BH (audited) | 0.789 (0.940) | 0.802 (0.964) | 0.87 (0.78) | 0.92 (0.95) |
| E5 SR-BH → CSIC (audited) | 0.646 (0.735) | 0.590 (0.481) | 1.00 (0.98) | 0.93 (0.97) |

| E7: ModSecurity 2025 (D33) | Forest | Network |
|---|---|---|
| URL attacks scored ≥ 0.5 (recall, 3,234 distinct) | 93.4% | 92.0% |
| Ordinary pages scored ≥ 0.5 (11,749 distinct) | 30.9% | 25.6% |
| Recall with 5% of ordinary pages flagged | 50% | 70% |

## What broke and why

- **A notebook edit failed and the separate headless run went ahead anyway** (L12): a wrong per-class table
  for a while.
- **A `sed` fix commented out two expected counts in a Go test** (L13).
- **A dataset's label meant less than its title** (L14): ModSecurity's "blocked attacks" were mostly a
  User-Agent bot rule; profiling first changed E7's design (D33).
- **Random validation for a time split** gave PR-AUC 1.000 and a threshold that caught 52% on day 19 (D31).
- Smaller ones, no lesson entry:
  - The plan called WordPress's `{{ data.id }}` a template-injection probe; rule A8 was dropped.
  - Shellshock got 0 hits after "correct" decoding: the scanner writes spaces as `+` in paths too.
  - A review cell's empty default printed "0 of 40 leftovers are attacks"; it now prints nothing.
  - Claude told Ivan to `git pull`, but the working copy is shared on ml-lab: nothing to pull.
  - Headless runs overlapped Ivan's open kernel once (L9's rule); no harm, but the rule stands.
  - 8 torch threads gave fit times of 3.5–11.7 s; 4 threads give a steady 3.7 s.
  - `np.exp` overflow printed a warning with an absolute path into a notebook output; now `expit`.
  - A struct with a field and a method both named `request` (Go refuses that, like C#).
  - numpy was never imported in the notebook; found by a check before the 25-minute run.
  - Claude guessed that anonymization explains E7's misses; measured, it doesn't at the strict threshold.

## Concepts learned

*Ivan writes this section, in his own words.* Prompts:
1. Why dedupe before splitting, and why split SR-BH by the day a request was first seen?
2. What is label noise? Why does the audited variant remove flagged benign requests instead of relabelling
   them, and what did that cost in E7?
3. Why does a random validation set fail for a time split (D31)?
4. Why PR-AUC and FPR at a fixed recall instead of accuracy? Which of them moves when the attack share moves?
5. What does it mean that a model is calibrated, and why did a calibrator fitted on 18 Jul make 19 Jul worse?
6. What do `lr_find`, `fit_one_cycle` and `log1p` do for the fastai model?
7. Why did the forest win on E3 but lose at the strict end of E7?
8. Why does E7 measure recall only where an attack rule matched the URL?
9. Go: how does the ModSecurity parser's two-state machine work, and why does a boundary only count for its own
   transaction id?

## Open questions and parked ideas

- Biblio-US17 access: still no answer; it plugs in through section 9a (D29).
- ModSecurity: 151,845 transactions in the files vs the paper's 147,205. Unexplained; it doesn't change E7.
- The network is less stable than the forest (PR-AUC spread across seeds up to 0.09 on E3 and 0.16 on E5, the
  forest's at most 0.04): use several seeds in P6.
- Parked in `docs/plan.md` (Ivan, 2026-12-15): relabelling the audited probes as attacks (first P6 experiment), a
  combined forest + network model, text-aware features.
- Before P4 (from P0 and P2): check whether the modem filters inbound IPv6, and that Traefik's `RequestPath`
  keeps the client's percent-encoding.

## Handoff

What P4 and later phases need to know:
- **P4 (lab target)** needs nothing from P3. Before Juice Shop goes up: the IPv6 check above, and Traefik JSON
  access logs that keep the query string.
- **P5:** `featurize traefik` must write the same 37 features (schema v1, `features.json`). The lab dataset plugs
  in as a `DatasetSpec` (section 9a); its `split` will be by run (`partition`, not implemented yet).
- **P6:**
  - The lab models are `models/lab-forest-v1/` and `models/lab-fastai-v1/` (gitignored). Rebuild them from a
    clean commit with the two `train` commands above. Load them with
    `bundle.load(folder, expected_names=data.load_schema(data.PROCESSED))`.
  - Their scores are uncalibrated, and the training data is 90% attacks, so expect high scores on benign lab
    traffic. Set the threshold and any calibration on the lab's benign runs (D32).
  - Compare the two models threshold-free (`evaluate.recall_at_flag_rate`, `plot_tradeoff`): E3 favoured the
    forest, E7's strict end the network.
  - The first experiment is relabelling the audited probes (parking lot). E7 stays a fair test of it, because its
    labels come from ModSecurity, not from our rules.
- **P7:** the model service loads bundles with `bundle.py`. Both model files are pickles: load only bundles this
  project built. The image pattern is `ml/Dockerfile`; pushing to a registry starts there.
- **P8:** per request, the models catch about 70% of unseen attacks at 5% false alarms. Scans are bursts, so a
  window score built on the count of high-scoring requests should be far more reliable than any single request.

## Plan (as agreed 2026-12-14)

### 1. What P3 delivers, and why

```
data/processed/*.features.csv.gz ──► data.py ────────────────► audit.py ──────────► splits
   (P2, schema v1)                 filter (D25), dedupe,        SR-BH label audit    random / by-day / by-file
                                   drop conflicts               (D22)                     │
                                                                                          ▼
          models/<name>/ ◄── export + calibrate ◄── choose ◄── evaluate.py ◄── train.py (RF, fastai NN)
          (P6, P7 use it)                                      metrics, plots,         CPU and GPU
                                                               results.json/md
```

- **Why this phase matters most for the grade:** it's the fastai model the АГДИН course asks for, and its
  numbers (how well it catches attacks, at what false-positive cost, on data it has never seen) are what the
  ПАКП report discusses. P6 compares it with the lab result (D3, the headline).
- **The trap to avoid:** a 99% score that means nothing. Measured today (section 3), a random split of SR-BH
  gives F1 0.99 with a plain random forest, while a split by day gives 0.83, and a model trained on CSIC flags
  every SR-BH request as an attack. P3 reports the honest numbers next to the flattering ones and explains the
  gap.
- **Done when** (plan): the results table covers the experiments in section 6; the chosen model is exported
  with `features.json`; CPU vs GPU training time is recorded. Added here: the SR-BH label audit is documented
  with its effect on the metrics (D22), and the chosen model's recall on the ModSecurity 2025 attacks is
  measured.
- **Not in P3:** lab data (P4–P6), the model service (P7), the window model (P8), new features (schema v1 is
  frozen; v2 ideas go to the parking lot).

### 2. How we work

- **Python is written as in P1** (memory and P1 agreement): Claude writes the code in small parts, each checked
  in a scratch copy first, with `# C#:` comparisons where useful. Ivan runs it, makes every decision, and
  answers the questions in the notebook (they feed *Concepts learned*). Depth goes into the ML concepts, not
  pandas syntax.
- **The notebook stays thin:** `ml/notebooks/02_public_training.ipynb` calls functions from
  `ml/src/detector_ml/`, shows the tables and plots, and holds Ivan's questions. The same functions run from
  the command line (`python -m detector_ml.train`), so the training image (step 3.3) needs no notebook.
- **Go:** the ModSecurity parser (step 3.1) is Go; who writes it is decision 13.4.
- **Rules from P1 that still apply:** one notebook or training run at a time (L9, 8 GB RAM); `gc.collect()`
  after fastai runs (L8); deterministic GPU mode for reported numbers (L7); **unload the LLM in llama-swap
  before any GPU training** (CLAUDE.md); seeds fixed and library versions logged (D16).

### 3. Data facts the design rests on (measured 2026-12-14 on the P2 feature files)

| Fact | Consequence |
|---|---|
| CSIC without bodies (D25): 71,088 rows, but only **17,977 unique requests** (method, path, query): 9,330 benign, 8,647 attack. Every request repeats about 4 times. | Dedupe before splitting, or the same request lands in train and test and the score is inflated (P1's lesson, much stronger here). CSIC is small after dedupe: NN training takes seconds. |
| CSIC's two normal files share only 323 of about 4,800 unique requests each. No request appears with both labels; 1 feature vector does. | A split by file would work, but the plan's stratified 80/20 on unique requests is simpler and equivalent. |
| SR-BH: 907,813 rows (2 empty dropped), **359,607 unique requests**: 88,703 benign, 270,904 attack. | Dedupe changes the class balance: 58% attack in rows, 75% attack in unique requests. |
| SR-BH: **667 requests appear with both labels** (e.g. `GET /`, `GET /?-s`); 1,343 feature vectors do. | Drop the 667 (1,334 rows) and report it; the rest of the feature-level collisions are unavoidable ambiguity, reported. |
| SR-BH time: **all attacks fall on 17–19 Jul 2020** (plus 1 on 1 Nov). 20–29 Jul and 1 Nov hold only benign rows, and **all of them repeat earlier requests**: only 11 unique requests are first seen after 19 Jul. 29 Jul alone has 279,777 benign rows. | A time split has only three usable days. **By first-seen day:** train on 17–18 Jul (325,060 unique), test on 19 Jul (33,202). It's P1's "by-day" idea again. |
| SR-BH by day: CAPEC 274 (HTTP Verb Tampering, 3,847 unique) appears **only on 19 Jul**; 272 (Protocol Manipulation) is mostly new on 19 Jul; 34 (Response Splitting) is almost all on 18 Jul. | The by-day test contains an attack class never seen in training: a real "unseen attack" test, like P1. |
| SR-BH label noise: **24,210 of the 88,703 unique benign requests (27.3%)** contain an obvious attack string once decoded twice: 21,134 `etc/passwd`, 1,506 `<script`, 1,501 Shellshock `() {`, 137 `../` or `..\`. (In rows: 29,945 of 525,195, 5.7%: the noisy ones repeat less.) | The audit (D22) is not optional: a quarter of the unique "benign" requests are attacks by intent. Precision measured against these labels is wrong. |
| SR-BH 19 Jul: a quick random forest gives **5,167 false positives** among about 11,100 benign requests. Almost all are under `/blog`: backup-name probes (`Copy of buttons.min.css`, `wp-util.min - Copy (2).js`, `.orig`, `.~bk`, `.gz`), `TRACE` requests, WordPress template links (`{{ data.size }}`, not injection: see the log). None match the four patterns above. | A scanner run is labelled benign. The audit needs scanner rules too, and the "false positives" are largely correct detections. |
| Quick random forest (100 trees, seed 0, 8 cores), original labels: SR-BH random 80/20 **F1 0.992, PR-AUC 0.998**; SR-BH 17–18 → 19 **F1 0.83, PR-AUC 0.91** (CAPEC 272 recall 0.60, the unseen 274 0.92 thanks to `method_other`); **CSIC → SR-BH flags everything** (recall 1.000, precision 0.754 = SR-BH's attack share, PR-AUC 0.763 ≈ chance); **SR-BH → CSIC F1 0.62**, PR-AUC 0.64. | The experiments in section 6 will show a large cross-dataset drop. Expected, and the main discussion point: CSIC is one synthetic shop app from 2010, SR-BH a real WordPress honeypot. |
| A random forest fits 325,000 rows × 37 features in **about 2 s** on the CPU. | The forest needs no GPU and no sampling. The GPU question is the NN's (P1: the default net barely gains, a 200× net gains about 11×). |
| ModSecurity 30-day: 151,845 transactions, 142,705 request lines matched with a strict pattern (counted in P0), 6% with a query: most attacks are in the path. Still zipped (`owasp.zip`, 398 MB unpacked). | Needs a Go parser (section B of each transaction) and `featurize modsec`. Attacks only: a recall test, no precision. |
| Biblio-US17: access requested in P0, not received yet (as of this plan). | Conditional; see 13.5. |
| ml-lab: 8 GB RAM (6.6 GB available), 24 GB disk free. | SR-BH's unique rows (358k × 45 columns) fit easily; still one run at a time (L9). |

### 4. Data pipeline (`ml/src/detector_ml/data.py`, Claude)

Each step logs its row counts; the notebook prints them as a table ("data report"). Expected counts from
section 3:

| Step | CSIC | SR-BH |
|---|---|---|
| Load via `features.json` (schema check: version 1, 37 names, `keep_default_na=False`) | 97,065 | 907,815 |
| Drop empty requests (method, path and query all empty) | 97,065 | 907,813 |
| D25: drop rows with a body | 71,088 | kept (26,743 marked; measured separately) |
| Dedupe on (method, path, query, label), keep the **first-seen** row (by time where there is one) | 17,977 | 359,607 |
| Drop requests seen with both labels | 17,977 | 358,273 |
| Label audit (section 5), "audited" variant only | — | 291,180 (358,273 − 67,093, if every rule is kept) |

- **Dedupe unit: the raw request** (decision 13.1). The model sees features, so different requests can share a
  feature vector; those stay, and the evaluation reports how many test vectors were also in training.
- **Schema guard:** `data.py` refuses a `features.json` whose version or names differ from what the model was
  trained with. It's the Python side of D6's contract.
- **Tests** (`ml/tests/test_data.py`, tiny hand-made frames): dedupe keeps the first-seen row; a request with
  both labels is dropped from both classes; D25 drops only CSIC body rows; splits are disjoint and cover every
  row; the by-day split puts each request on its first-seen day; the schema guard refuses a mismatch.

### 5. SR-BH label audit (`ml/src/detector_ml/audit.py`, Claude writes the rules, Ivan reviews)

**Why:** a quarter of the unique benign requests are attacks by intent (section 3). Measuring against those
labels punishes the model for being right, and training on them teaches it that `/etc/passwd` is normal.

**Rules** run on the twice-decoded, lowercased path and query of each unique **benign** request (hits counted
2026-12-14, after dropping the 667 requests with both labels):

| Rule | Matches | Hits (unique benign) |
|---|---|---|
| A1 file disclosure | `etc/passwd`, `boot.ini`, `win.ini` | 21,142 |
| A2 traversal | `../`, `..\`, `c:\`, `c://` | 3,150 |
| A3 XSS | `<script`, `onerror=`, `javascript:` | 1,506 |
| A4 Shellshock | `() {` | 1,501 |
| A5 SQL injection | `union … select`, `' or '`, `sleep(<digit>`, `benchmark(`, `waitfor delay` | 5,605 |
| A6 backup-name probes | in the path: ` - copy`, `copy of `, `backup`, a segment ending in `.orig .~bk .bak .old .swp .zip .7z .gz .tar .tgz .rar` or `~` | 4,488 |
| A7 scanner methods | `TRACE`, `TRACK` | 391 |
| ~~A8 template injection~~ | dropped before the review: `{{ data.id }}` is WordPress's own template syntax (log 2026-12-14) | — |
| A9 command execution | in the path: a shell separator (`; \| \` & $(`) then `sleep cat id ls ...`; `sleep 15`; `<!--#exec` | 24,484 |
| A10 PHP-CGI argument | a query of exactly `-s` or `-d` (CVE-2012-1823) | 270 |
| A11 URL in the path | `http://`, `https:\` in the path | 12,080 |
| A12 null byte | `%00` | 1,361 |
| A13 scanner markers | `zappx<n>ss`, `0w45pz4p`, `owasp.org`, `thishouldnotexist` | 22,805 |
| **Any rule** | (each rule hits 0 of CSIC's 9,330 normal requests) | **67,093 of 88,036 (76.2%)** |

**Review protocol:** for each rule, the notebook shows 20 random hits; Ivan marks each as attack or not. A rule
is kept if at least 19 of 20 are attacks; otherwise it's tightened or dropped. The kept rules and their sample
precision go into `docs/datasets.md`.

**Variants** (decision 13.3): every SR-BH experiment runs on **original** labels and on **audited** labels.
Recommended audited variant: **flagged benign requests are removed** from training and testing, not
relabelled.
- Why remove rather than relabel: rules A6–A8 look at the same signals as some features
  (`path_suspicious_ext`, `method_other`). Relabelling by those rules and then scoring a model on them is
  partly circular: the model would get credit for agreeing with our rules. Removing the doubtful rows keeps
  only labels nobody wrote with our features in mind.
- What it costs: the audited test has fewer hard benign cases, so its false-positive rate is optimistic. The
  report shows both variants and says which is which.

### 6. Splits and experiments

| # | Train | Test | Question it answers | Quick RF today (original labels) |
|---|---|---|---|---|
| E1 | CSIC, stratified 80% | CSIC, 20% | Can the model learn CSIC at all? (comparable with the literature) | to run |
| E2 | SR-BH, stratified 80% | SR-BH, 20% | The same for SR-BH | F1 0.992, PR-AUC 0.998 |
| **E3** | **SR-BH, first seen 17–18 Jul** | **SR-BH, first seen 19 Jul** (+ 11 later requests) | **Does it catch tomorrow's attacks, including a class it never saw? (headline for public data)** | F1 0.83, PR-AUC 0.91 |
| E4 | CSIC, all | SR-BH, all | Cross-dataset: does a synthetic shop generalize to a real WordPress? | flags everything |
| E5 | SR-BH, all | CSIC, all | The reverse | F1 0.62 |
| E6 | CSIC 80% + SR-BH 17–18 Jul | CSIC 20%; SR-BH 19 Jul (each reported separately) | Does training on both help each? (the lab model's candidate) | to run |
| E7 | the chosen model | ModSecurity 30-day (attacks only) | Recall on real 2025 attacks the model never saw | after 3.1 |
| E8 (optional) | SR-BH 17–18 Jul | SR-BH 19 Jul, multi-class | Which CAPEC class is it? | cut first |

- **Validation** (changed by D31, 2026-12-14): random splits keep a random 10% (stratified) as validation; the
  SR-BH by-day split validates on a separate day (train 17 Jul, valid 18 Jul). Every experiment fits twice: a
  selection fit on train, scored on valid, gives the threshold, calibration and settings; the final fit on
  train + valid is scored once on the test set.
- **SR-BH experiments run twice:** original and audited labels (section 5).
- **Both models in every experiment:** RF and fastai NN, 3 seeds each (as in P1 5c).

### 7. Models

| | Random forest (baseline) | fastai `tabular_learner` (the course model) |
|---|---|---|
| Library | scikit-learn 1.10 | fastai 2.8.12, torch 2.15.0+cu132 |
| Inputs | the 37 features as they are | the 37 features as continuous inputs, `Normalize`; option: `log1p` on counts and lengths first (heavy tails) |
| Settings | 300 trees, `min_samples_leaf` from {1, 5} on validation, `n_jobs=8` | layers [200, 100] (P1 default) and one wider net; batch 1024 and 4096; `fit_one_cycle`, epochs and learning rate from `lr_find` and validation |
| Seeds | 0, 1, 2 | 0, 1, 2; deterministic mode for reported runs (L7) |
| Time | CPU only (~2 s for 325k rows at 100 trees) | **CPU vs GPU per epoch recorded** (done-when), for the default and the wider net |
| Export | `model.joblib` | `export.pkl` (`learn.export`) |

- **`log1p` is model preprocessing, not a feature** (D6 still holds: Go computes the 37 numbers; the model
  transforms them). It is saved with the model and applied in P7 by the same Python code, so it can't drift.
  It's kept only if validation shows it helps.
- **Export folder `models/<name>/`:** the model file, a copy of `features.json` (schema version 1),
  `config.toml` (everything needed to retrain), `versions.json` (Python, torch, fastai, scikit-learn, CUDA),
  `metrics.json` (validation), `threshold.json` (the chosen threshold and the recall it targets), and the
  calibration parameters. Gitignored (hard rule: no models in Git); bigger than a few MB goes to GitHub Releases
  later.

### 8. Evaluation and calibration (`ml/src/detector_ml/evaluate.py`, Claude; reuses `metrics.py` from P1)

- **Metrics** (D16): precision, recall, F1 and FPR at the chosen threshold; PR-AUC; FPR at 95% recall; per-CAPEC
  recall (SR-BH); a confusion count per source. Never accuracy alone.
- **Threshold:** chosen on validation, as the score that reaches 95% recall there; reported at that threshold
  and at 0.5.
- **Seen-vector share:** how many test feature vectors also occur in training, and the metrics on the novel
  ones only. It shows how much of a score is recall from memory.
- **Calibration:** "P(attack) = 0.8" should mean that 8 in 10 such requests are attacks. Measured with a
  reliability diagram (predicted vs observed, 10 bins), expected calibration error (ECE) and the Brier score.
  Fixed on validation: **temperature scaling** for the NN (one parameter dividing the logits), **isotonic
  regression** for the RF (`CalibratedClassifierCV`, `method="isotonic"`, on the validation fold).
- **Outputs:** `reports/p3/results.json` (every experiment, model, seed and label variant), the P3 section of
  `reports/results.md`, and figures in `reports/p3/` (PR curves, reliability diagrams, per-CAPEC recall).

### 9. Code layout

| File | What | Who |
|---|---|---|
| `ml/src/detector_ml/data.py` | the dataset registry (section 9a), load with schema check, filters, dedupe, conflicts, splits, data report | Claude |
| `ml/src/detector_ml/audit.py` | label-audit rules and their hit counts | Claude (rules reviewed by Ivan) |
| `ml/src/detector_ml/train.py` | `python -m detector_ml.train --config ml/configs/<name>.toml`: trains RF or NN, saves `models/<name>/` | Claude |
| `ml/src/detector_ml/evaluate.py` | metrics, threshold, calibration, plots, results JSON and Markdown | Claude |
| `ml/configs/*.toml` | one config per experiment and model (Python's built-in `tomllib` reads them: no new dependency) | Claude, Ivan edits |
| `ml/notebooks/02_public_training.ipynb` | the walk-through: data report, audit review, experiments, plots, questions | Claude writes, Ivan runs and answers |
| `ml/tests/test_data.py`, `test_audit.py`, `test_evaluate.py` | unit tests on tiny frames | Claude |
| `internal/parse/modsec/`, `featurize modsec` | ModSecurity section-B parser | decision 13.4 |
| `ml/Dockerfile` | the training image (D14), build only | Claude |

### 9a. Adding a dataset (D29: pluggable, for Biblio-US17 and the lab data)

A dataset is three small pieces, and nothing else changes:

1. **Go parser:** `internal/parse/<name>` implementing `parse.Parser` (like CSIC, SR-BH and ModSecurity).
2. **Featurizer entry:** one entry in `cmd/featurize`'s `sources` table (default input path, the files it reads,
   the parser per file). `featurize <name>` then writes `data/processed/<name>.features.csv.gz`.
3. **Python registry entry** in `data.py`, one `DatasetSpec` per dataset:

   ```python
   DATASETS = {
       "csic":   DatasetSpec(file="csic.features.csv.gz", drop_body=True,  split="stratified",     audit=None),
       "srbh":   DatasetSpec(file="srbh.features.csv.gz", drop_body=False, split="first_seen_day", audit="srbh"),
       "modsec": DatasetSpec(file="modsec.features.csv.gz", drop_body=False, split="test_only",    audit=None),
       # "biblio": DatasetSpec(file="biblio.features.csv.gz", drop_body=False, split="partition", audit=None),
   }
   ```

   Split modes: `stratified` (random, by class), `first_seen_day` (train and test days in the config),
   `partition` (a column the dataset ships, such as Biblio-US17's 60/30/10 time partitions), `test_only`
   (attacks-only sets like ModSecurity). Experiments name datasets in their TOML configs, so a new dataset is
   usable in any experiment without code changes.

**Biblio-US17, when access arrives:** its files are tab-separated `IDENTIFIER METHOD URI PROTOCOL RESP_CODE
RESP_SIZE` (`docs/datasets.md`), so its parser is small (split the URI with `strings.Cut`, labels from the file
it comes from). Its size (47M requests) is the work: dedupe and the authors' partitions. `docs/datasets.md` gets
an "Adding a dataset" section at P3's close, with these steps.

### 10. Quality gates

| Check | Where |
|---|---|
| `uv run pytest` green; CI runs it on the CPU build | every commit |
| Schema guard: version 1 and the 37 names, or refuse | `data.py`, tested |
| Splits disjoint, every row in exactly one part; no test request in training | `test_data.py` |
| Same seed, same numbers (CPU bit-identical; GPU in deterministic mode, L7) | one repeated run, recorded |
| Every reported number regenerates from code: `reports/p3/results.json` written by `evaluate.py` | P3 close |
| No absolute paths, hostnames or IPs in notebook outputs | before each notebook commit |

### 11. Sessions, step by step (estimate 2.5 sessions; `docs/plan.md` said 1.75 before D22)

**Session 1 (about 2.5 h): data, audit, forest baselines**

| # | Step | Who | Time | Concepts | Done when |
|---|---|---|---|---|---|
| 1.1 | Primer A: dedupe-then-split, random vs time splits, label noise and audits, why cross-dataset drops | Claude | 20 min | leakage, distribution shift | |
| 1.2 | Ivan's decisions (section 13) | Ivan | done | | D27–D29 (2026-12-14) |
| 1.3 | `data.py` with the dataset registry (9a) + tests; the data report in the notebook | Claude, Ivan runs | 30 min | dedupe, stratification | counts match section 4 |
| 1.4 | `audit.py`; Ivan reviews 20 hits per rule | together | 30 min | label noise, circularity | rules kept, precision recorded |
| 1.5 | RF on E1–E6, original and audited, 3 seeds | Claude, Ivan runs | 20 min | baseline, variance | first results table |
| | Discussion: why cross-dataset scores collapse; labels as a security claim | | 20 min | | |

**Session 2 (about 2.5 h): the fastai model, evaluation, calibration**

| # | Step | Who | Time | Concepts | Done when |
|---|---|---|---|---|---|
| 2.1 | Primer B: PR-AUC vs ROC, choosing a threshold, calibration (reliability diagram, temperature scaling, isotonic) | Claude | 20 min | | |
| 2.2 | `train.py` + configs: NN on E3 first, `lr_find`, log1p yes/no on validation | Claude, Ivan runs | 30 min | normalization, heavy tails, one-cycle | a validated NN config |
| 2.3 | NN on E1–E6, 3 seeds; **CPU vs GPU timing** (LLM unloaded first) | Ivan runs | 40 min | GPU vs CPU, determinism | full results table |
| 2.4 | `evaluate.py`: thresholds, seen-vector share, PR curves, reliability diagrams | Claude | 20 min | | `reports/p3/` filled |
| 2.5 | Ivan picks the lab model; calibrate; export to `models/<name>/` | Ivan decides | 20 min | | export folder complete |
| | Discussion: false-positive cost in a SOC; what "80% probability" means | | 20 min | | |

**Session 3 (about 1.5 h): real 2025 attacks, image, docs**

| # | Step | Who | Time | Done when |
|---|---|---|---|---|
| 3.1 | ModSecurity parser + `featurize modsec` (Go) | 13.4 | 20 min (Claude) or 45 min (Ivan) | counts match P0's |
| 3.2 | E7: the chosen model's recall on ModSecurity, by CRS rule family if time allows | together | 15 min | number in results |
| 3.3 | Training `Dockerfile`, build only (D14) | Claude | 20 min | image builds |
| 3.4 | P3 phase documentation; Ivan writes *Concepts learned* | Claude drafts | 30 min | note closed |

### 12. Where each concept first appears

| Concept | Step | Everyday version |
|---|---|---|
| Dedupe before splitting | 1.1, 1.3 | an exam whose questions were in the homework measures memory, not skill |
| Random vs time split | 1.1, E3 | predicting tomorrow from yesterday, not shuffled days |
| Label noise, audit circularity | 1.4 | grading with an answer key that has a quarter of the answers wrong |
| Distribution shift (cross-dataset) | 1.1, E4–E5 | a spam filter trained on one company's mail, used at another |
| Stratified split, validation set | 1.3 | keeping the class balance; a practice exam you may look at |
| PR-AUC vs ROC-AUC | 2.1 | why ROC looks great when benign traffic is huge |
| Threshold choice | 2.1, 2.4 | trading missed attacks for alert load |
| Normalization, heavy tails, `log1p` | 2.2 | one 2,000-byte query shouldn't dominate a thousand 20-byte ones |
| Calibration | 2.1, 2.5 | a weather forecast where "70% rain" rains 7 days in 10 |
| CPU vs GPU | 2.3 | when the GPU pays off (P1: only for bigger nets) |

### 13. Decisions (Ivan took every recommendation, 2026-12-14: D27–D29)

| # | Question | Options | Recommendation |
|---|---|---|---|
| 13.1 (D27) | Dedupe unit | raw request (method, path, query) / feature vector | **Raw request**: the unit the detector sees; feature collisions reported |
| 13.2 (D27) | SR-BH headline split | by first-seen day (17–18 → 19 Jul) / random 80/20 | **By day**, random alongside (as P1) |
| 13.3 (D28) | Audited labels | remove flagged benign requests / relabel them as attacks / no audit | **Remove**, after the review; original labels always reported too |
| 13.4 (D29) | ModSecurity parser | Claude writes it / Ivan copy-writes it (Go practice, a CSIC-like state machine) | **Claude**, to keep P3's depth on training; Ivan reads it |
| 13.5 (D29) | Biblio-US17 | include if access arrives before session 2 / move it to P6 / drop | **Move to P6** if not here by session 2: it needs a parser, 47M rows and a dedupe of its own |
| 13.6 (D29) | Python authorship | as P1: Claude writes, Ivan runs and decides | **As P1** |

The model for the lab is chosen in step 2.5, from the validation results, not now.

### 14. Risks and cuts

| Risk | Plan |
|---|---|
| P3 runs past 3.5 sessions (twice the old estimate) | Cut in this order: (1) E8 multi-class; (2) the Dockerfile moves to P7; (3) ModSecurity per-family recall (keep the overall recall); (4) the wider NN; (5) seeds 1–2 for the NN on E1, E4, E5. |
| The audit review takes long (eight rules × 20 samples) | Review A1, A3, A4, A6 first (they hold almost all hits); the rest at 10 samples. |
| The NN loses to the forest everywhere | A valid result (P1 saw the same on unseen attacks): report it. The lab model may be the forest; fastai still delivers the course part (training, `lr_find`, embeddings-free tabular net, calibration). |
| GPU busy with the LLM | Unload it first (approved); the NN also trains on the CPU in minutes at these sizes. |
| Notebook outputs leak paths | Check before committing (gate in section 10). |
| Time split hides a leakage we haven't seen | The seen-vector share (section 8) and the per-CAPEC table expose it; P1-style sanity checks (a depth-3 tree) if a score looks too good. |

## Progress

| Step | What | Status |
|---|---|---|
| Plan | This plan | written 2026-12-14; decisions taken (D27–D29) |
| 1.1 | Primer A (dedupe, time splits, label noise, distribution shift) | done 2026-12-14 |
| 1.3 | `data.py` (registry, pipeline, three split modes) + 11 tests; notebook sections 0–2 | done 2026-12-14 (counts match section 4) |
| 1.4 | `audit.py` (12 rules, D30) + 32 tests; notebook section 3 | done 2026-12-14: round 1 reviewed by Ivan (all attacks); round 2 rules accepted; leftovers 34 of 40 probes (Claude) |
| 1.5 | `experiments.py` (E1–E6, generic loop), `train.py` (forest) + 5 tests; notebook section 4; `reports/p3/rf_baselines.csv` | done 2026-12-14 |
| 2.1 | Primer B (PR-AUC vs ROC, threshold, calibration) | done 2026-12-14 |
| 2.2 | D31 (validation day, two fits); `train.fit_tabular` + tests; `lr_find`; settings chosen on 17 → 18 Jul | done 2026-12-14 |
| 2.3 | Network on E1–E6 (CPU), comparison with the forest, CPU vs GPU timing; `reports/p3/nn_baselines.csv`, `device_timing.csv` | done 2026-12-14 |
| 2.4 | `evaluate.py` (reliability, ECE, Brier, temperature scaling, isotonic, figures) + 6 tests; notebook section 7; `reports/p3/*.png` | done 2026-12-15 |
| 2.5 | Ivan's decisions (D32); `bundle.py`, `train.py` command line, `configs/lab-*.toml` + 5 tests; both lab models exported and loaded back | done 2026-12-15 |
| 3.1 | `internal/parse/modsec` (parser, archive reader, golden + error tests), `featurize modsec`, real-data test | done 2026-12-15 |
| 3.2 | E7: `crs.py` (+ 3 tests), `evaluate.recall_at_flag_rate` / `plot_tradeoff` (+ 2 tests), notebook section 8; `reports/p3/e7_*` | done 2026-12-15 |
| 3.3 | `ml/Dockerfile`, `.dockerignore`, manual workflow `train-image.yml` (D34); first build passed (run 49648788829, 7 min) | done 2026-12-15 |
| 3.4 | Phase documentation: this note, decisions D33–D34, lessons L13–L14, `reports/results.md`, plan, README; three ideas parked | done 2026-12-15; *Concepts learned* open (Ivan) |

## Running log

Written as the work happened, oldest first.

### 2026-12-14

**Planning measurements** (on the P2 feature files, quick scripts; the numbers are in section 3). Three findings
changed the plan.
- **SR-BH's attacks all fall on 17–19 Jul.** The later days only repeat earlier benign requests, so the time
  split is by first-seen day: 17–18 → 19.
- **A quarter of SR-BH's unique benign requests are attacks.** The label audit is a core step, not a footnote.
- **A scanner run is labelled benign.** Most "false positives" of a quick forest on 19 Jul are backup-name
  probes and `TRACE` requests, so the audit gets scanner rules (A6–A8).

A mistake on the way: a shell check on the ModSecurity logs hung because they are still zipped (`find` found
nothing, and `awk` then waited on standard input); stopped, and the P0 counts were used instead.


**Decisions** (Ivan, 2026-12-14): all six recommendations of section 13, recorded as D27–D29. Biblio-US17 has
still not answered; Ivan: "we go without it i guess, maybe make it plug-innable so we can use it easily once it
comes". Section 9a now describes the plug-in path (Go parser, featurizer entry, Python registry entry).


**Session 1, step 1.3** (`data.py`, `tests/test_data.py`, notebook sections 0–2). The counts match section 4
exactly: CSIC 17,977 distinct requests (9,330 / 8,647); SR-BH 358,273 (88,036 / 270,237) after dropping the 667
requests with both labels. Load and prepare take 0.1 s (CSIC) and 1.3 s (SR-BH). E3's split: train 292,554, valid
32,506, test 33,213 (first seen 19 Jul, plus 11 requests from 20–25 Jul); attack share 0.763 in train, 0.670 in
test. E3's test attacks by primary CAPEC class: 66 12,689; 274 3,847 (never in training); 272 3,266; 242 1,669;
126 428; 194 202; 88 83; 34 62; 16 7.
- Found while writing it: `str.replace("", None)` is the wrong way to turn empty times into missing values in
  pandas 3; `Series.where(s != "")` is explicit and was used instead.
- `first_seen` is a helper column for the split, not a feature: `xy()` selects the 37 names from `features.json`
  only.

**Step 1.4, the audit rules.** Checking random hits of each planned rule before Ivan's review changed three
things:
- **A8 (template injection, `{{`) was a misfire.** `{{ data.id }}` is WordPress's own client-side template syntax:
  crawlers find it in the page source and request it as a link. 13,743 attack-labelled requests contain it too,
  because the scanner injected payloads into the same URLs. Dropped before the review. The plan's section 3 had
  called these "template-injection probes"; that was wrong.
- **Time-based SQL injection was missing:** `' / sleep(15) / '` is in 5,605 distinct benign requests that no other
  rule catches. Added to A5.
- **Shellshock first got 0 hits** after the decoding was made "correct" (a `+` stays a plus in a path): the scanner
  wrote spaces as `+` even in paths (`/()+{+:;};+/bin/sleep+15/`). The audit judges intent, so it decodes `+` as a
  space everywhere.

Result: 32,261 of the 88,036 distinct benign requests (36.6%) match a rule, almost all exactly one. **The payload
is in the path in 99–100% of them, never in the query**: a likely reason (hypothesis) is that SR-BH's labelling
looked for attacks in parameters only. `X - Copy (2).js` backup probes and markers like `zappx900ss` are
fingerprints of OWASP ZAP, so a ZAP scan seems to have landed in the benign class. Flags take 1.2 s for SR-BH.


**Step 1.4, round 1 and what came after.** Ivan reviewed A1–A7 (20 samples each): all 140 are attacks. He
accepted the definition "a request sent to find or exploit a weakness; reconnaissance counts" and noted that he
still saw command injections among the requests. Checking the 55,775 unflagged benign requests confirmed it:
command execution with other commands and shell-variable evasions (`&cat$jj $jj/etc$jj/passwd&`, `|sleep 15#`),
SSI (`<!--#exec cmd="ls /"-->`), URLs injected into paths (`https://8501779237819759495.owasp.org`), PHP-CGI `?-s`,
null bytes, and ZAP markers (`zappx2038ss`, `thishouldnotexistandhopefullyitwillnot`). Rules A9–A13 were added and A2
and A6 extended, each tested first on CSIC's normal traffic (0 hits). Flagged: 67,093 of 88,036 (76.2%); by rows,
73,258 of 525,193 benign rows (13.9%) for the first extension.
- The leftovers were still mostly fuzzing (`/blog/@/`, `/blog/|/`, `%` appended to segments, `/.svn`). Two
  positive definitions of benign were tested and failed: the scanner-free days (20–29 Jul, 362,033 rows) hold only
  117 distinct requests, a monitoring loop; and repetition doesn't separate probes from browsing (requests seen
  11–100 times are flagged more often, 88%, than one-offs, 76%).
- Ivan chose option A (D30): stop at signature and fingerprint rules, because rules for "weird paths" would measure
  what the features measure; estimate the remaining noise from 40 random leftovers with a 95% interval instead.
- Consequence for the results: SR-BH's attack labels and per-CAPEC recall are usable; its precision and FPR are
  unreliable in both variants. Trustworthy FPR comes from the lab (P4–P6), where we generate the benign traffic.


**Step 1.4 closed.** Ivan's kernel kept the old `audit` module after the change (Python caches imports per
kernel), which caused errors on "Run All"; a kernel restart fixed it, and the setup cell now loads `%autoreload`.
The review cell first printed "0 of 40 leftovers are attacks" because the verdict list was empty: an empty default
read like a conclusion; it now prints no estimate until verdicts exist. Ivan asked why he should judge the
leftovers ("isn't this why we are training the model?"): the model learns from the labels, so it can't check them,
but the judging doesn't have to be his every round. Ivan accepted the round-2 rules without a sample review, and
Claude judged the 40 leftovers: **34 are probes** (response-splitting `set-cookie: tamper=`, backup-name guesses,
backslash and `/|/` tricks, random-token forced browsing, doubled or blank segments), 2 plausibly a visitor, 4
uncertain (counted benign). 95% interval 71–93%: about 17,800 of the 20,943 audited benign requests are still probes.
- This makes SR-BH's benign class unreliable even after the audit. Open question for step 2.5: should the lab
  model use SR-BH's benign requests at all, or only its attacks (with CSIC's and later the lab's benign traffic)?


**Step 1.5, forest baselines** (300 trees, seeds 0–2, 33 fits in 129 s on 8 cores, peak 1.6 GB; one SR-BH fit
about 6 s; mean over seeds, threshold 0.5 for P/R/F1):

| | Test | Labels | P | R | F1 | PR-AUC | FPR at 95% recall |
|---|---|---|---|---|---|---|---|
| E1 | CSIC 20% | — | 0.933 | 0.807 | 0.865 | 0.958 | 0.317 |
| E2 | SR-BH random 20% | original | 0.992 | 0.992 | 0.992 | 0.998 | 0.005 |
| E3 | SR-BH 19 Jul | original | 0.788 | 0.863 | 0.824 | 0.918 | 0.708 |
| E4 | SR-BH (from CSIC) | original | 0.754 | 1.000 | 0.860 | 0.775 | 0.897 |
| E5 | CSIC (from SR-BH) | original | 0.636 | 0.609 | 0.622 | 0.626 | 0.998 |
| E6 | CSIC 20% | original | 0.933 | 0.803 | 0.863 | 0.957 | 0.323 |
| E6 | SR-BH 19 Jul | original | 0.758 | 0.875 | 0.812 | 0.909 | 0.716 |
| E2 | SR-BH random 20% | audited | 0.996 | 0.994 | 0.995 | 1.000 | 0.005 |
| E3 | SR-BH 19 Jul | audited | 0.876 | 0.954 | 0.913 | 0.959 | 0.489 |
| E4 | SR-BH (from CSIC) | audited | 0.928 | 1.000 | 0.963 | 0.935 | 0.795 |
| E5 | CSIC (from SR-BH) | audited | 0.484 | 0.945 | 0.640 | 0.703 | 0.996 |
| E6 | CSIC 20% | audited | 0.934 | 0.809 | 0.867 | 0.958 | 0.320 |
| E6 | SR-BH 19 Jul | audited | 0.858 | 0.967 | 0.909 | 0.955 | 0.554 |

- Random vs by day: F1 0.99 vs 0.82. The audit lifts E3 to 0.91 and lowers its FPR at 95% recall from 0.71 to 0.49.
- Cross-dataset collapses to "flag everything" (E4 both variants, E5 audited: precision = the attack share).
  Permutation importance of the CSIC model shows why: its top features include `query_len` (CSIC normal ~141
  characters, SR-BH ~4), `query_entropy`, `max_value_len` and `non_ascii_count` (Spanish names exist only in
  CSIC's normal traffic). It learned the shop's forms, a shortcut; it flags 100% of SR-BH's benign requests.
- E3 per class (seed 0): unseen 274 (verb tampering) 0.93 (0.99 audited), thanks to the method features; 272
  (protocol manipulation) is the hardest at 0.62 (0.73); 66 (SQL injection) 0.90 → 0.9995 audited.
- E6 (both datasets) neither helps nor hurts. E1 is below the often-published 0.99 because of dedupe, D25 and
  path+query-only features.


**Session 1 closed** (2026-12-14). Next: session 2, the fastai model (primer B, `lr_find`, NN on E1–E6 through `experiments.run`, CPU vs GPU with the LLM unloaded, threshold and calibration).


**Steps 2.2 and 2.3, the network** (2026-12-14, evening; Ivan went to sleep during 2.3 and agreed that Claude
finishes the runs and the GPU timing).
- **D31 before the network:** with the forest, a random 10% of 17–18 Jul validated at PR-AUC 1.000 while day 19
  gave 0.918, and its 95%-recall threshold (0.977) caught 52% of day 19's attacks; the latest 10% by time is 99.4%
  attacks. Validating 17 → 18 Jul gives 0.899 and a threshold (0.667) that catches 77% on day 19. So every
  experiment now fits twice (selection on train → valid; final on train + valid → test).
- **Settings** (17 → 18 Jul fold, 3 seeds, original labels): no `log1p` 0.721; `log1p` 3 epochs 0.794; **`log1p` 10
  epochs 0.815** (chosen); weight decay 0.1 0.806; layers [1000, 500] 0.773; forest 0.888. `lr_find` valley 8e-4
  to 1.7e-3 across runs; the config uses 1e-3.
- **CPU threads:** torch used all 8 threads, and the same fit took 3.5–11.7 s; with 4 threads a steady 3.7 s
  (probably contention with the host's other guests: an assumption). The network now uses 4 threads; CPU results
  are reproducible for a fixed thread count.
- **Forest vs network** (mean of 3 seeds; PR-AUC, FPR at 95% recall):

  | | Test | Labels | Forest | Network |
  |---|---|---|---|---|
  | E1 | CSIC 20% | — | 0.959, 0.312 | 0.950, 0.340 |
  | E2 | SR-BH random | original | 0.998, 0.005 | 0.999, 0.003 |
  | E3 | SR-BH 19 Jul | original | **0.917, 0.696** | 0.836, 0.958 |
  | E3 | SR-BH 19 Jul | audited | **0.957, 0.498** | 0.947, 0.805 |
  | E4 | SR-BH (from CSIC) | original | 0.789, 0.873 | 0.802, 0.921 |
  | E5 | CSIC (from SR-BH) | original | 0.646, 0.998 | 0.590, 0.933 |
  | E6 | CSIC 20% | original | 0.958, 0.315 | 0.924, 0.512 |
  | E6 | SR-BH 19 Jul | original | 0.909, 0.710 | 0.899, 0.938 |

  Threshold transfer (chosen on validation for 95% recall, applied to the test set): the forest keeps 95% on the
  random splits, gives 77% (81% audited) on day 19, flags everything across apps (E4) or catches 2% (E5). The
  network's threshold on the day fold falls to about 0.01 (0.000 audited): it scores some new attacks at almost
  exactly 0, and the threshold then flags 88–100% of day 19's benign requests. Network seed spread up to 0.56
  (forest at most 0.10). The forest is the stronger candidate for the lab model (step 2.5, Ivan's decision).
- **A mistake on the way:** the script that edits the notebook failed on a wrong cell index (20 instead of 21),
  and the headless run, on a separate shell line instead of chained with `&&`, ran the old notebook anyway: its
  per-class table trained on 17 Jul only (class 34 "never in training", benign FPR 0.82). Caught from the odd
  numbers; the edit now finds cells by their text, and the rerun is correct. Prevention: chain a run to the edit
  it depends on.


**Step 2.3, CPU vs GPU** (2026-12-14, late; the GPUs were free: llama-swap had no model loaded, 2 and 18 MiB used).
E3's final fit (325,060 requests), 10 epochs, seed 0, each setting twice (notebook section 6,
`reports/p3/device_timing.csv`):

| Network | CPU, 4 threads, batch 1024 | GPU, batch 1024 | GPU, batch 4096 |
|---|---|---|---|
| [200, 100] (chosen) | 10.1 s (test PR-AUC 0.890) | 7.3 s, 1.4× (0.888) | 2.8 s, 3.7× (0.889) |
| [1000, 500] | 42.1 s (0.808) | 7.1 s, 5.9× (0.891) | 3.4 s, 12.3× (0.889) |

- Both runs of every setting gave identical scores, on the CPU and the GPU (L7's deterministic mode holds).
- For the chosen network the CPU is enough (seconds per training run); the GPU pays off for the wide network, as
  in P1.
- Same seed and settings, the wide network scores 0.81 on the CPU and 0.89 on the GPU: the device only changes
  the order of floating-point additions, and that moves the result as much as a seed does. Its training is
  unstable on this data.
- Rerunning the whole notebook reproduced every table; the forest's PR-AUC moved in 3 of 39 rows by 1e-6 (its
  8-thread prediction adds the trees' votes in a varying order), everything else is identical.
- Lesson L12 recorded (the unchained notebook edit and run, below).


### 2026-12-15

**Where session 2 stands** (for Ivan, morning of 2026-12-15): steps 2.1–2.3 are done. Open: step 2.4 (calibration:
reliability diagrams, temperature scaling for the network, isotonic for the forest, PR curves) and **step 2.5,
Ivan's decision: which model goes to the lab.** The evidence so far favours the forest (better ranking on the next
day, far more stable, its threshold transfers better); the fastai model remains the course model in the notebook.


**Steps 2.4 and 2.5** (2026-12-15). Ivan took the GPUs back for the LLM; everything here ran on the CPU.
- **Calibration** (seed 0; calibrators fitted on the selection fit's validation scores, applied to the final fit's
  test scores; ECE on the test set):

  | | Forest raw | Forest + isotonic | Network raw | Network + temperature (T) |
  |---|---|---|---|---|
  | E1 (CSIC random) | 0.017 | 0.016 | 0.028 | 0.027 (0.84) |
  | E3 original | **0.086** | 0.131 | 0.239 | 0.245 (11.6) |
  | E3 audited | **0.057** | 0.107 | 0.138 | 0.313 (26.4) |

  Within one distribution both models are already close to calibrated; on the next day every calibrator fitted
  on 18 Jul made 19 Jul worse (attack share 0.73 → 0.67, 0.95 → 0.79 audited, plus new attacks). The network is
  confidently wrong: more than half of the requests it scores near 0 on day 19 are attacks; its PR curve is above
  the forest's between ~55% and 80% recall and collapses below "flag everything" after ~85%.
- Figures checked by rendering them: the "perfectly calibrated" label collided with a line (moved into the legend);
  bins with fewer than 30 requests made the lines jump (left out, stated in the title). A `RuntimeWarning` from
  `np.exp` overflow (raw network outputs in the hundreds) printed an absolute path; the sigmoid is now scipy's
  `expit`.
- **Ivan's decisions (D32):** export **both** models (compare again on lab traffic in P6); train on **all public
  data with audited labels**; **no calibration and no threshold** (set on lab traffic). Forest size: 100 trees
  validated as well as 300 (PR-AUC 0.903 vs 0.899 on 17 → 18 Jul) at a third of the size (8.2 vs 24.7 MB
  compressed on 124k requests); larger leaves shrink it further but cost FPR at 95% recall (0.69–0.74 vs 0.61).
- matplotlib and scipy became direct dependencies at the locked versions (no package changed in `uv.lock`).
- **Export** (from the clean commit `6221cbc`, CPU): `uv run python -m detector_ml.train --config configs/lab-forest.toml`
  (9 s, 18.8 MB) and `--config configs/lab-fastai.toml` (24 s, 0.3 MB). Both train on 309,157 requests (17,977 CSIC
  + 291,180 audited SR-BH), 278,884 of them attacks (**90%**). In-distribution check (a random 10% held out, then
  trained on too): PR-AUC 0.9995 for both, which says the training worked, not how the lab will go (D31).
  Loaded back in a fresh process with `bundle.load(..., expected_names=<current features.json>)`: 0.2 s and 0.8 s;
  scoring all 309k requests takes 0.1 s (forest) and 0.5 s (network); mean score on benign 0.046 / 0.162, on
  attacks 0.995 / 0.982; the two models agree (same side of 0.5) on 97.9% of the requests.
- **For P6:** the training data is 90% attacks and the lab's normal traffic will be mostly benign, so raw scores
  will run high on lab traffic (prior shift, primer B). That is expected and is why D32 sets the threshold and
  calibration on lab traffic.



**Step 3.1, the ModSecurity parser** (2026-12-15; Claude wrote it, D29).
- **Profiled first, in Python, straight from the zip** (all reference counts in `docs/datasets.md`). Three findings
  change how E7 is read: (1) "blocked" mostly means the server's own bad-bot rule on the User-Agent `DotBot`
  (49,427 of 49,452 denials), CRS only warned; (2) only 39% of transactions matched a rule in the method, path or
  query, the rest in headers, cookies or the body, invisible to a model that reads access-log fields (D7, D8);
  (3) paths are anonymized (`d_<8 hex>` segments) in 35% of transactions.
- **Design:** a two-state machine (outside / inside a transaction); a boundary only counts for the transaction's
  own id, so a response body quoting another boundary is content; any alphanumeric id (834 aren't hex, which
  explains P0's two counts: 151,845 loose vs 151,011 strict); lines up to 1 MB (the longest is 82,642 bytes);
  every matched rule kept as `<id>@<variable>`, the variable read from "at X", `against "X"` or libinjection's
  "found within X". `featurize modsec` reads the 30 daily logs straight from `owasp.zip` (Go's `archive/zip`),
  oldest first, source `modsec-<date>`; the `input` struct got an optional `open` function, and its literals
  became keyed (`input{path: ..., parser: ...}`), so a new field breaks nothing.
- **Checks:** golden and error tests on an invented 3-transaction log; a real-data test parses all 151,845
  transactions in 0.6 s and matches the Python counts. One difference was definitional: 8,969 targets contain `?`,
  but 5 are `/wp-config.php.?` with an empty query, so Go's 8,964 non-empty queries are right.
- **Mistakes on the way:** a field and a method both named `request` (Go, like C#, refuses that; renamed); a test
  expected the wrong line number (the parser's was right); a `sed` put a `//` comment mid-line and silently
  commented out two expected counts (the test then compared fewer keys and failed loudly; fixed).
- 151,845 transactions are **17,393 distinct requests**; `features.json` is byte-identical to the models' copy.


**Step 3.2, E7: real 2025 attacks** (2026-12-15). Both lab models (D32) on the 17,393 distinct ModSecurity requests.
- **Scope first:** recall is measured only on the 3,234 distinct requests where a CRS attack rule (930–944) matched
  the method, path or query (`crs.scope`; an `ARGS` match counts only with a query and no body). 885 matched
  attack rules only in headers, cookies or the body; 13,274 matched no attack rule (the bad-bot rule, protocol
  checks). Recall over all 151,845 rows would have measured the dataset's label, not the model.
- **Recall at the raw 0.5 cut-off:** forest 93.4%, network 92.0%. SQL injection about 100%, XSS 97%, command
  execution 95%, file inclusion and restricted files 93%, PHP injection 63–67%, remote file inclusion 9–27% (11
  requests). Only about 2% of the feature vectors occur in training.
- **False alarms:** anonymized paths with no attack rule are the site's own ordinary pages (the anonymizer kept
  names the site doesn't have, mostly probes). The models flag 31% (forest) and 26% (network) of them at 0.5.
  Threshold-free: with 5% of ordinary pages flagged, the network catches 70% of URL attacks and the forest 50%;
  from about 10% the two are equal (77–79%). On E3 the forest led, so the better model depends on the traffic (D32).
- **Ivan's question: "93 doesn't sound very impressive, can it be improved?"** Measured before answering:
  - 87% of the network's misses at the 5% threshold (833 of 957) are restricted-file probes (`/.git/info/exclude`,
    `/.env.save`, `/wp-config.php.bak1`). They look like ordinary file paths; telling them apart needs to know
    *which names* are sensitive, which 37 counting features don't see. And D28 removed SR-BH's scanner probes
    from the benign side instead of relabelling them, so few probes were seen as attacks.
  - At 0.5, some misses are the anonymizer's doing: for several PHP-injection "attacks" the matched path segment
    itself became `d_<hex>`. My first guess, that anonymization explains the misses in general, was wrong at the
    strict end: there recall is higher on anonymized paths (82% vs 64%).
  - Averaging the two models' ranks: 36% / 62% / 86% recall at 1% / 5% / 10% ordinary pages flagged (forest 22 /
    50 / 79, network 30 / 70 / 77): modest and mixed.
  - Levers, best value first: the window layer (P8; scans are bursts), threshold and fine-tuning on the lab's own
    traffic (P5/P6), relabelling the audited probes as attacks (E7's labels stay independent), Biblio-US17's real
    normal traffic, a combined model, text-aware features (a new schema; close to the out-of-scope text model).

**Step 3.3, the training image** (2026-12-15). ml-lab has no Docker or Podman, and the CUDA image is about 6 GB,
too heavy for the normal CI (CPU only, P0). Ivan chose a separate workflow he starts by hand (D34).
- `ml/Dockerfile`: three stages (the uv binary, a build stage, the final image) on `python:3.12.16-slim-trixie`
  with uv 0.13.15, both pinned by digest (checked 2026-12-15). Dependencies are installed in their own layer
  before the code; the project is installed editable, so `data.REPO` resolves to `/app`, where `data/` and
  `models/` are mounted. Runs as a non-root user. `--build-arg TORCH=cpu` gives the CPU build.
- Checked empirically before writing it: fastai imports matplotlib, which complains when the home folder isn't
  writable (`docker run --user` may give no home), so the image sets `MPLCONFIGDIR`. An image has no `.git`, so
  `train._git` falls back to `UNDERATTACK_GIT_COMMIT`, a build argument (+1 test).
- The workflow builds the image, prints the library versions, and trains both model kinds on an invented
  feature file inside the container, then asserts that both `meta.json` files carry the run's commit. The data
  script and both trainings ran locally first, with `git` hidden from the program.
- **First build (Ivan started it): passed**, run 49648788829, 7 min (image 5 min 21 s). The job log needs a
  GitHub login, so the image size wasn't read from here.

**Ivan's decision on the improvement ideas** (2026-12-15): "lets park these ideas for a future phase". Relabelling
the audited probes, a combined model and text-aware features went to the parking lot in `docs/plan.md`;
relabelling is marked as the first experiment for P6.

**Step 3.4, phase documentation** (2026-12-15): the standard sections above, D33–D34, L13–L14, the P3 section
of `reports/results.md`, the plan table, the parking lot and the README. The running log was reordered by date
(entries had been added newest first after session 1).

