# P1: fastai warm-up on the corrected CIC-IDS2017

**Status: done** (2026-12-13, 2 sessions; estimate 1.5). Closed by Ivan on 2026-12-13. *Concepts learned* is
still open: Ivan writes it, before P2's documentation block at the latest.

The standard sections come first. The detailed running log, written as the work happened, is kept at the end
as the full record.

## Goal and outcome

Goal: learn the fastai tabular workflow on modern, real data with honest evaluation, and get baseline numbers
to cite (D23).

Outcome:
- **`ml/notebooks/01_warmup.ipynb` runs top to bottom** (about 12 minutes, deterministic). It trains a random
  forest and fastai's `tabular_learner` on the corrected CIC-IDS2017 with two splits, and Ivan walked through it
  section by section.
- **The headline:** a random split gives about 0.999 for every model. On the by-day split (every test attack
  type unseen in training) F1 is still about 0.955, but only DDoS is caught. Every other unseen type is caught
  at 0–8%; DDoS alone is 92% of the test's attack rows.
- **The forest ranks unseen attacks far better than the net:** FPR at 95% recall 0.007–0.016 against
  0.33–0.90 over seeds 0–3. Bigger or longer-trained networks don't help on unseen attacks (5d).
- **`Dst Port`:** no reliable gain for either model over seeds 1–3 (the seed-0 gain was luck), and its
  embedding learned "ports attacked in this lab", not services. It stays out of the main model.
- **The GPU pays off only for a big network:** 1.1–1.8× for the default 39,228 weights, about 11× for 8.4
  million.
- Step 9, the NSL-KDD reference run, was cut (D24): the by-day split already covers its lessons.

## What was built

| What | Where |
|---|---|
| The warm-up notebook: setup, load, clean, splits, random forest, `tabular_learner` (5a–5d), `Dst Port` experiment, results, CPU vs GPU, save | `ml/notebooks/01_warmup.ipynb` |
| Evaluation metrics, shared with P3's `evaluate.py`: `binary_report`, `fpr_at_recall`, `rate_by_type` | `ml/src/detector_ml/metrics.py`, 9 tests in `ml/tests/test_metrics.py` |
| Results: JSON written by the notebook, and the readable write-up | `reports/p1/cicids2017_results.json`, `reports/results.md` |
| Notebook rules (thin notebooks, committed outputs, explicit splits, nothing machine-specific in outputs) | `ml/notebooks/README.md` |
| Data review scripts from step 0b (the shortcut tests) | `ml/scripts/p1_data_review/` |
| Downloads: the corrected CIC-IDS2017, UWF-ZeekData24 (leakage demo), ModSecurity 30-day 2025 (P3) | `scripts/download_datasets.sh` (15 files with SHA-256) |
| Dependencies: `scikit-learn`, `ipykernel`; the torch builds as dependency groups `cu132` (default) and `cpu` (L6) | `ml/pyproject.toml`, `ml/uv.lock` |

How to run (in ml-lab, from the repo root):

```bash
scripts/download_datasets.sh --verify     # the data is on disk and matches its checksums
cd ml && uv sync && uv run pytest         # 12 tests

# Interactive: VS Code → ml/notebooks/01_warmup.ipynb → kernel ".venv" → Restart, then Run All.
# Headless (this produced the committed outputs; about 12 min, peak about 6 GB of RAM):
uv run --with nbclient jupyter execute --inplace --timeout=1800 notebooks/01_warmup.ipynb
```

Before a run: the LLM container's model is unloaded (sections 5–8 use the GPU), and no other notebook kernel is
running (L9).

## Decisions

- **D21** (superseded by D23): UWF-ZeekData24 as the warm-up. It failed the data check in step 0b.
- **D22:** more HTTP data for P3 (Biblio-US17 requested, ModSecurity 30-day added, SR-BH label audit).
- **D23:** the corrected CIC-IDS2017, split by day so the test holds only unseen attack types, with the random
  split reported alongside.
- **D24:** step 9 (NSL-KDD) cut.

Choices inside the notebook (not numbered decisions; the reasons are in the notebook text):
- "Attempted" flows count as benign, as the dataset's authors advise.
- Duplicates are removed on the feature columns plus the label, leaving `Dst Port` and `day` out of the
  comparison, so the main model and the `Dst Port` experiment use the same rows.
- fastai's default preprocessing, without a log transform (5c).
- `Dst Port` stays out of the main model (section 6).

## Results

Full tables in `reports/results.md`. The numbers that matter:

| Model (seed 0) | Split | F1 | PR-AUC | FPR at 95% recall |
|---|---|---|---|---|
| Random forest | random | 0.9996 | 1.0000 | 0.000 |
| Neural net | random | 0.9985 | 0.9998 | 0.000 |
| Random forest | by-day | 0.9551 | 0.9686 | 0.016 |
| Neural net | by-day | 0.9565 | 0.9513 | 0.332 |

Over seeds 1–3 on the by-day split, the forest's FPR at 95% recall stays at 0.007–0.016 and the net's moves
between 0.59 and 0.90. Per attack type (by-day, every model): DDoS 99.5–99.9%, Portscan 5–7%, everything else
0–8%.

## What broke and why

Incidents (details in `docs/lessons-learned.md`):
- **L6:** `uv add` silently swapped the CUDA torch build for PyPI's. Fixed with dependency groups.
- **L7:** seeded GPU runs differed by up to 0.01. Fixed with `torch.use_deterministic_algorithms(True)` and
  `CUBLAS_WORKSPACE_CONFIG`.
- **L8:** out-of-memory kills from fastai `Learner` reference cycles. Fixed with functions and `gc.collect()`.
- **L9:** two notebook runs at once ran ml-lab out of memory; one kernel crashed. One run at a time.

Things that turned out wrong when tested:
- **UWF-ZeekData24** looked ideal on paper (real, recent, log-based), but a one-question tree separates its
  classes at 97.5% (step 0b). Hence D23.
- **Claude's first test example** for the collinear-point pitfall in `roc_curve` didn't trigger it. A 6-row
  example does; checked that the test fails without the fix.
- **A log transform** that changes nothing on the random split cut DDoS recall to 0.84–0.88 on the by-day
  split (5c).
- **The `Dst Port` gain** (forest PR-AUC 0.969 → 0.987, net FPR at 95% recall 0.33 → 0.09) came from one
  seed, and the first notebook text reported it as a finding. Over seeds 1–3 it disappears.

## Concepts learned

*Ivan writes this section, in his own words.* Prompts, from the questions at the end of the notebook:
1. Why does a port scan produce identical flows, while most benign flows don't?
2. If a duplicate sits in both the training and the test set, does the score look better or worse than it
   really is? Why?
3. On the by-day split, F1 is about 0.95 but most attack types are caught 0%. How can both be true, and which
   number belongs in a report?
4. Why does PR-AUC barely move when the 0.5-threshold recall swings a lot?
5. Why didn't a bigger network, trained longer, catch more unseen attacks? What would?
6. What did the port embedding learn, and what happens to a port the model never saw in training? Why did the
   seed-0 "gain" from the port disappear over seeds 1–3?
7. Why does the GPU barely help the default network, but run the 200× one about 11 times faster? Why does a
   large language model need a GPU at all?

Vocabulary worth having in your own words: features and label; train, valid and test; stratified split;
leakage; `TabularPandas` and its procs; embedding; batch, epoch, loss, learning rate; `lr_find`,
`fit_one_cycle`; overfitting; precision, recall, F1, PR-AUC, FPR at a fixed recall; threshold vs ranking.

## Open questions and parked ideas

- **Biblio-US17 access** is still pending. P3 can start without it.
- **P3 checks carried over:** the SR-BH benign-label audit (D22) and the ModSecurity count (151,845
  transactions against the paper's 147,205).
- **Not tried, parked:** gradient-boosted trees (XGBoost, LightGBM, CatBoost) and newer tabular networks
  (FT-Transformer, TabM, TabPFN); an ensemble of forest and net (fastbook chapter 9). Would any rank unseen
  attacks better than the forest? A candidate baseline for P3 if time allows.
- **GPU work** (Ivan's interest: managing GPUs in Kubernetes) stays in the parking lot for January (D14): the
  P3 training image becomes the first GPU Job. The one model in this project's orbit that would need real GPU
  time is the raw-request text model, also parked.
- **NSL-KDD** comparison numbers: the files stay downloaded, for after 31 Dec if wanted.

## Handoff

For P2 (Go featurizer, Ivan writes):
- **Correlated features share their importance** (section 4): don't drop a feature only because its
  importance alone is low.
- **Identifier-like values make lab shortcuts** (section 6): the port embedding learned "attacked in this lab",
  not "what the service is". The same would happen with whole paths or hostnames as categories; features
  should describe the request's shape and content, not which URL of Juice Shop it hit.

For P3 (training and evaluation):
- `detector_ml.metrics` is ready for `evaluate.py`.
- **Report per attack type (or source), ranking metrics and at least 3 seeds;** never one F1 at 0.5 from one
  run. Keep a random forest next to the net as the baseline: here it ranked unseen attacks far better.
- In `train.py`: deterministic mode plus `CUBLAS_WORKSPACE_CONFIG` (L7); one function per experiment with
  `gc.collect()` (L8); explicit splits by time or source (L5); one run at a time in ml-lab (L9).
- Small tabular models gain little from the GPU, so the model service (P7) can run on the CPU. The training
  `Dockerfile` (P3 step 7) targets the January GPU Job (D14).

## Appendix: running log

### Progress

| Plan step | What | Status |
|---|---|---|
| 0a | Data quality review and decisions | done (D21, D22) |
| 0b | Download and inspect UWF-ZeekData24 | done: **fails** the quality check; corrected CIC-IDS2017 chosen instead (D23) |
| 0c | Request Biblio-US17 (Ivan) | requested 2026-12-13, waiting |
| 0d | ModSecurity 30-day 2025 in the download script | done |
| 1 | Concept primer | done |
| 2 | Notebook setup | done (L6) |
| 3–6 | Notebook: load and clean, splits, random forest, `tabular_learner`, `Dst Port` experiment (together) | done; walked through with Ivan |
| 5d | Network size and training length (added after the walkthrough, at Ivan's question) | done |
| 7–8 | Evaluation; CPU vs GPU timing | done (`reports/results.md`) |
| 9 | NSL-KDD reference run | **cut** (D24) |
| close | Phase documentation | done 2026-12-13; *Concepts learned* still open (Ivan) |

### 2026-12-13

**Why a step 0.** Before the primer, Ivan asked for a full P1 plan and a check that the data is worth
training on: NSL-KDD comes from 1998 and "sounds irrelevant to today's metrics". So P1 got a step 0, a
data quality review, before any training.

**Step 0a, data quality review.** Searched for modern alternatives, both for the warm-up (network data
with ready-made tabular features) and for the main HTTP data.
- Warm-up candidates:
  - **UWF-ZeekData24** (2025): real traffic over 4 weeks, Zeek connection logs, MITRE ATT&CK labels,
    CC BY 4.0. Chosen.
  - NF-UNSW-NB15-v3 (2025 NetFlow release of 2015 data): runner-up. The underlying UNSW-NB15 separates
    benign from attack traffic by TTL by design (Flood et al., EuroS&P 2024).
  - Original CIC-IDS2017/2018: known labelling errors; in some attack classes up to half the flows are
    artefacts (Engelen et al.).
  - NSL-KDD: simulated 1998 traffic, weak as a benchmark. The professor only mentioned it as an example.
    Kept anyway as a short reference run, because so many papers report NSL-KDD numbers.
- HTTP data:
  - **Biblio-US17**: 47.4M real requests (method + URI) from a university library server in 2017,
    labelled with four detectors plus manual review, time partitions built in. Its files are restricted;
    access is by request. The repository API gave the archive's size (1.22 GB) and MD5, and both its
    file downloads and its README return HTTP 401 without access.
  - **ModSecurity 30-day 2025**: 147,205 real attack requests, CC BY 4.0, 29.5 MB on Zenodo. Attacks only,
    so it's a recall test.
  - **SR-BH 2020 label noise**: the WAMM paper (arXiv 2512.23610) reports 48,522 (about 9%) benign rows that
    are attacks. Not independently verified; their cleaned data is "available on request". To audit in P3.
- Decisions (Ivan, 2026-12-13): D21 (UWF-ZeekData24 as the warm-up, NSL-KDD as a reference run) and D22
  (request Biblio-US17, add ModSecurity 30-day, audit SR-BH in P3).
- Plan changes: P1 estimate 1.25 → 1.5 sessions (step 0). The NSL-KDD reference run is the first thing to
  cut if P1 runs long. CLAUDE.md, README and `docs/datasets.md` updated to match.

**Step 0c, Biblio-US17 request.** The repository's files return HTTP 401 without access. Ivan sent the
"request a copy" form (2026-12-13). Approval is manual; P3 doesn't wait for it.

**Step 0b, UWF-ZeekData24: it fails the quality check.**
- Downloaded the full Parquet set (7 weekly files, 140 MB, 1,916,757 records, 27 columns), the CSV subset
  per tactic (22 MB) and the dataset's own metrics files, from `datasets.uwf.edu/data/UWF-ZeekData24/`.
- **The classes come from different months.** Every attack record is from 2024-02-28 to 2024-03-27; every
  benign record is from 2024-10-31 to 2024-11-05. No week holds both. A time-based split is impossible,
  and anything that changed between March and November separates the classes.
- **The classes are different kinds of traffic.**
  - Benign: 92% DNS (port 53), plus NTP and DHCP.
  - Attacks: 93% one brute force (T1110, Credential Access) over SSL to port 4848.
  - All 15 attack source IPs also appear in the benign data, so IPs alone don't give it away.
- **Shortcut test** (`ml/scripts/p1_data_review/uwf_zeekdata24_check.py`), using behaviour-only columns
  (no IPs, ports, ids or time):
  - A **depth-1** decision tree reaches **97.5%** test accuracy on near-balanced classes (940,504 attack,
    958,109 benign), using only Zeek's `history` field.
  - Depth 3 reaches 98.2%.
  - The model would learn "DNS or not DNS".
- **Label quirks:** 18,144 rows have `label_binary` = "Duplicate" (connections copied so that one
  connection can carry three tactics: Defense Evasion, Persistence and Privilege Escalation have
  identical counts). 7,059 exact duplicate rows.
- Verdict: useless as a baseline, but a perfect example of dataset "design smells" for the primer and
  the discussion. D21 needs revising.
- `pyarrow` was used only for the inspection (`uv run --with pyarrow`, a temporary overlay), not added to
  the project.

**Step 0b, fallback check: the corrected CIC-IDS2017** (Liu, Engelen et al., IEEE CNS 2022,
`CICIDS2017_improved.zip`, 328 MB, a direct download from the authors' site).
- 2,099,976 flows over five days, 91 columns (CICFlowMeter features). Monday is benign only; each of
  Tuesday–Friday holds benign traffic plus that day's attacks.
- 11,979 flows labelled "Attempted" were relabelled benign, as the authors advise. Attack share after
  that: 24.1%. After the authors' corrections only 104 flows are web attacks (73 brute force, 18 XSS,
  13 SQL injection).
- 385,121 exact duplicate feature rows (18%).
- Attacks come from 7 source IPs.
- **Shortcut test** (`ml/scripts/p1_data_review/cicids2017_improved_check.py`), no IPs, ports or time:
  - A depth-1 tree reaches 91.0% balanced accuracy (on `RST Flag Count`).
  - A **depth-3 tree reaches 98.5%**.
  - One attack type against benign at a time, a depth-3 tree catches 99–100% of every type with large
    enough counts, at a false-positive rate of at most 0.4%.
- What this shows: the trouble with network-flow benchmarks isn't only age. Lab-generated attacks (floods,
  scans, brute force) really do look different, so a **random split** gives about 99% for almost any
  model. A meaningful warm-up result needs a split that holds out **attack types the model has not seen**
  (for example train Mon–Wed, test Thu–Fri), which is what the official NSL-KDD test file already does.
  That is the same question our headline result asks (D3).

**Step 0d, ModSecurity 30-day 2025 added to the download script.** `owasp.zip` from Zenodo record 17178461.
- MD5 matched Zenodo's (`95b7a823…`); SHA-256 recorded. `--verify` passes for all 7 files.
- Format: ModSecurity serial audit logs, one per day for 30 days.
- 151,845 transactions, not the paper's 147,205 (reason unknown; check in P3). 6% of the URIs have a
  query string.

**Step 2, notebook setup.**
- `uv add "scikit-learn>=1.10"` (used directly from P1 on; it was only a dependency of fastai) and
  `uv add --dev "ipykernel>=7.4"` (the kernel VS Code's notebook UI talks to). Installed: scikit-learn
  1.10.0, ipykernel 7.4.0.
- **Surprise (L6):** each `uv add` re-synced the environment *without* the `cu132` extra and swapped torch
  for PyPI's build. That cost about 7 GB of uv cache and gave no warning. A plain `uv run` would have done
  the same, and that's the command CLAUDE.md lists.
- **Fix:** the torch builds are now two conflicting **dependency groups** instead of extras, with
  `default-groups = ["dev", "cu132"]`.
  - Plain `uv sync`, `uv run` and `uv add` keep `2.15.0+cu132`. Checked: `uv sync --locked` was a no-op,
    `uv run python -c 'import torch'` printed `2.15.0+cu132`, and pytest passes.
  - CI now runs `uv sync --locked --no-default-groups --group dev --group cpu`, then
    `uv run --no-sync pytest`. A dry run of that sync here would swap in `torch 2.15.0+cpu`.
  - The lock now resolves 147 packages.
  - The README, `ml/README.md`, the GPU check docstring and P0's summary sections are updated. P0's
    running log stays as it was.
- `ml/notebooks/README.md` sets the notebook rules:
  - thin notebooks;
  - kernel `ml/.venv`;
  - **outputs committed**, kept small, after a restart and run top to bottom;
  - explicit splits (L5).
- Still for Ivan, when he opens the first notebook: install the **Jupyter** extension in VS Code *on
  ml-lab* (Extensions → Jupyter → "Install in SSH: ml-lab"), then pick `.venv` as the kernel.

**Decision D23 (Ivan, option A of three).**
- The warm-up uses the **corrected CIC-IDS2017**, with two splits:
  - a random one, for the "99%" number;
  - **by day**: train on Mon–Wed, test on Thu–Fri, so every test attack type is new to the model.
- NSL-KDD stays as the reference run. UWF-ZeekData24 is kept only for a leakage demo in the primer.
- Options B (NSL-KDD alone) and C (keep UWF-ZeekData24) were rejected.
- Bookkeeping:
  - The download script now includes the CIC-IDS2017 zip and UWF's 7 Parquet files. Neither source
    publishes checksums, so their SHA-256 is our own record. 15 files verify.
  - UWF's CSV subset and metrics files were deleted locally (not needed).
  - The plan's P1 steps 3–4, `docs/datasets.md`, README and CLAUDE.md are updated.
- Ivan asked what the notebook is and why it's needed: answered in the session (Jupyter notebooks vs
  scripts). P1 uses a notebook, P3 moves training into `train.py`.

**Step 1, concept primer** (given in the session). Topics:
- `TabularPandas` and its procs;
- categorical embeddings;
- the tabular model;
- `lr_find` and `fit_one_cycle`;
- random forests;
- leakage and shortcuts (with the UWF example);
- why accuracy misleads.

Defaults checked in the installed fastai 2.8.12 rather than quoted from memory:
- `tabular_learner`: `layers=[200,100]`, Adam, `lr=1e-3`.
- Embedding size rule: `min(600, round(1.6 * n**0.56))`, e.g. 3 for 3–4 categories, 14 for 50, 77 for 1,000.
- `lr_find`: 1e-7 → 10 over 100 steps, suggestion "valley".
- `fit_one_cycle`: `div=25`, `pct_start=0.25`.
- `FillMissing`: median, plus a `_na` indicator column.

A test showed that `FillMissing` and `Normalize` compute their statistics on the **training rows only**.
Train median 2.5 against an all-rows median of 4.0; train mean 2.5. So the procs don't leak validation
data, as long as the split is passed in.

**Change to the working agreement (Ivan, 2026-12-13).** Python isn't Ivan's main language, so the P1
notebook is written together:
- Claude writes the cells, with Markdown explanations and `# C#:` comparisons.
- Ivan runs them, makes the decisions, does the "try it" exercises and answers the questions in the
  notebook.
- Steps 3–6 and 9 are now marked [Together] in the plan. Go code stays "Ivan writes".
- Ivan also chose the optional **`Dst Port` experiment** (plan step 6b).

**Step 3, notebook part 1 (setup, load, clean).** `ml/notebooks/01_warmup.ipynb`. Checked by running a
scratch copy with `nbclient` before handing it over: 13 s end to end, 0.94 GB DataFrame.
- **Load:** read straight from the zip. Identifier columns are never loaded. Everything is `float32`,
  except the label.
  - Measured on 2,099,976 rows: the plain pandas CSV reader takes **4.4 s**, so `pyarrow` isn't needed.
- **Attempted flows:** 11,979 relabelled benign. Most are Botnet (4,067), DoS Slowhttptest (3,368) and
  DoS Slowloris (1,847).
- **inf/NaN:** only 5 rows, all benign: `Flow Bytes/s` and `Flow Packets/s` are infinite when the flow
  duration is 0. Dropped.
- **Duplicates:** 385,016 (18.3%), compared on the 82 feature columns plus the label. `Dst Port` and
  `day` are left out of the comparison, so the main model and the `Dst Port` experiment use the same
  rows.
  - **Port scans collapse:** `Portscan` 159,066 → 1,683 and `Infiltration - Portscan` 71,767 → 6,127.
    Two probes differ only in the destination port, which isn't a feature.
  - Benign loses 10%.
  - **Every other attack type has no duplicates.**
  - With `Dst Port` in the comparison only 258,993 rows would go.
- **Label conflicts:** 111 feature rows appear with two labels; 14 of them as benign and attack at once.
  They set a small floor on the error. Kept.
- **After cleaning:** 1,714,955 rows; attack share **16.5%** (it was 24.1% before the dedupe).
  - Training days (Mon–Wed) hold benign, FTP/SSH-Patator, the DoS family and Heartbleed (11).
  - Test days (Thu–Fri) hold DDoS 95,144, Infiltration-Portscan 6,127, Portscan 1,683, Botnet 736,
    web attacks 104 and Infiltration 36.
  - **So DDoS dominates the unseen-attack test.** The results must be reported per attack type, or DDoS
    alone decides the number.
- **Outputs and privacy:** fastai's import prints a `torch.jit.script` FutureWarning that contains an
  absolute local path. The setup cell filters that one warning, and the notebook rules now say "no
  absolute paths, hostnames or IPs in outputs; clear tracebacks".

**Steps 4–8 written in one go** (Ivan, 2026-12-13: "write all the parts and we can go over each of them in
detail later", while he was away for about an hour).
- **How it was built:**
  - Every part was first prototyped in a scratch script (timings, memory, results), then put into the
    notebook.
  - The notebook was run end to end with `nbclient`: 26 code cells, about 2.5 min, no errors, no stderr.
  - Two full runs give identical results.
  - The committed outputs come from the first of the two runs.
- **New module `ml/src/detector_ml/metrics.py`,** with tests:
  - `binary_report` (precision, recall, F1, FPR at 0.5, PR-AUC, FPR at 95% recall), `fpr_at_recall` and
    `rate_by_type`;
  - shared with P3's `evaluate.py`;
  - 9 tests. One checks a real pitfall: `roc_curve`'s default `drop_intermediate=True` drops collinear
    points and would overstate the FPR. My first example for it was wrong (4 rows don't trigger the drop);
    a 6-row example does. Checked that the test fails with the default and passes with the fix.
- **Splits (step 4):**
  - random, stratified by attack type, 70/10/20;
  - by-day: train and valid from Mon–Wed (996,880 / 110,765), test Thu–Fri (607,310).
  - Asserts check that the parts don't overlap and cover every row. No test attack type appears in
    training.
- **Random forest (step 5):** 100 trees, `max_samples=200_000`, about 10 s.
  - Random split: F1 0.9996.
  - By-day: F1 0.955, but per type only DDoS is caught (0.997); Portscan 0.05, everything else 0.
  - Feature importance: impurity is spread over packet-size columns (top 0.12), so no leakage alarm.
  - **Permutation importance is about 0 for every column:** correlated near-copies (`Packet Length Std`
    and `Variance`, ...) stand in for each other. Kept as a teaching point.
- **`tabular_learner` (step 6):**
  - Batch size 4096: 243 batches per epoch, 39,228 weights. `lr_find` valley 1e-3. 3 epochs of
    `fit_one_cycle`, about 1 s per epoch on the GPU.
  - By-day: F1 0.9565, the same per-type picture, but **FPR at 95% recall 0.33**, against the forest's
    0.016.
  - Random: F1 0.9985.
- **Stability check (step 6, section 5c), added after a prototype surprise:**
  - A signed log transform of the continuous columns dropped by-day DDoS recall.
    - At lr 3e-3 in the prototype: to 0.10–0.61.
    - At lr 1e-3 in the notebook: 0.997 → 0.84–0.88.
  - PR-AUC stays at 0.94–0.95 either way.
  - Without the transform, DDoS recall is 0.996–0.997 for seeds 1–3, but FPR at 95% recall varies from
    0.59 to 0.90.
  - Decision: keep fastai's default preprocessing (no log) and show the check in the notebook.
- **`Dst Port` experiment (step 6b):**
  - The port is a number for the forest and a categorical with an embedding for the net (1,620 ports in
    training, embedding size 100).
  - At threshold 0.5 nothing changes per type.
  - The ranking improves: forest PR-AUC 0.969 → 0.987; net FPR at 95% recall 0.33 → 0.09.
  - 79% of the `Infiltration - Portscan` test rows hit ports unknown to the model (`#na#`).
  - **The embedding learned the lab, not services:**
    - 80, 21 and 22 (the services attacked in training) end up close together, at cosine 0.2–0.55;
    - 443 and 53 (no attacks in training) sit next to 88, 389, 445, 137/139 and 123, at cosine 0.4–0.85.
  - `Dst Port` stays out of the main model.
- **Timing (step 8), one epoch:**
  - Batch size 4096: CPU 1.8–2.5 s, GPU 1.1 s. Batch size 1024: CPU 2.9–3.2 s, GPU 2.6–2.7 s.
  - The prediction holds: a small tabular net gains little from the GPU.
- **Two incidents, logged as lessons:**
  - **L7:** seeded GPU runs aren't reproducible without `torch.use_deterministic_algorithms(True)`. Turned
    on in the notebook's setup; no visible slowdown.
  - **L8:** out-of-memory kills (exit 137) from fastai `Learner` reference cycles. Fixed with
    functions plus `gc.collect()`; peak 5.9 GB.
- **Results:** `reports/p1/cicids2017_results.json`, written by the notebook, and `reports/results.md`,
  generated from it.

**Walkthrough with Ivan (evening).**
- The first pass started too deep (GPU determinism in section 0) and Ivan felt lost. Restarted from the big
  picture: what one flow is (with medians of real Wednesday rows: normal browsing, DoS Hulk, Slowloris), three
  words (features and label, train and test, score and threshold), and the sections in plain words. Then one
  section per message; section 5 and sections 7–8 each in one message, at his request.
- Ivan read the notebook's questions but didn't answer them in the session; they are the prompts for
  *Concepts learned*.
- **Ivan's questions:** is the net weak, or just undertrained? Are there better networks? Would one with more
  weights do better, and need the GPU? He had expected training to take hours. Answer: tabular data trains in
  seconds, and the limit on unseen attacks is information in the training data, not capacity. Tested in a new
  section 5d. Better tabular models (gradient-boosted trees, FT-Transformer, TabM, TabPFN) are parked.
- **Training stays on the GPU** (Ivan wants to learn running GPUs in Kubernetes). The GPU node itself stays
  parked for January (D14).

**Follow-ups from the walkthrough** (the notebook re-run twice, about 12 min each):
- **Section 5d, network size:** [200, 100], [1000, 500] and [4000, 2000] (39 k, 595 k and 8.4 M weights),
  3 and 10 epochs, seeds 1–3. Random-split F1 0.9986 → 0.9991. On the by-day split every bigger or longer
  version is the same or slightly worse (unseen attacks other than DDoS caught: 1.5–4.6% → about 1%). The
  prediction, written into the notebook before the run, holds.
- **Two caveats replaced by measurements:**
  - The forest with seeds 1–3 (5c): FPR at 95% recall 0.007–0.016. Its lead over the net is real.
  - `Dst Port` with seeds 1–3, both models (section 6): no reliable gain. The seed-0 "improvement" was luck;
    the first notebook text had reported it as a finding.
- **Section 8:** the 8.4 M-weight network takes 66.6 s per epoch on the CPU against 6.2 s on the GPU (10.7×);
  the default network stays at 1.1–1.8×.
- **Text fix in 5c:** "scores below 0.5 but still above benign" holds for DDoS under the log transform, not for
  all unseen attacks; the net scores the other unseen attacks no higher than much of the benign traffic.
- **Code:** `run_rf` gained `seed`, `run_nn` gained `layers`. The save cell moved to the end (section 9), so the
  JSON also holds the seed checks, 5d and the timings. nbclient's per-cell timestamps are stripped before
  committing (rule added to `ml/notebooks/README.md`).
- **Incident (L9):** Ivan re-ran the old notebook in VS Code while Claude's headless run was going. Two runs at
  once ran ml-lab out of memory, and his kernel crashed. Claude's run survived, but its timings had overlapped,
  so the committed outputs come from a second, clean run. Rule: one notebook run at a time.
- **Determinism, again:** Ivan's afternoon run rewrote the results JSON byte for byte, and the two evening runs
  match in every output except the timings.
- **Step 9 cut (D24),** agreed with Ivan. The NSL-KDD files were checked on disk: 17 of KDDTest+'s 37 attack
  types are missing from KDDTrain+ (3,750 of 12,833 test attack rows). The by-day split asks the same question
  in a stricter form.
- **Closing documentation:** this note restructured into the standard sections. *Concepts learned* waits for
  Ivan.
