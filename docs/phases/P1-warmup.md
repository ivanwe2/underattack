# P1: fastai warm-up on UWF-ZeekData24 (+ NSL-KDD reference)

**Status: in progress** (started 2026-12-13). The running log below is condensed into the standard
sections when the phase closes.

## Goal and outcome

Goal: learn the fastai tabular workflow on modern, real data with honest evaluation, and get baseline
numbers to cite (plan section P1, D21).
Outcome: (fill in at the end of the phase)

## Progress

| Plan step | What | Status |
|---|---|---|
| 0a | Data quality review and decisions | done (D21, D22) |
| 0b | Download and inspect UWF-ZeekData24 | done: **fails** the quality check; corrected CIC-IDS2017 chosen instead (D23) |
| 0c | Request Biblio-US17 (Ivan) | requested 2026-12-13, waiting |
| 0d | ModSecurity 30-day 2025 in the download script | done |
| 1 | Concept primer | done |
| 2 | Notebook setup | done (L6) |
| 3–6 | Notebook: load and clean, splits, random forest, `tabular_learner`, `Dst Port` experiment (together) | written and run by Claude; Ivan's walkthrough pending |
| 7–8 | Evaluation; CPU vs GPU timing | done in the notebook; `reports/results.md` drafted; walkthrough pending |
| 9 | NSL-KDD reference run | **cut** (D24) |

## Running log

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
- **Still to do in P1:**
  - Ivan walks through the notebook section by section, then answers its 6 questions (they feed
    *Concepts learned*).
  - Step 9 (NSL-KDD reference run): not started. It's the first cut if P1 runs long.
  - The phase-closing documentation.

## Decisions

- D21, D22 (step 0a). D23 (after step 0b) supersedes D21.
- D24: step 9, the NSL-KDD reference run, is cut; the by-day split already covers its lessons.

## Concepts learned

Ivan writes this section at the end of the phase.

## Open questions and parked ideas

- When will Biblio-US17 access be granted? P3 can run without it (CSIC + SR-BH), but it's the best
  real-traffic set we have.

## Handoff

(fill in at the end of the phase)
