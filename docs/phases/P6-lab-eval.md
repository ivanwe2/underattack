# P6: evaluate on lab data and retrain

**Status: done** (2026-12-18, 1 session; estimate 1.25 in `docs/plan.md`). Open for Ivan: a look at D45, and *Concepts
learned*.

The standard sections come first; the plan, the progress table and the running log follow.

## Goal and outcome

Goal: the headline result. How good is a model trained on public data when it meets a new app, and what brings it back?

Outcome, as attacks caught when 1% of the normal requests may be flagged (the fastai network):
- **97%** on held-out public data, **35%** on the lab, **78%** after adding 90 minutes of the lab's normal traffic, and
  **96%** with half of the lab's attacks as well (measured on the other half).
- **66%** on pages of the app it has never seen. This is the honest limit, and it decided the model: the random forest
  reaches 99.5% on known pages and 0% on new ones.
- **The login brute force is not included in these lab numbers.** It is never caught per request, because normal users send
  the identical request; counted as a fifth attack, 96% would be 77%. It is P8's job. (Stated next to the headline
  everywhere, Ivan 2026-12-18.)
- The project uses `lab-fastai-v3`, with its alarm threshold in the bundle; `lab-fastai-v2`, without lab attacks, is kept for
  comparison (D46).

## What was built

| Path | What |
|---|---|
| `ml/src/detector_ml/lab.py` | load the lab runs, overlap between runs, per-tool tables, feature attribution (sampled Shapley values) |
| `ml/src/detector_ml/retrain.py` | the split (D45), the variants R0–R5, `--new-pages`, the lookup-list baseline |
| `ml/src/detector_ml/train.py` | a `[lab]` table in the config: benign lab runs and half of the attack vectors join the training, another run sets the threshold |
| `ml/src/detector_ml/evaluate.py`, `audit.py`, `experiments.py` | two figures, `alarm_threshold` (L21); the "relabelled" variant (R1) |
| `ml/configs/lab-fastai-v3.toml`, `lab-fastai-v2.toml` | the model the project uses, and the comparison |
| `ml/notebooks/03_lab_eval.ipynb` | the whole phase with explanations, committed with outputs |
| `ml/tests/test_lab.py`, `test_retrain.py`, `test_bundle.py`, `test_evaluate.py` | 28 new tests (121 in total), among them "no attack vector is in both training and test" |
| `reports/p6/` | CSVs, `headline.png`, `learning_curve.png` |

All written by Claude. The error analysis was planned as Ivan's part; he asked Claude to do it.

```bash
cd ml
uv run python -m detector_ml.train --config configs/lab-forest.toml        # the P3 models, if they are missing
uv run python -m detector_ml.train --config configs/lab-fastai.toml
for m in forest fastai; do                                                 # about 3 and 11 minutes
  uv run python -m detector_ml.retrain --model $m
  uv run python -m detector_ml.retrain --model $m --new-pages
done
uv run python -m detector_ml.train --config configs/lab-fastai-v3.toml     # -> models/lab-fastai-v3/; then v2
uv run --with nbclient jupyter execute --inplace notebooks/03_lab_eval.ipynb
```

## Decisions

- **D45:** how the lab data is split and counted: attacks by feature vector, normal traffic by run; 1% budget.
- **D46:** the project uses `lab-fastai-v3`: the network, trained on public data, normal lab traffic and half of the lab's
  attack vectors. `lab-fastai-v2` (no lab attacks) is the comparison.

D45 follows Claude's recommendation; D46 is Ivan's decision.

## Results

Full tables: `reports/results.md` (P6 section).

| Attacks caught at a 1% false-alarm budget | Forest | Network |
|---|---|---|
| Public data, random held-out part | 98% | 97% |
| My lab, nothing retrained | 0% | 35% |
| My lab, + 90 min of its normal traffic | 99.5% | 78% |
| ... + half of the lab's attacks | 99.5% | 96% |
| That last model, on pages never seen in training | 0% | 66% |

Lab rows: mean of sqlmap, XSS, nikto and ffuf; login brute force not included (0%).

![One scale](../../reports/p6/headline.png)

**Error analysis in four lines:**
- **False positives** are the everyday requests: the home page, JavaScript bundles, product images, socket.io. The hard
  searches (`O'Neil`) are flagged too, but they are about 1% of the problem.
- **Why:** the public data has hardly any normal requests of that shape (98% of its one-level paths are attacks). The
  scores rise through `digit_ratio`, path length and depth (forest), `param_count` and `digit_ratio` (network).
- **False negatives** are plain words without a payload: ffuf's `/page_1` and `/401`, nikto's backup-file names.
- **Conclusion:** the models mainly lacked this app's normal traffic. Retraining confirmed it; attack examples then helped
  with ffuf's plain words.

## What broke and why

- **L19:** the planned test run wasn't unseen. Run G repeats the requests of runs B–F.
- **L20:** a near-perfect score came from memorizing the app. The lookup list and the hidden pages showed it.
- **L21:** the alarm threshold sat exactly on the score of one popular page, so that page was flagged or not by chance.
  Found because the exported model didn't match its experiment. All experiments were rerun with the fixed rule.
- **Smaller ones, no lesson entry:**
  - The forest's scores differed in the last digits between runs, because its trees are summed in whatever order the
    threads finish. Scores are now rounded to 6 decimals: a score equal to a threshold must not fall either way.
  - With each normal lab page counted once, retraining was much weaker (network 51% against 82% on validation data). Likely
    reason for the forest: a page that occurs once among 310,000 rows is missing from about a third of the trees'
    samples.
  - nikto probes for `/<ip>.zip`, so an in-cluster IP showed up in a table. Printed targets are masked now.

## Concepts learned

*Ivan writes this section, in his own words.* Prompts:
1. What is domain shift? Use `/styles.css` as the example.
2. Why does "97–100% of attacks caught at 0.5" say nothing here?
3. Why wasn't "hold out run G" a fair test, and what does splitting by feature vector fix?
4. What is the difference between memorizing an app and recognizing an attack? Which two checks told them apart?
5. Why did normal traffic help more than attack examples?
6. Why can no per-request model catch the login brute force, whatever the training data?
7. Go back to the forest and the network: why might a network do better on a page it has never seen?

## Open questions and parked ideas

- **In-cluster IP in two run manifests** (`runs/c1/nikto.yaml`, `runs/g1/tools.yaml`): it breaks the no-IPs rule but is only
  reachable inside the cluster. Ivan, 2026-12-18: leave it.
- **Discussion slot not held yet:** domain shift; per-request against behavioural detection; how an attacker would evade
  these features (the misses show one way: plain words, slowly).
- **New pages are the weak spot** (66%, and false alarms on 27% of their traffic). Text-aware features (parking lot) would let the model see `.env` instead of
  counts.
- The new-pages check ran with one seed, and each number holds for one app and one traffic generator.

## Handoff

- **P7 serves `models/lab-fastai-v3`** (`bundle.load`): 37 features in `features.json` order, score from 0 to 1. The threshold
  is in `meta.json` under `scoring.threshold`: flag when **score > value** (0.234). Scores are not calibrated probabilities.
- **P8 gets a good per-request signal with known holes.** On run G: 0.13% of the normal requests flagged (one every two to
  three minutes at 300 requests a minute), sqlmap 99%, XSS 100%, nikto 88%, ffuf 98%, login 0%.
- **What the window level can use instead,** measured in the lab: ffuf sends about 1,200 requests a minute and the login loop
  60 logins a minute, against 300 requests and about 1.3 logins a minute from 10 normal users.
- **Run G in P8:** v3 never saw G's normal traffic, nor half of its attack vectors, but G repeats the other half. So report
  P8 with both models: v3 is the result, v2 (no lab attack in training) shows what happens with unknown tools. Build the
  window model on runs A–F and test it on G.
- **After an app release,** expect false alarms on new pages: record normal traffic and retrain (about half a minute on
  the CPU).

## Plan (2026-12-18)

### 1. What P6 delivers, and why

The project's headline result: *a model trained on public datasets scored X on them, dropped to Y on traffic from my
own lab, and recovered to Z after adding lab data.* X is known from P3. P6 measures Y, explains it, and finds Z.

- **Y:** the two P3 models (`lab-forest-v1`, `lab-fastai-v1`) on an app and on tools they have never seen.
- **Why Y is what it is:** which requests they get wrong, and which features cause it. This is Ivan's part.
- **Z:** retraining with lab data, measured on requests the retrained model has not seen.
- **For P7 and P8:** one chosen per-request model and its alarm threshold, both set on lab traffic (D32).

### 2. Who writes what

| Part | Who |
|---|---|
| `ml/src/detector_ml/lab.py`, tests, notebook cells (`ml/notebooks/03_lab_eval.ipynb`), figures | Claude, with C# notes (as in P1 and P3) |
| Running the notebook, the error analysis and its conclusions, the decisions in section 7 | **Ivan** |
| The headline sentence in the README, *Concepts learned* | **Ivan** |

There is no Go in this phase: the features come from `cmd/featurize` unchanged (D6).

### 3. Facts the design rests on (measured 2026-12-18)

| Fact | Value | Consequence |
|---|---|---|
| The lab files are sound | All 8 feature files rebuild byte-identical from the raw captures; `features.json` equals both models'. `run.json` still says `complete: false` for c1 and d1: both were captured before the count fixes explained in L18 and the P5 log | Use all 8 runs |
| Distinct vectors | 2,231 in the CSV files, **2,086 as the models see them** (float32). Letters in another order give the same entropy up to the last decimal | Count and group vectors after the float32 conversion |
| **Run G repeats runs B–F** | Share of G's distinct requests that the same tool already sent in its own run: ffuf 100%, xss-replay 100%, login 100%, nikto 88%, sqlmap 2%. By feature vector: nikto 94%, sqlmap 8% | **Splitting by run, as `docs/plan.md` says, doesn't give unseen attacks.** Training on B–F and testing on G would test ffuf and xss-replay on their training data. Decision 7.1 |
| Many requests look alike | ffuf: 4,751 distinct requests but 512 vectors; one vector covers 343 paths (`/abcd`, …) | Requests with the same vector must stay on the same side of a split |
| The login brute force is one request | `POST /rest/user/login`, 300 times, and benign users send the same request 163 times (the password is in the body, D7) | No per-request model can separate them. Reported, never averaged away. Its place is P8's window level |
| Attack and benign also share | `GET /` (nikto 16, benign 479) and `GET /rest/admin/application-version` (nikto 2, benign 957). By vector: 30 ffuf and 7 nikto requests look like a benign one | They can't all be right. Decision 7.3 |
| ffuf dominates | 4,751 of 5,393 distinct attack requests (88%) | Always per tool, and the plain mean over tools; never one pooled recall |
| Benign traffic is uneven | 38,055 requests but 1,596 distinct ones, of which 1,401 are socket.io polls with a random `t=` value | Benign is counted by traffic (what an operator sees). Counting distinct requests would mostly measure socket.io |
| Tools overlap with each other | ffuf and nikto share 58 vectors: 1,598 of ffuf's 4,751 requests, 156 of nikto's 355 | Leave-one-tool-out must also drop the other tools' look-alikes of the held-out tool |
| Overlap with the public training data | ffuf 39% and nikto 47% of the requests have a vector the P3 models were trained on (95% of them attacks or more); sqlmap, xss-replay and benign about 0% | Good ffuf and nikto recall is partly recognition. Say so next to the number |

### 4. How results are counted

- **Attacks by distinct request, per tool** (recall). **Benign by traffic** (false-positive rate).
- **Recall at a false-alarm budget:** the share of attacks caught when the threshold flags at most 1%, 5% or 10% of
  the benign traffic, per tool and as the plain mean over tools. The lab sends 300 benign requests a minute, so 1% is
  3 false alarms a minute, before any windowing.
- Next to it, the metrics CLAUDE.md asks for: precision, recall, F1, PR-AUC, FPR at 95% recall.
- PR-AUC on distinct requests is **not** used as a headline: 77% of the distinct lab requests are attacks, so flagging
  everything already scores 0.77.

### 5. Steps

| # | Step | Who | Estimate | Done when |
|---|---|---|---|---|
| 0 | Check the data, write this plan | Claude | done | the facts above are measured |
| 1 | The P3 models on all lab runs, overall and per tool (notebook 0–2) | Claude writes, Ivan runs | 30 min | Y is known for both models |
| 2 | **Error analysis** (notebook 3; done by Claude at Ivan's request): the top false positives (which pages, which features; are the apostrophe searches flagged?) and the top false negatives per tool | **Ivan**, with tables from Claude | 45 min | Ivan's findings are in the notebook |
| 3 | Retraining (section 6): public data relabelled, + lab benign, + lab attacks (learning curve), lab only, leave-one-tool-out | Claude writes, Ivan decides and runs | 60 min | Z is known, with seeds 0–2 |
| 4 | Choose the model, set the threshold, export `lab-…-v2` | Ivan decides | 20 min | the bundle loads, with the threshold in `meta.json` |
| 5 | Figures and `reports/results.md`; headline sentence in the README (Ivan) | both | 30 min | the plan's "done when" |
| 6 | Phase documentation | both | 30 min | CLAUDE.md's list |

### 6. Retraining design (proposal, decided before step 3)

**The split** (decision 7.1):

| Part | Benign | Attacks |
|---|---|---|
| Train | runs A, B, C, D, F: 26,961 requests, 1,179 distinct | half of the attack vectors (~470 of 952) with all their requests |
| Validation (choices, threshold) | run E: 4,491 requests | a fifth of the training half |
| Test | run G: 5,992 requests; 2.7% of the traffic has a vector that training never saw | the other half of the vectors |

The attack halves are drawn again for seeds 0–2; ffuf's test part varies from about 2,200 to 3,100 requests, because
one vector can hold hundreds of them. Run s1 (the smoke run) stays out of retraining.

**The variants**, each for the forest and the network, seeds 0–2, all scored on the same test part:

| | Training data | Answers |
|---|---|---|
| R0 | public, audited (the P3 setting) | Y on the test part |
| R1 | public, with the audited SR-BH probes **relabelled as attacks** (parking lot, Ivan 2026-12-15) | Do the labels we threw away help? Also checked on E7 |
| R2 | public + lab benign, no lab attacks | What a new app's owner could do on day one: record normal traffic, no attack needed |
| R3 | R2 + 10%, 25%, 50%, 100% of the lab attacks' training half | The learning curve |
| R4 | lab data only | Does the public data still add anything? |
| R5 | R3 without tool X (and without other tools' look-alikes of X), tested on X: sqlmap, nikto, ffuf, xss-replay | Does it generalize to an unseen tool? |

The chosen model is also scored on E7 (P3), to see whether the lab data made it forget real-world attacks.
By P3's timings (9 s a forest, 24 s a network, CPU) the whole grid is an estimated 20 minutes. No GPU is needed, so the
LLM stays loaded.

### 7. Decisions for Ivan

| # | Question | Options | Recommendation | Needed before |
|---|---|---|---|---|
| 7.1 | How to split the lab attacks | by run, as planned / by run for benign, **by feature vector for attacks** | **By vector.** Section 3 shows why: by run, ffuf and xss-replay would be tested on their own training data | step 3 |
| 7.2 | The false-alarm budget for the headline | 1% / 5% / 10% of benign traffic | **1%**, with 5% next to it: 3 against 15 false alarms a minute at the lab's rate | step 3 |
| 7.3 | Requests that users and tools both send (`/`, login) in training | drop both copies, as D27 does for public data / **keep the benign copy** | **Keep the benign copy.** They are the app's own pages. If the model never learns that `/` is normal, every visit raises an alarm | step 3 |

### 8. Risks and cuts

| Risk | Mitigation |
|---|---|
| About 1,200 distinct benign lab requests disappear among 309,157 public ones | Compare with benign requests weighted by traffic; choose on run E, never on run G |
| The recovery looks too good because the benign pages repeat between runs | True and wanted (a deployed model knows its app), but report the false-positive rate on unseen benign vectors separately |
| Every number holds for one app | Say it in the results; E7 is the outside check |
| P6 takes longer than 1.25 sessions | Cut order: R4, then the 25% and 50% points of R3, then R1 |

### 9. Discussion topics (from `docs/plan.md`)

- Domain shift.
- What the login result says about per-request against behavioural detection.
- How an attacker would evade these features.

## Progress

| Step | Status | Date |
|---|---|---|
| P6.0 data check and plan | ☑ | 2026-12-18 |
| P6.1 P3 models on the lab | ☑ | 2026-12-18 |
| P6.2 error analysis | ☑ (Claude, at Ivan's request) | 2026-12-18 |
| P6.3 retraining, with two added checks | ☑ (7.1–7.3 as recommended) | 2026-12-18 |
| P6.4 model and threshold | ☑ (D46) | 2026-12-18 |
| P6.5 figures, results, headline | ☑ (headline drafted by Claude) | 2026-12-18 |
| P6.6 phase documentation | ☑ (*Concepts learned* open) | 2026-12-18 |

## Running log

### 2026-12-18

**Step 0, data check.** Re-ran `featurize traefik` for all 8 runs into a scratch folder: byte-identical to
`data/processed/`. The overlap check is what changed the plan: run G was meant as the held-out run, and for three of
the five tools it holds nothing new. The dataset card's 2,231 distinct vectors are 2,086 once read as float32, which is
what the models see; corrected there.

**Step 1, the P3 models on the lab** (`ml/notebooks/03_lab_eval.ipynb`, sections 0–2; numbers in
`reports/p6/p3_models_on_lab.json`).

| | Forest | Network |
|---|---|---|
| Attacks caught at 0.5: ffuf / nikto / sqlmap / xss-replay | 97% / 98% / 99% / 100% | 98% / 95% / 98% / 98% |
| Login brute force (one request, shared with benign users) | score 0.55 | score 0.24 |
| **Benign traffic flagged at 0.5** | **65%** | **77%** |
| Benign traffic flagged at 0.9 | 30% | 28% |
| PR-AUC, all traffic (flagging everything: 0.222) | 0.418 | 0.389 |
| Mean recall over tools with 1% / 5% / 10% of benign flagged | 0% / 0% / 14% | 30% / 41% / 43% |

- Recall at 0.5 looks excellent and means little: the models call most of the lab's *normal* traffic an attack too.
- At a usable false-alarm budget the forest catches nothing: some benign requests score as high as any attack. The
  network keeps xss-replay (87% at 1%) and sqlmap (48%) and loses ffuf (3%) and nikto (12%).
- So E7's ranking holds (P3: the network is better at the strict end), and D32's choice to set no threshold on public
  data was right.
- Which benign requests score so high, and why, is step 2.

In this table the mean is over all five tools, the login included. From step 3 on, the mean is over the four tools visible in
the URL and the login is shown on its own; by that count the network starts at 36–37%, not 30%.

**Who decided what.** Ivan had to leave and asked Claude to do the error analysis and to finish P6 that day. Decisions
7.1–7.3 were applied as recommended (D45). Claude proposed `lab-fastai-v2`; Ivan asked for the better model instead (D46).

**Step 2, error analysis** (notebook section 3). See "Results" above. The apostrophe searches from the plan's question are
flagged by both models (0.91 to 1.00), but the everyday pages are the real problem.

**Step 3, retraining.** Order of events, because it changed the result:
1. First look, on validation data only: counting normal requests by traffic beats counting them once, for both models
   (`reports/p6/weighting_on_valid.csv`). Adopted.
2. The same look showed the forest at 99–100% without a single lab attack. Too good, so two checks were added before any
   test number was read: the lookup list and the hidden pages.
3. The lookup list alone catches 97–100% per tool. The first version of the hidden-pages check used the threshold from
   known pages (the forest flagged 85%); the second one also asks for the best possible threshold, so that the model is
   judged and not the threshold (at 1%: forest 0%; network 55%, and 66% with lab attacks in training).
4. The full grid: 15 variants, 3 seeds, 2 models. R1 (relabelled probes) was the first planned experiment and didn't help.

**Step 4, export.** First `lab-fastai-v2`, then, after Ivan's "would we want better results?", `lab-fastai-v3`. Checking v3
against its experiment run showed the same recall but ten times the false alarms (1.39% against 0.13%): the threshold sat on
`/scripts.js`'s score (L21). With the fixed rule both models were exported again from commit `10527de` and the whole grid
was rerun. The forest's numbers didn't move; the network's dropped by up to 6 points (R2: 84% to 78%), because its
thresholds are now a little higher. Every number in this note is from the rerun.

**Step 5, one scale.** On the public data's next day both models catch almost nothing at a 1% budget. The top-scored "normal"
requests there are mislabelled scanner probes that the P3 audit rules miss: the backup-file rule knows `.bak` and
`Copy of`, but not `.bac` and `Copy (2) of`. It is reported with that explanation.
