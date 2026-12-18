# P6: evaluate on lab data and retrain

**Status: in progress** (started 2026-12-18; estimate 1.25 sessions in `docs/plan.md`).
The standard sections (goal and outcome, what was built, results, …) are written when the phase closes. Until then
this note holds the plan, the progress table and the running log.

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
| 2 | **Error analysis** (notebook 3): the top false positives (which pages, which features; are the apostrophe searches flagged?) and the top false negatives per tool | **Ivan**, with tables from Claude | 45 min | Ivan's findings are in the notebook |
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
| P6.1 P3 models on the lab | ☑ (Ivan's read-through open) | 2026-12-18 |
| P6.2 error analysis | ☐ | |
| P6.3 retraining | ☐ (needs 7.1–7.3) | |
| P6.4 model and threshold | ☐ | |
| P6.5 figures, results, headline | ☐ | |
| P6.6 phase documentation | ☐ | |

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
