# Results

Numbers come from code in the repo; each section names the notebook or script and its JSON output.

## P1: fastai warm-up on the corrected CIC-IDS2017 (D23)

Source: `ml/notebooks/01_warmup.ipynb` → `reports/p1/cicids2017_results.json`.
- **Setup:** seed 0 unless a table says otherwise, deterministic GPU mode (L7); repeated full runs give
  identical results (only the timings differ).
- **Versions:** pandas 3.1.2, scikit-learn 1.10.0, fastai 2.8.12, torch 2.15.0+cu132.
- **Data:** 1,714,955 flows after cleaning (from 2,099,976; 385,016 duplicates removed).
- **Splits:**
  - *random*: stratified, 70/10/20;
  - *by-day*: train and valid from Mon–Wed, test Thu–Fri, so every test attack type is unseen in training.
- **Models:** random forest with 100 trees and `max_samples=200_000`; fastai `tabular_learner` with layers
  [200, 100], batch size 4096, 3 epochs of `fit_one_cycle` at lr 1e-03 (from `lr_find`).
  Section 5d also tries layers [1000, 500] and [4000, 2000], and 10 epochs.

### Headline metrics (test part of each split, threshold 0.5)

| Model | Split | Features | Precision | Recall | F1 | PR-AUC | FPR at 95% recall |
|---|---|---|---|---|---|---|---|
| neural net | random | flow features | 0.9994 | 0.9977 | 0.9985 | 0.9998 | 0.0000 |
| neural net | random | flow features + Dst Port | 0.9997 | 0.9992 | 0.9995 | 0.9999 | 0.0000 |
| random forest | random | flow features | 0.9998 | 0.9994 | 0.9996 | 1.0000 | 0.0000 |
| random forest | random | flow features + Dst Port | 0.9998 | 0.9995 | 0.9997 | 1.0000 | 0.0000 |
| neural net | by-day | flow features | 0.9996 | 0.9170 | 0.9565 | 0.9513 | 0.3322 |
| neural net | by-day | flow features + Dst Port | 0.9997 | 0.9165 | 0.9563 | 0.9579 | 0.0936 |
| random forest | by-day | flow features | 0.9999 | 0.9142 | 0.9551 | 0.9686 | 0.0155 |
| random forest | by-day | flow features + Dst Port | 0.9999 | 0.9142 | 0.9551 | 0.9871 | 0.0059 |

### Unseen-attack test (by-day split): share flagged per attack type

Recall for attack types; for BENIGN, the false-positive rate.

| Attack type | Rows | random forest, flow features | neural net, flow features | random forest, flow features + Dst Port | neural net, flow features + Dst Port |
|---|---|---|---|---|---|
| BENIGN | 503,480 | 0.000 | 0.000 | 0.000 | 0.000 |
| DDoS | 95,144 | 0.997 | 0.999 | 0.997 | 0.999 |
| Infiltration - Portscan | 6,127 | 0.000 | 0.003 | 0.000 | 0.004 |
| Portscan | 1,683 | 0.050 | 0.068 | 0.050 | 0.051 |
| Botnet | 736 | 0.000 | 0.000 | 0.000 | 0.000 |
| Web Attack - Brute Force | 73 | 0.000 | 0.000 | 0.000 | 0.000 |
| Infiltration | 36 | 0.000 | 0.000 | 0.000 | 0.028 |
| Web Attack - XSS | 18 | 0.000 | 0.000 | 0.000 | 0.000 |
| Web Attack - SQL Injection | 13 | 0.000 | 0.077 | 0.000 | 0.077 |

### Stability over seeds (by-day split, seeds 1–3; section 5c)

| Model | Preprocessing | Seed | DDoS recall | Recall | PR-AUC | FPR at 95% recall |
|---|---|---|---|---|---|---|
| neural net | none (fastai default) | 1 | 0.996 | 0.917 | 0.944 | 0.900 |
| neural net | none (fastai default) | 2 | 0.997 | 0.915 | 0.943 | 0.874 |
| neural net | none (fastai default) | 3 | 0.997 | 0.915 | 0.950 | 0.593 |
| neural net | signed log | 1 | 0.870 | 0.799 | 0.950 | 0.925 |
| neural net | signed log | 2 | 0.842 | 0.774 | 0.936 | 0.985 |
| neural net | signed log | 3 | 0.883 | 0.810 | 0.941 | 0.913 |
| random forest | none | 1 | 0.997 | 0.915 | 0.976 | 0.016 |
| random forest | none | 2 | 0.995 | 0.913 | 0.962 | 0.015 |
| random forest | none | 3 | 0.997 | 0.914 | 0.989 | 0.007 |

### Network size and training length (by-day split, seeds 1–3; section 5d)

Each cell gives the lowest and highest value over the three seeds; the last column is one run on the random split.
"Other unseen caught" is the share of the 8,686 unseen attack rows other than DDoS flagged at 0.5.

| Network | Weights | Epochs | Seconds to train (GPU) | F1 | DDoS caught | Other unseen caught | PR-AUC | FPR at 95% recall | Random split F1 |
|---|---|---|---|---|---|---|---|---|---|
| default [200, 100] | 39,228 | 3 | 3.4 | 0.954–0.956 | 0.996–0.997 | 0.015–0.046 | 0.943–0.950 | 0.593–0.900 | 0.9986 |
| default [200, 100] | 39,228 | 10 | 11.5 | 0.946–0.952 | 0.979–0.991 | 0.010–0.012 | 0.941–0.944 | 0.809–0.900 | 0.9991 |
| 15× [1000, 500] | 595,228 | 10 | 13.3 | 0.950–0.954 | 0.987–0.994 | 0.010–0.013 | 0.941–0.944 | 0.788–0.888 | 0.9991 |
| 200× [4000, 2000] | 8,380,228 | 10 | 62.1 | 0.951–0.955 | 0.988–0.996 | 0.011–0.011 | 0.937–0.945 | 0.742–0.863 | 0.9991 |

### `Dst Port` over seeds 1–3 (by-day split; section 6)

| Model | Seed | PR-AUC without port | PR-AUC with port | FPR at 95% recall without | FPR at 95% recall with |
|---|---|---|---|---|---|
| neural net | 1 | 0.944 | 0.954 | 0.900 | 0.381 |
| neural net | 2 | 0.943 | 0.947 | 0.874 | 0.855 |
| neural net | 3 | 0.950 | 0.945 | 0.593 | 0.945 |
| random forest | 1 | 0.976 | 0.966 | 0.016 | 0.017 |
| random forest | 2 | 0.962 | 0.961 | 0.015 | 0.013 |
| random forest | 3 | 0.989 | 0.988 | 0.007 | 0.007 |

### Training time, one epoch on the by-day split (996,880 training rows; section 8)

| Network | Batch size | CPU (8 threads) | GPU (RTX 5060 Ti) | GPU speedup |
|---|---|---|---|---|
| default [200, 100], 39,228 weights | 1024 | 3.1 s | 2.7 s | 1.1× |
| default [200, 100], 39,228 weights | 4096 | 2.0 s | 1.1 s | 1.8× |
| 200× [4000, 2000], 8.4 million weights | 4096 | 66.6 s | 6.2 s | 10.7× |

From the committed run. Over earlier runs the default network took 2.9–3.2 s and 1.8–2.5 s on the CPU, and
2.6–2.7 s and 1.1 s on the GPU; the 200× network took 71.7 s on the CPU in a run that overlapped with another
notebook (L9).

### Findings

1. **A random split says about 99.9% for every model.** That number only shows that lab attacks look
   different from benign traffic.
2. **On unseen attack types, F1 ≈ 0.955 for every model, and it hides the real picture.**
   - DDoS is caught at about 99.7%. It is an HTTP flood like the DoS attacks in training, and it makes up
     92% of the attack rows in the test.
   - Every other unseen type is caught at 0–8%: port scans, botnet, web attacks, infiltration.
   - Results must be reported per attack type.
3. **The random forest ranks unseen attacks far better than the net, for every seed.** FPR at 95% recall:
   0.007–0.016 for the forest against 0.33–0.90 for the net (seeds 0–3). The net scores the unseen attacks
   other than DDoS no higher than a large share of benign traffic.
4. **Threshold-based numbers on unseen attacks are fragile.** A log transform moves the net's DDoS recall from
   0.997 to 0.84–0.88, while PR-AUC barely moves (0.936–0.950).
5. **A bigger network, or longer training, doesn't help on unseen attacks.** Up to 200× the weights and 10
   epochs: random-split F1 0.9986 → 0.9991, while the unseen non-DDoS attacks caught fall from 1.5–4.6% to
   about 1%. What's missing is information in the training data, not capacity.
6. **`Dst Port` gives no reliable gain.** With seed 0 it seemed to improve the ranking (forest PR-AUC 0.969 →
   0.987, net FPR at 95% recall 0.33 → 0.09); over seeds 1–3 the forest is unchanged and the net goes either
   way. The port embedding learned "ports attacked in training" (80, 21, 22 close together) against "benign
   infrastructure" (443 next to 88, 389, 445): a lab shortcut, not knowledge about services.
7. **The GPU pays off only for big networks:** 1.1–1.8× for the default 39,228 weights, where per-batch
   overhead dominates, and about 11× for 8.4 million weights.

## P2: Go featurizer (feature schema v1, D26)

Source: `go run ./cmd/featurize csic` and `go run ./cmd/featurize srbh` → `data/processed/`
(gitignored); `go test ./internal/features/ -bench . -benchmem`. Go 1.27.5, standard library only.
Measured 2026-12-14 on ml-lab (8 cores of a Ryzen 9 9950X).

| Output | Requests | Benign / attack | With a body | Time | Size (gzip) |
|---|---|---|---|---|---|
| `csic.features.csv.gz` | 97,065 | 72,000 / 25,065 | 25,977 | 0.35 s | 1.8 MB |
| `srbh.features.csv.gz` | 907,815 | 525,195 / 382,620 | 26,743 | 3.2 s | 12.7 MB |

- **Columns:** the 37 features of schema v1 in `features.json` order, then `label`, `attack_type`, `source`,
  `has_body`, `time`, `method`, `path`, `query` (never features).
- **Reproducible:** two runs give byte-identical files (SHA-256 prefixes `0c3e482cfb77e27b` CSIC,
  `180a13698827a08b` SR-BH, `78cb7c60b306da0f` `features.json`); gzip writes no timestamp.
- **Read back with pandas** (`keep_default_na=False`): 45 columns, numeric feature dtypes, 0 NaN; labels match
  the parsers' counts.
- **Benchmark:** `Extract` takes about 1 µs and 6 allocations per request (11,335 ns and 66 allocations for
  11 requests).
- **Where the time goes:** SR-BH parsing alone takes 0.56 s (P2 session 1), features plus writing about 2.6 s.

## P3: public data (CSIC 2010, SR-BH 2020, ModSecurity 2025)

Source: `ml/notebooks/02_public_training.ipynb` (sections 1–8), `reports/p3/*.csv` and figures. Measured
2026-12-14 and 15 on ml-lab, CPU (8 cores of a Ryzen 9 9950X) unless stated. Python 3.12.16, scikit-learn
1.10.0, torch 2.15.0, fastai 2.8.12. Models: a random forest (300 trees) and a fastai `tabular_learner`
([200, 100], `log1p` on the features, 10 epochs, one-cycle at lr 1e-3, batch 1024).

### Data and label audit

| | CSIC (requests without a body, D25) | SR-BH |
|---|---|---|
| Rows → distinct requests (D27) | 97,065 → 71,088 → **17,977** | 907,813 → 359,607 → **358,273** (667 labelled both ways dropped) |
| Benign / attack | 9,330 / 8,647 | 88,036 / 270,237 |
| Split | random, stratified (no timestamps) | by first-seen day: train 17 Jul (123,945), validation 18 Jul (201,115), test 19 Jul on (33,213) |

- **Audit (D28, D30):** 12 signature and scanner-fingerprint rules flag 67,093 of SR-BH's 88,036 distinct benign
  requests (76%), mostly an OWASP ZAP scan; they flag none of CSIC's normal requests. Of 40 random unflagged
  benign requests, 34 are still probes (95% interval 71–93%). The audited variant keeps 291,180 requests (20,943
  benign). **SR-BH's attack labels are usable, its benign labels are not:** precision and FPR on SR-BH are
  unreliable even after the audit.

### Experiments (D31: threshold chosen on validation for 95% recall; mean of seeds 0–2)

PR-AUC, and in brackets the FPR at 95% recall on the test set itself (an oracle threshold, for comparison).
SR-BH rows: original labels, then audited.

| Experiment | Train → test | Forest | Network |
|---|---|---|---|
| E1 | CSIC, random split | 0.959 (0.31) | 0.950 (0.34) |
| E2 | SR-BH, random split | 0.998 (0.005) / 1.000 (0.005) | 0.999 (0.003) / 1.000 (0.001) |
| **E3** | **SR-BH 17–18 Jul → 19 Jul** | **0.917 (0.70) / 0.957 (0.50)** | **0.836 (0.96) / 0.947 (0.81)** |
| E4 | CSIC → SR-BH | 0.789 (0.87) / 0.940 (0.78) | 0.802 (0.92) / 0.964 (0.95) |
| E5 | SR-BH → CSIC | 0.646 (1.00) / 0.735 (0.98) | 0.590 (0.93) / 0.481 (0.97) |
| E6 | CSIC + SR-BH → CSIC | 0.958 / 0.959 | 0.924 / 0.931 |
| E6 | CSIC + SR-BH → SR-BH 19 Jul | 0.909 / 0.954 | 0.899 / 0.932 |

- **The threshold from the validation day, on the test day (E3):** forest 77% recall at 30% FPR (original), 81%
  at 21% (audited). The network's validation threshold falls to about 0 (0.012 original, 0.000 audited), so it
  flags 88–100% of day 19's benign requests.
- **Across datasets the models fail:** trained on CSIC, the forest flags every SR-BH request (E4); trained on
  SR-BH, its threshold catches 2% of CSIC's attacks (E5). CSIC's top features are artifacts of its one shop
  (`query_len`, `non_ascii_count`). Training on both (E6) costs little: CSIC 0.959 → 0.958, SR-BH day 19 0.917 → 0.909 (forest).
- **Stability:** PR-AUC spread across seeds is at most 0.04 for the forest, up to 0.09 (E3) and 0.16 (E5) for the
  network.
- **Per class on day 19** (forest, original / audited): CAPEC 274 (never in training) 0.93 / 0.99 recall, 272 0.61 /
  0.71, 66 0.90 / 0.999.

### Network settings (17 → 18 Jul fold, 3 seeds, PR-AUC on 18 Jul)

| No `log1p` | `log1p`, 3 epochs | **`log1p`, 10 epochs** | + weight decay 0.1 | [1000, 500] | Forest |
|---|---|---|---|---|---|
| 0.721 | 0.794 | **0.815** | 0.806 | 0.773 | 0.888 |

### Training time (E3 final fit, 325,060 requests)

| Network | CPU, batch 1024 | GPU, batch 1024 | GPU, batch 4096 |
|---|---|---|---|
| [200, 100] | 10.1 s | 7.3 s | 2.8 s (3.7×) |
| [1000, 500] | 42.1 s | 7.1 s | 3.4 s (12.3×) |

Repeated runs give identical scores on each device. The wide network scores 0.81 PR-AUC on the CPU and 0.89 on
the GPU: CPU and GPU runs are not interchangeable.

### Calibration (seed 0; ECE on the test set, calibrators fitted on validation scores)

| | Forest raw | Forest + isotonic | Network raw | Network + temperature (T) |
|---|---|---|---|---|
| E1 (CSIC random) | 0.017 | 0.016 | 0.028 | 0.027 (0.84) |
| E3 original | **0.086** | 0.131 | 0.239 | 0.245 (11.6) |
| E3 audited | **0.057** | 0.107 | 0.138 | 0.313 (26.4) |

Within one distribution both models are already close to calibrated; fitted on 18 Jul, every calibrator made
19 Jul worse. More than half of the requests the network scores near 0 on day 19 are attacks. Figures:
`reports/p3/reliability_E1.png`, `reliability_E3.png`, `pr_E1.png`, `pr_E3.png`.

### Lab models (D32)

| | `lab-forest-v1` | `lab-fastai-v1` |
|---|---|---|
| Model | random forest, 100 trees | fastai, [200, 100], `log1p`, 10 epochs, CPU |
| Training data | 309,157 requests (17,977 CSIC + 291,180 audited SR-BH), 90% attacks | same |
| Training time / bundle size | 9 s / 18.8 MB | 24 s / 0.3 MB |
| PR-AUC on a random 10% held out (in-distribution check only) | 0.9995 | 0.9995 |
| Scores | uncalibrated, no threshold (set on lab traffic) | same |

### E7: real 2025 attacks (ModSecurity 30-day, D33)

151,845 logged requests, **17,393 distinct**, from a production site in Jul–Aug 2025 (paths partly anonymized).
About 2% of their feature vectors occur in the training data.

| Group (distinct requests) | n | Forest ≥ 0.5 | Network ≥ 0.5 |
|---|---|---|---|
| CRS attack rule matched the URL (**recall**) | 3,234 | **93.4%** | **92.0%** |
| Attack rules matched only headers, cookies or body | 885 | 93.1% | 68.4% |
| No attack rule (bad-bot rule, protocol checks) | 13,274 | 35.8% | 29.6% |
| …of which anonymized paths: the site's ordinary pages | 11,749 | 30.9% | 25.6% |

| Recall by CRS family (≥ 0.5) | n | Forest | Network |
|---|---|---|---|
| 942 SQL injection | 831 | 100% | 99% |
| 941 XSS | 90 | 97% | 97% |
| 932 command execution | 515 | 95% | 95% |
| 930 file inclusion / restricted files | 2,066 | 93% | 92% |
| 933 PHP injection | 145 | 67% | 63% |
| 931 remote file inclusion | 11 | 27% | 9% |

| Ordinary pages flagged | 1% | 5% | 10% |
|---|---|---|---|
| Forest recall | 22% | 50% | 79% |
| Network recall | 30% | 70% | 77% |

Figure: `reports/p3/e7_tradeoff.png`. At the network's 5% threshold, 833 of its 957 misses are restricted-file
probes (`/.git/info/exclude`, `/.env.save`, `/wp-config.php.bak1`).

### Findings

- **Random splits flatter:** SR-BH scores 0.998 PR-AUC on a random split and 0.917 on the next day.
- **SR-BH's benign labels are mostly scanner traffic;** with them audited, next-day PR-AUC rises from 0.917 to
  0.957 (forest).
- **Across datasets the models learn the dataset, not the attack:** E4 and E5 fail in both directions.
- **The forest is the better and steadier model on public data; the network is better at the strict end of
  E7.** Which wins depends on the traffic, so both go to the lab (D32).
- **Probabilities don't transfer:** calibration and thresholds fitted on one day fail on the next, and on an
  unseen site 0.5 flags about 30% of ordinary pages. Both are set on lab traffic (D32).
- **On real attacks against an unseen site,** about 92–93% of URL-visible attacks score above 0.5; at a usable
  5% false-alarm level the network catches 70%. The misses are mostly probes for sensitive file names, which
  counting features can't recognize (parking lot: relabelled probes, text-aware features).

## P6: my own lab (Juice Shop), and retraining

Source: `ml/notebooks/03_lab_eval.ipynb`, `reports/p6/`. Measured 2026-12-18 on ml-lab, CPU. Models and settings as in
P3 (forest with 100 trees; fastai [200, 100], `log1p`, 10 epochs). Attacks are counted once per distinct request and
tool, normal traffic by every request. "Mean" is the plain mean of sqlmap, xss-replay, nikto and ffuf; the login brute
force is reported on its own.

### One scale: attacks caught when 1% of the normal requests may be flagged

| | Forest | Network |
|---|---|---|
| Public data, random held-out part | 98% | 97% |
| Public data, the next day (SR-BH, audited) | 0% | 10% |
| **My lab, nothing retrained** | 0% | **35%** |
| My lab, + 90 min of its normal traffic | 99.5% | 78% |
| **... + half of the lab's attacks** | 99.5% | **96%** |
| That last model, on pages never seen in training (best threshold) | **0%** | **66%** |

**The login brute force is not included** in the lab rows, which are the mean of sqlmap, xss-replay, nikto and ffuf: every
model catches 0% of it, because normal users send the identical request. Counted as a fifth attack, 96% would be 77%.

Figure: `reports/p6/headline.png`. The next-day row measures SR-BH's labels more than the models: the "normal" requests
that score highest are mislabelled scanner probes (`/blog.bac`, `Copy (2) of …`). With 10% flagged it is 55% and 86%.

### The P3 models on the lab

| | Forest | Network |
|---|---|---|
| Attacks caught at 0.5: sqlmap / xss-replay / nikto / ffuf | 99 / 100 / 98 / 97% | 98 / 98 / 95 / 98% |
| **Normal traffic flagged at 0.5** | **65%** | **77%** |
| Precision / F1 / PR-AUC, all traffic (flag everything: PR-AUC 0.222) | 0.30 / 0.46 / 0.418 | 0.26 / 0.41 / 0.389 |
| FPR at 95% recall | 0.62 | 0.83 |

**Why:** the public data has almost no normal requests shaped like Juice Shop's. Of its 2,695 one-level paths without a
query (`/styles.css`), 98% are attacks. Features that lift the scores: `digit_ratio`, path length, entropy and depth
(forest); `param_count` and `digit_ratio` (network).

### Retraining (threshold from run E, tested on run G and on unseen attack vectors; mean of 3 seeds)

| Training data | Forest: mean caught | Network: mean caught | Network per tool: sqlmap / xss / nikto / ffuf | E7 recall, forest / network |
|---|---|---|---|---|
| R0 public | 0% | 35% | 43 / 78 / 16 / 3% | 50 / 61% |
| R1 public, SR-BH probes relabelled | 0% | 17% | 14 / 44 / 9 / 3% | 37 / 49% |
| R2 + 5 min normal lab traffic | 99.5% | 61% | 99 / 96 / 31 / 16% | 49 / 66% |
| R2 + 30 min | 99.5% | 79% | 99 / 96 / 73 / 48% | 50 / 61% |
| R2 + 90 min (`lab-fastai-v2`) | 99.5% | 78% | 99 / 99 / 72 / 42% | 50 / 72% |
| R3 + 90 min + 10% of the lab attacks | 99.5% | 87% | 99 / 99 / 73 / 75% | 45 / 67% |
| R3 + 90 min + 25% | 99.5% | 94% | 99 / 100 / 83 / 96% | 46 / 61% |
| **R3 + 90 min + all of the training half (`lab-fastai-v3`)** | 99.5% | **96%** | 99 / 100 / 87 / 97% | **18** / 61% |
| R4 lab data only | 99.3% | 87% | 97 / 100 / 61 / 91% | **12 / 0%** |

- From R2 on, at most 0.9% of run G's normal traffic is flagged, within the 1% budget. The login is never caught.
- The network's spread over seeds is up to 22 points for the means in this table (2 points for
  the last R3 row) and up to 33 points for E7, so its E7 differences between R0, R1, R2 and R3 are within the noise. R4's 0% is not.
- **Leave one tool out (network):** sqlmap 98%, xss-replay 98%, nikto 86%, ffuf 53%.
- Figure: `reports/p6/learning_curve.png`.

### Does it know attacks, or only the app? (seed 0)

| | Forest, R2 / R3 | Network, R2 / R3 |
|---|---|---|
| Normal traffic to hidden pages that raises an alarm | 85 / 74% | 27 / 27% |
| ... when whole areas of the app are hidden | 100 / 100% | 74 / 33% |
| Attacks caught at 1%, best threshold, hidden pages: mean | 0 / 0% | 55 / **66%** |
| ... sqlmap | 0 / 0% | 100 / 100% |
| ... xss-replay | 0 / 0% | 94 / 97% |
| ... nikto | 0 / 0% | 24 / 28% |
| ... ffuf | 0 / 0% | 2 / 41% |

**A list without a model** ("was this feature vector in the normal training traffic?") catches 97–100% per tool and flags
2.7% of the normal traffic. On known pages the retrained forest does little more than that.

### The exported models (D46)

| On run G | `lab-fastai-v3` (used) | `lab-fastai-v2` (comparison) |
|---|---|---|
| Training data from the lab | 90 min normal + half of the attack vectors | 90 min normal |
| Threshold (set on run E) | 0.234 | 0.200 |
| Normal traffic flagged | 0.13% | 0.12% |
| Attacks v3 never saw: sqlmap / xss / nikto / ffuf | 100 / 100 / 89 / 97% | 100 / 100 / 82 / 39% |
| ... mean of the four | **97%** | 80% |
| Login brute force | 0% | 0% |
| All of G's traffic: precision / recall / F1 | 0.998 / 0.94 / 0.97 | 0.997 / 0.46 / 0.63 |
| PR-AUC / FPR at 95% recall | 0.990 / 0.03 | 0.932 / 0.18 |

### Findings

- **The models moved to a new app and called its normal traffic an attack.** Half an hour of this app's normal traffic
  repairs most of it without any attack example. Attack examples then help with plain-word probing (ffuf).
- **The best score belongs to the worse model.** The forest memorized the app. The fastai network is the one that still
  works, in part, on pages it has never seen.
- **A new page costs false alarms with every model.** After a release the detector needs fresh normal traffic.
- **Payloads can be recognized in one request, behaviour can't.** sqlmap and XSS are caught at 98–100%; plain-word
  probing (ffuf) only after examples of it; the login brute force never. That part is the window level's job (P8).
- **One app, one traffic generator:** `trafficgen` replays the same journeys, so every lab number on known pages is a best
  case.

## P8: P(under attack) per window, live in the cluster

Two logistic regressions on three numbers per window: requests the per-request model flagged, their share, failed logins
(D50), over the last minute and the last five minutes (D51); P is the higher of the two. Trained on runs A–F and H with
slowed-down copies of their attacks and a user who mistypes (D55); tested once on runs G and I (D53). Details:
`docs/phases/P7-P8-live.md`; numbers: `reports/p8/windows-<model>.json`.

| Final test | `lab-fastai-v3` | `lab-fastai-v2` (no lab attack in training) |
|---|---|---|
| Run G: each of the five attacks noticed after | 8–9 s | 8–9 s |
| Run I (30 min, normal, changing load): windows with an alarm | 0 of 181 | 0 of 181 |
| 3 / 10 failed logins in a minute | 0.09 / 0.53 | 0.09 / 0.48 |
| Success criteria met (fixed before the test) | 4 of 4 | 3 of 4 |

| Slowed down, over run I's traffic (`v3`) | 5× | 10× | 20× |
|---|---|---|---|
| sqlmap | 69–88% | 52–81% | 0% |
| XSS | 75–92% | 56–84% | 0% |
| nikto | 70–77% | 39–48% | 0% |
| login | 94–98% | 89–94% | 52–83% |
| ffuf | 98–99% | 98–99% | 97–99% |

Share of the windows with the attack in their last minute that had the alarm on; range over three start times.

![P(under attack) on the test runs](p8/test-runs-lab-fastai-v3.png)

**Live, demo run J:** sqlmap raised the alarm in the cluster 10 s after its first request; live and replay identical in all
121 windows.

![Demo run J](p8/demo-run-j.png)

### Findings

- **The window level catches what one request can't:** the login brute force, invisible to every per-request model (P6),
  is noticed in seconds through the failed logins.
- **At full speed it hides the difference between the networks:** v2 flags half as many ffuf requests as v3 and still
  notices everything. The difference shows in slow attacks and in the failed-login check.
- **Slow enough, an attack gets through:** at a twentieth of the speed, sqlmap, XSS and nikto stay below the alarm.
- **One assumption carries the login result:** how many failed logins are normal (D55). The lab has no real users.
