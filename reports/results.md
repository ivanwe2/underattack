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
