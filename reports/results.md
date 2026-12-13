# Results

Numbers come from code in the repo; each section names the notebook or script and its JSON output.

## P1: fastai warm-up on the corrected CIC-IDS2017 (D23)

Source: `ml/notebooks/01_warmup.ipynb` → `reports/p1/cicids2017_results.json`.
- **Setup:** seed 0, deterministic GPU mode (L7); two full runs gave identical results.
- **Versions:** pandas 3.1.2, scikit-learn 1.10.0, fastai 2.8.12, torch 2.15.0+cu132.
- **Data:** 1,714,955 flows after cleaning (from 2,099,976; 385,016 duplicates removed).
- **Splits:**
  - *random*: stratified, 70/10/20;
  - *by-day*: train and valid from Mon–Wed, test Thu–Fri, so every test attack type is unseen in training.
- **Models:** random forest with 100 trees and `max_samples=200_000`; fastai `tabular_learner` with layers
  [200, 100], batch size 4096, 3 epochs of `fit_one_cycle` at lr 1e-03 (from `lr_find`).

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

### Stability of the neural net on the by-day split (seeds 1–3)

| Preprocessing | Seed | DDoS recall | Recall | PR-AUC | FPR at 95% recall |
|---|---|---|---|---|---|
| none (fastai default) | 1 | 0.996 | 0.917 | 0.944 | 0.900 |
| none (fastai default) | 2 | 0.997 | 0.915 | 0.943 | 0.874 |
| none (fastai default) | 3 | 0.997 | 0.915 | 0.950 | 0.593 |
| signed log | 1 | 0.870 | 0.799 | 0.950 | 0.925 |
| signed log | 2 | 0.842 | 0.774 | 0.936 | 0.985 |
| signed log | 3 | 0.883 | 0.810 | 0.941 | 0.913 |

### Training time, one epoch on the by-day split (996,880 training rows, 39,228 weights)

| Batch size | CPU (8 threads) | GPU (RTX 5060 Ti) |
|---|---|---|
| 1024 | 3.2 s | 2.7 s |
| 4096 | 2.0 s | 1.1 s |

Measured in section 8 of the notebook, the committed run. Over three full runs: CPU 2.9–3.2 s and 1.8–2.5 s,
GPU 2.6–2.7 s and 1.1 s.

### Findings

1. **A random split says about 99.9% for every model.** That number only shows that lab attacks look
   different from benign traffic.
2. **On unseen attack types, F1 ≈ 0.955 for every model, and it hides the real picture.**
   - DDoS is caught at about 99.7%. It is an HTTP flood like the DoS attacks in training, and it makes up
     92% of the attack rows in the test.
   - Every other unseen type is caught at 0–8%: port scans, botnet, web attacks, infiltration.
   - Results must be reported per attack type.
3. **The random forest ranks unseen attacks better than the net.**
   - FPR at 95% recall: 0.016 for the forest vs 0.3–0.9 for the net, depending on the seed.
   - The net puts its scores for unseen attacks almost exactly on top of benign traffic.
4. **Threshold-based numbers on unseen attacks are fragile.** A log transform moves DDoS recall from 0.997
   to 0.84–0.88, while PR-AUC barely moves (0.936–0.951).
5. **`Dst Port` improves the ranking but not the 0.5 decisions.**
   - PR-AUC: 0.969 → 0.987 for the forest. FPR at 95% recall: 0.33 → 0.09 for the net.
   - The port embedding learned "ports attacked in training" (80, 21, 22 close together) against "benign
     infrastructure" (443 next to 88, 389, 445): a lab shortcut, not knowledge about services.
6. **The GPU is only 1.1–2.3× faster than the CPU for this net.** With about 40,000 weights, per-batch overhead
   dominates.
