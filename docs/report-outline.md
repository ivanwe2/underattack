# Report outline (АГДИН + ПАКП)

One report for both courses, in English (P9, decision 9.1). Most of the content already exists in the phase notes; each
section below says where. **[gap]** marks what still has to be written; **[Ivan]** what only Ivan can write.

Working title: *underattack: is this web app under attack right now? A per-request fastai classifier and a window
scorer over HTTP access logs, tested on a self-built attack lab.*

## How the report maps to the two courses

| Course requirement (`docs/plan.md`, section 7) | Report section | Where the content is |
|---|---|---|
| АГДИН: `TabularPandas`, `tabular_learner`, `lr_find`, `fit_one_cycle` | 5.1, 6.1 | P1 note (warm-up), P3 note (public training), `ml/notebooks/01_warmup.ipynb`, `02_public_training.ipynb` |
| АГДИН: random forest baseline, feature importance | 5.1, 6.2 | P1 and P3 notes; `reports/results.md` P1, P3 |
| АГДИН: dedupe, splits, metrics, calibration | 4.4, 5.3, 6.2 | D16, D27, D31; P3 note (calibration), `reports/p3/reliability_*.png`, L21 |
| АГДИН: cross-dataset generalization, learning curve | 6.3 | P6 note, `reports/p6/headline.png`, `learning_curve.png` |
| АГДИН: model export and serving | 7.2 | P7 (in `P7-P8-live.md`), D47 |
| ПАКП: threat model, attacks mapped to OWASP Top 10 / CAPEC | 3 | `docs/threat-model.md` (OWASP Top 10:2025, CAPEC 3.9) |
| ПАКП: lab with real attack tools; labelled dataset | 4.2 | P4–P5 note, `docs/datasets.md` ("Lab"), D39–D44, the published lab dataset (D58) |
| ПАКП: false positives on hard benign traffic; blind spots | 8.1, 8.2 | P6 note (error analysis), `docs/datasets.md` (hard benign cases, blind spots) |
| ПАКП: evasion; window-level detection of brute force | 8.3, 6.4 | `docs/threat-model.md` section 5, P8 slow-attack results; **[Ivan]** the evasion discussion (never held) |
| ПАКП: monitoring and alerting path | 7.3 | P8 (dashboard, metrics), D56, D57 |

## Sections

### 1. Introduction (1 page)
- The question: what is the probability that this app is under attack right now? Why access logs (every web server has
  them, no agent in the app) and why two levels (one request vs. the behaviour of a minute).
- Contributions: the two-level detector; the lab and its public dataset; the measured drop from public data to a new app
  and what repairs it; a live deployment with replay parity.
- The headline in one paragraph: README "Results".

### 2. Background (1–2 pages)
- Web attacks seen in access logs; what a log line contains and lacks (no bodies, Traefik normalizes `..`).
- Tabular deep learning with fastai: embeddings, `TabularPandas`, the one-cycle schedule; random forests as the baseline.
- Datasets in the field and their known problems: CIC-IDS2017 errors (D23), CSIC 2010, SR-BH 2020 and its label audit
  (D28). Sources: `docs/datasets.md`, citations included.

### 3. Threat model (ПАКП, 1–2 pages): `docs/threat-model.md`
- Asset: a web application (Juice Shop as the stand-in) and its users' data.
- Attacker: remote, unauthenticated, automated tools; what they can see and change (method, path, query, timing, source
  address).
- Attack classes in scope, mapped to OWASP Top 10:2025 and CAPEC (checked on the official sites, 2026-12-22):
  sqlmap (A05 Injection, CAPEC-66), XSS replay (A05, CAPEC-63), ffuf (A01 Broken Access Control: forced browsing,
  CAPEC-87), nikto (A02 Security Misconfiguration, CAPEC-310), login brute force (A07 Authentication Failures, CAPEC-16).
  The detector itself is a control for A09 Security Logging and Alerting Failures.
- Out of scope, and why: attacks in request bodies (not logged), attacks the app answers normally to a single request
  (business logic), DoS volume.
- The detector's own attack surface: evasion (slow, encoded, plain-word requests), training-data poisoning, the model
  service and the tailer's Kubernetes rights (RBAC, NetworkPolicies: D48, D57), metric cardinality.

### 4. Data (3 pages)
- 4.1 Public datasets and their audit: CSIC 2010, SR-BH 2020 (about 9% of its "benign" rows may be attacks; D28),
  ModSecurity 30-day as real 2025 attacks (D33). P3 note, `docs/datasets.md`.
- 4.2 The lab: Juice Shop on k3s, Traefik's JSON log on its own entry point (D39), normal traffic from recorded browser
  journeys (D43), five attack tools as Kubernetes Jobs started by Argo CD (D41), labels from the sending pod (D10),
  completeness checks. Runs A–J. P4–P5 note.
- 4.3 Features: 37 numbers from method, path and query (D7, D8), computed only in Go (D6), schema version enforced by the
  model service. `docs/features.md`, P2 note.
- 4.4 Deduplication and splits: dedupe on the raw request before splitting, split by time or run (D16, D27, D45);
  why a random split overstates results (P1, P3); why run G wasn't unseen (L19).

### 5. Method (3 pages)
- 5.1 Per-request models: random forest and the fastai network (`[200, 100]`, `log1p`, 10 epochs), `lr_find`, training
  on the CPU vs. the GPU (P3 timing table).
- 5.2 Retraining on the lab (R0–R4) and the checks against memorization: the lookup-list baseline and hidden pages (L20,
  D46).
- 5.3 Thresholds and calibration: a threshold for a false-alarm budget, never on an observed score (L21); calibration
  results (P3).
- 5.4 The window scorer: three numbers per window (D50), one- and five-minute windows (D51), labels from the per-request
  model's worst normal minute (D52), mistyped logins in the training traffic (D55), success criteria fixed before the test
  (D53).

### 6. Results (4 pages)
- 6.1 Warm-up: CIC-IDS2017, by-day vs. random split (`reports/results.md` P1).
- 6.2 Public data: E1–E7, calibration, real 2025 attacks (P3, `reports/p3/`).
- 6.3 The lab: 97% → 35% on a new app, repaired by 90 minutes of normal traffic, the learning curve, the forest that
  memorized the app (P6, `reports/p6/`).
- 6.4 Windows: the final test on runs G and I, slowed-down attacks, v2 against v3 (P8, `reports/p8/`).
- 6.5 Live: demo run J, live = replay in all 121 windows, resources (`reports/p8/demo-run-j.*`).

### 7. System (2 pages)
- 7.1 Architecture: the README diagram; Go for features, traffic, streaming and windows; Python for training and serving.
- 7.2 The model service: FastAPI, the release with its self-check, refusing another schema (P7, D47).
- 7.3 The tailer and monitoring: client-go and EndpointSlices, fan-in of log streams, 10-second buckets, Prometheus
  metrics without per-client labels, the Grafana dashboard, least-privilege RBAC (P8, D54–D57).
- 7.4 GitOps: Argo CD deploys the lab, the runs and the detector from Git (D41, D48).

### 8. Security discussion (ПАКП, 2 pages)
- 8.1 False positives: hard benign cases (apostrophes in searches, passwords in URLs), new pages after a release (P6).
- 8.2 Blind spots: POST bodies, Host-less probes Traefik never logs (L18), one app and one traffic generator.
- 8.3 Evasion (material: `docs/threat-model.md` section 5; the discussion with Ivan still to hold): going slowly (measured: 20× slower beats the window level for three of five tools), plain words
  instead of payloads (ffuf before retraining), encodings (what the features count), rotating source addresses (doesn't
  matter: windows are per app). What a defender would add: longer windows, per-client counters (parking lot).
- 8.4 Why per-request and behavioural detection need each other: the login brute force.

### 9. Engineering lessons (1 page)
- A few incidents from `docs/lessons-learned.md` with the general rule each taught: L14 (a dataset's own label meaning),
  L19 (a "held-out" run that wasn't), L20 (memorization), L21 (thresholds on observed scores), L22 (Prometheus replicas),
  L23 (gaps in training data).

### 10. Conclusion and future work (1 page)
- What answers the question and what doesn't; the parking lot (`docs/plan.md`, section 9): text-aware features, per-client
  counters, alert rules, other apps.

### Appendices
- A. Reproducing the results: the README's "Run it yourself", the releases (model, lab dataset), checksums.
- B. Decision index (D1–D58), one line each.
- C. Concepts learned **[Ivan]**: from the phase notes' prompts, in his own words.

## Presentation (if needed, 10–12 slides, 15 minutes)
1. The question, and the dashboard GIF. 2. Why two levels (one login is normal, sixty a minute aren't). 3. Architecture.
4. Data: public sets and their flaws. 5. The lab. 6. Features and feature parity. 7. fastai training. 8. The drop on a new
app and what fixed it. 9. The forest that memorized the app. 10. Windows: results and slow attacks. 11. Live = replay.
12. Limits and what I learned.

## Still open
- Section 3, the threat model: drafted in `docs/threat-model.md`; Ivan reviews it.
- **[Ivan]** Section 8.3, evasion: the material is in the threat model; the discussion slot, then Ivan's own write-up.
- **[Ivan]** Concepts learned for P3–P8, and the report's own prose.
- **[Ivan]** The courses' formal requirements: page limit, template, one report or two, submission date, presentation length.
  The page counts above are guesses until these are known.
