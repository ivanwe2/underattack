# Datasets

**Rules for all datasets:**
- No dataset files in Git.
- `scripts/download_datasets.sh` fetches them into `data/raw/` and records SHA-256 checksums.
- Record below which mirror and version was actually used.
- Cite the authors in the README and reports.

Counts marked "verify" come from papers or mirrors and must be re-counted after download (P0/P2).

## Used

### NSL-KDD (P1 warm-up)

| | |
|---|---|
| What | Network connection records derived from the 1998 DARPA data; a cleaned revision of KDD Cup 1999 with the duplicate records removed. 41 features + label + difficulty level. |
| Use | fastai warm-up and a baseline the professor named. Not part of the main pipeline (network connections, not HTTP). |
| Files | `KDDTrain+.txt`, `KDDTest+.txt` (official split; use it, don't re-split). Commonly cited sizes: 125,973 train / 22,544 test (verify). KDDTest+ contains attack types that are absent from training. |
| Source | The official UNB/CIC page currently says the dataset is unavailable. Mirrors: Zenodo record 17424143 (CC BY 4.0, contains `KDDTest+.txt`); Hugging Face `Mireu-Lab/NSL-KDD` (GPL-3.0, its split sizes differ from the official files; prefer the official files). |
| Labels | Map to binary and to 5 classes: normal, DoS, Probe, R2L, U2R. |
| Cite | Tavallaee, Bagheri, Lu, Ghorbani. "A Detailed Analysis of the KDD CUP 99 Data Set." IEEE CISDA 2009. |
| Used mirror / checksum | (fill in P0) |

### CSIC 2010 HTTP (main training set 1)

| | |
|---|---|
| What | Automatically generated HTTP requests against an e-commerce web application built at CSIC (Spanish National Research Council). Attacks include SQL injection, buffer overflow, information gathering, file disclosure, CRLF injection, XSS, server-side include and parameter tampering. |
| Size | Official files: 36,000 normal (training), 36,000 normal (test), about 25,000 anomalous (test) (verify). Other "v2"/CSV variants exist with different counts; record which one is used. |
| Gotcha | The official training file is **normal traffic only** (built for anomaly detection). For supervised training: combine all files, dedupe, then split (P3). Synthetic and single-app, so same-dataset scores look better than reality. |
| Fields used | Method, path, query from the request line (D7). Bodies are parsed but not used. |
| Source | https://www.tic.itefi.csic.es/dataset/ ; Kaggle mirror `ispangler/csic-2010-web-application-attacks`. |
| Cite | Giménez, Pérez Villegas, Álvarez Marañón. "HTTP data set CSIC 2010." CSIC, 2010. |
| Used mirror / checksum | (fill in P0) |

### SR-BH 2020 (main training set 2, cross-dataset test)

| | |
|---|---|
| What | Real internet traffic to a WordPress honeypot over 12 days in July 2020, recorded by ModSecurity 2.9.2 with the OWASP CRS 3.3.0 in detection-only mode, then reviewed manually and semi-automatically. |
| Size | 907,814 requests: 525,195 normal, about 382,600 anomalous (verify). 24 fields per request. Multi-label: normal, or one or more of 12 MITRE CAPEC attack classes. |
| Gotchas | **Response fields leak the label**: `http_status_message` is "Not Found" for all attacks. Drop all response fields (D7). Some benign rows are mislabeled (reported by the WAMM paper, arXiv 2512.23610). Imbalanced across CAPEC classes. |
| Fields used | Method, path, query; label and CAPEC class as targets. |
| Source | Harvard Dataverse ("SR-BH 2020 multi-label dataset"); also linked from Mendeley Data for Computers & Security. |
| License | CC BY (per the open-access article). |
| Cite | Sureda Riera, Bermejo Higuera, Bermejo Higuera, Martínez Herraiz, Sicilia Montalvo. "A new multi-label dataset for Web attacks CAPEC classification using machine learning techniques." Computers & Security 120, 102788 (2022). |
| Used mirror / checksum | (fill in P0) |

### Lab dataset (P5, ours)

| | |
|---|---|
| What | Traefik JSON access logs from OWASP Juice Shop on the homelab k3s cluster. Benign traffic from `cmd/trafficgen`; attacks from sqlmap, nikto, ffuf, hydra and an XSS payload replay. |
| Labels | By source pod (pod IP → source map per run), D10. |
| Runs | A (benign only), B–F (benign + one tool each), G (all tools staggered). Counts per run and source: fill in P5. |
| Blind spots | POST bodies are not logged, so body-borne attacks (login SQLi, hydra's credentials) are invisible per request; hydra is expected to be visible only at window level (401 rate). |
| Publish? | Decide in P9. It contains no personal data (synthetic traffic). If published: the feature CSVs + sources files + generator configs. |

## Considered, not used

| Dataset | Why not (for now) |
|---|---|
| CIC-IDS2017 / CSE-CIC-IDS2018 | Network flows, not app logs. The originals have serious flow-construction and labeling errors (Engelen et al. 2021 found that more than 25% of flows are artifacts). If ever used, take the corrected releases (Engelen/Liu et al. 2022; BCCC versions). |
| UNSW-NB15 | Network flows (49 features; official split 175,341 / 82,332). A newer alternative to NSL-KDD if the professor prefers one. |
| WEB-IDS23 (Osnabrück, osnaData DOI 10.26249/FK2/MOCIY8) | Zeek flow features, not request logs. Useful as a **design reference**: Juice Shop + benign bots + sqlmap/Hydra/Selenium attacks, labels from generator logs (the same idea as our lab). |
| ModSecurity 30-day dataset (MDPI Data 10(11):186, 2025) | 147,205 blocked malicious requests from a production server; attacks only, no benign traffic. Possible extra recall test on modern payloads (parking lot). |
| Loghub (HDFS, BGL, ...) | System failure logs, not security attacks. |
