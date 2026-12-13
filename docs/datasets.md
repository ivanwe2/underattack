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
| Files | `KDDTrain+.txt`, `KDDTest+.txt` (official split; use it, don't re-split). **125,973 train / 22,544 test lines, 43 comma-separated fields each** (counted 2026-12-13). KDDTest+ contains attack types that are absent from training. |
| Source | The official UNB/CIC page currently says the dataset is unavailable. **Used:** GitHub mirror `Jehuty4949/NSL_KDD`, pinned to commit `27bbbdf` (2015-07-30). Its files are byte-identical to the ones inside the original UNB archive it also holds (`Original NSL KDD Zip.zip`, files dated 2015-02-26) and to an independent mirror (`jmnwong/NSL-KDD-Dataset`, 2016; same Git blob hashes). **Not used:** Zenodo record 17424143 is a reworked copy (tab-separated, label already binary "Attack", no difficulty column; 14.7 MB instead of 19.1 MB); Hugging Face `Mireu-Lab/NSL-KDD` (split sizes differ). |
| Labels | Map to binary and to 5 classes: normal, DoS, Probe, R2L, U2R. |
| Cite | Tavallaee, Bagheri, Lu, Ghorbani. "A Detailed Analysis of the KDD CUP 99 Data Set." IEEE CISDA 2009. |
| Used mirror / checksum | Mirror above, downloaded 2026-12-13. SHA-256 per file in `scripts/download_datasets.sh`. |

### CSIC 2010 HTTP (main training set 1)

| | |
|---|---|
| What | Automatically generated HTTP requests against an e-commerce web application built at CSIC (Spanish National Research Council). Attacks include SQL injection, buffer overflow, information gathering, file disclosure, CRLF injection, XSS, server-side include and parameter tampering. |
| Size | **36,000 normal (training), 36,000 normal (test), 25,065 anomalous (test)** requests, counted by request line on 2026-12-13. Methods: normal files 28,000 GET + 8,000 POST each; anomalous 15,088 GET + 9,580 POST + 397 PUT. Other "v2"/CSV variants exist with different counts; we use the original raw files. |
| Gotchas | The official training file is **normal traffic only** (built for anomaly detection). For supervised training: combine all files, dedupe, then split (P3). Synthetic and single-app, so same-dataset scores look better than reality. **"Anomalous" is not the same as "attack":** the official page lists "unintentional illegal requests" (for example a phone number with letters) among the anomalous ones; expect them in the false-negative/false-positive analysis. **Line endings:** the mirror we use has LF only; another copy has CRLF and is otherwise identical. The P2 parser must accept both. |
| Fields used | Method, path, query from the request line (D7). Bodies are parsed but not used. |
| Source | Official page https://www.tic.itefi.csic.es/dataset/ (originals were `.rar` files). On 2026-12-13 it didn't respond, from the homelab or from Ivan's browser; the Internet Archive has the page (2022) but not the files. **Used:** GitHub mirror `msudol/Web-Application-Attack-Datasets`, pinned to commit `424c6e1` (2024-06-27), folder `OriginalDataSets/csic_2010/`. Cross-checked: `anomalousTrafficTest.txt` and `normalTrafficTraining.txt` are identical (apart from CRLF) to an independent copy in `Monkey-D-Groot/Machine-Learning-on-CSIC-2010` (2018). Not used: the Kaggle CSV variant and Hugging Face Parquet re-packagings (unknown processing). |
| License | None stated on the official page; cite the authors. |
| Cite | Giménez, Pérez Villegas, Álvarez Marañón. "HTTP data set CSIC 2010." CSIC, 2010. |
| Used mirror / checksum | Mirror above, downloaded 2026-12-13. SHA-256 per file in `scripts/download_datasets.sh`. Open question: compare with the official `.rar` files if the site comes back. |

### SR-BH 2020 (main training set 2, cross-dataset test)

| | |
|---|---|
| What | Real internet traffic to a WordPress honeypot over 12 days in July 2020, recorded by ModSecurity 2.9.2 with the OWASP CRS 3.3.0 in detection-only mode, then reviewed manually and semi-automatically. |
| Size | One CSV, `data_capec_multilabel.csv` (436 MB). **907,815 rows** (counted 2026-12-13; the paper says 907,814): **525,195 normal, 382,620 attack**, no row both or neither. 38 columns: 24 request/response fields + 14 label columns (`000 - Normal` and **13** CAPEC classes, not 12). 9,238 rows have more than one CAPEC class. Class sizes are very uneven: 66 SQL Injection 250,311; 194 Fake the Source of Data 56,145; 126 Path Traversal 20,992; 34 HTTP Response Splitting 19,738; 242 Code Injection 15,827; 272 Protocol Manipulation 9,153; 88 OS Command Injection 7,482; 274 HTTP Verb Tampering 5,437; 310 Scanning for Vulnerable Software 2,718; 153 Input Data Manipulation 2,272; 16 Dictionary-based Password Attack 1,847; 33 HTTP Request Smuggling 1,059; 248 Command Injection **1**. |
| Gotchas | **Response fields leak the label**: `http_status_message` is "Not Found" for all attacks. Drop all response fields (D7). Some benign rows are mislabeled (reported by the WAMM paper, arXiv 2512.23610). Imbalanced across CAPEC classes. |
| Fields used | Method, path, query; label and CAPEC class as targets. |
| Source | Harvard Dataverse, "SR-BH 2020 multi-label dataset", doi:10.7910/DVN/OGOIXX, version 1.2 (2022-06-06), file id 6319496. Also linked from Mendeley Data for Computers & Security. |
| License | **CC0 1.0** (as stated on Dataverse; an earlier note here said CC BY). Cite the paper anyway. |
| Cite | Sureda Riera, Bermejo Higuera, Bermejo Higuera, Martínez Herraiz, Sicilia Montalvo. "A new multi-label dataset for Web attacks CAPEC classification using machine learning techniques." Computers & Security 120, 102788 (2022). |
| Used mirror / checksum | Dataverse, downloaded 2026-12-13; MD5 matched Dataverse's (`173ec515…`). SHA-256 in `scripts/download_datasets.sh`. |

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
