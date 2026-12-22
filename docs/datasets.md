# Datasets

**Rules for all datasets:**
- No dataset files in Git.
- `scripts/download_datasets.sh` fetches them into `data/raw/` and records SHA-256 checksums.
- Record below which mirror and version was actually used.
- Cite the authors in the README and reports.

Counts marked "verify" come from papers or mirrors and must be re-counted after download (P0/P2).

## Used

### CIC-IDS2017, corrected (P1 warm-up, D23)

| | |
|---|---|
| What | Network flows (CICFlowMeter features) from five days of lab traffic at the Canadian Institute for Cybersecurity (July 2017), **re-generated with a fixed CICFlowMeter and corrected labelling logic** by Liu, Engelen et al. (IEEE CNS 2022). The original release had labelling and flow-construction errors (Engelen et al. 2021). |
| Size | `CICIDS2017_improved.zip` (343,549,013 B): `monday.csv` … `friday.csv`, 1.15 GB unpacked, **2,099,976 flows**, 91 columns (counted 2026-12-13). Monday is benign only; Tuesday–Friday hold benign traffic plus that day's attacks. |
| Labels | After relabelling the 11,979 "Attempted" flows as benign: 24.1% attacks. Tue: FTP-Patator 3,972, SSH-Patator 2,961. Wed: DoS Hulk 158,468, GoldenEye 7,567, Slowloris 3,859, Slowhttptest 1,740, Heartbleed 11. Thu: Infiltration - Portscan 71,767, Infiltration 36, Web Attack Brute Force 73, XSS 18, SQL Injection 13. Fri: Portscan 159,066, DDoS 95,144, Botnet 736. |
| Gotchas | Treat **"Attempted"** flows as benign (the authors: never as a separate class; they're flows of an attack that showed no malicious behaviour). **18% exact duplicate** feature rows (385,121). Drop identifiers: `id`, `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `Timestamp` (attacks come from 7 source IPs). **Shortcut test:** a depth-3 tree without identifiers scores 98.5% balanced accuracy on a random split, so report an unseen-attack split (train Mon–Wed, test Thu–Fri) next to it. Only 104 web-attack flows remain after the corrections. |
| Source | https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html (direct download from the authors; no checksum published, so the SHA-256 is our own record of what we downloaded). |
| License | Not stated on the download page; the original CIC-IDS2017 is free for research use with citation. Cite both papers. |
| Cite | Liu, Engelen, Lynar, Essam, Joosen. "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018." IEEE CNS 2022. Engelen, Rimmer, Joosen. "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study." IEEE SPW (WTMC) 2021. Sharafaldin, Habibi Lashkari, Ghorbani. "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization." ICISSP 2018. |
| Used mirror / checksum | Authors' site, downloaded 2026-12-13. SHA-256 in `scripts/download_datasets.sh`. |

### UWF-ZeekData24 (P1 leakage demo only; rejected as the warm-up, D23)

| | |
|---|---|
| What | Zeek connection logs from the University of West Florida with automated attacks, labelled with MITRE ATT&CK tactics and techniques. 1,916,757 records, 27 columns, in 7 weekly Parquet files (140 MB). |
| Why rejected | Checked 2026-12-13 (P1 step 0b, `ml/scripts/p1_data_review/uwf_zeekdata24_check.py`). **Attacks and benign traffic come from different months:** every attack record is from 2024-02-28 – 2024-03-27, every benign record from 2024-10-31 – 2024-11-05. They're also different traffic: benign is 92% DNS, attacks are 93% one brute force (T1110) over SSL to port 4848. A depth-1 decision tree on Zeek's `history` field alone separates them at 97.5% (no IPs, ports or time). 18,144 rows carry the label "Duplicate". |
| Use | A short demo of shortcut learning and dataset "design smells" in the P1 primer. |
| Source | https://datasets.uwf.edu/data/UWF-ZeekData24/parquet/ (only the Parquet files are downloaded). |
| License | CC BY 4.0 (stated on the datasets site). |
| Cite | Elam, Mink, Bagui, Plenkers, Bagui. "Introducing UWF-ZeekData24: An Enterprise MITRE ATT&CK Labeled Network Attack Traffic Dataset for Machine Learning/AI." Data 10(5):59, 2025. doi:10.3390/data10050059 |
| Used mirror / checksum | Downloaded 2026-12-13; no checksums published. SHA-256 in `scripts/download_datasets.sh`. |

### NSL-KDD (P1 reference run, cut by D24)

| | |
|---|---|
| What | Network connection records derived from the 1998 DARPA data; a cleaned revision of KDD Cup 1999 with the duplicate records removed. 41 features + label + difficulty level. |
| Use | **Not used: the reference run was cut (D24)**; the files stay in the download script for a later comparison. Planned as: reference run in P1 (D21): the same notebook as the UWF-ZeekData24 warm-up, for comparison with the many papers that report NSL-KDD numbers. The professor mentioned it as an example. Not part of the main pipeline (network connections, not HTTP). Weak as a benchmark: simulated 1998 traffic. |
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
| Gotchas | The official training file is **normal traffic only** (built for anomaly detection). For supervised training: combine all files, dedupe, then split (P3). Synthetic and single-app, so same-dataset scores look better than reality. **"Anomalous" is not the same as "attack":** the official page lists "unintentional illegal requests" (for example a phone number with letters) among the anomalous ones; expect them in the false-negative/false-positive analysis. **Line endings:** the mirror we use has LF only; another copy has CRLF and is otherwise identical. The P2 parser must accept both. **POST and PUT carry their parameters in the body** (none has a query string; counted 2026-12-13): 9,977 of the 25,065 anomalous requests (40%) and 16,000 normal POSTs. Their attacks are invisible to D7 features, and all 397 PUTs are anomalous (a method shortcut). D25: left out of training and evaluation in P3. No request line has a broken `%`-escape. |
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
| Gotchas | **Response fields leak the label**: `http_status_message` is "Not Found" for all attacks. Drop all response fields (D7). **About 9% of the benign rows may be attacks:** the WAMM paper (arXiv 2512.23610) flagged 48,522 of the 525,195 benign rows with 127 regex patterns plus an LLM check (not independently verified; their cleaned versions are only "available on request"). Audit the benign rows in P3 (D22) and measure the effect. Imbalanced across CAPEC classes. **Bodies:** 23,658 of the 382,620 attacks (6%) and 3,085 normal rows carry a request body (counted 2026-12-13); D25 keeps them and measures them separately in P3. **Odd rows** (P2 parser, 2026-12-13): 2 rows (lines 14,412 and 163,886) are empty except for the label (`000 - Normal`): no timestamp, method, target or status; the parser keeps them with zero values and P3 drops them. 477 targets don't start with `/`: 453 `CONNECT host:port`, 6 absolute URLs (`http://<ip>:<port>/...`, proxy probes), a few relative attack targets (`%2F%2Fetc%2Fpasswd`, `@localhost`, `?feed=rss`), plus the 2 empty rows; they are kept as written. **Label noise, a first look:** 29,945 benign rows contain an obvious attack string in their twice-decoded target (27,513 `etc/passwd`, 2,335 `<script`, 184 `../`), in line with WAMM's 48,522. Among them, 2,271 benign rows carry a Shellshock payload (`() { :;}; /bin/sleep 15`, counted 2026-12-14). **P3 audit (D28, D30; `ml/src/detector_ml/audit.py`):** 12 signature and scanner-fingerprint rules flag 67,093 of the 88,036 distinct benign requests (76%; 13.9% of benign rows), with the payload in the path in 95–100% of them; most are an OWASP ZAP scan (markers `zappx<n>ss`, `<n>.owasp.org`, `thishouldnotexist`). The rules hit 0 of CSIC's normal requests. Of 40 random unflagged benign requests, 34 are still probes (Claude's judgment; 95% interval 71–93%). **Conclusion: SR-BH's attack labels are usable, its benign labels are not: precision and FPR on SR-BH are unreliable even after the audit.** |
| Fields used | Method, path, query; label and CAPEC class as targets. |
| Source | Harvard Dataverse, "SR-BH 2020 multi-label dataset", doi:10.7910/DVN/OGOIXX, version 1.2 (2022-06-06), file id 6319496. Also linked from Mendeley Data for Computers & Security. |
| License | **CC0 1.0** (as stated on Dataverse; an earlier note here said CC BY). Cite the paper anyway. |
| Cite | Sureda Riera, Bermejo Higuera, Bermejo Higuera, Martínez Herraiz, Sicilia Montalvo. "A new multi-label dataset for Web attacks CAPEC classification using machine learning techniques." Computers & Security 120, 102788 (2022). |
| Used mirror / checksum | Dataverse, downloaded 2026-12-13; MD5 matched Dataverse's (`173ec515…`). SHA-256 in `scripts/download_datasets.sh`. |

### Biblio-US17 (D22; access requested, no answer as of 2026-12-14: plugs in later, D29)

| | |
|---|---|
| What | Anonymized, labelled HTTP requests (selected fields) from a real production web server, the library of the University of Seville, over 6.5 months in 2017. Labelled by four signature detectors (Snort, Nemesida, ModSecurity CRS 3.3.2 at paranoia levels 1 and 2) plus manual supervision and a vocabulary inspection; attacks have confidence levels (LVL1 = undoubted). |
| Size | 47,402,907 requests (RAW), 42,473,128 clean (normal), 327,906 LVL1 attacks. Attack URIs repeat a lot: after the authors' repetition filter only 5,207 attacks remain. Daily files; time-independent and time-dependent 60/30/10 partitions generated by a provided script. Archive `Biblio-US17.tar.gz`, 1,223,176,305 B, MD5 `bda3bc86b8bb6d8768e88431a861b737` (from the repository API). |
| Fields | `IDENTIFIER METHOD URI PROTOCOL RESP_CODE RESP_SIZE`, tab-separated. Exactly our D7 fields (method, path, query); response code and size must not become features. |
| Use | Real benign traffic at scale (a realistic false-positive test) and real attacks; a second real-traffic training set next to SR-BH. |
| Source | idUS (University of Seville), https://hdl.handle.net/11441/148254 . Files are restricted: access through the repository's "request a copy" form. Dataset page: https://dtstc.ugr.es/neus-cslab/recursos/ds-biblio/ |
| License | CC BY-NC-ND 4.0 per the repository (the README says CC BY-NC). Non-commercial use; never redistribute the data or derivatives. |
| Cite | Díaz-Verdejo, Estepa, Estepa, Muñoz-Calle, Madinabeitia. "Biblio-US17: A large real and labeled URI dataset for website modelling towards anomaly-based intrusion detection systems." Computers & Security, 2023. Also: "Building a large, realistic and labeled HTTP URI dataset for anomaly-based intrusion detection systems: Biblio-US17", Cybersecurity (Springer), 2025. |
| Used mirror / checksum | (fill in when access is granted) |

### ModSecurity 30-day 2025 (P3 recall test, D22)

| | |
|---|---|
| What | 147,205 malicious HTTP requests blocked by ModSecurity 2.9.3 with OWASP CRS 3.2.3 on a production web server, 27 Jul – 25 Aug 2025: SQL injection, XSS, local file inclusion, scanner probes, malformed and evasive input. Anonymized; keeps method, URI, triggered rule IDs, headers and user agent. |
| Use | Attacks only, no benign traffic: a modern recall test for the model trained on public data (P3). Labels come from the WAF itself, so it measures "does the model catch what CRS blocks", not ground truth. |
| Format | ModSecurity **serial audit log**, one `modsec_audit.anon.log` per day (30 folders, 398 MB unpacked). Each transaction has sections `A` (timestamp, anonymized IPs), `B` (request line + headers), `F` (response), `H` (matched rules), `Z` (end); some also `C`/`E`/`I`/`J`. Read straight from `owasp.zip` by `featurize modsec` (`internal/parse/modsec`, P3 step 3.1); no unpacking. |
| Counts | **151,845 transactions** in 30 daily logs (counted 2026-12-13, confirmed by the Go parser 2026-12-15), not the paper's 147,205 (reason unknown). 834 transactions have ids that aren't hex (`G415c665b`); a strict hex pattern finds 151,011. Methods: 135,713 GET, 15,456 POST, 516 HEAD, then PROPFIND, PUT, OPTIONS, DELETE, CONNECT, PATCH and one `ROAJ`. 15,810 carry a request body (section C or I); 8,964 have a non-empty query (most attacks here are in the path). **Only 17,393 distinct requests** (method, path, query): the same URLs repeat a lot. |
| Gotchas | **"Blocked" is loose:** only 49,452 transactions (33%) were denied, and 49,427 of those by the server's own rule 444444 ("BAD BOT": the User-Agent `DotBot`, an SEO crawler), not by CRS; the CRS rules only warned (no 949110 anomaly block anywhere). **Most matches aren't in the URL:** a rule matched in the method, path or query in 58,661 transactions (39%); the rest only in headers (bad-bot, CRS 920 protocol checks, 913 scanner User-Agents), cookies or the body, which an access-log model can't see (D7, D8). **Paths are anonymized:** site-specific segments become `d_<8 hex>` (37,400 paths fully, 16,431 partly), attack names survive (`/d_3b1ec613/d_bd205cb5/gzdecodes.php`). The parser records every matched rule with where it matched as `attack_type` (`930130@REQUEST_FILENAME 444444@REQUEST_HEADERS`); E7 keeps the CRS attack rules (930–944) that matched in the URL. Lines up to 82,642 bytes (over Go's default 64 KB scanner limit). |
| Source | Zenodo record 17178461 (`owasp.zip`, 29,524,147 B, MD5 `95b7a8237abc163d8ca31e49f7318efd`). |
| License | CC BY 4.0 |
| Cite | Lucz, Forstner. "A Thirty-Day Dataset of Malicious HTTP Requests Blocked by OWASP ModSecurity on a Production Web Server." Data 10(11):186, 2025. doi:10.3390/data10110186 |
| Used mirror / checksum | Zenodo, downloaded 2026-12-13; MD5 matched Zenodo's. SHA-256 in `scripts/download_datasets.sh`. |

### Lab dataset (P5, ours)

| | |
|---|---|
| What | Traefik 3.7 JSON access logs from OWASP Juice Shop on the homelab k3s cluster, December 2026. Benign: traffic from `cmd/trafficgen`, virtual users replaying journeys recorded in a real browser session (D43), with hard benign search terms. Attacks: sqlmap, nikto, ffuf, a login brute-force curl loop (labelled `hydra`) and an XSS payload replay, each against the lab entry point only (D39), alone (runs B–F) and staggered together (run G). |
| Labels | By source pod (D10): `featurize traefik -run <id>` joins each request's `ClientHost` to `sources.csv` (pod IP, start, end; ±5 s). Requests from no source would be dropped and counted; none were. |
| Runs | **s1** (smoke, 2 min): 611 rows. **A / a1** (30 min, benign): 8,992. **B / b1**: trafficgen + sqlmap (BEUS), 4,583 = 4,491 + 92. **C / c1**: trafficgen + nikto, 4,824 = 4,493 + 331 (nikto's own count, 521, is an upper bound: 190 unroutable probes are never logged, L18). **D / d1**: trafficgen + ffuf, 9,244 = 4,492 + 4,752 (whole wordlist). **E / e1**: trafficgen + login loop, 4,641 = 4,491 + 150 (all 401). **F / f1**: trafficgen + xss-replay, 4,602 = 4,493 + 109. **G / g1**: trafficgen (20 min) + all five staggered, 11,426 = 5,992 + 5,434. All complete: captured = reported, except nikto's one-sided bound. **Added in P8 (D49), normal traffic with a changing load, no attack tool: H / h1** (30 min): 17,935, for training the window model; **I / i1** (30 min): 23,646, for testing it. **J / j1** (20 min, the P8 demo with the live tailer): trafficgen + sqlmap (minute 4) + login loop (minute 10), 6,234 = 5,992 + 92 + 150; used only to compare live with replay. |
| Load | Runs A–G: normal traffic was capped at 5 requests a second and always hit the cap, so **every full minute holds exactly 300 normal requests**. Anything that counts requests per minute looks perfect on them for the wrong reason. H: 159–1,425 a minute; I: 395–1,572. |
| Size | With H and I: 90,504 rows (79,636 benign). The rest of this row and all P6 results are runs s1–g1: 48,923 rows: **38,055 benign, 10,868 attack** (ffuf 9,504, nikto 662, login 300, xss-replay 218, sqlmap 184); 6,968 distinct requests, **2,086 distinct feature vectors** as the models read them (float32; 2,231 in the CSV files, where equal entropies can differ in the last decimal; corrected in P6). Benign runs are mostly cached static files (run A: 83% 304s). P6 dedupes before splitting, as for the public data. **Run G repeats the attack requests of B–F** (ffuf, xss-replay and login 100%, nikto 88%, sqlmap 2%), so splitting by run alone does not give unseen attacks (P6 plan, section 3). |
| Hard benign cases | Searches with apostrophes (`q=O'Neil`, `q=kids'%20smoothie`), which make Juice Shop answer 500; percent-encoded spaces and `&`. |
| Blind spots | POST bodies are not logged, so a body never reaches the features. Traefik normalizes `..` in paths before logging. Requests that match no Ingress router (nikto's Host-less probes) are not logged at all. One app only. |
| Files | `data/lab/<run>/` (raw capture, `sources.csv`, `run.json`), `data/processed/lab-<run>.features.csv.gz`; gitignored. |
| Publish? | **Published (D58, 2026-12-22)** as `underattack-lab-dataset-v1.tar.gz` (8 MB, 95 files, SHA-256 `12166c98535289cbbbf221fc16c27dba3223988b97b1f93bcb32f06e384ffbf9`), an asset of the `v1.0` release: every run's raw capture, features and per-request scores, a datasheet, CC BY 4.0. Rebuild it with `scripts/pack-lab-dataset.sh` (same bytes). The in-cluster IP in nikto's paths is kept: it reaches nothing outside the cluster and is already in `deploy/attack-lab/runs/c1/nikto.yaml`. The browser recording (`data/lab/recordings/`) is left out. |

## Considered, not used

| Dataset | Why not (for now) |
|---|---|
| CIC-IDS2017 / CSE-CIC-IDS2018 (originals) | The original releases have serious flow-construction and labelling errors (Engelen et al. 2021: more than 25% of flows are artefacts). We use the corrected CIC-IDS2017 instead (above, D23). The corrected CSE-CIC-IDS2018 is 9.7 GB: not needed. |
| UNSW-NB15, NF-UNSW-NB15-v3 | Network flows (49 features; official split 175,341 / 82,332). The 2025 NetFlow v3 release (UQ, 53 features, 2.37M flows, 5.4% attacks, timestamps) was the runner-up for the P1 warm-up (D21). Known artefact: benign and attack traffic differ in TTL by design (Flood et al., "Bad Design Smells in Benchmark NIDS Datasets", EuroS&P 2024), so a model can score highly on TTL alone. |
| WEB-IDS23 (Osnabrück, osnaData DOI 10.26249/FK2/MOCIY8) | Zeek flow features, not request logs. Useful as a **design reference**: Juice Shop + benign bots + sqlmap/Hydra/Selenium attacks, labels from generator logs (the same idea as our lab). |
| Loghub (HDFS, BGL, ...) | System failure logs, not security attacks. |
