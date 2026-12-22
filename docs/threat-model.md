# Threat model

What the detector defends, against whom, which attacks it was tested on, and how the detector itself can be attacked.
Report section 3 (ПАКП). Attack classes use the **OWASP Top 10:2025** (the final release) and **MITRE CAPEC 3.9**, both
checked on their official sites on 2026-12-22.

## 1. System and assets

- **The protected asset:** a web application and its users' data. In the lab, OWASP Juice Shop, a deliberately vulnerable
  shop, behind the Traefik ingress of a three-node k3s cluster.
- **What the detector sees:** Traefik's access log, one JSON line per request. Only method, path and query become features
  (D7). The answer's status is used once, to count failed logins in the window level. Bodies, headers and response contents
  are never read.
- **What it produces:** P(under attack) for the whole app, every 10 seconds, in Prometheus and Grafana. It **detects; it
  doesn't block**: a person, or an alert rule (parking lot), acts on it. It is a control against
  **A09:2025 Security Logging and Alerting Failures**: attacks that happen without anyone noticing.

## 2. The adversary

- **Remote and unauthenticated**, reaching the app over HTTP through the ingress like any visitor.
- **Uses automated tools** (scanners, fuzzers, injection tools, password lists), which is what most web attacks are.
- **Controls** the method, path, query, body, headers, timing and rate of every request, and may spread them over many
  source addresses.
- **Doesn't control** the log: Traefik writes it, the tailer reads it through the Kubernetes API, and the attacker's input
  reaches it only as escaped JSON fields.
- **Knows nothing of the model** in the base case. Section 5 discusses an attacker who knows how it works (the code and the
  model are public).

## 3. Attack classes tested in the lab

All five ran as Kubernetes Jobs in the `attack-lab` namespace, against the lab's own entry point only (D39). Results are
from run G, which none of the models trained on (per request: share of distinct attack requests flagged by `lab-fastai-v3`
at 0.13% false alarms; per window: time to the alarm).

| Tool, what it does here | OWASP Top 10:2025 | CAPEC | In the log | Per request | Per window |
|---|---|---|---|---|---|
| **sqlmap** (1.10.12): boolean, error, union and stacked SQL injection on `/rest/products/search?q=` | A05 Injection | 66 SQL Injection | payloads in the query | 100% | 8 s |
| **XSS replay**: SecLists' XSS-Jhaddix payloads in the search query | A05 Injection | 63 Cross-Site Scripting (XSS) | payloads in the query | 100% | 9 s |
| **nikto** (2.6.1): known files, default pages, backup names, vulnerable software | A02 Security Misconfiguration | 310 Scanning for Vulnerable Software | odd paths and extensions | 89% | 9 s |
| **ffuf** (2.3.0): SecLists' `common.txt`, 4,752 guessed paths | A01 Broken Access Control (forced browsing) | 87 Forceful Browsing | plain-word paths, at about 1,200 a minute | 97% | 9 s |
| **Login brute force** (curl loop): 50 common passwords against 3 known accounts, one try a second | A07 Authentication Failures | 16 Dictionary-based Password Attack | `POST /rest/user/login` answered 401; the password is in the body, never logged | **0%** | 9 s |

The login row is why the detector has two levels: each try is an ordinary login, but 60 failed ones a minute aren't (P8).

## 4. Out of scope, and why

| Not covered | Why |
|---|---|
| Attacks inside request bodies (JSON or form injection, file uploads) | the access log doesn't contain bodies |
| Attacks that look like normal use in every request: business logic, stolen sessions, scraping at a human pace | nothing in method, path, query or rate tells them apart |
| Volumetric denial of service | a matter of rate limits and capacity, not of recognizing requests |
| Attacks on other layers (TLS, the network, the cluster) | not visible in an HTTP access log |
| Requests Traefik never logs (no matching router, e.g. nikto's probes without a Host header, L18) | they never reach the app either |

## 5. Threats to the detector itself

| Threat | How | What limits it | Residual risk |
|---|---|---|---|
| **Evasion: going slowly** | spread the attack over time so that no window fills | the five-minute window (D51): 5× slower is still caught in 69–99% of the attack's windows | **20× slower, sqlmap, XSS and nikto go unnoticed** (measured, P8); only the login and ffuf still alarm |
| **Evasion: looking normal** | plain-word paths, payloads without special characters | the network learned ffuf's plain words from lab examples | before that, 3% of ffuf was caught (P6, R0); a new tool of this kind starts there again |
| **Evasion: many source addresses** | rotate IPs or use a botnet | windows count per app, not per client, so spreading doesn't lower the counts | none for the window level; per-client rules (parking lot) would be the ones affected |
| **Evasion: encodings** | double or odd percent-encoding, mixed case | the features count encodings and decode leniently (`docs/features.md`) | not measured with a dedicated evasion run |
| **Poisoning** | attack while the "normal" traffic for retraining is recorded | retraining needs fresh normal traffic only after a release (P6) | an attack inside that recording would be learned as normal; check the recording first |
| **Blinding** | flood the app so the model service can't keep up, or make it fail | failed batches are retried, then dropped and counted (`underattack_requests_dropped_total`), and shown on the dashboard | P underestimates while batches are dropped; the service's capacity under a flood wasn't measured |
| **Tampering with the detector** | reach the model service, the tailer or their configuration | NetworkPolicies: only pods labelled as the tailer reach the model service (tested, P7); the service refuses another feature schema; Git and Argo CD hold the configuration (D48, D56) | anyone with write access to the repo or the cluster can change the model |
| **The tailer's own rights** | a compromised tailer | its token may only list EndpointSlices and read pod logs, in `kube-system` only (D57) | that is every log in `kube-system`; pod names change with each Traefik rollout, so the Role can't name the pods |
| **Information disclosure** | metrics, dashboard, published data | metrics carry no client addresses (cardinality and privacy); the published lab data is synthetic, with cluster-internal addresses only (D58) | none known |

## 6. The lab's own safety

- The attack tools reach **only** Traefik's lab entry point: a default-deny NetworkPolicy in `attack-lab`, with egress
  allowed only to Traefik's port 8100 and to DNS; Juice Shop accepts traffic only from Traefik.
- Juice Shop is reachable only from the home network, never through a tunnel or a public ingress (CLAUDE.md).
- Every run is a folder of Jobs in Git, started and ended by a commit (D41), so each attack is on record.

## 7. Assumptions to state in the report

- One app and one traffic generator: every number on known pages is a best case (P6).
- The normal users are simulated; how often real users mistype a password is an assumption (D55).
- The attacks are tools with near-default settings, not an adaptive attacker who tunes against the model. sqlmap ran
  without its time-based tests: their heavy queries crashed Juice Shop by running it out of memory (P5).
