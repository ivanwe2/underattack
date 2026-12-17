# P4 + P5: the lab (Juice Shop on k3s, then the lab dataset)

**Status: P4 done** (15–16 Dec, 1 session); **P5 in progress** (16–17 Dec: the benign runs s1 and A are done and
complete; the attack runs B–G are next, following `docs/runbook-runs.md`). One note for both phases, as in
`docs/plan.md`: they produce the lab dataset together.

## Goal and outcome

Goal (P4): a deliberately vulnerable app on the cluster, reachable only on the LAN and only through Traefik,
with Traefik writing one JSON access-log line per request to it (D9–D11). Goal (P5): benign traffic and attacks
against it, labelled by source pod, recorded as the lab dataset.

Outcome:
- **P4:** Juice Shop runs in `attack-lab`, reachable only on the LAN and only through Traefik, and Traefik writes one
  JSON line per request to it.
- **P5:** a Go benign traffic generator (Ivan's `cmd/trafficgen`), a capture-and-label pipeline, and the six attack
  runs, all checked end to end. Eight complete runs (s1, A, B–G): 48,923 requests — 38,055 benign and 10,868 attack
  (sqlmap, nikto, ffuf, login brute force, xss-replay, alone and staggered), 2,231 distinct feature vectors.

## What was built

**P4 (Claude, with Ivan's `homelab-k8s` commits):**
- `deploy/attack-lab/`, a Kustomize folder (D38) that Argo CD syncs: Juice Shop's Deployment, Service and Ingress
  (host `juice-shop.homelab.internal`, D36); `lab.yml` as a hashed ConfigMap; NetworkPolicies (default deny, Juice
  Shop only from Traefik, traffic sources only to Traefik's lab port). The namespace enforces the `restricted`
  Pod Security profile.
- In `homelab-k8s`: Traefik's JSON access log (method, path, query, status, User-Agent kept; other headers
  dropped), the Argo CD Application, and the lab-only entry point `lab` on port 8100 (D39, PR #2; rollback tag
  `pre-traefik-lab`).

**P5:**
- `cmd/trafficgen` (Ivan, 6 pieces, 12 tests). Virtual users replay journeys from templates recorded in a real
  browser session (D43), with hard benign search terms. It has a global rate cap, think time and a fixed seed, and
  prints per-user stats at the end.
  `go run ./cmd/trafficgen -h`
- `cmd/trafficgen/templates.json`, made by `scripts/trafficgen-templates.py` from the recording (which stays out
  of Git).
- `images/trafficgen` (distroless, non-root) and `images/attack-tools` (D40), both built by
  `.github/workflows/lab-images.yml` (started by hand), public on ghcr.io and referenced by digest (D42).
  `attack-tools` was built and smoke-tested, but no run used it.
- Runs as commits (D41): `deploy/attack-lab/runs/<id>/` holds a run's Jobs. Starting a run lists the folder in
  `deploy/attack-lab/kustomization.yaml` and stamps Juice Shop with the run id, so Argo CD restarts it with a fresh
  database before the Jobs start (sync waves). Ending a run removes the folder, and prune deletes the Jobs.
- `scripts/lab-capture.py <run>`, read-only: follows both Traefik pods into `data/lab/<run>/traefik.log` and writes
  `sources.csv`, the Job logs, `run.json` and the completeness check (exit 0 only if complete).
  `python3 scripts/lab-capture.py a1 --run-timeout 3000`
- `internal/parse/traefik` reads the capture format: it strips the `kubectl` prefix, skips Traefik's own text
  lines and keeps one Host. `featurize traefik -run <id>` labels each request by its source pod (IP and time span)
  and writes `data/processed/lab-<id>.features.csv.gz` with the same `features.json` as the public data.
  `go run ./cmd/featurize traefik -run a1`

## Decisions

- D35–D38 (P4): Juice Shop's setup and isolation, the hostname in Git (D36), `deploy/attack-lab/` as Kustomize (D38).
- D39: lab traffic reaches Traefik only on a lab-only entry point.
- D40: the attack-tools image, from pinned upstream releases.
- D41: Argo CD starts and ends runs; a read-only script captures them.
- D42: the lab images are public on ghcr.io, referenced by digest.
- D43: benign traffic replays templates recorded from a real browser session.
- D44: the attack runs B–G were executed with four measured deviations (sqlmap BEUS, nikto hostAliases and
  `-Display V`, the one-sided nikto check, ffuf's `"input"` count); see the runbook and `runs/b1`…`runs/g1`.

## Results

| Run | Length | Source | Requests reported / captured | Rows | Distinct feature vectors |
|---|---|---|---|---|---|
| s1 (smoke) | 2 min | trafficgen, 10 users | 593 / 593 | 593 | |
| s1 (smoke) | 2 min | tools-check (version requests) | 18 / 18 | 18 | |
| s1 total | | | | 611 | 95 |
| A (a1) | 30 min | trafficgen, 10 users, seed 2 | 8,992 / 8,992 | 8,992 | 391 |
| B (b1) | 15 min | trafficgen + sqlmap (BEUS) | 4,491 / 4,491 + 92 / 92 | 4,583 | 338 |
| C (c1) | 15 min | trafficgen + nikto | 4,493 / 4,493 + 331 / (521, upper bound, L18) | 4,824 | 449 |
| D (d1) | 15 min | trafficgen + ffuf | 4,492 / 4,492 + 4,752 / 4,752 | 9,244 | 835 |
| E (e1) | 15 min | trafficgen + login loop (source `hydra`) | 4,491 / 4,491 + 150 / 150 | 4,641 | 245 |
| F (f1) | 15 min | trafficgen + xss-replay | 4,493 / 4,493 + 109 / 109 | 4,602 | 352 |
| G (g1) | 20 min | trafficgen + all five staggered | every source ok (5,992 + 92 + 331/(521) + 4,752 + 150 + 109) | 11,426 | 1,236 |
| **All** | | | | **48,923** (38,055 benign, 10,868 attack) | **2,231** |

- Every run is complete: every routable request the sources reported is in the capture, nothing else hit Juice
  Shop, and neither Traefik pod restarted. 0 rows dropped for a missing source.
- Attack rows by tool across all runs: ffuf 9,504, nikto 662, login 300, xss-replay 218, sqlmap 184.
- Run C's gap is not log loss (L18): nikto counts probes with no Host header that Traefik cannot route; they are
  never logged and never reach Juice Shop. The check is one-sided for nikto.
- Benign traffic is mostly cached static files. In run A, 83% of responses were 304s, and 8,769 of the 8,992
  requests were GETs. The rate cap held exactly (300 requests in every full minute).
- Hard benign cases are in the data: searches with apostrophes (`q=O'Neil`, `q=kids'%20smoothie`), which make
  Juice Shop answer 500.
- After dedupe the data is small: 2,231 distinct feature vectors, most of them from a few journeys. P6 has to dedupe
  before it splits, as for the public data.
- Details per run: the running log (2026-12-17).

## What broke and why

- **L15 (P4):** a Traefik HelmChartConfig change was indented wrong; Argo CD reported a successful sync, but Traefik
  didn't change. Now every manifest gets a server dry run before the push, and Helm values a check against the
  chart's schema.
- **L16 (P5):** both image pushes to ghcr.io were refused after every layer had been uploaded. The likely cause is
  the provenance attestation that Docker 29 adds; building with `--provenance=false --sbom=false` fixed it.
- **L17 (P5):** `kubectl logs -l` returns only the last 10 lines per pod by default, so a first completeness
  check came back far short. Fixed with an explicit `--tail`.
- **L18 (P5):** run c1 first came back INCOMPLETE (nikto reported 521, Traefik logged 331). A raw wire capture
  showed nikto sends bare probes with no Host header (`TRACE /`, `TRACK /`) that Traefik cannot match to the
  Ingress router: default 404, no access log, Juice Shop never sees them. The gap is one-sided; the check now
  allows it for nikto. Also found on the way: sqlmap's time-based heavy queries OOM-kill Juice Shop (hence BEUS,
  D44), and ffuf's JSON has one extra `"status"` key outside the results.
- Found in time, no incident: Pod Security is checked on Pods, not Jobs. A Job that breaks the profile is accepted,
  and only its pods are refused later, so each run's pod template gets a dry run as a Pod.
- Smaller fixes, in the running log: product ids in the templates that Juice Shop doesn't have (404s), and the
  capture accepting `kubectl logs -f`'s exit status 1 when it is stopped.

## Concepts learned

*Ivan writes this section in his own words.* Prompts, from what came up in P4 and P5:
- Goroutines: what one goroutine per virtual user gave you, compared with a `Task` per user in C#, and how
  `context` ended them all at once.
- Rate limiting: why one shared `time.Ticker` limits the whole generator, and what happened at 10 users and 5
  requests per second.
- Reproducibility: what the seed fixes in `trafficgen`, and why your run and the scratch run gave identical
  per-user numbers.
- Labels from sources: why a request's label comes from the pod that sent it, not from what the request looks like.
- GitOps runs: what a sync wave guarantees, why a rerun needs a new run id, and what Argo CD's prune does at the end
  of a run.
- Isolation: what the lab entry point (D39) protects that a NetworkPolicy alone can't.
- Completeness: what the capture's check proves about a run, and what it can't prove.

## Open questions and parked ideas

- The `attack-tools` image stays on ghcr.io unused. Delete the package in P10, or keep it as a record of the plan.
- The "Docker on this runner" line of the first workflow run could confirm L16's cause (it needs a GitHub login to read).
- trafficgen's few benign 401s and 400s come from journey steps that ran without the state they need. Not chased.
- Publishing the lab feature files is still a P9 question (`docs/datasets.md`).

## Handoff

- **Lab data:** `data/processed/lab-<run>.features.csv.gz` for s1, a1, b1–g1: 48,923 rows, 38,055 benign and
  10,868 attack. Same 37 features and `features.json` as the public data. Meta columns: `label`, `attack_type`
  (the tool's source name), `source` (`lab-<run>-<source>`), `has_body`, `time`, `method`, `path`, `query`; none
  of them are features.
- **Raw captures:** `data/lab/<run>/` (gitignored), with `run.json` and `sources.csv`.
- **More runs** (benign or with a tool) need one new folder like `runs/a1` and a new run id; capture
  with `scripts/lab-capture.py`, then featurize with `featurize traefik -run <id>`. The run protocol is
  `docs/runbook-runs.md` (updated with the D44 deviations); the four measured quirks (nikto's unroutable probes,
  ffuf's extra `"status"` key, sqlmap's OOM heavy queries, nikto's `-Display V`) are documented there.
- The models from P3 are in `models/lab-forest-v1` and `models/lab-fastai-v1`, with the same `features.json`.

## P4 plan (2026-12-15)

### 1. What P4 delivers, and why

- **OWASP Juice Shop** in namespace `attack-lab`, deployed by Argo CD from this repo's `deploy/attack-lab/` (D9).
  Juice Shop is OWASP's intentionally insecure shop (Node.js, Angular, SQLite, a REST API), the standard practice
  target for web attacks. It gives P5's tools (sqlmap, nikto, ffuf, hydra, an XSS replay) a realistic, legal
  target.
- **Traefik JSON access logs**, the data source for everything after: the P5 dataset, P6's evaluation, P8's live
  detector (D11). Turned on in `homelab-k8s` through a pull request Ivan makes (Git is the source of truth).
- **Isolation:** Juice Shop can only be reached through Traefik and can't open any connection itself.
- **Three facts P5 relies on, checked:** the log fields exist; the query string is in `RequestPath` (our features
  need it); a pod calling Traefik's ClusterIP service shows up with its own pod IP (`ClientHost`), which is how P5
  labels traffic (D10).

Which attacks the access log can show: the request line only (D7, D25). The product search
`GET /rest/products/search?q=...` (SQL-injectable through `q`) is visible; the login `POST /rest/user/login`
(injectable through its JSON body) and hydra's password guesses are not, per request. They show only at the
window level in P8 (a burst of `401`s).

### 2. How we work

- **Claude writes** `deploy/attack-lab/` (manifests are boilerplate, CLAUDE.md rule 1) and the exact changes for
  `homelab-k8s`. **Ivan applies those in his `homelab-k8s` clone and opens the pull request**; merging is the
  deploy (homelab-k8s's own rule). The `homelab-k8s` clone in ml-lab is read-only.
- **From the moment the Argo CD Application exists, a push to `deploy/attack-lab/` in this repo is a deploy.**
  Claude validates every change with `kubectl apply --dry-run=server` first and says what will change before
  pushing it.
- **`kubectl` by hand only to read and to debug:** the checks in section 6 use short-lived debug pods and an
  ephemeral container, deleted afterwards. Nothing the lab needs is created by hand.
- Hostnames: the Ingress host must be in Git for Argo CD to deploy it, but CLAUDE.md keeps hostnames out of
  committed files. `*.homelab.internal` names are already public in `homelab-k8s` (`hello.homelab.internal`) and
  resolve only through Ivan's hosts file, so they reveal nothing about the network. Proposed exception for names
  under `.homelab.internal` (decision 7.4). Node IPs and the hosts-file entry stay in `CLAUDE.local.md`.

### 3. Facts the design rests on (measured 2026-12-15)

| Fact | Value | Consequence |
|---|---|---|
| k3s | v1.36.5+k3s1, 3 nodes (1 server, 2 agents), single-stack IPv4 | |
| Traefik | 3.7.13, chart `traefik-40.1.5+up40.1.0`, 2 replicas, labels `app.kubernetes.io/name: traefik` | Settings checked against chart 40.1.0's `values.yaml` and the Traefik 3.7 docs |
| Traefik ports | container `web` 8000, `websecure` 8443 (Service 80, 443); no HTTP → HTTPS redirect | NetworkPolicies use 8000/8443 (they see the pod port after the Service's address translation) |
| Traefik Service | `LoadBalancer` (k3s ServiceLB), `externalTrafficPolicy: Cluster`, `ipFamilies: [IPv4]` | Browser traffic from the LAN arrives with a node address, not the laptop's (fine: browser traffic isn't labelled). In-cluster pods calling the ClusterIP keep their pod IP (D10; checked in 6.7) |
| IPv6 (step 0) | Traefik refuses 80/443 on every node's IPv6 address (checked from the LAN) | Juice Shop is not reachable over IPv6, whatever the modem does, as long as the cluster stays IPv4-only. Re-check if it ever becomes dual-stack |
| NetworkPolicies | Already in use (Argo CD's chart ships some); k3s runs its own policy controller | Enforcement is still tested in 6.8, with a positive control |
| DNS pods | `k8s-app: kube-dns` in `kube-system` | Egress rule for traffic-source pods |
| Node memory | k3-server-1 74%, agents 45–52% (`kubectl top nodes`) | Juice Shop should land on an agent; check after deploying |
| Juice Shop | v20.5.0 (28 Nov 2026), `bkimminich/juice-shop`, digest `sha256:c9fee339…dfedd09`, 113 MB compressed; distroless (no shell), runs as uid 65532, port 3000, writes its SQLite database at runtime | Non-root security context; root filesystem stays writable; debug with an ephemeral container, not `exec` |
| Juice Shop safety mode | `challenges.safetyMode: auto` disables dangerous challenges (RCE DoS, Memory Bomb, XXE...) only when it detects Docker (`/.dockerenv`, "docker" in cgroup or mount info). Under k3s's containerd none of these exist | Set `safetyMode: enabled` in a small config file (`NODE_ENV=lab`, `config/lab.yml`) |
| Access logs per app | Traefik 3.7 has an entry-point default (`ports.<name>.observability.accessLogs`) and a per-router annotation `traefik.ingress.kubernetes.io/router.observability.accesslogs`; a router's own setting overrides the default | Access logs can be on for Juice Shop only (decision 7.2) |
| `RequestPath` | "The HTTP request URI, not including the scheme, host or port" (3.7 docs) | Probably includes the query; checked in 6.5, with its percent-encoding |
| `helm` | not installed in ml-lab | Instead of rendering the chart locally, check Traefik's new arguments on the pods (6.3). An invalid value makes k3s's install job fail and leaves the old Traefik running |

### 4. Design

```
LAN browser ──► node :443 (ServiceLB) ─┐
                                        ├─► Traefik (kube-system) ──► juice-shop Service :3000 ──► Juice Shop pod
P5 pods in attack-lab ──► traefik.kube-system.svc :80/:443 ─┘   │
   (role: traffic-source)                                       └─► one JSON access-log line per Juice Shop request
```

#### 4.1 `deploy/attack-lab/` (this repo; Argo CD sets the namespace)

| File | Content |
|---|---|
| `kustomization.yaml` | the resource list, and `configMapGenerator` for `lab.yml` (D38, added 2026-12-16) |
| `deployment.yaml` | Juice Shop, 1 replica, image `bkimminich/juice-shop:v20.5.0@sha256:…`; `NODE_ENV=lab`; `config/lab.yml` mounted from a ConfigMap (subPath, so the image's other config files stay); pod `runAsNonRoot`, seccomp `RuntimeDefault`, no service-account token; container `allowPrivilegeEscalation: false`, all capabilities dropped; requests 50m CPU / 256Mi, limit 512Mi memory, no CPU limit (as `hello`); a startup probe (it seeds its database on start) and a readiness probe on `/` |
| `lab.yml` | `challenges.safetyMode: enabled`; packed into `juice-shop-config-<hash>` (until 2026-12-16 a plain `configmap.yaml`) |
| `service.yaml` | ClusterIP, port 3000 |
| `ingress.yaml` | host `juice-shop.homelab.internal` (7.1), TLS from cert-manager (`cert-manager.io/cluster-issuer: homelab-ca`, as `hello`), `traefik.ingress.kubernetes.io/router.observability.accesslogs: "true"` |
| `networkpolicy.yaml` | the three policies of 4.2 |

No `namespace:` in the files: Argo CD's destination sets it, and `kubectl apply --dry-run=server -n default`
can validate them before the namespace exists.

#### 4.2 NetworkPolicies

1. **`default-deny`:** every pod in `attack-lab`, no ingress and no egress.
2. **`juice-shop-from-traefik`:** Juice Shop accepts connections on 3000 only from Traefik's pods (namespace
   `kube-system`, `app.kubernetes.io/name: traefik`). So every request to it passes through Traefik and is logged.
3. **`traffic-sources-to-traefik`:** pods labelled `role: traffic-source` (P5's generator and attack tools, the
   P4 check pod) may connect only to Traefik's pods on 8000/8443 and to DNS (`kube-dns`, 53 UDP and TCP).

Juice Shop gets no egress rule at all, not even DNS (D9; the plan's "except DNS" is dropped unless Juice Shop
fails to start without it, checked in 6.1).

#### 4.3 Traefik access logs (`homelab-k8s`, `manifests/traefik-config/traefik-config.yaml`)

Added to the HelmChartConfig's `valuesContent` (decision 7.2, D35):

```yaml
logs:
  access:
    enabled: true
    format: json
    fields:
      general:
        defaultmode: keep        # every standard field
      headers:
        defaultmode: drop        # no request headers...
        names:
          User-Agent: keep       # ...except this one: for analysis only, never a feature (D8)
ports:
  web:
    observability:
      accessLogs: false          # routers on this entry point log nothing by default...
  websecure:
    observability:
      accessLogs: false          # ...only routers that opt in (Juice Shop's Ingress annotation)
```

Access-log lines go to the Traefik pods' standard output, next to Traefik's own log lines; the access lines are
the JSON ones. P8 reads them with client-go (D11).

#### 4.4 Argo CD Application (`homelab-k8s`, `apps/attack-lab.yaml`)

Same shape as `apps/hello.yaml`: source `https://github.com/ivanwe2/underattack.git`, `main`, path
`deploy/attack-lab`; destination namespace `attack-lab`; automated sync with prune and self-heal; retry;
`CreateNamespace=true`, and `managedNamespaceMetadata` labels the new namespace
`pod-security.kubernetes.io/enforce: restricted` (added while drafting: the API server then refuses privileged or
root pods in the attack lab; Juice Shop's Deployment already meets the profile, and P5's tool pods must too). The
root Application (`bootstrap/root.yaml`, which watches `apps/`) picks it up by itself.

### 5. Steps

| # | Step | Who | Estimate | Done when |
|---|---|---|---|---|
| 0 | IPv6 exposure check | Claude (inside); outside part not needed for P4 | done | Juice Shop not reachable over IPv6 |
| 1 | `deploy/attack-lab/` manifests; `kubectl apply --dry-run=server -n default`; commit | Claude | 20 min | the server accepts every object |
| 2 | `homelab-k8s` changes (4.3, 4.4), pull request, merge | Claude drafts, Ivan applies and merges | 15 min | merged; Argo CD shows `attack-lab` Synced and Healthy |
| 3 | Laptop hosts-file entry; Juice Shop in the browser with a trusted certificate | Ivan | 5 min | the shop loads over HTTPS |
| 4 | Checks 6.1–6.9 | together | 30 min | every check passes, or the failure is understood and recorded |
| 5 | Log in this note, D-numbers, `CLAUDE.local.md` | Claude | 10 min | P4 rows ticked (the full phase documentation comes with P5) |

### 6. Checks (exact commands are logged as they're run)

1. **Juice Shop runs:** pod Ready on an agent node; its log says it's listening on port 3000; no DNS errors at
   startup (if there are, allow DNS for Juice Shop and record why).
2. **Browser:** `https://<host>` loads with a certificate the laptop trusts (the homelab CA).
3. **Traefik's new arguments** on both pods: the access log is on, JSON, and both entry points default to no
   access logs. Both replicas restarted one at a time (disruption budget), with no downtime for other apps.
4. **Fields:** one Juice Shop request gives one JSON line with `RequestMethod`, `RequestPath`, `DownstreamStatus`,
   `ClientHost`, `RequestHost`, `StartUTC`, `RouterName` and `request_User-Agent`, and no other headers.
5. **Query string and encoding:** `GET /rest/products/search?q=apple%20juice&x=%2F` shows up as written in
   `RequestPath` (query included, percent-encoding kept), or we learn exactly how Traefik changes it. The P5
   Traefik parser and the features depend on this (P2 handoff).
6. **Scope:** a request to `hello` produces **no** access-log line (the entry-point default works); a Juice Shop
   request does (the annotation works).
7. **Pod IP (D10):** a short-lived pod in `attack-lab` labelled `role: traffic-source` calls
   `http://traefik.kube-system.svc.cluster.local/...` with the Juice Shop `Host` header; the line's `ClientHost`
   equals that pod's IP. Over HTTPS as well, if P5 will use it.
8. **Isolation, with controls:**
   - the traffic-source pod **can't** reach Juice Shop directly (`juice-shop.attack-lab.svc:3000`), but can
     through Traefik (7);
   - an ephemeral debug container in the Juice Shop pod (it shares the pod's network, so the policy applies;
     `kubectl debug --profile=restricted`, because the namespace enforces that profile) **can't** open a
     connection to an outside address or to another homelab service by IP;
   - **positive control:** the same command from a throwaway pod in a namespace without policies **can**, so the
     failures above come from the policies, not from the command.
9. **Resources and safety mode:** `kubectl top pod` at rest; the score board lists the dangerous challenges as
   disabled by Safety Mode; `homelab-k8s`'s N-1 capacity check (`scripts/capacity.ps1`, run by Ivan on the laptop:
   would every movable pod still fit if one node died?) still passes with Juice Shop's memory request added.

### 7. Decisions for Ivan (all four answered 2026-12-15, as recommended: D35–D37)

| # | Question | Options | Recommendation |
|---|---|---|---|
| 7.1 | Juice Shop's hostname | `juice-shop.homelab.internal` / another name | `juice-shop.homelab.internal`, like the other apps |
| 7.2 | Which requests Traefik logs | only Juice Shop (entry-point default off, annotation on) / every app | **Only Juice Shop.** Logging every app would put Nextcloud's file paths and everything else into Traefik's output, for no use to this project |
| 7.3 | Juice Shop's safety mode | `enabled` / leave `auto` (in practice off under k3s) | **`enabled`.** It switches off challenges none of our tools use (RCE DoS, Memory Bomb, XXE...), which shrinks what a mistake could do |
| 7.4 | Commit the hostname | allow `*.homelab.internal` names in committed files (CLAUDE.md note) / keep it out (needs a templating step Argo CD runs, e.g. Kustomize with a gitignored patch, which Argo CD can't see) | **Allow it**, written into CLAUDE.md's hard rule as a named exception. Keeping it out of Git and deploying with Argo CD contradict each other |

### 8. Risks and cuts

| Risk | Mitigation |
|---|---|
| The Traefik change breaks ingress for every app | Rolling update with a disruption budget: a new pod must start before an old one goes. Invalid values fail k3s's install job and leave the old release. Check 6.3 right after the merge |
| `RequestPath` lacks the query or decodes it | Found in 6.5 before P5 depends on it; Traefik can add the query through other fields, or the parser adapts |
| The policy controller doesn't enforce egress | 6.8 with a positive control; fallback: Juice Shop on a node-level firewall rule (unlikely to be needed) |
| Nodes short of memory | Juice Shop's request is small; measure in 6.9 and in P5 under load |
| P4 takes longer than 0.75 sessions | Cut order: 6.9's N-1 check, then the HTTPS variant of 6.7 |

### 9. Discussion topics (from `docs/plan.md`)

- Why an intentionally vulnerable app needs network isolation (and what each of the three policies prevents).
- Ingress vs Service traffic paths: what the browser's request and a pod's request each go through.
- Source-IP preservation: why a LAN browser shows up with a node address and a pod with its own IP.

## P5 plan (2026-12-16)

### 1. What P5 delivers, and why

A **labelled lab dataset**: realistic benign traffic from a Go generator, mixed with five attack tools, recorded
from Traefik's access log, labelled by which pod sent each request (D10), and featurized by the Go featurizer
(D6). P6 measures the P3 models on it (the real test: an app and attacks they've never seen) and retrains; P8
replays it and runs on it live.

What makes the dataset worth something:
- **Benign traffic that looks like a browser's.** A real visit is mostly static files and background calls: Ivan's
  homepage visit (P4, 2026-12-16) sent 66 requests, of which one was a product search; the rest were JavaScript
  chunks, CSS, translations, product images, socket.io (Juice Shop's live notifications) and
  `/rest/admin/application-configuration` seven times. A generator that only calls the API would make "benign"
  trivially easy to tell apart. So the generator replays recorded browser sessions (section 4.3).
- **Hard benign inputs:** searches with apostrophes (`O'Neil`), hyphens, Cyrillic, long phrases. They measure false
  positives where a model is most likely to make them.
- **Labels independent of the detector:** from the source pod, never from the payload.
- **Completeness:** each run checks that the capture holds every request the tools sent.

### 2. Who writes what

| Part | Who | Why |
|---|---|---|
| `cmd/trafficgen` (the benign generator) | **Ivan** (copy-writing, with a concept primer first) | The project's Go core for this phase: goroutines, channels, `context`, `net/http`, rate limiting, `slog` |
| `internal/parse/traefik` update, `featurize traefik --sources` | Claude (`[Claude]` in `docs/plan.md`) | Parser glue; the P2 stub is adapted to the real log format |
| Attack-tools image, trafficgen image, image workflow | Claude | Boilerplate |
| Run folders (`deploy/attack-lab/runs/`), capture script (`scripts/lab-capture.sh`) | Claude | Glue |
| `homelab-k8s` pull request (the lab entry point, 7.1) | Claude drafts and checks the branch, **Ivan pushes the branch, opens and merges the PR** | homelab-k8s's rule; the PR is checked **before** merging (L15) |
| Recording browser sessions (7.5) | **Ivan** | Real clicks in a real browser |
| Runs, dataset card | together | |

### 3. Facts the design rests on (measured 2026-12-16)

| Fact | Value | Consequence |
|---|---|---|
| A browser visit | 66 requests for the homepage: 65 GET, 1 POST; 57×200, 8×304 (browser cache), 1 websocket upgrade (logged with status 0) | Page views are templates recorded from real sessions; repeat visitors send 304s, not full downloads |
| Juice Shop is a single-page app | After the first load, navigation sends only API calls and images; unknown paths answer 200 | Templates distinguish "app load" from in-app steps; ffuf gets few 404s (P4 finding) |
| Juice Shop routes (v20.5.0 `server.ts`) | register `POST /api/Users`; login `POST /rest/user/login` (JSON, returns a token); `GET /rest/user/whoami`; search `GET /rest/products/search?q=`; product `GET /api/Products/:id`, reviews `GET /rest/products/:id/reviews`; basket `GET /rest/basket/:id`, `POST /api/BasketItems` (token); feedback `GET /rest/captcha` + `POST /api/Feedbacks` | The journeys of `docs/plan.md` exist as planned |
| Traefik normalizes `..` | `/ftp/../ftp` arrives (and is logged) as `/ftp` (P4) | Path-traversal payloads reach the log cleaned; measured per tool in the runs |
| Traefik routes by `Host` | A pod allowed to reach Traefik can reach **every** app behind it with another `Host` header; NetworkPolicies can't see headers | Isolation gap for the hard rule "attack tools only against Juice Shop": section 4.1, decision 7.1 |
| Policy controller | Blocked connections are refused at once (P4) | A misdirected tool fails fast |
| Tool versions | upstream: sqlmap 1.10.12, ffuf 2.3.0, hydra 9.9, nikto 2.6.1. Debian trixie: sqlmap 1.9.6, ffuf 2.1.0, hydra 9.5, nikto 2.1.5 (2012) | Pin upstream releases (7.2); hydra from Debian unless 9.9 is needed |
| Go | 1.27.5 (current, and in `go.mod`) | Builder image `golang:1.27.5`, final image distroless static, both pinned by digest |
| GitHub registry | A package linked to the repo inherits its access, **not its visibility**: the first push is private | Ivan makes each image public once (7.4); checked with a pull that sends no credentials **Observed 2026-12-17: both came out public on their first push from this public repo's workflow (anonymous pull works), so no visibility change was needed; GitHub's docs disagree with each other on this.** |
| Traefik log rotation | kubelet rotates container logs (10 MiB per file by default); `kubectl logs` without `-f` reads only the current file | Capture with `kubectl logs -f` for the whole run, then check completeness (assumption to test: `-f` keeps following across a rotation) |
| Node capacity | Juice Shop 91 MiB at rest; nodes at 48–75% memory; 2 vCPU each | Tool rates are capped (4.4); memory measured under load in the first runs |

### 4. Design

#### 4.1 Isolation: a lab-only Traefik entry point (decision 7.1)

The gap: P4's policy lets traffic sources reach Traefik's pods, and Traefik picks the app from the `Host`
header. A tool with a wrong `Host` (a typo, a redirect, a scanner that tries virtual hosts) would reach Nextcloud
or Grafana. Proposed fix, in `homelab-k8s` (`traefik-config`):

- a new entry point `lab` (container port 8100, Service port 8100);
- `asDefault: true` on `web` and `websecure`, so routers that name no entry point (every existing app) attach
  only to those two, and **only routers that list `lab` explicitly are served on it**;
- Juice Shop's Ingress lists `web,websecure,lab` (`router.entrypoints` annotation, this repo);
- the `traffic-sources-to-traefik` policy allows only port 8100 (this repo).

Then the network and Traefik's routing together enforce the rule: from a traffic-source pod, only Juice Shop is
reachable, whatever `Host` a tool sends. To verify in the chart before drafting: how `asDefault` renders, and
whether the dashboard/metrics entry points are affected. Checked after the merge with the same kind of controls as
P4: `Host: hello.homelab.internal` on port 8100 must give 404, and `ClientHost` must still be the pod IP.

#### 4.2 Images and the workflow

- **`trafficgen`:** multi-stage, `golang:1.27.5` builder (digest-pinned), `CGO_ENABLED=0` static binary, final
  `gcr.io/distroless/static-debian13:nonroot` (digest-pinned). A few MB.
- **`attack-tools`** (decision 7.2): `debian:trixie-slim` (digest-pinned) with sqlmap 1.10.12 and nikto 2.6.1 from
  their release tags (Python and Perl, checksums verified in the build), ffuf 2.3.0 from its release binary
  (published checksum), hydra 9.5 from Debian (or built 9.9 if 9.5 lacks something we need), curl. A version file in
  the image lists every tool's version; the run script copies it into the run folder.
- **Workflow** `lab-images.yml`: started by hand (like D34), builds and pushes both images to `ghcr.io/ivanwe2/…`
  tagged with the commit SHA; manifests reference them by digest. This pulls D34's "registry push in P7" forward
  to P5 for these two images; the training image stays as it is.
- Both run non-root under the `restricted` Pod Security profile (numeric `runAsUser`, `HOME=/tmp`).

#### 4.3 The benign generator, `cmd/trafficgen` (Ivan)

- **Virtual users:** N goroutines, each with its own `http.Client` and cookie jar, running random journeys until
  the context is cancelled (duration or SIGTERM), then printing per-user stats.
- **Journeys** (from `docs/plan.md`): browse, search, open a product and its reviews, register and log in, add to
  basket, leave feedback. Each step is a **template recorded from a real browser session** (decision 7.5): the
  requests the browser sent for it (assets, API calls, images), with placeholders for what varies (search term,
  product id, token). The first page view of a user sends the full app load; later ones send what an SPA sends
  (API calls, images, some 304-style repeats).
- **Search terms:** a word list of product-like terms plus the hard benign set (apostrophes, hyphens, Cyrillic,
  long phrases, digits), URL-encoded the way a browser does it.
- **Pacing:** think time between steps (random, seconds), a global rate cap with a `time.Ticker`, flags for users,
  rate, duration, base URL and `Host` header. `log/slog` for structured logs.
- **Target:** Traefik's ClusterIP Service on the lab entry point, `Host: juice-shop.homelab.internal`, plain HTTP
  (TLS adds nothing to the access log that features use).
- Tests: journeys against an `httptest.Server`; template expansion; rate limiting.

#### 4.4 Attack jobs (`deploy/attack-lab/runs/<run>/`, Claude)

One Job per tool, all from the `attack-tools` image, label `role: traffic-source`, each with a rate cap so a
2-vCPU node and Juice Shop keep up:

| Job | Target and options | Rate cap | Visible per request? |
|---|---|---|---|
| sqlmap | `q` of `/rest/products/search`, `--batch`, detection techniques, no data extraction (`--dump` off) | `--threads 1`, small `--delay` | yes (query) |
| nikto | whole app | `-Pause` between requests | partly: paths with `..` arrive cleaned |
| ffuf | directory and file fuzzing with a small public wordlist (pinned commit, license noted) | `-rate`, few threads | yes (paths), but few 404s |
| hydra | login `POST /rest/user/login`, JSON body template, small user and password lists | `-t 2` | **no** (body); window level only (401s) |
| xss-replay | curl loop over a public XSS payload list (pinned commit, license noted) in `q` of the search API (the API the search page calls; the page's own `#/search?q=` fragment never reaches a server) | fixed sleep | yes (query) |

All target Juice Shop only: base URL on the lab entry point, `Host` header set, no redirects to other hosts.

#### 4.5 Runs: Argo CD starts and ends them (D41)

Ivan chose Argo CD over a script (7.3), so every run is a commit and Git records exactly what ran and when.

- **A run is a folder of Jobs**, `deploy/attack-lab/runs/<run>/`: the trafficgen Job and the run's tool Jobs, all
  named with the run id (`trafficgen-b1`, `sqlmap-b1`) and labelled `run: <id>`. A Job's pod spec can't be changed
  once created, so a rerun gets a new id (`b2`) instead of an edited folder.
- **Starting a run is one commit:** `deploy/attack-lab/kustomization.yaml` lists the run folder, and Juice Shop's pod
  template gets the annotation `underattack.dev/run: <id>`. The annotation changes the template, so Argo CD's sync
  restarts Juice Shop (Recreate) with a fresh database. **Sync waves** order it: Juice Shop and the policies in
  wave 0, the Jobs in wave 1; Argo CD creates wave 1 only when wave 0 is healthy.
- **The tools stop by themselves** at the run's length (trafficgen `--duration`, the others wrapped in `timeout`,
  which then exits 0, so a finished Job counts as Complete, not Failed).
- **Ending a run is one commit** removing the folder from `kustomization.yaml`: Argo CD's prune deletes the Jobs and
  their pods. Juice Shop keeps the annotation until the next run.
- Argo CD checks Git every ~3 minutes; the Refresh button in its UI starts a run at once. The delay doesn't
  matter for the data: labels use the pods' real start and end times.
- **`scripts/lab-capture.sh <run>`** (Claude), run from ml-lab, only reads: it waits for the run's pods
  (label `run=<id>`), writes `data/lab/<run>/sources.csv` (pod, IP, source, start, end), follows both Traefik pods
  with `kubectl logs -f --prefix --timestamps` into `traefik.log`, collects each Job's log (tool output, request
  counts) before the end commit prunes them, copies the image's version file and writes `run.json` (run id, git
  commit, image digests, times, counts). Then the **completeness check:** requests per source in the capture vs
  what the tools report; a gap keeps the run out of the dataset.

Run protocol (from `docs/plan.md`):

| Run | Traffic | Length |
|---|---|---|
| A | benign only | 30 min |
| B–F | benign + one tool each (sqlmap, nikto, ffuf, hydra, xss-replay) | 10–20 min each |
| G | benign + all tools staggered | 20 min |

#### 4.6 Labels and features

- `internal/parse/traefik` (Claude): strip `kubectl --prefix/--timestamps`, skip Traefik's own (non-JSON) lines,
  keep only `RequestHost = juice-shop.homelab.internal`, new fixture from a real P4 line.
- `featurize traefik --sources data/lab/<run>/sources.csv` (Claude): joins `ClientHost` to the run's sources
  within their time spans; label = attack if the source is a tool, benign if it's trafficgen; anything else (a
  browser on the LAN, shows up as a node address) is **dropped and counted**. Run id and source are kept as
  non-feature columns (never features). Output: the same feature CSV and `features.json` as for the public data.
- Dedupe and splits by run follow the evaluation rules; that's P6's job, the card states it.

#### 4.7 Dataset card (`docs/datasets.md`, together)

Counts per run and source, the label method, tool versions and options, known blind spots: POST bodies (hydra,
login SQLi), Traefik's path normalization, Juice Shop's 200s for unknown paths, a single app.

### 5. Steps

| # | Step | Who | Estimate | Done when |
|---|---|---|---|---|
| 0 | Decisions 7.1–7.5 | Ivan | 10 min | answered |
| 1 | Lab entry point: chart check, `homelab-k8s` branch + PR (checked before merge), this repo's Ingress and policy | Claude drafts, Ivan PR | 30 min | 4.1's checks pass |
| 2 | Record browser sessions: Ivan clicks through each journey once; Claude turns the log into templates (`cmd/trafficgen/templates/`) | Ivan + Claude | 20 min | one template per journey step |
| 3 | Concept primer: goroutines, channels, `WaitGroup`, `context`, `net/http` with a cookie jar, `time.Ticker`, `slog` | Claude | 30 min | |
| 4 | `cmd/trafficgen` in small pieces, with tests | **Ivan** | 1 session | runs locally against an `httptest` server and against the lab from ml-lab |
| 5 | Images and workflow; make the packages public | Claude, Ivan (visibility) | 30 min | anonymous pull works |
| 6 | Run folders, sync waves, `scripts/lab-capture.sh`; a 2-minute smoke run started and ended by commits | Claude | 40 min | smoke run complete and its completeness check passes |
| 7 | Traefik parser update, `featurize traefik --sources` | Claude | 30 min | tests pass; smoke run featurized |
| 8 | Runs A–G | together | 2.5 h wall time (mostly waiting) | every run complete |
| 9 | Dataset card; P4+P5 documentation block | together | 45 min | note sections written; Ivan writes Concepts learned |

### 6. Checks

- **Isolation (step 1):** `Host: hello.homelab.internal` on the lab port gives 404; a tool pod can't reach port
  8000/8443 any more; `ClientHost` still equals the pod IP.
- **Generator (step 4):** its requests in the log match its templates (paths, methods, statuses mostly 200/304);
  per-user stats add up to the captured count.
- **Every run (step 8):** completeness check; Juice Shop restarts 0 during the run; node memory under load.
- **Dataset (step 9):** counts per run and source, no unlabelled rows left, no source or run column among the
  features.

### 7. Decisions for Ivan (answered 2026-12-16: D39–D43; 7.3 against the recommendation)

| # | Question | Options | Recommendation |
|---|---|---|---|
| 7.1 | Close the `Host` gap | a lab-only Traefik entry point (4.1) / rely on each tool's configuration | **Lab entry point.** The hard rule is then enforced by the network, not by every tool's flags being right |
| 7.2 | Attack image base | Debian trixie-slim + pinned upstream releases / Kali rolling (every tool one `apt install` away, versions whatever Kali ships on build day, a much bigger image) | **Debian + pinned releases:** exact, recorded versions; the dataset card can name them |
| 7.3 | How runs start | a script creates Jobs from committed manifests (`kubectl create`), as a named exception to "no `kubectl apply` by hand" / Argo CD manages them (a sync becomes a run; finished Jobs must be deleted to run again) | **Script.** A run is an event, not a state of the cluster; the manifests are still reviewed in Git |
| 7.4 | Image visibility on ghcr.io | public / private with a pull secret (Sealed Secret) | **Public:** the repo is public, nothing secret in the images, no credentials in the cluster |
| 7.5 | Benign realism | templates recorded from your browser sessions (about 20 min of clicking) / API calls only | **Recorded templates.** Otherwise benign traffic is unrealistically easy to separate |

### 8. Risks and cuts

| Risk | Mitigation |
|---|---|
| Tools overload Juice Shop or a node | Rate caps (4.4); memory watched in the first runs; runs B–F before G |
| Capture loses lines on log rotation | `-f` for the whole run, completeness check per run |
| The lab entry point changes routing for existing apps | Chart check before drafting; PR checked before merge; `hello`, Nextcloud and Grafana opened after the merge |
| A run starts late (Argo CD polls every ~3 min) | Refresh in Argo CD's UI; labels use real pod times |
| A finished Job counts as Failed and Argo CD shows Degraded | `timeout` wrappers exit 0; checked in the smoke run |
| Templates go stale (Juice Shop's asset names have hashes) | Templates are recorded for v20.5.0; an image upgrade means re-recording |
| hydra's JSON login doesn't work with `http-post-form` | Test in the smoke run; fallback: a curl loop like xss-replay |
| P5 takes longer than 2.25 sessions | Cut order: run G, then xss-replay, then shorter runs B–F (10 min) |

### 9. Discussion topics (from `docs/plan.md`)

- Concurrency patterns: a worker pool vs one goroutine per user.
- Backpressure and rate limiting.
- Why labels come from sources, not payload inspection.
- Ethics and legality of attack tooling (own lab only), and why 7.1 enforces it instead of trusting flags.

## Progress

| # | Step | Status |
|---|---|---|
| Plan | This plan, with the facts it rests on | done 2026-12-15; decisions 7.1–7.4 answered (D35–D37) |
| 0 | IPv6 exposure check | done 2026-12-15 |
| 1 | `deploy/attack-lab/` manifests, server dry run | done 2026-12-15 |
| 2 | `homelab-k8s` changes | done 2026-12-16 (Ivan's commits `4c68c9d`, fix `43d57b8`): Argo CD Synced, Traefik rolled out |
| 2b | `deploy/attack-lab/` as a Kustomize folder (D38) | done 2026-12-16 |
| 3 | Hosts-file entry, Juice Shop in the browser (6.2) | done 2026-12-16: loads over HTTPS with a trusted certificate |
| 4 | Checks 6.1–6.9 | done 2026-12-16, all pass (the N-1 script, the first cut, was skipped) |
| 5 | P4 log, D35–D38, L15, `CLAUDE.local.md` | done 2026-12-16 |
| P5 plan | Section "P5 plan", with the facts it rests on | done 2026-12-16; decisions 7.1–7.5 answered (D39–D43) |
| P5.1 | Lab entry point (D39): `homelab-k8s` PR #2, this repo's Ingress and policy | done 2026-12-16, all checks pass |
| P5.2 | Browser session recorded (D43) | done 2026-12-16; templates are made with the generator's design (step 4) |
| P5.3 | Templates (`cmd/trafficgen/templates.json`), checked against Juice Shop | done 2026-12-16 |
| P5.4 | `cmd/trafficgen` (Ivan, 6 pieces, 12 tests): flags, context, rate limiter, templates, placeholders, sending, the user loop; Traefik logged every request it sent | done 2026-12-16 |
| P5.5 | Images built, smoke-tested and pushed by `lab-images.yml` (run on `2afdc78`); anonymous pull works for both | done 2026-12-17 |
| P5.6 | Run folders, `scripts/lab-capture.py`, smoke run s1 started (`6c30782`) and ended (`f8e90e7`) by commits; complete | done 2026-12-17 |
| P5.7 | Traefik parser (kubectl prefix, text lines, host filter), `featurize traefik -run <id>`; s1 featurized: 611 rows, 0 dropped | done 2026-12-17 |
| P5.8 | Runs: A (a1), **B–G all done 2026-12-17** (b1 `49e4377`/`9a5c4ff`, c1 `8fb8e06`/`99ea28d`, d1 `28fd37c`/`778fb47`, e1 `e1f9894`/`d832003`, f1 `fb96c44`/`c5ac3da`, g1 `4156906`/`d37fb85`); all complete, featurized | done |
| P5.9 | Dataset card, P4+P5 documentation block, L17, L18, D44 | done except Concepts learned: Ivan |

## Running log

### 2026-12-15

**Step 0, IPv6.** The P0 open question was whether the modem filters inbound IPv6 before Juice Shop goes up.
Measured from ml-lab: the home network has working IPv6 to the internet (Google and Cloudflare reachable over
IPv6), and every Proxmox guest gets a public address by SLAAC. Traefik's Service is IPv4-only and connections to
80/443 on the nodes' IPv6 addresses are refused, so Juice Shop, reachable only through Traefik, can't be reached
over IPv6, whatever the modem does. Ivan's phone couldn't test from outside (its mobile network is IPv4-only),
and scripted port checkers need accounts; the wider question of what else in the homelab answers on IPv6 is
tracked outside this repo. `ping` doesn't work for an ordinary user in ml-lab (no raw sockets); TCP connections
were used instead.

**Planning research** (versions and facts in section 3): Juice Shop v20.5.0; Traefik 3.7.13 with chart 40.1.0's
access-log values; the per-router access-log annotation exists in 3.7; Juice Shop's safety mode doesn't detect
containerd; `homelab-k8s`'s `hello` app is the pattern for the Application and the Ingress.

**Decisions (Ivan, all as recommended):** hostname `juice-shop.homelab.internal`; access logs only for Juice Shop
(D35); `.homelab.internal` names may be committed (D36, written into CLAUDE.md's hard rule); safety mode
`enabled` and no egress for Juice Shop (D37).

**Step 1, manifests.** `deploy/attack-lab/` as in section 4.1, plus a README. Facts checked while writing them:
- The tag `v20.5.0` serves the multi-architecture index `sha256:c9fee339…`, the digest in the Deployment.
- Juice Shop's startup checks whether alchemy.com and an LLM API answer (Web3 and chatbot challenges). Each check
  gives up after 5 s and only logs a warning; the LLM URL defaults to `localhost`. With no egress, startup is at
  most about 10 s slower. Those challenges stay broken, which is fine: none of our tools use them, and the
  chatbot must never be pointed at the homelab's LLM (D5).
- An Ingress with TLS answers on both entry points (checked on `hello`: HTTP 200 and HTTPS 200), so P5's pods
  can use plain HTTP to Traefik's ClusterIP.
- The image sets no `NODE_ENV`, so Express already runs in its non-production mode; `NODE_ENV=lab` changes
  nothing but the extra config file.
- Choices beyond the plan: `Recreate` strategy (one database), a soft preference for worker nodes, no liveness
  probe (a restart under load would reset the database mid-run), `enableServiceLinks: false`.
- `kubectl apply --dry-run=server -n default -f deploy/attack-lab/`: all 7 objects accepted.

**Step 2, `homelab-k8s` changes, drafted and validated** (Ivan applies them and opens the pull request):
- The chart renders `ports.<name>.observability.accessLogs` whenever it isn't null (`ne .accessLogs nil` in
  `_podtemplate.tpl`), so `false` really becomes `--entryPoints.web.observability.accessLogs=false`; a template
  that tested the value with `if` would have dropped it silently.
- The merged values (chart 40.1.0 defaults + `homelab-k8s` + the new block) pass the chart's
  `values.schema.json`; negative control: the misspelling `accesslogs` is rejected (the schema forbids unknown
  keys there).
- `kubectl apply --dry-run=server` accepts both the Application and the HelmChartConfig. The only warning is about
  Argo CD's standard finalizer name, which `hello` has too.

### 2026-12-16

**Step 2, the `homelab-k8s` changes.** Ivan pushed them to `main` directly. The first commit had `logs:` and
`ports:` at 2 spaces: the indentation ended the `valuesContent: |-` text block early, so both became fields of
the HelmChartConfig itself. A server dry run rejects that (`strict decoding error: unknown field "spec.logs"`),
but **Argo CD's sync reported success**: its apply was less strict, the API server dropped the unknown fields, and
the only sign was the app showing OutOfSync right after a successful sync. A second attempt moved the blocks too far
(inside `podDisruptionBudget`): valid YAML, so both dry runs passed, and only the chart-schema check caught it.
The fix commit (`43d57b8`) also set `failurePolicy: retry` (the CRD's options: `reinstall`, the default, uninstalls
Traefik after a failed release; `abort` waits for a manual fix; `retry` upgrades again when the config changes,
and never uninstalls). Lesson L15.

Measured on the three versions:

| Version | `--dry-run=client` | `--dry-run=server` | chart schema |
|---|---|---|---|
| `logs` at 2 spaces | passes | fails | not reached |
| `logs` inside `podDisruptionBudget` | passes | passes | fails |
| fixed | passes | passes | passes |

**Check 6.3 passes:** Helm job succeeded; both Traefik pods replaced 11 s apart (disruption budget); both run with
`--accesslog=true`, `--accesslog.format=json`, `fields.defaultmode=keep`, `headers.defaultmode=drop`,
`headers.names.User-Agent=keep` and `--entryPoints.{web,websecure}.observability.accessLogs=false`.

**Check 6.1 passes:** Juice Shop Ready 15 s after start on a worker node, 0 restarts, namespace labelled
`pod-security.kubernetes.io/enforce=restricted`, certificate issued by `homelab-ca`. The only warnings are the
expected ones (alchemy.com and the LLM URL unreachable: six Web3/chatbot challenges won't work). No DNS errors,
so Juice Shop needs no DNS rule.

**Step 2b, Kustomize (D38).** `lab.yml` was a plain ConfigMap mounted with `subPath`, which never updates in a
running pod: a later change would have been ignored while Argo CD showed Synced. Now `kustomization.yaml`
generates `juice-shop-config-<hash>`. `kubectl kustomize` shows the rewritten reference, the server dry run with
`-k` passes, and `kubectl diff -k` shows only the new ConfigMap and the Deployment's new reference.

**Kustomize change deployed:** Argo CD synced `abf4501` about 3 minutes after the push (its polling interval),
pruned the old plain ConfigMap, and the new pod runs with `juice-shop-config-<hash>`.

**Checks 6.4–6.6 and 6.9 (safety mode)**, requests from ml-lab over the LAN through a node's Traefik, User-Agent
`underattack-p4-check/1`:

| Check | Result |
|---|---|
| 6.4 Fields | 38 fields per line: `ClientAddr`, `ClientHost`, `ClientPort`, `ClientUsername`, `DownstreamContentSize`, `DownstreamStatus`, `Duration`, `KubernetesIngressName`, `KubernetesIngressNamespace`, `KubernetesServiceName`, `KubernetesServicePort`, `OriginContentSize`, `OriginDuration`, `OriginStatus`, `Overhead`, `RequestAddr`, `RequestContentSize`, `RequestCount`, `RequestHost`, `RequestMethod`, `RequestPath`, `RequestPort`, `RequestProtocol`, `RequestScheme`, `RetryAttempts`, `RouterName`, `ServiceAddr`, `ServiceName`, `ServiceURL`, `StartLocal`, `StartUTC`, `TLSCipher`, `TLSVersion`, `entryPointName`, `level`, `msg`, `request_User-Agent`, `time`. The only header is `request_User-Agent` |
| 6.5 Query and encoding | `GET /rest/products/search?q=apple%20juice&x=%2F&y=a+b` is logged as sent: query included, `%20`, `%2F` and `+` kept. An encoded slash in the path (`/a%2Fb`) is kept too |
| 6.6 Scope | a request to `hello` gives no line; Juice Shop gives one on both entry points (routers `web-attack-lab-juice-shop-…` and `websecure-…`) |
| 6.9 Safety mode | `/rest/admin/application-configuration` reports `challenges.safetyMode: enabled` (`lab.yml` is loaded) |
| Fan-in | the five requests were split across both Traefik pods (P8 reads both, D11) |
| LAN clients | `ClientHost` is a node's pod-network address, not ml-lab's: ServiceLB with `externalTrafficPolicy: Cluster` translates the source, as expected |

**Two findings for P5:**
- **Traefik normalizes dot segments:** `/ftp/../ftp` was logged (and passed to Juice Shop) as `/ftp`. Path traversal
  in the path (nikto's `/../../etc/passwd`) will reach the lab logs already cleaned, unlike the raw paths in CSIC
  and SR-BH. P5 measures which payloads survive (encoded forms such as `%2e%2e` may differ). Turning this off
  (`sanitizePath`) would apply to every app on the entry point: parked, not proposed.
- **Juice Shop answers 200 for unknown paths** (single-page app: `/a%2Fb` gave 200), so ffuf's directory scan will
  mostly produce 200s, not 404s. The 4xx-ratio window feature will see less than expected; P5 measures it.

**Checks 6.7 and 6.8**, with two short-lived pods (curl 8.24.0, pinned by digest; restricted security context),
deleted afterwards, and a debug container in the Juice Shop pod (`kubectl debug --profile=restricted --custom`;
it stays listed, terminated, in the pod's status until the pod restarts):

| From | Traefik HTTP / HTTPS | Juice Shop directly | internet | `hello` by IP | a node's Traefik (LAN) | DNS |
|---|---|---|---|---|---|---|
| pod in `attack-lab`, `role: traffic-source` | 200 / 200 | refused | refused | refused | | allowed |
| control pod in `default` (no policies) | | refused | reached | reached | reached | |
| debug container in the Juice Shop pod | | | refused | refused | refused | blocked (timeout) |

- **6.7 passes:** both of the traffic-source pod's requests were logged with `ClientHost` equal to its pod IP,
  over HTTP and HTTPS. D10 holds: P5 can label traffic by source pod, through Traefik's ClusterIP Service.
- **6.8 passes:** the control pod reaches what the lab pods can't, with the same commands, so the refusals come
  from the policies. The debug container's control (Juice Shop on `localhost:3000`) answered 200. Nobody but
  Traefik reaches Juice Shop, from any namespace.
- k3s's policy controller **rejects** blocked connections (curl: refused) instead of dropping them, so P5's tools
  fail fast instead of waiting for timeouts. DNS from the Juice Shop pod timed out (its packets are dropped).

**6.9 resources:** Juice Shop at rest uses 7m CPU and 91 MiB (request 256 MiB, limit 512 MiB), on a worker node at
48% memory. Measured again under load in P5.

**P5 decisions (Ivan):** lab-only Traefik entry point (D39); attack image on Debian with pinned upstream releases
(D40); **runs started and ended by Argo CD through commits** (D41, against the recommended script: plan section 4.5
rewritten for it); public images on ghcr.io (D42); benign templates recorded from Ivan's browser sessions (D43).

**P5 step 1, the lab entry point (D39).**
- Chart 40.1.0 renders `asDefault` with `with` (so `true` is written as given) and supports
  `service.additionalServices`: the `lab` port is exposed only on the extra Service, named `traefik-lab` after the
  chart's own example. k3s's base values set only `service.spec.ipFamilyPolicy` (for the main Service) and nothing
  under `ports`, so no conflict.
- Traefik 3.7: with no `asDefault` set anywhere, routers that name no entry point attach to **all** HTTP entry
  points except `traefik`, so before this change every app was also served on the `metrics` entry point (pod port
  9100, not exposed on the Service). With `asDefault` on `web` and `websecure`, they attach to those two only.
- Ivan tagged the known-good `homelab-k8s` commit `pre-traefik-lab` (`43d57b8`) for a fast rollback, then pushed a
  branch and opened PR #2. Checked **before** the merge: one commit, one file, identical to the checked draft, server
  dry run and chart schema pass (L15's prevention, applied).
- Merged as `84d2930`; Argo CD synced in about 10 s, the Helm job succeeded, both Traefik pods were replaced 11 s
  apart, and `traefik-lab` exists (ClusterIP, port 8100). New arguments: `--entryPoints.lab.address=:8100/tcp`,
  `--entryPoints.lab.observability.accessLogs=false`, `--entryPoints.{web,websecure}.asDefault=true`.
- All six apps behind Traefik answer exactly as before (12 answers, HTTP and HTTPS, recorded just before the merge).
- Then this repo's half: Juice Shop's Ingress lists `web,websecure,lab`, and `traffic-sources-to-traefik` allows
  only port 8100 (plus DNS). It went second on purpose: an Ingress naming an entry point Traefik doesn't have yet
  could lose its router.
- Argo CD synced this repo's half in about 70 s. **Checks (plan 4.1)**, from a short-lived traffic-source pod in
  `attack-lab` (curl 8.24.0, restricted security context, deleted afterwards):

  | Request | Result |
  |---|---|
  | `traefik-lab:8100`, `Host: juice-shop.homelab.internal` | 200 |
  | `traefik-lab:8100`, `Host:` hello, nextcloud, grafana, or none | 404 each (no router for them on `lab`) |
  | Traefik's `web` (80) or `websecure` (443), any `Host` | refused (policy) |
  | `hello` Service by IP, the internet | refused (policy) |
  | port 8100 on each node's LAN address, from ml-lab | refused (not on the LoadBalancer) |

  The Juice Shop request was logged on entry point `lab` with `ClientHost` equal to the pod's IP (D10 still holds);
  the 404s for other hosts produced no access-log line. **So from a traffic-source pod, Juice Shop is the only app
  reachable, whatever `Host` a tool sends**, which closes the gap found in the plan.

**P5 step 2, the browser recording (D43).** Ivan clicked through all journeys in one session (21:59–22:02 UTC, after
the Traefik rollout, so the new pods' logs had it all): 177 requests to Juice Shop, saved to
`data/lab/recordings/2026-12-16-browser.jsonl` (gitignored; it holds Ivan's browser User-Agent, which the
templates won't copy).

| Journey | API calls in the recording (besides static files) |
|---|---|
| App load | `application-configuration` ×11, `application-version`, `languages`, `Challenges`, `Quantitys`, socket.io |
| Search | `GET /rest/products/search?q=…` |
| Product details | `GET /api/Products/:id`, `GET /rest/products/:id/reviews` (products 1 and 24) |
| Other pages | `Recycles`, `Addresss` (401 before login), `memories` (photo wall), `Feedbacks`, `SecurityQuestions` |
| Register | `POST /api/Users/` 201, `POST /api/SecurityAnswers/` 201 |
| Log in | `POST /rest/user/login` 200, then `whoami` |
| Basket | `POST /api/BasketItems/` ×2, `GET /rest/basket/:id` |
| Feedback | `GET /rest/captcha/` ×2, `POST /api/Feedbacks/` 201 |

- It was a returning visit (not a private window): 56 of the 110 static files were 304s, all of them images, plus
  repeated API calls. Every app file the index page references, and the lazily loaded page chunks, came back 200,
  so the recording holds a complete app load; no second recording needed.
- 200 vs 304 depends on the client sending `If-None-Match`/`If-Modified-Since`, so the generator gets a small
  per-user cache of validators instead of templates with fixed statuses: first-time and returning visitors both
  come out of the same templates.
- No pauses between journeys; they're split by their API calls instead of by time gaps.
- The P4 homepage visit (66 requests) was only summarized, and its raw lines went with the replaced Traefik pods.
  Lesson for later recordings: save the raw lines right away.

**P5 step 3, the templates** (`cmd/trafficgen/templates.json`, built by `scripts/trafficgen-templates.py`):
- **Juice Shop's search never sends the search term:** the search page fetches all products
  (`/rest/products/search?q=`, empty) and filters in the browser (`search-result.component.ts`:
  `productService.search('')`, then `dataSource.filter`). So a browser never puts user text in this app's search
  URL; the SQL-injectable `q` only carries text when something calls the API directly. The one place the real
  frontend puts free user text in a URL is the password change (`GET /rest/user/change-password?current=&new=&repeat=`).
- Hence an **`api_client` journey** (15% of journeys): a non-browser client calling the search API with the hard
  benign terms. Searching `O'Neil` or `kids' smoothie` makes Juice Shop answer **500 `SQLITE_ERROR`**: a harmless
  apostrophe breaks the vulnerable query. Benign requests that look like attacks and even cause server errors: the
  false-positive test the plan wanted. Hard benign passwords (`O'Neil-Пароль 2`) reach the URL in the `account`
  journey's password change.
- **Login state, as the frontend does it:** `Authorization: Bearer` on every request (`request.interceptor.ts`) **and**
  a `token` cookie (`login.component.ts`), because `whoami` reads only the cookie (`routes/currentUser.ts`:
  `req.cookies.token`); checked: with the header alone `whoami` doesn't know the user.
- v20 keeps a guest basket in the browser and merges it at login (the recording's two `POST /api/BasketItems` right
  after logging in).
- Bodies from the v20.5.0 frontend: register sends the whole security-question object, and the security-answer request
  needs the new user's id from the register response. Product ids come from Juice Shop's own product list (some ids in
  1–56 don't exist: 404).
- **Checked with a Python reference engine** that follows the file's rules, every journey once against the live
  Juice Shop: browse 87 requests, explore 106, shopper 81, feedback 70, account 89, api_client 3; all 200/201/304
  except the expected anonymous `GET /api/Addresss` 401 (the browser got it too) and the apostrophe 500s. A user's
  second visit: 78 of 87 requests were 304, so the validator cache reproduces a returning browser.

**P5 step 4, `cmd/trafficgen`** (Ivan, in pieces):
- **No cookie jar, unlike plan 4.3:** Juice Shop sets no cookie from the server (checked: `/`, the API, images,
  socket.io and the captcha answer with `ETag`/`Cache-Control` only). The browser's cookies (`token`, language,
  banners) are written by the frontend's JavaScript, so a jar would stay empty. The generator adds the `token`
  cookie itself after login, next to `Authorization: Bearer`.
- Each user has its own `http.Transport`, so its own connections, as a separate browser has. The in-cluster Service
  picks a Traefik pod per connection, so users spread over both pods (assumption, checked in the smoke run).
- `User-Agent: underattack-trafficgen/1.0 (benign lab traffic)`: honest, logged for analysis only (D8).
- Piece 5 (sending) checked live from ml-lab (node port 80, `Host: juice-shop.homelab.internal`): app load 43×200
  + 7×304, register 201/201, login keeps the token, basket, feedback 201, password change to `O'Neil-Пароль 2` 200,
  then the product list 24×304.
- Piece 6 (the user loop) checked with a 1-minute run from ml-lab, 3 users, `-rate 5 -think 2s`: the generator
  reported 295 requests (4.9/s, the rate cap binds) and 0 errors; Traefik logged **exactly 295** lines with its
  User-Agent, with the same statuses (170×200, 116×304, 8×201, 1×500 from `q=O'Neil`). **All 295 went through one
  Traefik pod:** 3 users are 3 keep-alive connections, and all three land on one pod 25% of the time, so this
  doesn't settle the spreading assumption. **Open:** check the pod split in the in-cluster smoke run (10 users).
- **Ivan's run of the finished generator** (same flags, default seed 1) gave the same per-user journeys, request
  counts and statuses as the scratch run (82, 117 and 96 requests), and Traefik again logged exactly 295: the seed
  reproduces runs on real traffic.
- **Known difference from a browser:** each request waits for the shared rate limiter, so an app load's 50
  requests take about 10 s at `-rate 5`, where the browser sends them in half a second. The window model counts per
  minute, so bursts inside a second don't reach it; per-request features don't see timing at all.

**P5 step 5, images and workflow** (2026-12-17, written by Claude; not built yet, ml-lab has no Docker):
- `images/trafficgen/` (Dockerfile, `Dockerfile.dockerignore`, `smoke.sh`), `images/attack-tools/` (Dockerfile,
  `smoke.sh`), `.github/workflows/lab-images.yml` (by hand; builds both, smoke-tests them, pushes
  `ghcr.io/ivanwe2/underattack-<image>:<commit>` and writes the digests into the run summary).
- Versions checked before pinning: golang 1.27.5 (no 1.27.6 image yet), debian trixie-slim and distroless
  static-debian13 nonroot by digest; sqlmap 1.10.12, nikto 2.6.1 and ffuf 2.3.0 are the newest releases; hydra 9.5-3
  from trixie (upstream is at 9.9); `actions/checkout` v7.0.1 is still the newest.
- Checksums: ffuf's matches its published checksum file; the sqlmap and nikto tag archives gave the same SHA-256 on
  two downloads. The wordlists come from one SecLists commit (MIT): `common.txt` (4,751 paths, ffuf),
  `xato-net-10-million-passwords-1000.txt` (hydra), `robot-friendly/XSS-Jhaddix.txt` (109 payloads, XSS replay).
- **nikto contacts the internet at start:** an update check against `telemetry.hack.llc` (cached 6 h) and, with
  `UPDATES=yes` (the default), a prompt to submit data to cirt.net. The NetworkPolicy would block the connection,
  but the DNS lookup would still leave the cluster. The image sets `UPDATES=no` and its `nikto` wrapper always
  passes `-nocheck` (read in `nikto.pl`: options are parsed before the check).
- Nikto's Perl modules come from its own Dockerfile's list, mapped to Debian packages; the smoke test loads each.
- Checked locally: the static build with the image's flags (7 MB, `-h` exits 0), the tar layouts the wrappers rely
  on, the workflow YAML and the smoke scripts' syntax.
- **For step 6:** hydra's `http-post-form` separates its fields with `:`, and a JSON body is full of colons
  (escape as `\:`); test against Juice Shop before run E.

**Next session** (written after run A, updated after the D44 detour): the attack runs B–G, following
`docs/runbook-runs.md` (run folder, dry runs, capture, start/end commits, featurize), then the dataset card and
the documentation block are finished with their results.


**P5 step 5, first build** (2026-12-17, run on `e11f770`): build and smoke test **passed for both images** (every tool
starts as the non-root user, nikto's Perl modules load, trafficgen's `-h` works); both pushes failed after all
layers were uploaded: `error from registry: denied`. Not a token problem: the same token uploaded every layer, and
both packages now exist on ghcr.io with no tags. **Hypothesis** (field reports, e.g. Apolo151/tamper-proof-audit-trail
PR #5, ProfessionalWiki/NeoWiki PR #1729): `ubuntu-latest` now runs Docker 29 with the containerd image store,
where `docker build` attaches a provenance attestation, so the push uploads an OCI index (image + an
`unknown/unknown` attestation entry) and ghcr.io refused that manifest. Fix: `--provenance=false --sbom=false`.
The workflow now also prints the runner's Docker version and image store, and asks the registry for the pushed
manifest's media type and digest, so the next run confirms or refutes the hypothesis. To be written up as a
lesson once confirmed.

**P5 step 5, done** (run on `2afdc78`, 2026-12-17): both images pushed; an anonymous pull (token without
credentials, then the manifest, the config and a layer) works for both:

| Image | Digest | Compressed | User |
|---|---|---|---|
| `ghcr.io/ivanwe2/underattack-trafficgen` | `sha256:29516f5ae536d7ad89b1695ae56243f631fa2da64a2388ac291f125cef89e24c` | 3.9 MB | 65532:65532 |
| `ghcr.io/ivanwe2/underattack-attack-tools` | `sha256:de3fa26f4edf25f6d88d5e22f1f0dfc572aee22a3c4096c86458e1c08e014b0a` | 154.6 MB | 10001:10001, `HOME=/tmp` |

- Both are single Docker v2 image manifests, with no index, labelled with the commit and this repo as source.
- **The fix worked, with a caveat:** the flags and the packages' existence both changed between the two runs (the
  failed run's layer uploads had created the packages). The runner's "Docker on this runner" line would show
  whether the containerd image store was in use; the log needs a login to read.
- **Both packages came out public by themselves:** no visibility change was needed, against the earlier note
  (GitHub's main packages docs say a new package starts private; the Codespaces docs say it inherits a public
  repo's visibility; we observed the latter).

**P5 step 6, run folders and capture** (2026-12-17):
- `deploy/attack-lab/runs/s1/`, the smoke run: `trafficgen-s1` (10 users, `-rate 5`, 2 min, seed 1) and
  `tools-check-s1` (the attack-tools image prints `/versions.txt`, then a harmless version request every 5 s for
  90 s, ended by `timeout` with 124 mapped to 0). Benign only; it tests the mechanics: sync waves, Juice Shop's
  restart, the restricted profile, the network path, the capture and the pod split.
- `scripts/lab-capture.py` (Python instead of the planned `.sh`: it parses JSON throughout).
- **Pod Security is checked on Pods, not Jobs:** a Job that breaks the restricted profile is accepted, and only its
  pods are refused later (FailedCreate). So each run's pod templates are dry-run as Pods (`kubectl create
  --dry-run=server`); a control pod with `runAsUser: 0` and privilege escalation was refused, the run's pods pass.
- **`kubectl logs -l` shows only the last 10 lines per pod** unless `--tail` is given: a test fetch of last night's
  run came back with 10 lines. With `--tail=-1` the check found 295 captured vs 295 reported (complete), and a
  control with half the time span found a gap (178, incomplete). The capture follows with an explicit `--tail=0`.
- No `ttlSecondsAfterFinished` on run Jobs: with selfHeal, Argo CD would recreate a deleted Job and rerun it.

**Smoke run s1** (2026-12-17; start commit `6c30782` pushed 17:07:56 UTC, end commit `f8e90e7`): **complete.**

| Source | Pod IP | Ran (UTC) | Reported | Captured | Per Traefik pod | Job |
|---|---|---|---|---|---|---|
| trafficgen (10 users, `-rate 5`, 2 min) | `.232` | 17:09:42–17:11:42 | 593 | 593 | 181 / 412 | Succeeded, exit 0, 0 errors |
| tools-check | `.233` | 17:09:50–17:11:20 | 18 | 18 | 11 / 7 | Succeeded, exit 0 (`timeout`'s 124 mapped to 0) |

- **Users spread over both Traefik pods** (the open question from the piece 6 run): 10 users' keep-alive
  connections split 181 / 412. The capture has to follow both pods, as it does.
- Juice Shop restarted into a new pod with the annotation `s1` before the Jobs started (sync waves work), and had
  0 restarts during the run; both Traefik pods were unchanged; 0 unmatched lines.
- From the push to the first pod took 1 min 44 s (Argo CD's poll, then Juice Shop's restart and startup).
- The rate cap binds: 593 requests in 120 s (4.9/s); at 5 requests per second for 10 users and 50-request app
  loads, most users finished one journey in 2 minutes. Fine for 10-30-minute runs, where the window model needs
  a steady benign rate, not many journeys.
- `kubectl logs -f` exits with status 1 when the capture stops it with SIGTERM; the script now accepts that.
- `versions.txt` in the run folder: sqlmap 1.10.12, nikto 2.6.1, ffuf 2.3.0, hydra 9.5-3, curl 8.14.1-2+deb13u7,
  perl 5.40.1-6+deb13u1, python3 3.13.5-1, SecLists `057ec4c` with the three lists' checksums.

**P5 step 7, parser and labelling** (2026-12-17):
- `internal/parse/traefik`: removes kubectl's `[pod/...] <time>` prefix, skips lines that aren't JSON (Traefik's own
  log is colored text), keeps only one Host when `Parser.Host` is set. New fixture `testdata/kubectl.log`: real
  s1 lines with documentation addresses in place of the cluster's.
- `featurize traefik -run <id>` (`cmd/featurize/lab.go`): labels each request by the source whose pod IP is its
  `ClientHost` and whose time span (+-5 s, as in the capture's check) holds it; `source` = `lab-<run>-<tool>`,
  `attack_type` = the tool for attack sources; two matching sources is an error, no match is dropped and counted.
- **s1 featurized:** 611 rows = 593 trafficgen + 18 tools-check, all benign, 0 dropped; queries as logged (`q=O'Neil`,
  `q=banana%20%26%20kiwi`); `features.json` unchanged (the same 37 features as the public data).
- **Traefik's warning "can reject some encoded characters in the request path"** (on every start) is advice, not
  rejection: in 3.7 the `encodedCharacters` options default to allowed (rejection was the default only in
  3.6.4-3.6.6). Checked: `%2F %5C %00 %3B %25 %3F %23` in a path all reached Juice Shop (200, its SPA fallback)
  and were logged with the encoding kept. So no blind spot from it.


**Groundwork for runs B-F** (read from the tools' source, 2026-12-17; to confirm when the Jobs are written): the
completeness check needs each tool's own request count.
- sqlmap: `-t <file>` logs every request as an `HTTP request [#N]` block (lib/request/connect.py), so the Job
  counts those; `--host`, `--delay`, `--threads`, `--level`, `--risk`, `--technique`, `--flush-session` exist.
- nikto: prints `+ <N> requests: <E> error(s) and <V> item(s) reported on the remote host` at the end (nikto.pl),
  but only when the scan ends by itself, so it gets `-maxtime` below the run's `timeout`; `-Pause` (rate) and
  `-vhost` (Host header) exist.
- To check: ffuf with `-mc all -o <file> -of json` (every response a result, so the results are the count);
  hydra `-V` prints one `[ATTEMPT]` line per try and announces the total tries at start; xss-replay prints one
  status line per request, like tools-check.

**Run A (a1), benign only, 30 minutes** (2026-12-17 17:47-18:17 UTC; started `48e97b6`, ended `e668e38`):

| Check | Result |
|---|---|
| Juice Shop | restarted with annotation `a1` before the Job (fresh database), 0 restarts |
| trafficgen | 10 users, seed 2; Succeeded; reported 8992, captured 8992 |
| Traefik pods | unchanged (0 restarts); 0 lines from other hosts, 0 unmatched Juice Shop lines |
| Rate | exactly 300 requests in every full minute: the 5/s cap binds the whole time |
| Status codes | 304: 7455, 200: 1493, 201: 32, 500: 6, 401: 4, 400: 2 |
| Featurized | `lab-a1.features.csv.gz`: 8992 rows, all benign, 223 with a body, 0 dropped |

- **83% of benign requests are 304s** (the ETag cache trafficgen keeps, as a browser does). Status isn't a
  feature, but the window model's 4xx ratio sees none of them, which is what normal traffic looks like.
- **The split over the Traefik pods was 8082 / 910, because of keep-alive:** each user keeps one connection for
  the whole run (10 client ports in all), and kube-proxy picks the pod per connection, so 9 users landed on one
  pod and 1 on the other. That split has a probability of about 2% (2 * 11 / 1024), unlucky but expected. It
  doesn't matter for the capture, which follows both pods. A tool with one connection will land on one pod.
- Traefik's log files: 2.0 MB and 1.2 MB before the run, plus about 11 MB from it; the kubelet rotates at 10 MiB
  by default (`containerLogMaxSize`), which is why the capture follows the log live instead of reading it afterwards. The counts match,
  so nothing was lost.
- The benign errors, all from trafficgen: 500 for searches with an apostrophe (`q=O'Neil` 3, `q=kids'%20smoothie`
  3), which break Juice Shop's SQL; 401 for `GET /api/Addresss` (4) and 400 for `POST /api/BasketItems/` (2), from
  journey steps that ran without the state they need (not chased: the browser makes the same mistakes). Labelled
  benign on purpose: the source decides the label, not the response (D10). An apostrophe in a benign query is
  exactly the kind of request the classifier has to get right.

### 2026-12-17 (evening): attack runs B–G

Protocol: `docs/runbook-runs.md` — one folder per run, started and ended by commits (D41), capture before the
start commit, featurize after the end commit. Every run folder passes a server dry run and a Pod Security check
as a Pod before it starts. Four deviations from the runbook were measured in throwaway pods first (D44); the
runbook was updated to match.

**Pre-tests (throwaway pods, `run: pretest`):** the login endpoint answers 401 (run E works); sqlmap logs each
request as `HTTP request [#N]:`; ffuf's JSON count method; nikto could not connect at all — its `port_check`
connects to the vhost name, and `juice-shop.homelab.internal` only resolves through Ivan's hosts file. Fixed
with `hostAliases` (name → traefik-lab's ClusterIP) and `-h` with that name; its count line
(`+ N requests made in ...`) only prints with `-Display V`.

**Run B (b1), sqlmap** (started `49e4377`, ended `9a5c4ff`): first with the runbook's `--technique=BEUST` —
Juice Shop was **OOMKilled ~60 s in, twice** (sqlmap's time-based "heavy query" payloads for SQLite bloat its
in-process memory past the 512 MiB limit; the spike is reproducible). `--technique=BEUS` ran clean (memory flat
at ~168 MiB), so B and G use it. sqlmap found `q` injectable (boolean-based blind, SQLite) and finished naturally
in ~100 s: reported 92, captured 92. Featurized: 4,583 rows, 92 attack.

**Run C (c1), nikto** (started `8fb8e06`, ended `99ea28d`): first capture said INCOMPLETE — nikto reported 521,
Traefik logged 331. Diagnosed, not lost (L18): the capture matched exactly against a fresh read of both pods;
the logged set had **zero 404s** while Juice Shop answers 200 for unknown paths; a raw wire capture (a perl
listener in a throwaway pod dumping nikto's bytes) showed bare `TRACE /` and `TRACK /` request lines with **no
Host header** — Traefik cannot match those to the router, answers with its default 404 (no access log) and
Juice Shop never sees them. The gap is one-sided and by design; the completeness check now allows it for nikto.
Data kept: 331 routable nikto requests captured. Featurized: 4,824 rows, 331 attack.

**Run D (d1), ffuf** (started `28fd37c`, ended `778fb47`): reported 4,753 vs captured 4,752 — the wordlist has
4,752 entries and all were captured; ffuf's JSON carries one extra `"status"` key outside the results (the same
artifact as the pre-test's 1500 vs 1499). Counting `"input":` instead is exact (fixed for g1, runbook updated).
Featurized: 9,244 rows, 4,752 attack.

**Run E (e1), login brute force** (started `e1f9894`, ended `d832003`): the curl loop (3 users × 50 passwords,
`source: hydra`), 1 second apart. 150/150 captured, all 401 as expected. Featurized: 4,641 rows, 150 attack.

**Run F (f1), xss-replay** (started `fb96c44`, ended `c5ac3da`): the XSS-Jhaddix wordlist into `?q=`, one
payload per second. 109/109 captured. Featurized: 4,602 rows, 109 attack.

**Run G (g1), all five staggered** (started `4156906`, ended `d37fb85`): sqlmap +0 s, nikto +3 min, ffuf +6 min,
login +9 min, xss-replay +12 min, around a 20-minute trafficgen; each tool its own Job with its own source label
and count line. Every source ok on the first check (including nikto's one-sided bound), showing the fixes hold
under concurrent load. Featurized: 11,426 rows, 5,434 attack.

**Lab dataset after all runs:** 48,923 rows (38,055 benign, 10,868 attack), 6,968 distinct requests, 2,231
distinct feature vectors. Juice Shop stayed up through every run (the one OOM was found in a pre-test and led to
BEUS). No run needed a rerun.
