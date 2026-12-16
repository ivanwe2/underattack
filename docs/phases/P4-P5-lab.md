# P4 + P5: the lab (Juice Shop on k3s, then the lab dataset)

**Status: P4 in progress** (planned 2026-12-15); P5 is planned in depth when P4 is done. One note for both phases, as in
`docs/plan.md`: they produce the lab dataset together. The standard sections are filled in when P5 closes.

## Goal and outcome

Goal (P4): a deliberately vulnerable app on the cluster, reachable only on the LAN and only through Traefik,
with Traefik writing one JSON access-log line per request to it (D9–D11). Goal (P5): benign traffic and attacks
against it, labelled by source pod, recorded as the lab dataset.

Outcome: (filled in at the end)

## What was built · Decisions · Results · What broke and why · Concepts learned · Open questions · Handoff

(filled in at the end of P5)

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

## Progress

| # | Step | Status |
|---|---|---|
| Plan | This plan, with the facts it rests on | done 2026-12-15; decisions 7.1–7.4 answered (D35–D37) |
| 0 | IPv6 exposure check | done 2026-12-15 |
| 1 | `deploy/attack-lab/` manifests, server dry run | done 2026-12-15 |
| 2 | `homelab-k8s` changes | done 2026-12-16 (Ivan's commits `4c68c9d`, fix `43d57b8`): Argo CD Synced, Traefik rolled out |
| 2b | `deploy/attack-lab/` as a Kustomize folder (D38) | done 2026-12-16 |
| 3 | Hosts-file entry, Juice Shop in the browser (6.2) | Ivan |
| 4 | Checks 6.1, 6.3–6.9 | done 2026-12-16, all pass; 6.2 (browser) and the N-1 script are Ivan's |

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
