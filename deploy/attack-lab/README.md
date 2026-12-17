# deploy/attack-lab

The lab target: OWASP Juice Shop in namespace `attack-lab` (D9, D35–D37, plan in `docs/phases/P4-P5-lab.md`).

- **Argo CD deploys this folder** through the `attack-lab` Application in `homelab-k8s`: a push to `main` that
  changes it is a deploy. Never `kubectl apply` it by hand. It is a Kustomize folder (D38): validate a change
  with `kubectl apply --dry-run=server -n attack-lab -k deploy/attack-lab/` and see what it would change with
  `kubectl diff -n attack-lab -k deploy/attack-lab/`. Neither checks the settings inside `lab.yml`; Juice Shop
  does that when it starts.
- The files have no `namespace:`; the Application's destination sets it.
- **Attack tools run only against this target**, from pods in this namespace labelled `role: traffic-source`.
  Juice Shop is LAN-only: never expose it through Tailscale Funnel or a public ingress.

| File | What |
|---|---|
| `deployment.yaml` | Juice Shop v20.5.0, pinned by digest; non-root, no service-account token, memory limit |
| `kustomization.yaml` | the files to deploy, and the ConfigMap generated from `lab.yml` (name with a content hash) |
| `lab.yml` | Juice Shop's `config/lab.yml`: safety mode on |
| `service.yaml` | ClusterIP on port 3000 |
| `ingress.yaml` | `juice-shop.homelab.internal`, homelab-CA certificate, access logs on for this router |
| `networkpolicy.yaml` | default deny; Juice Shop only from Traefik; traffic sources only to Traefik and DNS |

## Runs (P5, D41)

A run is a folder of Jobs, `runs/<id>/`, named with the run id and labelled `run: <id>`, `source: <tool>` and
`role: traffic-source` (the label the NetworkPolicy lets reach Traefik's lab entry point, and nothing else).

1. **Capture first**, from ml-lab at the repo root: `python3 scripts/lab-capture.py <id>` (read-only; it waits).
2. **Start:** one commit adding `runs/<id>` to `kustomization.yaml` and the id to its Juice Shop patch. Argo CD's sync
   restarts Juice Shop with a fresh database (wave 0), then creates the Jobs (wave 1). Refresh in Argo CD's UI
   starts it at once instead of within ~3 minutes.
3. The Jobs stop by themselves; the capture writes `data/lab/<id>/` and its completeness check.
4. **End:** one commit removing `runs/<id>` from `kustomization.yaml`; prune deletes the Jobs.

A Job can't be changed once created: a rerun is a new id. Jobs have no `ttlSecondsAfterFinished`, because with
selfHeal Argo CD would recreate a deleted Job and run it again.
