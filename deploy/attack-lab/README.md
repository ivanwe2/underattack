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
