# CLAUDE.local.md (template)

Copy to `CLAUDE.local.md` (gitignored) and fill in your own environment. Claude Code loads
`CLAUDE.local.md` automatically after `CLAUDE.md`.

## Local paths

- Cluster GitOps repo clone: `../<your-gitops-repo>` (launch with `claude --add-dir ../<your-gitops-repo>`)
- Kubeconfig: `~/.kube/config`

## Network

- Virtualization host: `<ip>`
- Static IP range: `<range>` (keep clear of the DHCP pool)
- DNS: `<resolvers>`

## Machines

| ID | Name | IP | Notes |
|---|---|---|---|
| | LLM / GPU container (if any) | | Unload models before GPU training |
| | training container (ml-lab) | | Needs GPU access, same driver as host |
| | k3s server | | |
| | k3s agents | | |

## GPU notes

- GPU model(s), VRAM, driver / CUDA version
- How the training container gets the GPU (device nodes in an LXC, or VFIO in a VM)

## Host gotchas

- Anything specific to your setup (clock skew, storage limits, RAM limits)

## Filled in as the project goes

| What | Value | Phase |
|---|---|---|
| Training container ID / IP | | P0 |
| Juice Shop hostname | | P4 |
| Model service URL | | P7 |
| Grafana dashboard URL | | P8 |
