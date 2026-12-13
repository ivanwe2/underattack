# P0: Setup

**Status: done** (2026-12-12 to 2026-12-13, 2 sessions; estimate 1.25). Reviewed by Ivan on 2026-12-13.

Homelab specifics (container IDs, IPs, hostnames) are in the gitignored `CLAUDE.local.md`. This note
uses placeholders: `<CTID>` for the ml-lab container ID, `<IP>` for its address, `<GW>` for the gateway.
The standard sections come first; the detailed running log, written as the work happened, is kept at the
end as the full record.

## Goal and outcome

Goal: a reproducible dev environment with a working GPU, an empty repo skeleton, and the datasets on disk.

Outcome: all of it, with every step checked rather than assumed:
- **ml-lab**, an unprivileged LXC container, uses both GPUs for CUDA and fastai. It holds the working
  copy and Claude Code (D20).
- **The repo** has a Go and Python skeleton and CI that is green.
- **The three datasets** are on disk, from pinned sources with verified checksums.

## What was built

**ml-lab** (on the Proxmox host; exact IDs and addresses in `CLAUDE.local.md`):
- Container: Debian 13.6, unprivileged, `nesting=1`; 8 cores, 8 GB RAM, 1 GB swap; 40 GB thin volume;
  starts at boot.
- GPUs: both shared through seven plain `devN` device entries, copied from the LLM container. NVIDIA
  userspace 595.71.05 (`.run --no-kernel-modules`, the host's exact version). No CUDA toolkit: the
  PyTorch wheels bring their own CUDA libraries.
- Access: user `ivan` (sudo). SSH by key only; root login and password login are off.
- Snapshots `gpu-ok` (after step 1) and `tools-ok` (after step 3).
- Tools, each download checked by SHA-256:
  - Go 1.27.5.
  - uv 0.13.14 with CPython 3.12.16.
  - kubectl 1.36.8 from the Kubernetes v1.36 apt repo, with the cluster kubeconfig.
  - git, tmux, jq.
  - VS Code server (Remote SSH from the laptop) and Claude Code 2.1.346.
  - A GitHub deploy key with write access to this repo only.

**Repository** (commits `5fc1edb` … `4941831`):

| Path | What |
|---|---|
| `.gitattributes` | LF everywhere, binary types marked |
| `go.mod`, `cmd/{featurize,trafficgen,tailer}`, `internal/{schema,parse,features,window}` | Go module `github.com/ivanwe2/underattack` (go 1.27.5). `featurize` has a testable `run()` with a table-driven test; the rest are placeholders. `trafficgen`, `tailer` (live mode), `features` and `window` are Ivan's. |
| `ml/` | uv project: fastai 2.8.12, torch 2.15.0 + torchvision 0.29.2 as two conflicting extras (`cu132` for ml-lab, `cpu` for CI), `uv.lock` made on Linux, smoke tests, `detector_ml.gpu_check` |
| `.github/workflows/ci.yml` | Go job (gofmt, vet, test) and Python job (`uv sync --locked --extra cpu`, pytest); actions pinned to commit SHAs, read-only token |
| `scripts/download_datasets.sh` | NSL-KDD, CSIC 2010, SR-BH 2020 into `data/raw/`, pinned URLs, SHA-256 verified |
| `README.md`, `LICENSE` | Minimal README with the phase status table; MIT license |
| `docs/` | D20, lessons L1–L5, dataset sources and counts, this note |

**How to run it** (in ml-lab, from the repo root):

```bash
go vet ./... && go test ./...
scripts/download_datasets.sh            # or --verify
cd ml
uv sync                                 # GPU build by default (changed in P1 step 2; was --extra cu132)
uv run pytest
uv run python -m detector_ml.gpu_check  # unload the LLM container's model first
```

## Decisions

- **D20:** the main working copy and Claude Code live in ml-lab; Ivan works through VS Code Remote SSH.
- Smaller choices, with reasons in the running log:
  - Container sizing and ID (step 1).
  - GPU device files stay 0666, because the driver's setuid helper resets them anyway (1f-b'', L2).
  - No IPv6 change in ml-lab (1f-d).
  - Deploy key instead of agent forwarding (3d).
  - One Python version (3.12) and CPU torch in CI (4c, Ivan's choice).
  - Actions pinned to SHAs (4d).
  - MIT license (4e, Ivan's choice).
  - Dataset mirrors cross-checked against independent copies (6).

## Results

| What | Result |
|---|---|
| GPUs, per card (RTX 5060 Ti, compute capability 12.0) | CUDA available; 4096² matmul fp32 rel. error 1.2e-6 at about 16.7 TFLOP/s, bf16 2.9e-3 at about 50.4 TFLOP/s; fastai tabular check 0.996 validation accuracy; 288 MiB peak |
| PyTorch stack | torch 2.15.0+cu132, CUDA 13.2, cuDNN 9.26, `sm_120` in the arch list |
| CI | Green from the first run; each job about 25 s; `uv sync` 1 s with the cache |
| Datasets (492 MB) | NSL-KDD 125,973 / 22,544 rows; CSIC 2010 36,000 / 36,000 / 25,065 requests; SR-BH 2020 907,815 rows (525,195 normal, 382,620 attack, 13 CAPEC classes) |
| ml-lab disk | 11 GB of 40 GB used (CUDA wheels about 5.7 GB, datasets 0.5 GB) |
| Thin pool on the host | 86.34% → 87.11% Data during P0 |
| Time | 2 sessions against an estimate of 1.25 (1.6×, under the 2× stop rule). Step 1 took about 1 h, step 3 about 1.5 h, step 4 about 1 h, step 6 about 45 min. |

## What broke and why

Each incident is in `docs/lessons-learned.md`:
- **L1:** a check right after `pct start` ran mid-boot (network down, DNS failing). Wait with
  `systemctl is-system-running --wait`.
- **L2:** `gid=`/`mode=` on GPU device entries had no lasting effect: the setuid `nvidia-modprobe`
  resets the files to 0666 whenever a GPU program starts.
- **L3:** `systemctl reload ssh` killed sshd. Under socket activation the re-exec can't bind port 22; use
  `restart`.
- **L4:** `git pull --ff-only` failed because VS Code's background fetch wrote `FETCH_HEAD` at the same
  moment.
- **L5:** fastai's `TabularDataLoaders.from_df` silently ignores `valid_pct=` and `seed=`, so seeded runs
  got different validation splits.

Wrong predictions and estimates (worth remembering for the "empirical over theoretical" rule):
- "A non-root user can't use the GPUs" (L2 showed otherwise).
- Thin-pool overcommit "about 1.3 TB" (1.94 TiB, then 2.02 TiB, snapshots included).
- Driver CUDA "13.3" (13.2).
- VS Code server "about 300 MB" (561 MB).
- CI "2–3 min" (under 30 s).
- "No torchvision 0.29.2 for cu132" (it exists, tagged `py3-none`).
- The first fastai accuracy limit (one epoch was too little training).

Sources that turned out wrong:
- The Zenodo NSL-KDD record is a reworked copy.
- The official CSIC site is unreachable.
- SR-BH is CC0, not CC BY.

## Concepts learned

Skipped for P0 by Ivan's choice (2026-12-13): this phase was mostly setup, and his interest is in the
training phases. The prompts stay here in case he comes back to them.

Prompts:
- What is the difference between giving a GPU to a VM with VFIO and sharing it with an LXC container?
  Why does the container need the exact same driver version as the host?
- Why can two containers both use the GPUs, but not both fill VRAM?
- Why does `nvidia-smi` working not prove that CUDA works?
- What does a thin pool's "overcommitted" mean, and what happens when it reaches 100%?
- Why does `internal/` exist, and what did the compiler say when another module imported it?
- What is the difference between `pyproject.toml` and `uv.lock`? Why does CI use `--locked`, and why do
  the `cu132` and `cpu` extras have to conflict?
- Why pin a GitHub Action to a commit SHA instead of `@v7`?
- A checksum from the same server as the file proves what, and doesn't prove what? How did we get more
  confidence in the dataset mirrors?
- What would have gone wrong in P3 if L5 had gone unnoticed?

## Open questions and parked ideas

- **IPv6 exposure:** guests get global IPv6 addresses by SLAAC. Is inbound IPv6 filtered by the modem?
  To test from outside the LAN (for example a phone on mobile data). Must be answered for the k3s
  nodes in P4 before Juice Shop goes up.
- A stopped VM has a snapshot from 29 Sep 2026 that pins old blocks in the thin pool. Deleting it
  may free space (Ivan's call, outside this project).
- An older Debian 13 template (13.1-2) is still in `local`; it can be removed.
- Verify signed release attestations (Sigstore / GitHub attestations) for downloaded binaries, not only
  checksums from the same host.
- A least-privilege kubeconfig for ml-lab (a ServiceAccount that can read logs and pods in the namespaces
  we use) instead of the k3s admin user.
- The thin pool has no early warning. An alert at about 90% Data% (for example node-exporter on the
  host scraped by the cluster's Prometheus) would catch it before writes fail. Homelab work, not this
  project.
- **CSIC 2010:** compare the mirror with the official `.rar` files if the official site comes back.
- **fastai 2.8.12 with pandas 3.1.2:** two warnings so far (`Pandas4Warning`, non-writable NumPy arrays).
  P1 uses `TabularPandas` for real; if anything breaks, pin `pandas<3`.
- Whether `claude --teleport` can move a local session (this session was resumed from a copied
  conversation file instead).
- Parked in the plan: Dependabot for the action SHAs, actionlint, a C compiler in ml-lab (only for
  `torch.compile`).

## Handoff

For P1 (fastai warm-up on NSL-KDD):
- **Data:** `data/raw/nsl-kdd/KDDTrain+.txt` and `KDDTest+.txt`. Comma-separated, no header, 43 fields
  per line: 41 features, the attack name, and the difficulty level, which P1 drops. Run
  `scripts/download_datasets.sh --verify` first.
- **Environment:** `cd ml && uv sync` (since P1 step 2 the CUDA build is a default dependency group; it was `--extra cu132`). Notebooks go in `ml/notebooks/`, but Jupyter isn't
  a dependency yet: P1 adds it (and scikit-learn is already there through fastai). Add packages with
  `uv add`, re-lock, commit `uv.lock`; CI checks it with `--locked`.
- **GPU:** unload the LLM container's model before training and check with `nvidia-smi`;
  `uv run python -m detector_ml.gpu_check` confirms everything in seconds.
- **Splits:** use the official KDDTest+ file as the test set, not a random split. For validation, build
  the split explicitly (`valid_idx` / `splits=`), never `from_df(valid_pct=..., seed=...)` (L5).
- **Watch for** pandas 3 problems in `TabularPandas`.
- **Discussion slot:** it was skipped in P0 (Ivan had no time), so the P0 topics carry over: why uv and
  lockfiles; Go module layout; monorepo with two toolchains.

## Appendix: running log

### Progress

| Plan step | What | Status |
|---|---|---|
| 0 | First commit of the starter docs, pushed | done (`5fc1edb`) |
| 1 | Create the ml-lab LXC with both GPUs (the step 2 explainer was given first) | done (snapshot `gpu-ok`) |
| 3 | Tools in ml-lab (D20: working copy moves there) | done (snapshot `tools-ok`) |
| 4 | Repo skeleton, `.gitattributes`, CI, `uv lock` | done |
| 5 | GPU check (torch `sm_120`, matmul on both GPUs) | done |
| 6 | Dataset download script, run, checksums recorded | done |
| 7 | CI green | done (first run, step 4d) |

### 2026-12-12, session 1

**Step 0, first commit.**
- The starter docs were not committed yet (the session prompt assumed they were). Committed them as
  `docs: add project plan, decisions, datasets and agent context`.
- Before committing: `git check-ignore -v CLAUDE.local.md` matched `.gitignore`, and a search of the
  committed files for IPs, hostnames and container IDs found none.
- Git printed `LF will be replaced by CRLF` for every file. Cause: Git for Windows sets
  `core.autocrlf=true` system-wide. `git ls-files --eol` shows the repo stores LF (`i/lf`), but a fresh
  Windows checkout would get CRLF in the working tree, which breaks shell scripts run on Linux. Fixed in
  step 4 with a `.gitattributes` that forces LF.

**Step 1, discovery on the Proxmox host (read-only).**
- Proxmox VE 9.2.10, kernel 7.0.14-12-pve, NVIDIA driver 595.71.05 on both RTX 5060 Ti.
- The LLM container was stopped, so both GPUs showed about 0 MiB used. The `/dev/nvidia*` nodes still
  existed: the host creates them at boot, so a GPU container doesn't depend on the LLM container.
- The LLM container's GPU entries are seven plain `devN:` lines (no uid/gid/mode options):
  `nvidia0`, `nvidia1`, `nvidiactl`, `nvidia-uvm`, `nvidia-uvm-tools`, `nvidia-caps/nvidia-cap1`,
  `nvidia-caps/nvidia-cap2`. Its extra TUN device and `keyctl` feature are for Tailscale and Docker and
  are not needed in ml-lab.
- Thin pool `local-lvm` at 86% with about 111 GiB free and heavily overcommitted (virtual disks add up
  to more than the pool). The directory storage `local` sits on the host's root filesystem and is too
  small for a 40 GB disk.
- The container inventory in `CLAUDE.local.md` was out of date (three listed containers no longer
  exist, three unlisted guests do). Updated it.
- `pct exec` into the LLM container failed because it was stopped, so how its driver userspace was
  installed is still unknown. Checked another way in step 1d.
- Host clock matched the laptop's UTC time: no clock skew tonight.

**Step 1b, IP check.** `ping` got no reply and `ip neigh` showed `INCOMPLETE` for the chosen address:
nothing on the network holds it. Ping alone proves little (firewalls drop it); the ARP answer is the real
test. Remaining assumption: stopped VMs with a static IP set inside their own OS can't be seen this way
(not confirmed for three stopped VMs).

**Step 1c, create.** `pct create` from the Debian 13.6 template with the choices below, then
`pct set <CTID> --dev0 /dev/nvidia0 ... --dev6 /dev/nvidia-caps/nvidia-cap2`, not started yet:

```bash
pct create <CTID> local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst \
  --hostname ml-lab --tags underattack \
  --ostype debian --unprivileged 1 --features nesting=1 \
  --cores 8 --memory 8192 --swap 1024 \
  --rootfs local-lvm:40 \
  --net0 name=eth0,bridge=vmbr0,ip=<IP>/24,gw=<GW>,type=veth \
  --nameserver "1.1.1.1 9.9.9.9" --searchdomain home.arpa \
  --ssh-public-keys /root/<laptop-key>.pub \
  --onboot 1

pct set <CTID> \
  --dev0 /dev/nvidia0 --dev1 /dev/nvidia1 --dev2 /dev/nvidiactl \
  --dev3 /dev/nvidia-uvm --dev4 /dev/nvidia-uvm-tools \
  --dev5 /dev/nvidia-caps/nvidia-cap1 --dev6 /dev/nvidia-caps/nvidia-cap2
```

- The new 40 GB volume showed Data 2.04% (about 0.8 GB: the unpacked 528 MiB template plus filesystem
  metadata). That's thin provisioning: space is used only when written.
- LVM printed two warnings. (1) Thin-pool autoextend is off. (2) The sum of all thin volume sizes,
  snapshots included, is 1.94 TiB, more than the pool and even the whole volume group. Neither blocks
  ml-lab; both describe the host's existing overcommit. Autoextend would help little anyway: by
  arithmetic the volume group has only about 16 GiB unallocated; `vgs` confirmed `VFree 16.00g`.
  Parked (see below).

**Step 1d, first start.**
- The GPU device files exist inside with the host's major:minor numbers (195:0, 195:1, 195:255 for the
  cards and `nvidiactl`, 504:x for `nvidia-uvm`, 507:x for the caps), so they reach the same host driver.
- **Their mode differs from the host:** `crw-rw---- root root` (0660) inside, `crw-rw-rw-` (0666) on
  the host. A `devN:` entry without options creates the file as root:root 0660. So inside the container
  only root can open the GPUs (expected at the time; step 1f-a showed it isn't that simple).
- The first check ran right after `pct start`: `systemctl is-system-running` said `starting`, `eth0` was
  `DOWN` and DNS failed. The container hadn't finished booting. A minute later SSH from the laptop
  worked, which proves `eth0` came up with its address. Checks after a start should wait for boot:
  `systemctl is-system-running --wait`.
- SSH from the laptop with the key works. The ED25519 host key fingerprint matched the one `pct create`
  printed (first-connection trust checked, not assumed).
- Re-checked after boot with `systemctl is-system-running --wait`: `running`, no failed units, `eth0` up,
  DNS and internet work. (Lessons learned L1.)
- **Surprise: ml-lab also got a global IPv6 address** from the ISP's prefix through SLAAC (router
  advertisements), although we only configured IPv4. The test ping to `deb.debian.org` went over IPv6.
  Whether that address is reachable from the internet depends on the modem's IPv6 firewall, which has
  not been checked. Decision deferred to the hardening sub-step; the same question applies to the k3s
  nodes in P4 (Juice Shop must stay LAN-only).

**Step 1d, how the driver was installed elsewhere (read-only).**
- Host: NVIDIA's `.run` installer (`NVIDIA-Linux-x86_64-595.71.05.run` in root's home), open kernel
  module 595.71.05. The host also has the CUDA 13.2 toolkit from NVIDIA's Debian 13 apt repo.
- LLM container: the same `.run` file in root's home, no NVIDIA driver packages from apt, plus the CUDA
  13.2 and 13.3 toolkits and NCCL from NVIDIA's apt repo (needed there to compile llama.cpp with `nvcc`).
- ml-lab will use the same `.run` file with `--no-kernel-module`, and **no CUDA toolkit**: PyTorch
  wheels bundle the CUDA runtime, cuBLAS and cuDNN, and only need `libcuda` from the driver.
- Seen in the mounted container's files: everything is owned by host UID 100000, and one directory by
  101000. That is the unprivileged mapping in action: container UID 0 is host UID 100000, container
  UID 1000 is host UID 101000.

**Step 1e-a, preparing the driver install.**
- The LLM container's installer log records its command line: `./nvidia-installer --no-kernel-modules`
  (interactive ncurses UI, no `--silent`; kernel module type answered "MIT/GPL", which doesn't matter
  when no module is installed). Copying those exact flags instead of guessing them.
- Copied the host's `.run` into ml-lab with `pct push` (no download). SHA-256 on both sides:
  `36203b8960b7e49c8a42f6ba1f5863cde34a05e93d2b24b798af06dd846f6b82` for
  `NVIDIA-Linux-x86_64-595.71.05.run`.
- `apt update && apt full-upgrade -y` on the fresh container. Disk after upgrade: 1.1 GB used of 40 GB.
- The LLM container was running by now (it was stopped at discovery time).

**Step 1e-b, driver install.**
- The LLM container's installer answers: kernel module type MIT/GPL, 32-bit compatibility libraries
  No, `nvidia-xconfig` No. ml-lab was installed with the same command (its answers: to be confirmed
  from its own installer log):

  ```bash
  cd /root && ./NVIDIA-Linux-x86_64-595.71.05.run --no-kernel-modules
  ```
- `nvidia-smi` in ml-lab: both RTX 5060 Ti, `Driver Version: 595.71.05`, `libcuda.so.595.71.05`
  installed. Disk went from 1.1 to 2.0 GB.
- **`CUDA Version: 13.2`**, not 13.3 as the notes said. That's the newest CUDA this driver supports.
  Constraint for step 4: pick PyTorch wheels built for CUDA 13.2 or older. (PyTorch wheels contain
  compiled code for `sm_120`, so CUDA minor-version compatibility would probably cover a 13.3 wheel too,
  but "probably" isn't worth the risk.)
- **Prediction confirmed:** with the LLM container's model loaded, ml-lab sees about 15 GB used on each
  GPU but `No running processes found`. The llama-server process lives in the other container's PID
  namespace, so ml-lab can see the memory use but not the process.
- GPU 1 shows `Disp.A On`: the host's console display runs on that card.

**Step 1f-a/b, non-root user and GPU permissions.**
- Created user `ivan` (sudo, SSH key copied from root with `install -m 600`). Key login from the laptop
  works; `id` shows the groups `sudo` and `video`.
- **Prediction was wrong.** Before any fix, `su - ivan -c nvidia-smi` printed a full GPU table, so a
  user outside the files' group could already use the GPUs although the device files were
  `crw-rw---- root root`. Why is under investigation (hypothesis: the setuid helper `nvidia-modprobe`,
  which the driver library calls when it can't open a device file, changes the files' permissions).
- Applied the planned change anyway: `gid=44` (`video`) on `dev0`–`dev4`, then `pct shutdown` /
  `pct start`. Result: the five files are `crw-rw---- root video`, the two `nvidia-caps` files stay
  `root root`, and `nvidia-smi` works as `ivan`. So the caps files aren't needed for `nvidia-smi`
  (CUDA is checked in step 5).

  ```bash
  pct set <CTID> --dev0 /dev/nvidia0,gid=44 --dev1 /dev/nvidia1,gid=44 --dev2 /dev/nvidiactl,gid=44 \
    --dev3 /dev/nvidia-uvm,gid=44 --dev4 /dev/nvidia-uvm-tools,gid=44
  ```

**Step 1f-b', testing the hypothesis.**
- `/usr/bin/nvidia-modprobe` is setuid root (`-rwsr-xr-x`). `/proc/driver/nvidia/params` says
  `ModifyDeviceFiles: 1`, `DeviceFileUID: 0`, `DeviceFileGID: 0`, `DeviceFileMode: 438` (decimal for
  octal 0666).
- Even before the test user ran anything, the files were already `crw-rw-rw- root root` again. The only
  thing that had run since the restart was `nvidia-smi` as `ivan`. So the helper resets the files to
  the driver defaults whenever any NVIDIA program starts, even for a user who already has access. The
  modification time didn't change: permissions and owner were changed in place.
- A throwaway user in neither `video` nor `sudo` could list both GPUs (`nvidia-smi -L`, exit 0).
- Hypothesis confirmed. Lessons learned L2.
- ml-lab's own installer answers match the LLM container's (MIT/GPL, no 32-bit libraries, no
  `nvidia-xconfig`), and the log has no errors. `sudo` works for `ivan`.

**Step 1f-b'', decision: accept 0666.** ml-lab has one human user, and the unprivileged container is the
real security boundary. Went back to plain `devN` lines, like the LLM container, so the config doesn't
claim a restriction that the driver undoes. `ivan` stays in `video` (harmless; needed if group-only
access is ever enforced by removing the setuid bit).
- The container was running, so `pct set` stored the change in a `[pve:pending]` section of the config
  file: `grep '^dev'` showed the old `gid=44` lines *and* the new plain ones. Device changes apply at the
  next full start (`pct shutdown` + `pct start`); `pct pending <CTID>` lists what's waiting.

**Step 1f-c, SSH hardening and listeners.**
- `ss -tulpn`: postfix listens only on `127.0.0.1:25` and `[::1]:25` (local mail, e.g. from cron), so it
  stays. SSH listens on `*:22`, every IPv4 and IPv6 address, and is the only service reachable from the
  network. The listening socket is shared by `sshd` and `systemd` (PID 1): SSH is socket-activated
  through `ssh.socket` on Debian 13.
- The main `sshd_config` has `Include /etc/ssh/sshd_config.d/*.conf` at line 12 and sets only
  `KbdInteractiveAuthentication no`. `PasswordAuthentication` was unset, so the default (yes) applied:
  from creating `ivan` until this step, SSH would have accepted `ivan`'s password.
- Wrote `/etc/ssh/sshd_config.d/10-hardening.conf` (`PermitRootLogin no`, `PasswordAuthentication no`,
  `KbdInteractiveAuthentication no`). `sshd -t` passed, but **`systemctl reload ssh` killed the SSH
  server**: `ssh.service` failed with exit 255. Afterwards `sshd -T` said
  `Missing privilege separation directory: /run/sshd`. The open SSH session survived (each session is
  its own process).
- Root cause from `journalctl -u ssh.service`: `Received SIGHUP; restarting.` then
  `fatal: Cannot bind any address.` systemd (`ssh.socket`) holds port 22 and hands it to sshd at start;
  the in-place restart on reload tried to open port 22 itself and couldn't. The `/run/sshd` error came
  later: systemd deletes a service's runtime folder when the service stops. Lessons learned L3.
- Fixed with `sudo systemctl restart ssh.service`. `sshd -T` then showed `permitrootlogin no`,
  `passwordauthentication no`, `kbdinteractiveauthentication no`, `pubkeyauthentication yes`.
- Tested from the laptop: a password-only login as `ivan` and a key login as `root` both get
  `Permission denied (publickey).`; key login as `ivan` works.

**Step 1f-d, IPv6 decision: no change in ml-lab.** After 1f-c the only service reachable from the
network is SSH with key login, which is safe even if inbound IPv6 isn't filtered. Turning IPv6 off inside
an LXC container needs a workaround (boot-time network settings from `/etc/sysctl.d/` are skipped in
containers). Whether the modem filters inbound IPv6 stays an open question, to be answered before P4.

**Step 1g, restart test and snapshot.**
- `pct pending` showed the `gid=44` lines as `cur` and the plain lines as `new`. After `pct shutdown` /
  `pct start` (and `systemctl is-system-running --wait` → `running`), only the plain lines remain.
- After the restart: both GPUs visible to `ivan`, device files `crw-rw-rw- root root` again once
  `nvidia-smi` had run (L2 confirmed on a clean boot), password login still refused.
- `pct snapshot <CTID> gpu-ok`: Proxmox froze the container's filesystem for a consistent snapshot and
  created a thin snapshot volume (same LVM overcommit warnings as at create time). The config file now has
  a `[gpu-ok]` section: hand edits must go above it.
- **Step 1 done.** About 1 hour from discovery to snapshot, including two surprises (L2, L3).

**Process change.** Ivan allowed Claude to commit and push with Conventional Commits; CLAUDE.md working
agreement 5 was updated (`b47cc5a`). Both commits are on GitHub.

**Step 1, decisions** (choices, not D-numbers; the D-level decision is D4):
- ID: the next number after the highest one in use, not the lowest free one. Proxmox names disks and
  backups by ID, so a recycled ID can be confused with a deleted guest's leftovers.
- Disk: 40 GB thin volume on `local-lvm`. Expected real use is about 15 GB.
- Unprivileged container with `nesting=1` (Debian 13's systemd needs it). No `keyctl`, no TUN.
- 8 cores, 8192 MB RAM, 1024 MB swap. A container's RAM setting is a ceiling, not a reservation.
- `onboot=1` with no startup order: the GPU device nodes exist from host boot.
- GPU entries copied 1:1 from the LLM container (known to work), including the two `nvidia-caps` nodes.

### 2026-12-13

**Step 3, decision D20:** the main working copy moves to ml-lab. Ivan edits through VS Code Remote SSH,
and Claude Code runs in ml-lab. The Windows session ends after step 3; the next session starts in ml-lab
and reads this note first (or resumes this conversation, if that works; tested at the end of step 3).

**Step 3, versions checked before pinning** (official indexes, 2026-12-12):

| Tool | Version | Source |
|---|---|---|
| Go | 1.27.5, linux-amd64 sha256 `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91` | `https://go.dev/dl/?mode=json` (stable only) |
| uv | 0.13.14 (released 2026-12-10), `uv-x86_64-unknown-linux-gnu.tar.gz` + `.sha256` | PyPI JSON, GitHub release assets |
| Python | 3.12, installed by uv (Debian's system Python 3.13 stays untouched) | torch 2.15.0 needs ≥3.11, fastai 2.8.12 needs ≥3.10 |
| kubectl | v1.36.8; the cluster runs v1.36.5+k3s1 | `https://dl.k8s.io/release/stable-1.36.txt`, `kubectl version` from the laptop |
| For step 4 | fastai 2.8.12 (`torch<3,>=1.10`); torch 2.15.0, whose PyPI Linux wheel depends on `cuda-toolkit==13.2.2`, i.e. a CUDA 13.2 build, matching the driver's maximum | PyPI JSON |

Not checked yet: the PyTorch `cu132` and `cpu` index pages (the request from the laptop was reset).
Re-check before pinning in step 4.

**Step 3 plan:** 3a apt basics + Go, 3b uv + Python 3.12, 3c kubectl + kubeconfig, 3d GitHub deploy key +
clones, 3e VS Code Remote SSH, 3f Claude Code in ml-lab (+ `CLAUDE.local.md` and memory), 3g snapshot
`tools-ok`. Every downloaded binary gets its SHA-256 checked.

**Step 3a, base packages and Go.**
- `apt install git curl ca-certificates tmux jq`: git 2.47.3, tmux 3.5a, jq 1.7.
- Go from the official tarball, installed only if the checksum matches (`&&` chain, so a failed check
  stops everything after it):

  ```bash
  cd /tmp && curl -fLO https://go.dev/dl/go1.27.5.linux-amd64.tar.gz
  echo "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91  go1.27.5.linux-amd64.tar.gz" | sha256sum -c - \
    && sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.27.5.linux-amd64.tar.gz \
    && rm go1.27.5.linux-amd64.tar.gz
  echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.profile
  ```
- Result: `go1.27.5 linux/amd64`, `GOPATH=$HOME/go`, `GOTOOLCHAIN=auto`. Container clock matched the
  laptop (no skew after the day's break).

**Step 3b, uv and Python.**
- uv's checksum was taken from the laptop two ways (the release's `.sha256` file and GitHub's own asset
  digest); both said `7102a7a85acbd33cd847451ead0b1e955ce28029e17ddb6bcc2bbc35f8fa2595`. Both come from
  GitHub, so they prove the download wasn't corrupted or swapped, not that the release itself is
  trustworthy (that needs signed attestations; parked).

  ```bash
  cd /tmp && curl -fLO https://github.com/astral-sh/uv/releases/download/0.13.14/uv-x86_64-unknown-linux-gnu.tar.gz
  echo "7102a7a85acbd33cd847451ead0b1e955ce28029e17ddb6bcc2bbc35f8fa2595  uv-x86_64-unknown-linux-gnu.tar.gz" | sha256sum -c - \
    && tar -xzf uv-x86_64-unknown-linux-gnu.tar.gz && mkdir -p ~/.local/bin \
    && install -m 755 uv-x86_64-unknown-linux-gnu/uv uv-x86_64-unknown-linux-gnu/uvx ~/.local/bin/ \
    && rm -rf uv-x86_64-unknown-linux-gnu uv-x86_64-unknown-linux-gnu.tar.gz
  uv python install 3.12
  ```
- Debian's `~/.profile` adds `~/.local/bin` to `PATH` only if the folder exists at login, so a fresh login
  was needed. That login also proved both `PATH` changes persist.
- `uv 0.13.14`, managed `cpython-3.12.16`. uv also linked `python3.12` into `~/.local/bin`. Debian's
  system Python 3.13 is untouched (the OS's own tools use it, and Debian blocks pip installs into it).

**Step 3c, kubectl and the kubeconfig.**
- kubectl from the Kubernetes apt repo for one minor version (v1.36), so upgrades stay on 1.36.x until the
  cluster moves. Debian 13's apt reads the ASCII `.asc` key directly (no `gpg --dearmor`):

  ```bash
  sudo install -d -m 755 /etc/apt/keyrings
  curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.36/deb/Release.key | sudo tee /etc/apt/keyrings/kubernetes-v1.36.asc >/dev/null
  sudo tee /etc/apt/sources.list.d/kubernetes.sources >/dev/null <<'EOF'
  Types: deb
  URIs: https://pkgs.k8s.io/core:/stable:/v1.36/deb/
  Suites: /
  Signed-By: /etc/apt/keyrings/kubernetes-v1.36.asc
  EOF
  sudo apt update && sudo apt install -y kubectl
  ```
- The laptop's kubeconfig had one context with embedded certificates (no exec plugins, no file paths,
  LF line endings), so it was copied as is with `scp`, into `~/.kube` (700) as `config` (600). It is the
  k3s default admin user: full cluster rights on a dev box (a least-privilege kubeconfig is parked).
- `kubectl get nodes`: three nodes `Ready`; client v1.36.8, server v1.36.5+k3s1. The nodes report only
  IPv4 addresses to Kubernetes; whether their OS also has global IPv6 addresses is still a P4 question.

**Step 3d, GitHub access and clones.**
- A new ed25519 key in ml-lab, added on GitHub as a **deploy key with write access for this repo only**,
  and used only for `github.com` (`IdentitiesOnly yes` in `~/.ssh/config`). No passphrase, so pushes work
  without typing; acceptable because the key can only touch one repo. Not agent forwarding: the laptop key
  also reaches the Proxmox host, and forwarding would let anything in ml-lab use it during a session.
- GitHub's host key was pinned only after its fingerprint matched the one published at
  `https://api.github.com/meta`, fetched separately from the laptop:

  ```bash
  ssh-keyscan -t ed25519 github.com 2>/dev/null > /tmp/gh_hostkey
  ssh-keygen -lf /tmp/gh_hostkey | grep -q 'SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU' \
    && cat /tmp/gh_hostkey >> ~/.ssh/known_hosts
  ```
- `ssh -T git@github.com` greeted the repo (`Hi ivanwe2/underattack!`), with no host-key prompt (the pin
  worked). Cloned this repo over SSH and `homelab-k8s` over HTTPS (public, read-only here; changes go
  through Ivan's pull requests) side by side in the home directory. `git push --dry-run`:
  `Everything up-to-date`. Git name and email set to the same values as on the laptop.

**Step 3e, VS Code Remote SSH.**
- On the laptop: an SSH alias `ml-lab` (user `ivan`, the laptop key, `IdentitiesOnly yes`,
  `ForwardAgent no`), then `code --install-extension ms-vscode-remote.remote-ssh` and
  `code --remote ssh-remote+ml-lab <repo path>`.
- VS Code installed its server in ml-lab: 561 MB, not the "about 300 MB" estimated. From now on files,
  terminals and extensions run in ml-lab; the laptop only draws the editor.
- VS Code's terminal is a **non-login** shell, so it doesn't read `~/.profile` itself, yet `go`, `uv` and
  `kubectl` are all on `PATH`: the VS Code server was started through an SSH login and passes its
  environment on to the terminals. No `~/.bashrc` change needed.

**Step 3f-a, Claude Code in ml-lab.** Downloaded the official install script to a file, read it, then ran
it (instead of `curl | bash`). The script fetches the latest version number and that version's
`manifest.json` from `downloads.claude.ai`, downloads the binary, checks its SHA-256 against the manifest
and installs it into `~/.local/bin`. Same caveat as uv: checksum and binary come from the same server.
Installed 2.1.346, the same version as on the laptop.

**Step 3f-b, moving the context.** The last doc changes from the laptop were pushed and pulled in ml-lab.
The gitignored `CLAUDE.local.md` and Claude Code's memory files were copied from the laptop with `scp`
(they are not in Git, so a clone doesn't bring them). From here on, ml-lab's copy of `CLAUDE.local.md`
is the one to keep up to date.
- The first `git pull --ff-only` in ml-lab failed (`Cannot fast-forward to multiple branches`): a
  background fetch by VS Code ran at the same moment and `.git/FETCH_HEAD` listed `main` twice. Fixed with
  `git merge --ff-only origin/main`. Lessons learned L4.

**Step 3f-c, moving the Claude Code session to ml-lab.**
- Three options were prepared, in order: `claude --teleport <session link>`, resuming a copy of the
  laptop's conversation file, or a fresh session that reads the docs.
- Teleport: its output wasn't kept. Ivan thought it worked, but the evidence says this session did not
  come from it: the running process is the `--resume` command, and the project folder holds no other
  conversation file, so teleport didn't create a session in this folder. Whether teleport can move a
  local (laptop) session at all stays unconfirmed; it is meant for claude.ai/code web sessions.
- **Resume worked.** The running process is `claude --add-dir ../homelab-k8s --resume <session-id>`,
  started in the repo folder. Claude Code keeps conversations per working folder
  (`~/.claude/projects/<folder path with / replaced by ->/`), so the copied file had to sit under the
  ml-lab path's name. The resumed session keeps the same session ID and appends to the copied file.
- The memory files copied in 3f-b were picked up from that same project folder.
- The conversation copy ended before L4. The resumed session learned about L4 and `dcd2f6c` from the
  docs and Git history, which is exactly the job of this running log.
- Checks from inside the new session: hostname `ml-lab`, repo at `/home/<user>/underattack`, `HEAD`
  `dcd2f6c` and up to date with `origin/main`. Disk 3.4 GB used of 40 GB. Both GPUs still show about
  15 GB used each (the LLM container's model is loaded; step 5 unloads it first).
- From now on the laptop's Claude Code session and its clone are retired (D20). Only one session should
  work on the repo at a time; two sessions would drift apart.

**Step 3g, snapshot `tools-ok`.**
- `pct snapshot <CTID> tools-ok`: the chain is now `gpu-ok` → `tools-ok` → current, with a `[gpu-ok]` and a
  `[tools-ok]` section in the config file.
- The thin pool showed Data 87.11% both before and after the snapshot: a snapshot costs nothing until
  blocks change. (The pool was at 86.34% on 2026-12-12; ml-lab's 3.4 GB is part of that growth.)
- The snapshot contains the deploy key, the kubeconfig and Claude Code's login. It sits on the same pool
  as the live disk, so it adds no new exposure, but snapshots and backups must not be copied off the host
  carelessly.
- **Step 3 done.** About 1 h 30 min over two days, including L4.

**Seen while planning step 4 (from ml-lab, 2026-12-13):** the PyTorch indexes have `torch 2.15.0+cu132`
and `torch 2.15.0+cpu` wheels for Python 3.12. torchvision's newest release is 0.29.2 (uploaded the same
day as torch 2.15.0, now pinned only as `torch>=2.14.0`; 0.29.0 had pinned `torch==2.14.0`).
*Correction (step 4b):* the `cu132` index does have `torchvision 0.29.2+cu132`. From 0.29.2 on, the
wheel is tagged `py3-none` (one wheel for every Python version) instead of `cp312-cp312`, and my
search only looked for `cp312`. So torch 2.15.0 + torchvision 0.29.2 is the pair to use.

**Step 4 primer** (Go modules, `cmd/` vs `internal/`, one repo with two toolchains) was given before
starting. The discussion slot was skipped at Ivan's request (no time); its topics carry over to the next
session.

**Step 4a, `.gitattributes`.**
- `* text=auto eol=lf`: Git decides what is text, stores text with LF, and checks it out with LF on every
  OS. Common binary types (`*.png`, `*.gz`, `*.pt`, ...) are marked `binary`.
- `git add --renormalize .` changed nothing: every file was already stored as LF (as `git ls-files --eol`
  showed on the laptop in step 0). Now every file shows `attr/text=auto eol=lf`.
- Test: a file written with CRLF and added showed `i/lf w/crlf`, and its staged content contained only
  `\n`. So a Windows editor that writes CRLF can't get CRLF into the repo any more. Test file removed.

**Step 4b, Go skeleton.**
- `go mod init github.com/ivanwe2/underattack` wrote `go 1.27.5`: the full toolchain version, not just
  `go 1.27`. Every build, CI included, now needs Go 1.27.5 or newer (with `GOTOOLCHAIN=auto`, an older Go
  downloads 1.27.5 by itself). Kept, because it makes builds reproducible.
- `cmd/featurize`: `main()` only calls `run(args, stdout, stderr) error`, so tests can call `run` with
  fake arguments and buffers. It prints usage for the P2 sources (`csic`, `srbh`, `traefik`). Exit status
  2 for usage errors, 1 for other errors, 0 for `--help`, checked on a built binary. (`go run` reports
  the program's status as `exit status 2` but exits 1 itself, so check real exit codes on a built
  binary.)
- `cmd/featurize/main_test.go`: a table-driven test with four cases (no arguments, `--help`, known but
  unimplemented source, unknown source) run as subtests.
- `cmd/trafficgen` and `cmd/tailer` (Ivan's, P5 and P8): a bare `main()` that prints "not implemented
  yet" and exits 1. A `package main` without `func main()` wouldn't compile.
- `internal/{schema,parse,features,window}`: a `doc.go` with the package comment only. `features` and
  `window` say they are Ivan's.
- Checks: `gofmt -l .` empty, `go vet ./...` and `go build ./...` clean, `go test ./...` passes.
- **`internal/` test:** a throwaway module outside the repo that imports `internal/schema` (through a
  `replace` to the local folder) fails with
  `use of internal package github.com/ivanwe2/underattack/internal/schema not allowed`.

**Step 4c, the `ml/` Python project and `uv.lock`.**
- Ivan chose **CPU torch in CI** (option A): CI installs the real dependency set with CPU wheels, so tests
  may import fastai and torch. Option B (tests that never import torch) would have been lighter, but CI
  couldn't test the training code.
- Files: `ml/pyproject.toml`, `ml/.python-version` (3.12), `ml/README.md`, `ml/src/detector_ml/__init__.py`,
  `ml/tests/test_smoke.py` (package import, a matrix product on CPU, `fastai.tabular.all` import).
- `pyproject.toml`:
  - `requires-python = "==3.12.*"` (an app, one Python).
  - `fastai>=2.8.12,<2.9`.
  - Two extras, `cu132` and `cpu`, each with `torch==2.15.0` and `torchvision==0.29.2`, declared as
    `conflicts`.
  - `[tool.uv.sources]` sends torch and torchvision to the matching PyTorch index. Both indexes are
    `explicit = true`, so nothing else is taken from them.
  - A `dev` group with `pytest>=9.2`; backend `uv_build>=0.13.14,<0.14.0` (the pin `uv init` generates).
- `uv init` fills `authors` from the Git config (name and email). Left out, so no email lands in the repo.
- `uv lock` resolved 120 packages in about 2 s. The lock has four torch entries:
  - `2.15.0+cu132` (cu132 index);
  - `2.15.0+cpu` (cpu index);
  - plain `2.15.0` from the cpu index (the macOS build, which has no `+cpu` suffix);
  - plain `2.15.0` from PyPI (the fork with no extra, which is what a sync without an extra would
    install).
- `uv export --extra cpu`: 96 packages, **no** `nvidia-*`, `cuda-*` or `triton`. `--extra cu132`: 113
  packages, including `cuda-toolkit 13.2.2`, cuDNN 9.26, NCCL 2.30 and triton 3.9.
- **CI dry run** (`uv sync --locked --extra cpu` into a throwaway env): 15 s, 1.3 GB, 3 tests pass.
  The scratch folder is on `tmpfs` (RAM-backed, half of ml-lab's 8 GB), so the env was deleted right
  after: big environments don't belong in `/tmp`.
- **Real install** in ml-lab (`uv sync --locked --extra cu132`): 91 s; `ml/.venv` 5.7 GB; root disk went
  from 3.4 GB to 9.9 GB used. `du` counted the shared files under `.venv` and only 797 MB under uv's cache:
  uv hard-links from its cache into the env, so the CUDA libraries are stored once.
  `torch 2.15.0+cu132`, `torch.version.cuda` 13.2, arch list includes **`sm_120`**. Tests pass (3).
- Warnings seen (not errors):
  - `torch.jit.script` is deprecated (raised while importing the fastai stack).
  - `Pandas4Warning`: fastai 2.8.12 sets a pandas option that has had no effect since pandas 3.0. The
    lock picked **pandas 3.1.2**, so fastai may not be fully tested with pandas 3. P1 uses
    `TabularPandas` for real; if it breaks there, pin `pandas<3`.
- *Assumption to test in step 5:* the `cuda-toolkit 13.2.2` metapackage pulled some newer libraries
  (cuBLAS 13.4, nvJitLink 13.5). CUDA's minor-version compatibility should let them run on a driver that
  supports at most 13.2. The GPU matmul in step 5 checks it.

**Step 4d, GitHub Actions CI** (`.github/workflows/ci.yml`).
- Newest releases on 2026-12-13: `actions/checkout` v7.0.1, `actions/setup-go` v7.1.0,
  `astral-sh/setup-uv` v10.4.2, all on node24. Their `action.yml` files were read for the inputs used.
  setup-uv has no floating major tag (`v10` gives 404), only exact versions.
- Every action is pinned to the **full commit SHA** of its release tag, with the version in a comment. A
  tag can be moved to other code (the tj-actions incident in March 2025 did exactly that to leak
  secrets); a SHA can't.
- Two independent jobs:
  - `go`: `gofmt -l` must be empty, then `go vet ./...` and `go test ./...`. The Go version comes from
    `go.mod`. Cache off, because setup-go keys it on `go.sum`, which doesn't exist until the first
    dependency.
  - `python`: uv 0.13.14 (same as ml-lab), working directory `ml`, cache keyed on `uv.lock`; then
    `uv sync --locked --extra cpu` and `uv run --locked --extra cpu pytest`. Python 3.12 comes from
    `ml/.python-version`.
- Hardening: `permissions: contents: read`, `persist-credentials: false` on checkout (no token left in
  `.git/config`), `timeout-minutes: 10`, and a newer push cancels an older run on the same branch.
- Checked here: the YAML parses and has the expected jobs and steps (PyYAML, from `ml/.venv`). actionlint
  and Dependabot went to the plan's parking lot.
- **First run: green on the first try** (the push of the CI commit). Both jobs about 25 s, no annotations
  or warnings. Go job: setup-go 9 s, vet 5 s, test 3 s. Python job: `uv sync` 4 s (cold, no cache yet),
  pytest 12 s (first import of fastai and torch); setup-uv saved its cache afterwards. *My estimate of
  2–3 min was far off: GitHub's runners download the CPU wheels very fast.* This also covers plan step 7
  ("CI green").

**Step 4e, `README.md` and `LICENSE`.**
- Minimal README (the full one is a P9 task): one-line summary, CI badge, how it works (the two layers,
  datasets, lab, live demo), phase status table, repo layout, quick start, scope and safety (attack tools
  only against the project's own lab), course context, license.
- Ivan chose the **MIT license** for the code (`LICENSE`, copyright 2026 Ivan Rusev). It matches GitHub's
  MIT template (`api.github.com/licenses/mit`) except for one trailing empty line, so GitHub detects it.
  The datasets keep their own licenses.
- Checked: every relative link in the README points to an existing file; no homelab specifics.

**Step 4f, second CI run** (the README commit): green. setup-uv restored its cache (6 s), so `uv sync`
took 1 s instead of 4 s. GitHub detects the license as MIT. **Step 4 done**, in about 1 h.

**Step 5, GPU check** (`ml/src/detector_ml/gpu_check.py`, run with
`cd ml && uv run --extra cu132 python -m detector_ml.gpu_check`).
- The check is a module in the repo, so it can run again after any driver, CUDA or torch update. It
  exits 1 if any check fails.
- Before: Ivan unloaded the LLM container's model in llama-swap's web UI. `nvidia-smi` then showed
  2 MiB and 18 MiB used. llama-swap loads the model again on its next request, so nothing needs undoing.
- Results, the same on both cards (RTX 5060 Ti, compute capability 12.0, 15.5 GiB, 15.3 GiB free):

  | Check | Result |
  |---|---|
  | `torch.cuda.is_available()`, 2 GPUs | ok (torch 2.15.0+cu132, CUDA 13.2, cuDNN 9.26) |
  | fp32 matmul 4096×4096 vs CPU result | rel. error 1.18e-6, about 16.7 TFLOP/s |
  | bf16 matmul 4096×4096 vs CPU result | rel. error 2.9e-3, about 50.4 TFLOP/s |
  | copy `cuda:0` → `cuda:1` | exact; peer access `False` |
  | fastai `tabular_learner`, 3 epochs on synthetic data | val. accuracy 0.996 (majority baseline 0.550) |
  | peak memory per GPU | 288 MiB |

- So the step 4c assumption holds: the newer pip CUDA libraries (cuBLAS 13.4, nvJitLink 13.5) work on
  the host driver that supports at most CUDA 13.2 (minor-version compatibility).
- The fp32 error of 1e-6 shows the matmul ran in full fp32: TF32 (which would give about 1e-3) is off by
  default in PyTorch.
- No peer-to-peer access between the cards: NVIDIA disables P2P on GeForce cards, so GPU-to-GPU copies
  go through host RAM. That only matters for multi-GPU training, which isn't planned.
- **What went wrong on the way:**
  - The first fastai check failed with validation accuracy about 0.87 against my limit of 0.9: one epoch
    at fastai's default learning rate (1e-3) is too little training. My limit was a guess, not a GPU
    problem. Now 3 epochs at lr 1e-2, limit 0.95, and the majority-class baseline is printed for
    context.
  - The baseline differed between the two cards' runs with the same `seed=0`. Root cause:
    `TabularDataLoaders.from_df` ignores `valid_pct=` and `seed=`. Lessons learned L5. Fixed with an
    explicit `valid_idx` and `set_seed(0)`; two runs then gave identical numbers.
- Warnings, not errors:
  - `torch.jit.script` is deprecated.
  - NumPy array not writable: pandas 3 hands out read-only arrays (copy-on-write), and fastai turns them
    into tensors. Together with the step 4c `Pandas4Warning`, that's the second sign that fastai 2.8.12
    isn't fully tested with pandas 3. P1 watches for it.
- **Dropped from the plan:** checking whether the `nvidia-caps` device nodes are needed. They are only
  for MIG, which these cards don't support. Testing it would mean editing ml-lab's config and restarting,
  to remove two harmless lines. Not tested.
- Found: ml-lab has no C compiler, which `torch.compile` / Triton would need. Parked in the plan.
- **Step 5 done**, in about 20 min.

**Step 6, datasets** (`scripts/download_datasets.sh`).
- Research before writing the script showed that two sources in `docs/datasets.md` were wrong or gone:
  - The Zenodo NSL-KDD record is a reworked copy (tab-separated, label already binary, no difficulty
    column, 14.7 MB instead of 19.1 MB).
  - The official CSIC 2010 site doesn't respond (timeouts on HTTP and HTTPS from ml-lab; Ivan couldn't
    open it in his browser either). The Internet Archive has the page but not the `.rar` files.
  - SR-BH's license on Dataverse is CC0 1.0, not CC BY.
- Sources used, each pinned (Git commit or Dataverse file id):

  | Dataset | Source | Checked against |
  |---|---|---|
  | NSL-KDD | GitHub `Jehuty4949/NSL_KDD` @ `27bbbdf` (2015) | GitHub's blob hashes; the original UNB zip in the same repo (byte-identical); a second mirror from 2016 (same blob hashes) |
  | CSIC 2010 | GitHub `msudol/Web-Application-Attack-Datasets` @ `424c6e1` | GitHub's blob hashes; a second mirror from 2018 for two of the three files (identical apart from CRLF line endings) |
  | SR-BH 2020 | Harvard Dataverse, v1.2, file id 6319496 | Dataverse's MD5 |

- Only after those checks were the SHA-256 values written into the script. From now on the script
  verifies against them.
- The script:
  - Downloads to `.part` and renames only after the checksum matches.
  - Skips files that are already verified; `--verify` only checks.
  - Works from any folder; exit 1 on a missing or mismatched file, 2 on a bad argument.
- Tested here:
  - `--verify` on the manual downloads.
  - One changed byte → `MISMATCH`, exit 1. A normal run then re-downloads and repairs it.
  - A deleted file is downloaded again, also when run from `/`.
  - A wrong expected checksum keeps the `.part` file for inspection.
  - A bad argument → exit 2.
- Downloads took about 26 s in total; `data/raw/` holds 492 MB. Not run in CI.
- Counts (all "verify" items in `docs/datasets.md` are now settled):
  - NSL-KDD: 125,973 / 22,544 lines, 43 fields.
  - CSIC: 36,000 / 36,000 / 25,065 requests.
  - SR-BH: 907,815 rows (the paper says 907,814), 525,195 normal and 382,620 attack. It has **13** CAPEC
    columns, not 12; one of them (248 Command Injection) has a single row. 9,238 rows are multi-label.
- Found for later phases:
  - CSIC's "anomalous" includes non-malicious "unintentional illegal requests".
  - The P2 parser must accept both LF and CRLF.
- **Step 6 done**, in about 45 min (mostly finding trustworthy sources).
