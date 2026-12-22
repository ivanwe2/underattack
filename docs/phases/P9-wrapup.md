# P9: wrap-up (README, demo GIF, report outline, v1.0)

**Status: planned** (2026-12-21). Estimate 0.75 sessions (`docs/plan.md`).

## The big picture

The project works; P9 makes it readable for three audiences:
- **a stranger on GitHub** (a recruiter, another student): the README must say in a minute what it does and how well, and
  let them run it;
- **the two professors** (АГДИН, ПАКП): a report outline that maps each course's questions to what was done and measured;
- **Ivan in a year:** a tagged version, `v1.0`, that matches the report.

## Plan

### 1. Decisions for Ivan (before step 2)

| # | Question | Options | Recommendation |
|---|---|---|---|
| 9.1 | Language of the report outline | Bulgarian / English | **Ivan: English** (2026-12-21), like the README |
| 9.2 | The demo GIF from Ivan's recording | GIF in the README after a frame-by-frame privacy check / the static figure only | **Ivan: the GIF**, after the privacy check |
| 9.3 | How far the reproduction check goes | P2–P3 on the CPU in a fresh clone / P1–P3, P1 on the GPU (the LLM unloaded first) | **Ivan: as recommended**, P2–P3 on the CPU, P1 only its first epoch |

### 2. Steps

| # | Step | Who | Done when |
|---|---|---|---|
| 0 | This plan, Ivan's answers to 9.1–9.3 | together | answers recorded |
| 1 | **README**: pitch and the two headline results (per request: P6; per window: P8), an architecture diagram, the results table, the demo, "run it yourself", responsible use, links to the phase notes. "How it works" corrected (it still names the request rate and the 4xx ratio, which D50 dropped) | Claude drafts, Ivan edits | Ivan is happy with it |
| 2 | **Demo GIF**: the recording copied to ml-lab outside the repo, ffmpeg installed, about 40× faster, cropped to the dashboard, a few MB; every frame checked for private details (tabs, bookmarks, user names, other services) | Ivan copies and checks, Claude converts | Ivan has looked at the frames |
| 3 | **Reproduction check**: a fresh clone in a scratch folder, only the README's commands, only what a stranger has (no `CLAUDE.local.md`, no `data/`) | Claude | every command runs as written; whatever didn't is fixed in the README |
| 4 | **Report outline**: one file for both courses, each section pointing at the phase note, decision or figure that holds its content | Claude | Ivan agrees with the structure |
| 5 | **`v1.0`**: an annotated tag on the commit the report describes, and a GitHub release that links the model release | Ivan (tag), Claude (release text) | the tag is on GitHub |
| 6 | Phase note closing sections, plan and README status | Claude drafts, Ivan reviews | as every phase |

### 3. What the README must not contain

The same rules as every committed file: no IPs, no tailnet names, no local paths, no personal details (CLAUDE.md). The
recording is checked for the same things before any frame of it is committed.

### 4. Open, not part of P9

- *Concepts learned* for P3–P8 (Ivan's own words; the prompts are in each note).
- The discussion slot: domain shift, evasion, per-request against behavioural detection, backpressure, metric cardinality.
- P10, after the presentation: archive, then remove the lab and retire ml-lab.

## Progress

| Step | Status | Date |
|---|---|---|
| P9.0 plan | ☑ (English, the GIF, the short reproduction check) | 2026-12-21 |
| P9.1 README | in progress | |
| P9.2–P9.6 | ☐ | |

## Running log

### 2026-12-21

Plan written. P8 ended the night before (`docs/phases/P7-P8-live.md`).

**Lab dataset, privacy check before publishing (D58).** Every key of every log line, the distinct values of the identifying
fields, and a pattern search over every file (IPv4 outside the cluster's ranges, IPv6, e-mail addresses, the owner's names,
local paths, Tailscale, the other homelab services):

| Found | What it is | Decision |
|---|---|---|
| 10.42.x.x | k3s's default pod range: the tools', trafficgen's and Juice Shop's pods | kept |
| 10.43.37.117 (80 times) | the `traefik-lab` Service, in nikto's paths and its Job log | kept: already in `deploy/attack-lab/runs/c1/nikto.yaml` |
| `/nextcloud` (2 requests) | a word of ffuf's wordlist, answered by Juice Shop | kept |
| a browser User-Agent | nikto's built-in one (runs C and G) | kept |
| `/homelab.tar` and similar | nikto guessing backup names from the host name | kept |
| `ivanwe2` | the public image names on ghcr.io | kept |
| `data/lab/recordings/` | the real browser session behind the trafficgen templates (D43) | **left out** |

No LAN or IPv6 address, e-mail address, local path or tailnet name. The packed archive was unpacked in a scratch folder: its
checksums pass, the same scan finds only the owner's name in the license and citation, and `featurize traefik -run g1` on
the unpacked raw log gives a feature file identical to the one the results were computed from.
`underattack-lab-dataset-v1.tar.gz`: 8.0 MB, 95 files, SHA-256 `12166c98535289cbbbf221fc16c27dba3223988b97b1f93bcb32f06e384ffbf9`.
`lab-fastai-v2.tar.gz` (the comparison model, packed by `detector_ml.release`): 0.22 MB, SHA-256
`dea20f3bae73c7bb8f0059f8128135fbed28861c65eb277903b759217aba7a9d`; no local path, user name or address in its files.
Both are in `data/release/` for the `v1.0` release (step 5).
