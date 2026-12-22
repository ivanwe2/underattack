# P9: wrap-up (README, demo GIF, report outline, v1.0)

**Status: done** (21–22 Dec; D58). Estimate 0.75 sessions, used about 1. `v1.0` released by Ivan on 2026-12-22.

## The big picture

The project works; P9 makes it readable for three audiences:
- **a stranger on GitHub** (a recruiter, another student): the README must say in a minute what it does and how well, and
  let them run it;
- **the two professors** (АГДИН, ПАКП): a report outline that maps each course's questions to what was done and measured;
- **Ivan in a year:** a tagged version, `v1.0`, that matches the report.

## Goal and outcome

Goal: make the finished project readable for a stranger, the two professors and Ivan later, and freeze it as `v1.0`.
Outcome: a new README with the live demo GIF; a stranger can reproduce P1–P3 from it alone (checked in a fresh clone); the
lab dataset and the comparison model are packed for publication; the report has an outline and the ПАКП threat model it
lacked.

## What was built

| What | Where |
|---|---|
| README: pitch, results, architecture diagram, demo GIF, run it yourself, responsible use, documentation map | `README.md` |
| Demo GIF from Ivan's recording of run J (40×, 0.26 MB) | `reports/p8/demo-run-j.gif` |
| Lab dataset archive, byte for byte reproducible, with datasheet and CC BY 4.0 | `scripts/pack-lab-dataset.sh` -> `data/release/` |
| `lab-fastai-v2` release archive | `detector_ml.release` -> `data/release/` |
| Threat model: OWASP Top 10:2025, CAPEC 3.9, threats to the detector itself | `docs/threat-model.md` |
| Report outline for both courses, mapped to the phase notes | `docs/report-outline.md` |

```bash
scripts/pack-lab-dataset.sh                                                      # the dataset archive and its SHA-256
cd ml && uv run python -m detector_ml.release ../models/lab-fastai-v2 --out ../data/release
```

## Decisions

9.1–9.3 (English, the GIF, the short reproduction check), D58 (the lab dataset is published).

## Results

- **Reproduction:** every README command ran as written in a fresh clone; P2–P3 gave identical numbers (only training times
  differ, and the forest's PR-AUC by at most 0.000003); P1 on the CPU matches its data steps exactly and its network within
  P1's own spread over seeds.
- **Release assets:** `underattack-lab-dataset-v1.tar.gz` 8.0 MB, 95 files (SHA-256 `12166c98…`); `lab-fastai-v2.tar.gz`
  0.22 MB (`dea20f3b…`). Full checksums in the running log below.

## What broke and why

Nothing broke. Two things the plan assumed turned out differently: P1's network trains in seconds on the CPU, so a better
check than "one epoch" was possible; and the recording started after sqlmap's alarm, so the README keeps the static figure
next to the GIF.

## Concepts learned

*Ivan writes this section in his own words.* Prompts:
1. Why did the reproduction check use a fresh clone and the README only, and not the working copy?
2. The network gave slightly different numbers on the CPU. Why is that not a failed reproduction, and what would be?
3. Why can packing the dataset twice give the same bytes, and why does that matter for a checksum?
4. What could a published log leak, and how was that checked? Why was one cluster address kept?
5. Pick one row of the threat model's section 5 and explain how you would test it.

## Open questions and parked ideas

- **The courses' formal requirements** (page limit, template, one report or two, dates): the outline's page counts are guesses.
- **The discussion slot** (evasion, domain shift, backpressure, metric cardinality), then report section 8.3.
- *Concepts learned* for P3–P9, and the report's prose: Ivan.
- Parked, unchanged: text-aware features, per-client counters, an alert rule (`docs/plan.md`, section 9).

## Handoff

- **Release `v1.0`** (Ivan): tag `main`, attach the two archives from `data/release/`, paste the notes from
  `data/release/v1.0-release-notes.md`. The README's dataset link works from then on.
- **The report** follows `docs/report-outline.md`; section 3 is `docs/threat-model.md`.
- **P10** after the presentation: the cluster still runs the detector and Juice Shop (`docs/plan.md`, P10). The lab dataset
  archive is the preserved copy that P10's step 1 asks for, once the release is downloaded and checked.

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
| P9.1 README | ☑ (Ivan read it all, no edits) | 2026-12-22 |
| P9.2 demo GIF | ☑ (frames checked; Ivan approved the GIF) | 2026-12-22 |
| P9.3 reproduction check | ☑ (P2–P3 identical; P1 within the seed spread on the CPU) | 2026-12-22 |
| P9.4 report outline and threat model | ☑ (structure: Ivan, "let's finish this") | 2026-12-22 |
| P9.5 `v1.0` | ☑ (Ivan published it; assets verified) | 2026-12-22 |
| P9.6 phase note | ☑ (Concepts learned: Ivan) | 2026-12-22 |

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

**Demo GIF (step 2).** Ivan's screen recording of the dashboard during run J (19 min, 2238×1142, 30 fps; it starts about
50 s after sqlmap's first request, so the alarm's rise is visible only in the graph's history) was copied to ml-lab outside
the repo. A contact sheet of one frame a minute and a full-size frame were checked: only the dashboard, no browser bar or
tabs; the Grafana avatar in the top right corner is painted over. The audio track is not used.
`reports/p8/demo-run-j.gif`: 1000×371, 30 s, 0.26 MB. Made with ffmpeg 7.1 (palette first, then the GIF):

```bash
VF="fps=0.25,crop=2238:830:0:0,drawbox=x=2190:y=0:w=48:h=40:color=0x18191e:t=fill,scale=1000:-1:flags=lanczos,\
drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf:text='Demo run J, live, at 40× speed':fontcolor=0xccccdc:\
fontsize=15:x=(w-tw)/2:y=4,setpts=N/10/TB,fps=10,tpad=stop_mode=clone:stop_duration=2"
ffmpeg -i Recording-underattack.mp4 -vf "$VF,palettegen=stats_mode=diff:max_colors=128" palette.png
ffmpeg -i Recording-underattack.mp4 -i palette.png \
  -lavfi "$VF[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" -loop 0 demo-run-j.gif
```

**Reproduction check (step 3, decision 9.3).** A fresh clone from GitHub in a folder outside the repo, only the README's
"Run it yourself" commands, on ml-lab's CPU (the package caches were warm, so installs took seconds; the 1 GB dataset
download did not use any local copy). Every command ran as written:

| Step | Time |
|---|---|
| `go vet`, `go test`; `uv sync` (CPU), `pytest`: 144 passed | 18 s |
| `scripts/download_datasets.sh`: all checksums match | 82 s |
| `featurize csic`, `srbh`, `modsec` | 5 s |
| `train` forest and fastai | 31 s |
| `02_public_training.ipynb` (the P3 experiments) | 13 min |

The rerun's result tables against the committed ones: all 39 network rows identical except the training time; the forest's
rows identical except the training time and PR-AUC in 8 rows, by at most 0.000003 (the order in which threads add up the
trees' votes); nothing that is reported changes.

P1, `01_warmup.ipynb` through section 5b on the CPU (66 s): loading, cleaning, dedupe, splits and the forest give identical
output. The network differs, as expected across devices (other random numbers): recall 0.917 (committed GPU run 0.917),
PR-AUC 0.950 (0.951), FPR at 95% recall 0.57 (0.33); the notebook's own seeds 1–3 range 0.915–0.917, 0.943–0.950 and
0.59–0.90. lr_find suggested 6.9e-04 instead of 1.0e-03. The README now says which sections run on the CPU.

**`v1.0` released** (Ivan, 2026-12-22 00:42 UTC): tag `v1.0` on `bad220d`. Both assets downloaded again from GitHub: SHA-256
identical to the packed files (`underattack-lab-dataset-v1.tar.gz` `12166c98…`, `lab-fastai-v2.tar.gz` `dea20f3b…`),
and GitHub's own digests agree. This is also P10 step 1's check for the dataset and the models, done early.
