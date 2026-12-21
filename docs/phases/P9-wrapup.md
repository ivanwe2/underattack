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
| 9.1 | Language of the report outline | Bulgarian / English | Ask: depends on what the courses require. The README stays English (portfolio) |
| 9.2 | The demo GIF from Ivan's recording | GIF in the README after a frame-by-frame privacy check / the static figure only | **GIF**, if the check finds nothing private; it shows the project in five seconds |
| 9.3 | How far the reproduction check goes | P2–P3 on the CPU in a fresh clone / P1–P3, P1 on the GPU (the LLM unloaded first) | **P2–P3 on the CPU, P1 only its first epoch**: proves every command works without hours of training |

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
| P9.0 plan | in progress: questions 9.1–9.3 for Ivan | 2026-12-21 |
| P9.1–P9.6 | ☐ | |

## Running log

### 2026-12-21

Plan written. P8 ended the night before (`docs/phases/P7-P8-live.md`).
