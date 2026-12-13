# P1: fastai warm-up on UWF-ZeekData24 (+ NSL-KDD reference)

**Status: in progress** (started 2026-12-13). The running log below is condensed into the standard
sections when the phase closes.

## Goal and outcome

Goal: learn the fastai tabular workflow on modern, real data with honest evaluation, and get baseline
numbers to cite (plan section P1, D21).
Outcome: (fill in at the end of the phase)

## Progress

| Plan step | What | Status |
|---|---|---|
| 0a | Data quality review and decisions | done (D21, D22) |
| 0b | Download and inspect UWF-ZeekData24 | |
| 0c | Request Biblio-US17 (Ivan) | |
| 0d | ModSecurity 30-day 2025 in the download script | |
| 1 | Concept primer | |
| 2 | Notebook setup | |
| 3–6 | Notebook: load, split by time, random forest, `tabular_learner` (Ivan) | |
| 7–8 | Evaluation; CPU vs GPU timing | |
| 9 | NSL-KDD reference run | |

## Running log

### 2026-12-13

**Why a step 0.** Before the primer, Ivan asked for a full P1 plan and a check that the data is worth
training on: NSL-KDD comes from 1998 and "sounds irrelevant to today's metrics". So P1 got a step 0, a
data quality review, before any training.

**Step 0a, data quality review.** Searched for modern alternatives, both for the warm-up (network data
with ready-made tabular features) and for the main HTTP data.
- Warm-up candidates:
  - **UWF-ZeekData24** (2025): real traffic over 4 weeks, Zeek connection logs, MITRE ATT&CK labels,
    CC BY 4.0. Chosen.
  - NF-UNSW-NB15-v3 (2025 NetFlow release of 2015 data): runner-up. The underlying UNSW-NB15 separates
    benign from attack traffic by TTL by design (Flood et al., EuroS&P 2024).
  - Original CIC-IDS2017/2018: known labelling errors; in some attack classes up to half the flows are
    artefacts (Engelen et al.).
  - NSL-KDD: simulated 1998 traffic, weak as a benchmark. The professor only mentioned it as an example.
    Kept anyway as a short reference run, because so many papers report NSL-KDD numbers.
- HTTP data:
  - **Biblio-US17**: 47.4M real requests (method + URI) from a university library server in 2017,
    labelled with four detectors plus manual review, time partitions built in. Its files are restricted;
    access is by request. The repository API gave the archive's size (1.22 GB) and MD5, and both its
    file downloads and its README return HTTP 401 without access.
  - **ModSecurity 30-day 2025**: 147,205 real attack requests, CC BY 4.0, 29.5 MB on Zenodo. Attacks only,
    so it's a recall test.
  - **SR-BH 2020 label noise**: the WAMM paper (arXiv 2512.23610) reports 48,522 (about 9%) benign rows that
    are attacks. Not independently verified; their cleaned data is "available on request". To audit in P3.
- Decisions (Ivan, 2026-12-13): D21 (UWF-ZeekData24 as the warm-up, NSL-KDD as a reference run) and D22
  (request Biblio-US17, add ModSecurity 30-day, audit SR-BH in P3).
- Plan changes: P1 estimate 1.25 → 1.5 sessions (step 0). The NSL-KDD reference run is the first thing to
  cut if P1 runs long. CLAUDE.md, README and `docs/datasets.md` updated to match.

## Decisions

- D21, D22 (step 0a).

## Concepts learned

Ivan writes this section at the end of the phase.

## Open questions and parked ideas

- When will Biblio-US17 access be granted? P3 can run without it (CSIC + SR-BH), but it's the best
  real-traffic set we have.

## Handoff

(fill in at the end of the phase)
