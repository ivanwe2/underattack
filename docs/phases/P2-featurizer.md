# P2: Go featurizer + dataset parsers

**Status: in progress** (started 2026-12-13). The running log below is condensed into the standard sections
when the phase closes.

## Goal and outcome

Goal: one Go implementation that turns any request source (CSIC, SR-BH, later Traefik) into the same feature
vector, used offline for training now and online in P8 (D6, plan section P2).
Outcome: (fill in at the end of the phase)

## Progress

| Plan step | What | Status |
|---|---|---|
| 1 | Primer, part 1 (packages, structs, interfaces, errors) | |
| 2 | `internal/schema` (Ivan) | |
| 3 | Parsers: CSIC (Ivan), SR-BH and Traefik stub (Claude); parse every real file | |
| 4 | `internal/features` (Ivan), with primer part 2 | |
| 5 | `cmd/featurize` (Claude) | |
| 6 | Benchmark | |
| 7 | `docs/features.md` | |

## Running log

### 2026-12-13

**Planning, and a new way of writing the Go code.** Ivan: "i am not great at writing the code myself but i do
like copy-writing it as i find it helps me learn it. Obviously not all the boilerplate". So for [Ivan] steps,
Claude shows the code in chat in small pieces with the syntax, the C# equivalent and the best practice; Ivan
types it in and Claude reviews. Boilerplate is Claude's. CLAUDE.md rule 1 and the plan are updated. Standard
library only, so nothing to pin. The plan splits P2 into three sessions (plan section P2).

**Data check before designing the parsers** (counted on the raw files):
- **CSIC:** every POST and PUT carries its parameters in the body; none has a query string.
  - Normal files: 28,000 GET (8,000 with a query) and 8,000 POST each.
  - Anomalous file: 15,088 GET (9,609 with a query), 9,580 POST, 397 PUT.
  - So 9,977 of the 25,065 anomalous requests (40%) hide their attack where D7 features can't see it, and look
    like the 16,000 normal POSTs. All PUTs are anomalous, a method shortcut.
  - No request line has a broken `%`-escape. Every request line has exactly three fields (method, absolute
    URL, protocol). The URLs are absolute (`http://localhost:8080/tienda1/...`), so the parser strips the
    scheme and host.
- **SR-BH:** 23,658 of the 382,620 attacks (6%) and 3,085 normal rows carry a body. 299,787 attacks are GETs
  without a query, so their attack must be in the path.
- **Decision D25** (Ivan): the detector covers attacks visible in the URL. Parsers set `HasBody`, never a
  feature. P3 leaves CSIC's POST and PUT rows out and reports the count; SR-BH's body rows stay and are measured
  separately.

**Design choices agreed with the plan:**
- Paths and queries stay raw and are split with `strings.Cut`. `url.Parse` would decode and normalize the path
  (the features need it raw, to count double encodings) and reject broken escapes, which fuzzers send.
- One interface for all sources: `Parse(r io.Reader) iter.Seq2[schema.Request, error]`.
- CSIC's `Source` names the file: `csic-train-normal`, `csic-test-normal`, `csic-test-anomalous`. P3 needs it,
  because the official training file is normal-only.
- Test fixtures are small samples we write in each format, never copied dataset rows.

## Decisions

- D25 (planning).

## Concepts learned

Ivan writes this section at the end of the phase.

## Open questions and parked ideas

## Handoff

(fill in at the end of the phase)
