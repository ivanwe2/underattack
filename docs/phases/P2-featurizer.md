# P2: Go featurizer + dataset parsers

**Status: done** (2026-12-14, 2 sessions: 13 and 14 Dec; estimate 2.25 in `docs/plan.md`, 3 in the detailed
plan). *Concepts learned* is still open: Ivan writes it, together with P1's, before P3 starts.

The standard sections come first. The plan as agreed on 2026-12-13 follows them, then the running log written
as the work happened.

## Goal and outcome

Goal: one Go implementation that turns any request source (CSIC, SR-BH, later Traefik) into the same feature
vector, used offline for training now and online in P8 (D6).

Outcome:
- **Every dataset file parses**, and the counts match `docs/datasets.md` exactly: CSIC 97,065 requests (three
  files), SR-BH 907,815. A test checks this on every run where the data is present.
- **`internal/features` computes 37 features (schema v1, D26)** in about 1 µs per request. Ivan typed all of
  the core code (schema, interface, CSIC parser, features) by copy-writing, with Claude reviewing each piece.
- **`cmd/featurize`** writes `csic.features.csv.gz` (0.35 s) and `srbh.features.csv.gz` (3.2 s) plus
  `features.json`; repeated runs are byte-identical, and pandas reads them back.
- **A Traefik stub** with field names checked in the v3.8 documentation, for P5.
- **Data findings for P3:** SR-BH's "benign" rows include real attacks (2,271 Shellshock payloads, about 30,000
  rows with obvious attack strings), 2 empty rows, and 477 targets that don't start with `/`.

## What was built

| Path | What | Written by |
|---|---|---|
| `internal/schema/` | `Request`; `Label` with `LabelUnknown` as the zero value, `String`, `MarshalText` | Ivan |
| `internal/parse/parse.go` | `Parser` interface: `Parse(io.Reader) iter.Seq2[schema.Request, error]` | Ivan |
| `internal/parse/csic/` | CSIC parser, table tests, golden test (fixture by Claude) | Ivan |
| `internal/parse/srbh/` | SR-BH CSV parser, golden and error tests | Claude |
| `internal/parse/traefik/` | Traefik JSON access-log stub and tests | Claude |
| `internal/parse/realdata_test.go` | counts on the real files (skipped without data or with `-short`) | Claude |
| `internal/features/` | lenient decoder, `Names`, `Extract`, 35 feature checks, golden vectors, shape test, benchmark (`doc.go` by Claude) | Ivan |
| `cmd/featurize/` | CLI, CSV → gzip writer with temp-file-and-rename, `features.json`, end-to-end tests | Claude |
| `docs/features.md` | the feature reference | Claude |

```bash
go test ./...                                   # all tests; the real-file counts run when data/raw exists
go test -short ./...                            # skip the real-file counts
go run ./cmd/featurize csic                     # -> data/processed/csic.features.csv.gz + features.json
go run ./cmd/featurize srbh                     # -> data/processed/srbh.features.csv.gz + features.json
go test ./internal/features/ -run '^$' -bench . -benchmem
go test ./internal/parse/csic/ -update          # rewrite a golden file, then review it with git diff
```

## Decisions

- **D25:** the detector covers attacks visible in the URL; `HasBody` is recorded, never a feature.
- **D26:** feature schema v1 has 37 features, including `path_entropy`, `kw_cmd`, `path_suspicious_ext` and
  `path_dotfile`; method matching is case-sensitive.
- Design choices without a D-number (details in the plan and the log below):
  - `Label`'s zero value is unknown, so a forgotten label can't become benign.
  - `Extract(method, path, query)` takes only the D7 fields, so the compiler enforces D7.
  - A parse error stops the run, so nothing is skipped silently; odd rows (SR-BH's 2 empty ones) are kept as
    zero values for P3 to drop with a count.
  - CSIC targets lose their `http://localhost:8080`; SR-BH targets are kept as written (an absolute URL there is
    itself a proxy probe).
  - Keywords match on an ASCII-only lowercase copy; all counting is on bytes.
  - `featurize` writes to a temporary file and renames it at the end.

## Results

Full numbers in `reports/results.md` (P2 section).

| | CSIC | SR-BH |
|---|---|---|
| Requests (benign / attack) | 97,065 (72,000 / 25,065) | 907,815 (525,195 / 382,620) |
| With a body (D25) | 25,977 | 26,743 |
| Parse only | ~20 ms per file | 0.56 s |
| Parse + features + write | 0.35 s | 3.2 s |
| Output (gzip) | 1.8 MB | 12.7 MB |

`BenchmarkExtract`: about 1 µs and 6 allocations per request. Per-class means and the known evasions are in
`docs/features.md`.

## What broke and why

- **The first P2 plan lived only in the chat** (L11): the phase note got a 70-line summary. Rewritten in full.
- **A float check that passes on NaN** (L10), found before it could hide a bug; the tests now fail on NaN.
- Smaller ones, no lesson entry:
  - A helper named `flag` in the SR-BH package clashed with the `flag` package imported by its test file in
    the same package; renamed `labelSet`.
  - The golden test needs its `testdata/` folder to exist; `os.WriteFile` doesn't create folders.
  - A test file named `feature_test.go` was renamed `features_test.go`, after the file it tests.
  - A first count of odd SR-BH targets (459, from a list of first characters cut at 8) was wrong; the full
    count in Go is 477.

## Concepts learned

*Ivan writes this section, in his own words.* Prompts:
1. What does "make the zero value useful" mean, and how does `Label` use it?
2. How does an `iter.Seq2` iterator compare to C#'s `yield return`, and what is the one rule Go adds?
3. Why does Go return errors instead of throwing them? What do `%w` and `errors.Is` add?
4. Why does every feature count bytes, not characters? What would `range` over a decoded URL do?
5. Why does `Extract` take three strings instead of the whole `Request`?
6. What is a golden file, and what do you do when a golden test fails?
7. What is training-serving skew, and how does P2's design prevent it?
8. Pick one evasion from `docs/features.md`: how would you catch it in schema v2?

## Open questions and parked ideas

- Traefik (P4/P5): check with a real log line that `RequestPath` keeps the client's percent-encoding and how
  `StartUTC` is formatted; keep query parameters in the access-log config. Field names are confirmed (v3.8 docs).
- SR-BH's 2 empty rows: P3 drops rows with an empty method and target, and reports the count.
- Feature v2 candidates (parked): `..\` in `kw_traversal`, a quoted tautology (`' or '`) in `kw_sql`.
- The session-2 discussion (training-serving skew, evasions) is still open; the first session's was skipped
  by Ivan.

## Handoff

What P3 needs to know:
- **Inputs:** `data/processed/csic.features.csv.gz`, `srbh.features.csv.gz` and `features.json`. They are
  gitignored; regenerate them with the two `featurize` commands above (about 4 s).
- **Columns:** take the training columns from `features.json` (`names`, schema version 1), never from the CSV
  header. The target is `label` (0 benign, 1 attack). Read with `keep_default_na=False`, or empty text fields
  become NaN.
- **D25:** leave out CSIC rows with `has_body` = 1 (25,977: every POST and PUT) and report the count; keep
  SR-BH's 26,743 body rows and measure them separately.
- **CSIC has no timestamps** (`time` is empty): split by source file. **SR-BH has them** (RFC 3339 UTC, July
  2020) except its 2 empty rows: a time split is possible.
- **Dedupe before splitting** (D16): many requests repeat, so expect large duplicate counts.
- **SR-BH's labels need the audit (D22):** about 30,000 benign rows contain obvious attack strings, 2,271 of
  them Shellshock payloads; `kw_cmd` already fires on those.
- Any change to a feature bumps `SchemaVersion` and regenerates the files.

## Plan (as agreed 2026-12-13)


### 1. What P2 delivers, and why

```
CSIC files ───► parse/csic ─────┐
SR-BH CSV ────► parse/srbh ─────┼──► schema.Request ──► features.Extract ──► []float64 ──► cmd/featurize
Traefik log ──► parse/traefik ──┘          (one struct)       (one implementation)           │
                                                                                             ▼
                                         data/processed/<source>.features.csv.gz  +  features.json
```

- **Why one implementation:** P3 trains on these vectors and P8 computes them live from Traefik logs. If Python
  and Go computed features separately, they would drift (training-serving skew) and the live model would see
  numbers unlike the ones it was trained on. So Go is the only implementation (D6), and `features.json` names
  the columns and their version so the model service can refuse a mismatch.
- **Done when** (plan): feature files exist for CSIC and SR-BH; `go test ./...` and `go vet ./...` are green;
  `docs/features.md` and `features.json` exist.
- **Not in P2:** dedupe, splits and training (P3); parsing real Traefik logs (P5, a stub now); the window layer
  (P8).

### 2. How we work: copy-writing

Ivan (2026-12-13) learns Go by retyping explained code. For every [Ivan] piece:
1. Claude shows one small piece in chat (one type, one function or one test table, at most about 40 lines).
2. Claude explains each new piece of syntax, the C# equivalent and the best practice behind it.
3. Ivan types it into the file himself (no paste) and runs the test.
4. Claude reads the file, reviews it against the intent, and explains any error or difference.
5. When a step is reviewed and green, Claude commits it (CLAUDE.md rule 5).

[Claude] pieces are boilerplate: Claude writes them directly and points out the two or three lines worth
reading.

| File | Who | Session |
|---|---|---|
| `internal/schema/request.go`, `request_test.go` | Ivan | 1 |
| `internal/parse/parse.go` (the interface) | Ivan | 1 |
| `internal/parse/csic/csic.go`, `csic_test.go` | Ivan | 1 |
| `internal/parse/csic/testdata/*` (fixtures, golden file) | Claude (fixtures), generated (golden) | 1 |
| `internal/parse/srbh/srbh.go`, tests, fixtures | Claude | 1 |
| `internal/parse/traefik/traefik.go`, tests, fixture (stub) | Claude | 1 |
| `internal/parse/realdata_test.go` (counts on the real files) | Claude | 1 |
| `internal/features/features.go`, `features_test.go`, `testdata/*` | Ivan | 2 |
| `internal/features/bench_test.go` | Ivan | 2 |
| `cmd/featurize/*` | Claude | 3 |
| `docs/features.md` | Claude | 3 |

Conventions: standard library only (nothing to pin); `gofmt` on save; doc comments on every exported name;
error messages lowercase, without a final period, wrapped with context (`fmt.Errorf("line %d: %w", n, err)`);
test fixtures are small samples written by us in each format, never copied dataset rows (no datasets in Git).

### 3. Data facts the design rests on (measured on the raw files, 2026-12-13)

| Fact | Consequence |
|---|---|
| CSIC: three files, 36,000 + 36,000 normal, 25,065 anomalous requests. Each request line has exactly three fields: method, **absolute URL** (`http://localhost:8080/tienda1/...`), protocol. | The parser strips `scheme://host[:port]` before splitting path and query. |
| CSIC: a request is a request line, headers, a blank line, then for POST/PUT **exactly one body line** whose length equals `Content-Length` (17,977 checked, 0 mismatches); GETs have no body and no `Content-Length`. Requests are separated by blank lines. | A small state machine: request line → headers → blank → optional body line → blank lines. |
| CSIC: every POST and PUT carries its parameters in the body, none has a query (9,977 of 25,065 anomalous, 16,000 normal POSTs). | `HasBody` is set; P3 leaves them out (D25). |
| CSIC: longest line 899 bytes; LF line endings in our copy, CRLF in another. | `bufio.Scanner`'s default 64 KB line limit is enough, but we raise it to 1 MB for lab payloads; strip a trailing `\r`. |
| CSIC: no broken `%`-escapes in any request line. | Lenient decoding is still required: fuzzers (P5) send them. |
| SR-BH: 907,815 rows + header, 38 columns, **no line breaks inside fields**; longest request target 681 bytes. | `encoding/csv` with `FieldsPerRecord` fixed to the header length; stream row by row. |
| SR-BH: `timestamp` like `17/Jul/2020:12:23:34 +0100`. | Go layout `02/Jan/2006:15:04:05 -0700`. Real timestamps make a time split possible in P3. |
| SR-BH: methods include WebDAV verbs (453 each), `TRACE` 2,340, `HEAD` 1,103 (all attacks), 2 empty, 1 `THBQ`. | The parser keeps the method exactly as written; the features map anything unusual to `method_other`. |
| SR-BH: 1 label set on 898,577 rows, 2 on 8,132, 3 on 1,088, 4 on 18 (9,238 multi-label rows, all attacks). | `AttackType` lists every CAPEC code set, in header order, joined by `;`. |
| SR-BH: 23,658 of 382,620 attacks and 3,085 normal rows have a body. | `HasBody` from `request_body`; kept and measured in P3 (D25). |

### 4. Packages and types

```
internal/
├── schema/request.go         Request, Label
├── parse/parse.go            the Parser interface
├── parse/csic/               CSIC raw-text parser
├── parse/srbh/               SR-BH CSV parser
├── parse/traefik/            Traefik JSON stub
└── features/features.go      SchemaVersion, Names, Extract
```

**`schema.Request`** (step 2): the plan's struct, plus `HasBody`, with `Label` as a named type. *Proposed in
step 2:* the plan's `Label int // 0 benign, 1 attack, -1 unknown` makes the zero value mean benign, so a
parser that forgets to set it silently produces benign rows. Instead:

```go
type Label int
const (
	LabelUnknown Label = iota // the zero value: a forgotten Label is unknown, never benign
	LabelBenign
	LabelAttack
)
```

The CSV writer (session 3) maps benign → 0 and attack → 1, and refuses unknown labels for dataset sources.

**`parse.Parser`** (step 3a):

```go
type Parser interface {
	// Parse yields every request in r in order. On a malformed input or a read error it yields the
	// zero Request with an error that names the line (or row), then stops.
	Parse(r io.Reader) iter.Seq2[schema.Request, error]
}
```

The caller: `for req, err := range p.Parse(f) { if err != nil { return err }; ... }`. A parse error is fatal:
the counts must match `docs/datasets.md` exactly, so nothing is skipped silently. C# equivalent: an
`IEnumerable<(Request, Exception?)>` written with `yield return`.

### 5. Parser specifications

#### 5.1 CSIC (`internal/parse/csic`, Ivan)

`csic.Parser{Label: schema.LabelAttack, Source: "csic-test-anomalous"}`: one parser value per file, because the
label comes from which file a request is in. The file → (label, source) mapping lives in `cmd/featurize`:

| File | Label | Source |
|---|---|---|
| `normalTrafficTraining.txt` | benign | `csic-train-normal` |
| `normalTrafficTest.txt` | benign | `csic-test-normal` |
| `anomalousTrafficTest.txt` | attack | `csic-test-anomalous` |

Rules:
- Read lines with `bufio.Scanner` (buffer limit 1 MB); strip one trailing `\r` (CRLF files).
- **Between requests:** skip blank lines. Any other line must be a request line, or it's an error
  (`line N: expected a request line, got "..."`).
- **Request line:** exactly three space-separated fields: method, target, protocol. Otherwise an error.
- **Target:** if it starts with `http://` or `https://`, drop the scheme and the host (everything up to the
  next `/`); then `path, query, _ := strings.Cut(target, "?")`. Path and query stay raw (no decoding).
  An absolute URL without a path gives `/`.
- **Headers:** read until the first blank line. Only `Content-Length` is looked at (case-insensitive name).
- **Body:** if `Content-Length` > 0, the next line is the body: skipped, `HasBody = true`. Its content is never
  stored (D7).
- **Not available in CSIC:** `Time` (zero), `Client` (empty), `Status` (0), `AttackType` (empty).
- End of input: yield the last request; a request cut off mid-headers is an error.

Table-driven tests (`csic_test.go`), on small strings via `strings.NewReader`:

| Case | Expected |
|---|---|
| GET with an absolute URL and a query | method, path, query split; host gone; label and source copied from the parser |
| GET without a query | `Query == ""` |
| POST with `Content-Length` and a body line | `HasBody == true`, body not in any field, `Query == ""` |
| two requests back to back, with extra blank lines between | two requests, in order |
| the same input with CRLF line endings | identical result |
| a target that is already a bare path (`/a?b=1`) | works the same (Traefik-style targets) |
| a request line with two fields | error naming the line number |
| garbage where a request line should be | error naming the line number |
| input ending in the middle of the headers | error |
| empty input | zero requests, no error |

Golden test: `testdata/sample.txt` (about 6 requests written by us in CSIC's format, including a POST, a PUT
and URL-encoded attacks) → `testdata/sample.golden.json`, the parsed requests as indented JSON. The test
compares the output with the golden file; `go test ./internal/parse/csic -update` rewrites it, and the diff is
reviewed in Git. That's how a parser change shows up as a readable diff.

#### 5.2 SR-BH (`internal/parse/srbh`, Claude)

- `encoding/csv` reader, `FieldsPerRecord` = header length, `ReuseRecord = true` (one buffer for 907,815 rows).
- Columns are found **by header name**, not position, so a reordered file fails loudly instead of silently.
- **Used:** `timestamp` → `Time` (layout above), `src_ip` → `Client`, `request_http_method` → `Method` (as
  written), `request_http_request` → `Path` and `Query` (split at the first `?`, raw),
  `response_http_status_code` → `Status` (window layer only, never a feature), `request_body` non-empty →
  `HasBody`, the 14 label columns → `Label` and `AttackType`.
- **Labels:** `000 - Normal` = 1 → benign, `AttackType` empty. Otherwise attack, `AttackType` = the CAPEC codes
  of every set column in header order, joined by `;` (e.g. `66;194`). A row with no label set, or with
  normal plus a CAPEC class, is an error (datasets.md: none exist).
- **Ignored on purpose:** every other request header (User-Agent per D8, cookie, referer, host, ...), the body
  content (D7), and every response field except the status code (they leak the label, D7).
- `Source` = `srbh`.
- Tests: a fixture of about 5 rows written by us with the real header (normal, one attack, a multi-label
  attack, a POST with a body, a query with a `?` in its value), plus error cases: a missing column, a bad
  timestamp, a row with no label.

#### 5.3 Traefik (`internal/parse/traefik`, Claude, stub; first cut if time runs short)

- One JSON object per line → `Request`. Fields: `StartUTC` (time), `ClientHost`, `RequestMethod`,
  `RequestPath` (path plus query), `DownstreamStatus`, `RequestContentSize` (> 0 → `HasBody`). **Names
  confirmed** in the Traefik v3.8 documentation (2026-12-13). **Still to verify with a real lab log line in
  P4/P5:** whether `RequestPath` keeps the client's percent-encoding exactly (the docs only say "the HTTP request
  URI, not including the scheme, host or port"; a re-encoded path would make live features differ from the
  training data), and the exact `StartUTC` format (the docs don't give one). The lab config must keep query
  parameters (`accesslog.fields.queryParameters.defaultMode=keep`, the default).
- `Label` stays unknown (live traffic); `Source` = `traefik`. Lab labels come from the pod-IP map (D10) in P5.
- Test: one fixture line → one request.

#### 5.4 Real-file check (Claude)

`internal/parse/realdata_test.go`: parses every real file and checks the counts against `docs/datasets.md`. It
calls `t.Skip` when `data/raw` is missing (CI has no datasets) and under `go test -short`.

| File | Requests | Breakdown to check |
|---|---|---|
| CSIC `normalTrafficTraining.txt` | 36,000 | 28,000 GET, 8,000 POST with a body |
| CSIC `normalTrafficTest.txt` | 36,000 | same |
| CSIC `anomalousTrafficTest.txt` | 25,065 | 15,088 GET, 9,580 POST and 397 PUT, all with a body |
| SR-BH | 907,815 | 525,195 benign, 382,620 attack; 9,238 multi-label; 26,743 with a body |

### 6. Feature specification v1 (decided 2026-12-14, D26)

**Inputs:** `Method`, `Path`, `Query`, and nothing else (D7). A test enforces it (section 8).

**Decoding** (one function, lenient, written by Ivan):
- Percent-decode once: a valid `%XX` (two hex digits) becomes that byte; a `%` not followed by two hex digits
  stays as it is and counts as a broken escape. Never fails.
- `+` becomes a space in the query (form encoding), but stays `+` in the path.
- `P` = decoded path, `Q` = decoded query. Character counts and keywords run on `P` and `Q` separately and are
  summed, so a match never spans the path/query boundary. Keywords compare in lowercase.

| # | Name | Definition | Why (attack it targets) |
|---|---|---|---|
| 1 | `path_len` | bytes in the raw path | long paths: overflows, traversal chains |
| 2 | `query_len` | bytes in the raw query | payloads live in the query |
| 3 | `path_depth` | non-empty segments of `P` split on `/` | traversal, deep scanner probes |
| 4 | `param_count` | non-empty `&`-separated pieces of the raw query | parameter pollution, fuzzing |
| 5 | `max_value_len` | longest decoded parameter value (after the first `=`); 0 without parameters | a payload in one parameter |
| 6 | `pct_count` | valid `%XX` sequences in the raw path and query | obfuscation by encoding |
| 7 | `double_enc_count` | valid `%XX` still present in `P` and `Q` after one decode (`%2527` → `%27`) | double-encoding evasion |
| 8 | `bad_escape_count` | `%` not followed by two hex digits, in the raw path and query | fuzzers, malformed input |
| 9 | `non_ascii_count` | bytes ≥ 0x80 in `P` and `Q` | binary payloads, overflows, odd encodings |
| 10 | `digit_ratio` | digits / bytes of `P`+`Q` (0 if empty) | numeric injection, encoded payloads |
| 11 | `upper_ratio` | uppercase letters / bytes | case-mixing evasion (`UnIoN`) |
| 12 | `special_ratio` | non-alphanumeric bytes / bytes | payloads are punctuation-heavy |
| 13–24 | `n_squote`, `n_dquote`, `n_lt`, `n_gt`, `n_semicolon`, `n_lparen`, `n_rparen`, `n_percent`, `n_eq`, `n_amp`, `n_pipe`, `n_backtick` | counts of `' " < > ; ( ) % = & \| `` ` `` in `P` and `Q` | SQL string breaks, tags, stacked queries, function calls, leftover encoding, command chaining |
| 25 | `query_entropy` | Shannon entropy of `Q` in bits per byte (0 if empty) | encoded or random payloads |
| 26 | `path_entropy` | the same for `P` *(added, D26)* | random scanner paths |
| 27 | `kw_sql` | occurrences of `union`, `select`, `or 1=1`, `sleep(`, `--`, `/*` | SQL injection |
| 28 | `kw_xss` | `<script`, `onerror=`, `javascript:`, `<iframe` | XSS |
| 29 | `kw_traversal` | `../`, `/etc/passwd`, `win.ini` | path traversal, file disclosure |
| 30 | `kw_cmd` | `$(`, `/bin/`, `cmd.exe`, `wget`, `curl` *(added, D26; the plan's `;`, `\|` and backtick are already counted in 17, 23, 24)* | OS command injection |
| 31–35 | `method_get`, `method_post`, `method_put`, `method_delete`, `method_other` | one-hot, exact and case-sensitive (`get` is other); empty and unknown methods are other | verb tampering, method shortcuts |
| 36 | `path_suspicious_ext` | 1 if the last path segment ends in `.bak .old .orig .swp .inc .sql .log .conf .cfg .ini .env .sh .tar .gz .zip` *(added, D26)* | scanners (nikto, ffuf) probing for leftovers |
| 37 | `path_dotfile` | 1 if a segment starts with `.` and isn't `.` or `..` (`/.env`, `/.git/config`) *(added, D26)* | the same |

- **Never features:** `Time`, `Client`, `Status`, `HasBody`, `Label`, `AttackType`, `Source`, the body, every
  header including User-Agent (D7, D8).
- **API (step 2.2, 2026-12-14):** `Extract(method, path, query string) []float64` takes only the three D7
  fields, so the compiler enforces D7: no other field can reach a feature (the plan first had
  `Extract(schema.Request)` plus a test). `Names()` returns a copy of an unexported slice, in table order, so no
  caller can change it. `SchemaVersion = "1"`. Any change to a name, the order or a definition bumps it.
- **Implementation choices:** path and query are decoded once, then each gets a `[256]int` byte histogram; most
  features (9–26) are read from the histograms. Keywords match on an ASCII-only lowercase copy:
  `strings.ToLower` turns invalid UTF-8 into U+FFFD and maps the Kelvin sign to `k` (checked 2026-12-14),
  which would change the bytes counted. `max_value_len`: a piece without `=` counts whole, so a bare payload
  (`?<script>...`) still counts.
- **Known evasions** (ПАКП discussion, and a test that documents them): `UN/**/ION` and `uni%0bon` slip past
  the keyword list; `sel%2565ct` is decoded only once, so its keyword is caught only through
  `double_enc_count`.
- **Decided by Ivan at the start of session 2 (D26):** all four extras (26, 30, 36, 37) stay, and method
  matching is case-sensitive.

### 7. Output format (session 3)

- `go run ./cmd/featurize csic [-in data/raw/csic2010] [-out data/processed]` reads all three CSIC files with
  the mapping from 5.1; `featurize srbh [-in <csv>] [-out <dir>]` reads SR-BH. `traefik` stays a stub.
- `data/processed/<source>.features.csv.gz`, one row per request, header first:
  1. the 37 feature columns, in `Names` order;
  2. then metadata, never features: `label` (0/1), `attack_type`, `source`, `has_body` (0/1), `time` (RFC 3339
     UTC, empty if unknown), and the raw `method`, `path` and `query`, for error analysis in P3 and P6.
- `data/processed/features.json`: `{"schema_version": "1", "names": [...]}`. P3 selects the training columns
  from it, never from the CSV header, so a metadata column can't slip into training.
- A dataset row with an unknown label stops the run with an error.

### 8. Tests and quality gates

| Check | Where |
|---|---|
| Table-driven unit tests per function | every package |
| Golden files, with an `-update` flag | parsers; the whole feature vector |
| Determinism: `Extract` twice on the same request gives the same vector; `Names` has no duplicates; `len(Extract(r)) == len(Names)` | features |
| **D7:** enforced by `Extract`'s signature (method, path, query only), so no test is needed | features |
| Counts on the real files | `realdata_test.go` (skipped in CI) |
| `gofmt`, `go vet`, `go test ./...` | CI on every push (fixtures only, no datasets) |
| `BenchmarkExtract` (`b.Loop`, `-benchmem`) and a timed full SR-BH run | session 2 and 3, recorded in `reports/` |

### 9. Sessions, step by step

**Session 1 (2026-12-13, about 2.5 h; the schema and the parsers)**

| # | Step | Who | Time | Go concepts | Done when |
|---|---|---|---|---|---|
| 1.1 | Primer part 1 | Claude | 20 min | modules, packages, `internal/`, exported names, structs, zero values, methods, implicit interfaces, `io.Reader`, errors as values, `defer`, gofmt | done |
| 1.2 | `schema.Request` and `Label` | Ivan | 15 min | doc comments, named types, `iota`, `switch`, `fmt.Stringer`, first table-driven test | `go test ./internal/schema/` passes |
| 1.3 | `parse.Parser` | Ivan | 10 min | iterators (`iter.Seq2`, `yield`), generics in a signature | builds |
| 1.4 | CSIC: target splitting | Ivan | 15 min | `strings.HasPrefix`, `strings.Cut`, multiple returns, `t.Run` subtests | its table test passes |
| 1.5 | CSIC: the line state machine | Ivan | 30 min | `bufio.Scanner`, `strings.Fields`, `strconv.Atoi`, closures, `yield` returning false | the table from 5.1 passes |
| 1.6 | CSIC: golden test | Claude (fixture), Ivan (test) | 20 min | `testdata/`, `flag.Bool`, `os.ReadFile`, `encoding/json`, `bytes.Equal` | golden file reviewed and committed |
| 1.7 | SR-BH parser | Claude | 15 min | `encoding/csv`, a header-name map, `time.Parse` layouts | its tests pass |
| 1.8 | Traefik stub | Claude | 5 min | `encoding/json`, struct tags | its test passes |
| 1.9 | Real-file counts | Claude | 10 min | `t.Skip`, `testing.Short` | counts match section 5.4 |
| | Discussion (interfaces Go vs C#; errors vs exceptions) | | 20 min | | |

Commits: schema + interface; CSIC; SR-BH + Traefik + real-file check.

**Session 2 (about 2.5 h; `internal/features`)**

| # | Step | Who | Time | Go concepts |
|---|---|---|---|---|
| 2.1 | Primer part 2; Ivan decides section 6's open points | Claude | 20 min | bytes vs runes and UTF-8, slices, maps and their random iteration order, constants, `math` |
| 2.2 | API skeleton: `SchemaVersion`, `Names`, `Extract` | Ivan | 15 min | package-level `var`, slices of strings, designing a small API |
| 2.3 | Lenient decoder + double and broken escapes, test first | Ivan | 30 min | byte loops, `strings.Builder`, hex digits |
| 2.4 | Lengths and structure (1–5) | Ivan | 20 min | `strings.Split`, `strings.Count` |
| 2.5 | Character classes and counts (10–24) | Ivan | 20 min | a byte switch, ratios with `float64` |
| 2.6 | Entropy (25–26) | Ivan | 10 min | a `[256]int` array, `math.Log2` |
| 2.7 | Keywords, method, path extras (27–37) | Ivan | 20 min | `strings.ToLower`, `strings.HasSuffix`, a `switch` on strings |
| 2.8 | Whole-vector golden, determinism and D7 tests | Ivan | 15 min | copying a struct to change one field, `slices.Equal` |
| 2.9 | Benchmark | together | 10 min | `testing.B`, `b.Loop`, `-benchmem`, allocations |
| | Discussion (training-serving skew; which features an attacker can evade) | | 25 min | |

**Session 3 (about 1.5 h; wiring, real runs, docs)**

| # | Step | Who | Time |
|---|---|---|---|
| 3.1 | `cmd/featurize csic` and `srbh`; `features.json` | Claude, Ivan reads `flag`, `defer`, `gzip`, `bufio.Writer` and `Flush` | 30 min |
| 3.2 | Run both, time the full SR-BH run, record it in `reports/` | together | 15 min |
| 3.3 | `docs/features.md` (each feature, its rationale and attack class) | Claude | 15 min |
| 3.4 | P2 phase documentation; Ivan writes *Concepts learned* | Claude drafts | 30 min |

### 10. Where each Go concept first appears

| Concept | First used in | C# equivalent |
|---|---|---|
| package = folder, `internal/` | 1.2 | namespace; `internal` |
| exported = capital letter | 1.2 | `public` / `private` |
| zero values | 1.2 | `default(T)`, but never null for structs |
| named types and `iota` | 1.2 | `enum` |
| implicit interfaces (`fmt.Stringer`, `io.Reader`) | 1.2, 1.3 | explicit `: IInterface` |
| iterators `iter.Seq2` | 1.3 | `IEnumerable<T>` with `yield return` |
| errors as values, `%w`, `errors.Is` | 1.5 | exceptions, `InnerException`, `catch (T)` |
| `defer` | 1.6 | `using` / `finally` |
| struct tags (`json:"..."`) | 1.6 | `[JsonPropertyName]` |
| slices | 2.2 | `List<T>` / `Span<T>` |
| bytes, runes, UTF-8 | 2.3 | `byte[]` vs `char` (UTF-16) |
| maps and random iteration order | 2.1 | `Dictionary` (Go randomizes the order on purpose) |
| benchmarks | 2.9 | BenchmarkDotNet, built into `go test` |
| `flag` | 3.1 | `System.CommandLine` |

### 11. Risks and cuts

| Risk | Plan |
|---|---|
| Copy-writing is slower than estimated | Cut in this order: (1) the Traefik stub moves to P5; (2) the proposed extra features (26, 30, 36, 37); (3) the benchmark shrinks to one `BenchmarkExtract` run; (4) `docs/features.md` becomes one table. |
| The feature list changes after P3's first results | `SchemaVersion` is bumped; the files are regenerated in minutes. |
| SR-BH is 436 MB | Stream row by row, never load the file. |
| CSIC's "anomalous" includes non-attacks ("unintentional illegal requests") | Not a P2 problem; it shows up in P3's error analysis. |
| A parser change silently alters the output | Golden files: the change shows up as a diff to review. |

### Progress

| Plan step | What | Status |
|---|---|---|
| 1 | Primer, part 1 | done |
| 2 | `internal/schema` (Ivan) | done |
| 3 | Parsers: CSIC (Ivan), SR-BH and Traefik stub (Claude); real-file counts | done (session 1) |
| 4 | `internal/features` (Ivan), with primer part 2 | done |
| 5 | `cmd/featurize` (Claude) | done |
| 6 | Benchmark | done: about 1 µs and 6 allocations per request |
| 7 | `docs/features.md` | done |

## Appendix: running log

### 2026-12-13

**Planning, and a new way of writing the Go code.** Ivan: "i am not great at writing the code myself but i do
like copy-writing it as i find it helps me learn it. Obviously not all the boilerplate". CLAUDE.md rule 1 and
the plan are updated (section 2 above).

**Data check before designing the parsers:** the facts in section 3. The finding that matters: every CSIC POST
and PUT hides its parameters, and so its attack, in the body. **Decision D25** (Ivan): the detector covers
attacks visible in the URL; parsers set `HasBody`, never a feature; P3 leaves CSIC's POST and PUT rows out and
reports the count; SR-BH's body rows stay and are measured separately.

**The first version of this plan was too thin.** Ivan opened this note and found a 70-line summary: the
detailed plan had only been written in the chat. It's now here in full (sections 1–11), with three more
measurements made to back it: CSIC bodies are exactly one line matching `Content-Length`, SR-BH has no line
breaks inside fields, and the longest CSIC line is 899 bytes.

**Step 1, primer part 1:** given in the session (packages, `internal/`, exported names, structs and zero values,
methods, implicit interfaces and `io.Reader`, errors as values, `defer`, gofmt). Ivan installed the VS Code Go
extension in ml-lab.

**Step 2, `schema.Request`** (Ivan typed, Claude reviewed). Ivan kept the proposed `Label` design: a named type
whose zero value is `LabelUnknown`, so a parser that forgets the label can't produce benign rows. `String()`
makes `Label` a `fmt.Stringer`. First table-driven test, `TestLabelString`, including the zero `Request`.
Review note: the per-field comments had been left out as if they were explanations; they're the field docs
(and carry the "never a feature" marks), so they went back in.

**Step 3a, `parse.Parser`** (Ivan typed). `Parse(r io.Reader) iter.Seq2[schema.Request, error]`, introduced
through C#'s `yield return`; the difference is that Go's `yield` returns false when the caller breaks, and the
iterator must stop.

**Step 3b (plan 1.4), CSIC target splitting** (Ivan typed). `splitTarget` drops `scheme://host[:port]` and
splits at the first `?` with `strings.Cut`; 9 named subtests (`t.Run`) pass, gofmt and vet clean. Before
handing out the next piece, Claude compiled the whole intended parser in a scratch copy and ran it over the
three real CSIC files: the counts match section 3 exactly (normal files 20,000 GET, 8,000 GET with a query,
8,000 POST with a body; anomalous 5,479 / 9,609 / 9,580 POST / 397 PUT). Plan step 1.5 is handed out in three
pieces so each one is testable: `requestLine`, then `Parse`, then `Parse`'s table test.

**Step 3c, parts 1 and 2 (plan 1.5)** (Ivan typed). Part 1: the `Parser` struct (label and source per file)
and `requestLine`, which also requires the third field to start with `HTTP/` (stricter than the plan's "three
fields"; the real files still parse completely), with a 7-row table test. Part 2: `Parse`, a `bufio.Scanner`
with a 1 MB line limit, two closures (`next` counts lines and strips `\r`, `fail` prefixes the line number),
the request-line / headers / body loops, `sc.Err()` at the end, and `var _ parse.Parser = Parser{}` as the
compile-time interface check. Ivan's file is identical to the version verified on the real data. Part 3's
break test was checked the other way too: with `Parse` ignoring yield's `false`, Go panics ("range function
continued iteration ...") and the test fails.

**Step 3c, part 3** (Ivan typed). `TestParse`: 10 cases from section 5.1 (GET, POST with a body, two requests
with extra blank lines, CRLF, empty input, and five errors, each checked for its line number), plus
`TestParseStopsWhenTheCallerBreaks`. 27 subtests pass; committed as the CSIC parser.

**Step 1.6, golden test: prepared.** Claude wrote `internal/parse/csic/testdata/sample.txt`: 7 requests in
CSIC's layout, invented (a made-up `/shop` app, no dataset rows): plain GETs, an encoded SQL injection, an encoded
XSS, a POST and a PUT with bodies (the PUT with a lowercase `content-length`, to exercise `EqualFold`), and a
traversal path. Two findings from the scratch run shaped the test: `encoding/json` escapes `&`, `<` and `>` as
`\u0026`, `\u003c` and `\u003e` by default, which makes every query unreadable, so the test uses a
`json.Encoder` with `SetEscapeHTML(false)`; and `Label` would print as `2`, so `schema.Label` gets a
`MarshalText` method (not in the plan; five lines) and prints as `"attack"`. Checked the other way: a parser
change that keeps the host in the path makes the golden test fail. Ivan typed `MarshalText` and the test,
generated the golden file with `-update` and reviewed it; it's identical to the scratch run's.

**Step 1.7, SR-BH parser** (Claude). `internal/parse/srbh`: `encoding/csv` with `ReuseRecord`, columns looked
up by header name, the 13 attack columns discovered from the header (`<code> - <name>` after `000 - Normal`),
labels strictly `0`/`1`, `AttackType` as the CAPEC codes joined by `;`. A golden test on 7 invented rows under
the real header (documentation IPs only) and a 9-case error table. Three findings from the real file, now in
`docs/datasets.md`:
- **2 empty rows** (lines 14,412 and 163,886): only `000 - Normal` = 1, every request field empty. The plan
  had no rule for them. Choice: the parser stays faithful and returns them with zero values (no time, no method,
  empty path), because a parse error would block the whole file and silently skipping breaks the count rule.
  **P3 drops them** (open question below).
- **477 targets don't start with `/`:** 453 `CONNECT host:port`, 6 absolute URLs (proxy probes), a few
  relative attack targets, and the 2 empty rows. Kept exactly as written; unlike CSIC, no host is stripped,
  because here an absolute target is itself a sign of a proxy probe.
- **Label noise:** 29,945 benign rows contain an obvious attack string once decoded (mostly `etc/passwd`),
  consistent with the WAMM paper's 48,522. Input for the P3 label audit (D22).

Naming lesson for the Go notes: a helper named `flag` clashed with the `flag` package imported by the test
file of the same package (`flag already declared through import of package flag`); renamed to `labelSet`.

**Step 1.9, real-file counts** (Claude). `internal/parse/realdata_test.go` (external package `parse_test`, to
avoid an import cycle) parses every real file and checks the counts of section 5.4 plus the odd rows above.
Skipped under `-short` and when `data/raw` is missing (CI). Everything matches; SR-BH's 907,815 rows parse in
0.56 s, each CSIC file in about 20 ms.

**End of session 1 (2026-12-13).** Done: plan steps 1.1–1.7 and 1.9. Left: **1.8, the Traefik stub** (check
Traefik's access-log field names in its documentation first). The discussion slot was skipped: Ivan had already
drawn the Go/C# parallels for interfaces and errors along the way. Next session starts with 1.8, then session 2
(primer part 2, Ivan's decisions on section 6's open points, then `internal/features`).

**Step 1.8, Traefik stub** (Claude, same evening). Field names checked first in the Traefik v3.8
documentation (rule 6): all six the plan expected exist under those names. `internal/parse/traefik` reads one
JSON object per line into a small struct with `json:"..."` tags (`time.Time` parses the RFC 3339 `StartUTC`
itself), leaves `Label` unknown, and splits `RequestPath` at the first `?`. Tests: 3 invented lines (Juice
Shop-style paths, documentation IPs) and 4 error cases. Two points stay open for P4/P5 (section 5.3).
**Session 1 is complete.**

### 2026-12-14

**Session 2 starts: step 2.1, the decisions.** Before asking, Claude counted how often each proposed extra fires
on the raw files (rough Python counts for the decision only, not a feature implementation, D6):

| Proposed feature | SR-BH benign | SR-BH attack | CSIC benign | CSIC attack |
|---|---|---|---|---|
| `path_suspicious_ext` | 0.23% | 0.43% | 0% | 8.5% |
| `path_dotfile` | 0.01% | 1.09% | 0% | 1.71% |
| `kw_cmd` | 0.43% | 0.04% | ~0% | 0% |
| `path_entropy` (mean) | 4.08 | 4.30 | 3.94 | 3.96 |

`kw_cmd`'s 2,271 "benign" SR-BH hits are Shellshock payloads (`() { :;}; /bin/sleep 15`) labelled normal: more
label noise for the P3 audit. No dataset has a lowercase method. **Ivan kept all four extras and case-sensitive
method matching (D26).**

**Pace:** Ivan asked to combine plan steps to move faster. Steps 2.2–2.9 go out in three batches.

**Whole package verified first.** Claude wrote the complete `internal/features` in a scratch copy (37 features,
decoder, tests, benchmark) and ran it over CSIC and SR-BH: 969,000 requests, **0 NaN or infinite values**,
SR-BH in 2.0 s including parsing, about 1 µs and 6 allocations per request. Means per class already point the
expected way (SR-BH attacks vs benign: `kw_sql` 0.99 vs 0.03, `n_rparen` 0.91 vs 0.03, `pct_count` 6.8 vs 0.8).
Two design changes came out of it (section 6): `Extract` takes only method, path and query, so D7 is enforced
by the compiler, and keywords use an ASCII-only lowercase. The package doc moved to `doc.go` (Claude).

**Batch 1 (steps 2.2–2.3)** (Ivan typed): `SchemaVersion`, `names` and `Names()`, the lenient decoder with
`validEscapes`, and their tests (11 decoder cases, the escape counter, the names check including the copy).
Identical to the verified version; the test file was renamed `feature_test.go` → `features_test.go` (Go names a
test file after the file it tests).

**Batch 2 (steps 2.4–2.6)** (Ivan typed): `Extract` with features 1–26 from two byte histograms, the helpers
(`histogram`, `sum`, `ratio`, `entropy`, `pathDepth`, `paramCount`, `maxValueLen`) and 21 hand-computed
feature checks. Identical to the verified version except `Extract`'s doc comment, which comes with batch 3.
Found while preparing it: a float tolerance check `math.Abs(got-want) > 1e-9` passes silently on NaN (every
comparison with NaN is false), so the test also checks `math.IsNaN`; verified by removing `ratio`'s zero guard,
which then fails the test.

**Batch 3 (steps 2.7–2.9)** (Ivan typed): keywords on an ASCII-only lowercase, the method one-hot, the two
path extras, 14 more feature checks (35 in all), the golden test over 11 invented requests keyed by feature name
(`encoding/json` sorts map keys, so the file is stable; values rounded to 6 decimals because Go may fuse
multiply-add on some CPUs), `TestVectorShape` (length, determinism, no NaN or Inf), and `BenchmarkExtract`.
Everything identical to the verified version, golden file included. **Benchmark** (ml-lab, Ryzen 9 9950X, 8
cores given to the container): 11,335 ns, 5,480 B and 66 allocations per 11 requests, so about **1 µs and 6
allocations per request**; nothing worth optimizing. The golden file shows the spec's known evasions in numbers:
`' OR '1'='1` gets `kw_sql` 0 (caught by `n_squote` 4), `sel%2565ct` gets `kw_sql` 0 but `double_enc_count` 1.
Ivan: "i really like how direct go is, no unnecessary verbosity".

**Step 3.1, `cmd/featurize`** (Claude). `featurize csic|srbh [-in] [-out]`: one `flag.FlagSet` per source,
the CSIC file → (label, source) mapping of section 5.1, a writer stack CSV → gzip → 1 MB buffer → file,
written to a temporary file and renamed at the end (a failed run leaves nothing behind; `CreateTemp` makes
files 0600, so the file is set to 0644), floats as the shortest text that reads back exactly
(`strconv.FormatFloat(x, 'g', -1, 64)`), times as RFC 3339 UTC, unknown labels refused. Checked first: no raw
method, path or query in either dataset contains non-ASCII bytes (so the CSV is plain ASCII); 840 SR-BH paths
need CSV quoting, which `encoding/csv` does. Tests: CLI errors, CSIC and SR-BH end to end on the parsers'
samples, a failed run leaving no file, an unlabelled request refused.

**Step 3.2, real runs** (`reports/results.md`, P2 section). CSIC: 97,065 requests in 0.35 s, 1.8 MB. SR-BH:
907,815 in 3.2 s, 12.7 MB. Two runs are byte-identical. pandas reads both back (45 columns, 0 NaN), **but only
with `keep_default_na=False`**: by default pandas turns empty strings, and values like `NA` or `null`, in the
text columns into NaN. Noted for P3.

