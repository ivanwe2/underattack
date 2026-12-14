# Features (schema v1)

The per-request model sees 37 numbers per HTTP request, computed from the **method, path and query only** (D7).
This page defines each of them. The Go package `internal/features` is the only implementation (D6): offline,
`cmd/featurize` writes them for training; online, `cmd/tailer` (P8) computes them from Traefik logs with the
same code. Decided in P2 (D26); design notes and measurements in `docs/phases/P2-featurizer.md`.

## Contract

- **Version:** `features.SchemaVersion` = `"1"`. Any change to a name, the order or a definition bumps it.
  The model stores the version, and the model service (P7) refuses vectors of another version.
- **Order:** `features.Names()`, also written to `data/processed/features.json`:
  `{"schema_version": "1", "names": [...]}`. Training (P3) selects its columns from that file, never from the
  CSV header, so a metadata column can't slip into the features.
- **API:** `features.Extract(method, path, query string) []float64`. The signature takes only the three D7
  fields, so the compiler guarantees that no other field (status, client, label, body...) reaches a feature.
- **Never features:** time, client IP, response status, `HasBody`, the label, the attack type, the source, the
  request body, and every header including User-Agent (D7, D8, D25).

## Decoding

Path and query are percent-decoded **once**, by a lenient decoder that never fails:
- `%XX` with two hex digits becomes that byte. Any other `%` stays as it is and counts as a broken escape.
- `+` becomes a space in the query (form encoding), but stays `+` in the path.
- `P` and `Q` below are the decoded path and query. Counts run on `P` and `Q` separately and are summed, so a
  keyword never matches across the path/query boundary.
- **Everything counts bytes, not characters.** Decoded URLs can hold any byte (CSIC writes Spanish in Latin-1,
  `A%F1adir`), and reading them as UTF-8 would change the counts. Keywords match on a copy where only `A`–`Z`
  are lowercased (`strings.ToLower` would rewrite invalid UTF-8 and map the Kelvin sign `K` to `k`).

## The features

| # | Name | Definition | Attack it targets |
|---|---|---|---|
| 1 | `path_len` | bytes in the raw path | long paths: overflows, traversal chains |
| 2 | `query_len` | bytes in the raw query | payloads live in the query |
| 3 | `path_depth` | non-empty segments of `P` split on `/` | traversal, deep scanner probes |
| 4 | `param_count` | non-empty `&`-separated pieces of the raw query | parameter pollution, fuzzing |
| 5 | `max_value_len` | longest decoded parameter value (after the first `=`, or the whole piece if it has none); 0 without a query | a payload in one parameter |
| 6 | `pct_count` | valid `%XX` sequences in the raw path and query | obfuscation by encoding |
| 7 | `double_enc_count` | valid `%XX` still in `P` and `Q` after one decode (`%2527` → `%27`) | double-encoding evasion |
| 8 | `bad_escape_count` | `%` not followed by two hex digits, in the raw path and query | fuzzers, malformed input |
| 9 | `non_ascii_count` | bytes ≥ 0x80 in `P` and `Q` | binary payloads, overflows, odd encodings |
| 10 | `digit_ratio` | digits / bytes of `P`+`Q` (0 if empty) | numeric injection, encoded payloads |
| 11 | `upper_ratio` | `A`–`Z` / bytes (0 if empty) | case-mixing evasion (`UnIoN`) |
| 12 | `special_ratio` | non-alphanumeric bytes / bytes (0 if empty) | payloads are punctuation-heavy |
| 13 | `n_squote` | `'` in `P` and `Q` | SQL string breaks |
| 14 | `n_dquote` | `"` | SQL and HTML attribute breaks |
| 15 | `n_lt` | `<` | HTML tags (XSS) |
| 16 | `n_gt` | `>` | HTML tags (XSS) |
| 17 | `n_semicolon` | `;` | stacked queries, command chaining |
| 18 | `n_lparen` | `(` | function calls (`sleep(`, `alert(`) |
| 19 | `n_rparen` | `)` | function calls |
| 20 | `n_percent` | `%` left after one decode | double encoding, broken escapes |
| 21 | `n_eq` | `=` | `or 1=1` style comparisons (beyond one per parameter) |
| 22 | `n_amp` | `&` | extra parameters, encoded separators |
| 23 | `n_pipe` | `\|` | command chaining |
| 24 | `n_backtick` | `` ` `` | shell command substitution |
| 25 | `query_entropy` | Shannon entropy of `Q`'s bytes, bits per byte (0 if empty) | encoded or random payloads |
| 26 | `path_entropy` | the same for `P` | random scanner paths |
| 27 | `kw_sql` | occurrences of `union`, `select`, `or 1=1`, `sleep(`, `--`, `/*` | SQL injection |
| 28 | `kw_xss` | `<script`, `onerror=`, `javascript:`, `<iframe` | XSS |
| 29 | `kw_traversal` | `../`, `/etc/passwd`, `win.ini` | path traversal, file disclosure |
| 30 | `kw_cmd` | `$(`, `/bin/`, `cmd.exe`, `wget`, `curl` | OS command injection |
| 31 | `method_get` | 1 if the method is exactly `GET` | |
| 32 | `method_post` | exactly `POST` | |
| 33 | `method_put` | exactly `PUT` | method shortcuts (all 397 CSIC PUTs are attacks) |
| 34 | `method_delete` | exactly `DELETE` | |
| 35 | `method_other` | any other method, including lowercase (`get`) and empty | verb tampering, WebDAV probes, `CONNECT` |
| 36 | `path_suspicious_ext` | 1 if the last path segment ends in `.bak .old .orig .swp .inc .sql .log .conf .cfg .ini .env .sh .tar .gz .zip` | scanners probing for leftover files |
| 37 | `path_dotfile` | 1 if a segment of `P` starts with `.` and isn't `.` or `..` (`/.env`, `/.git/config`) | the same |

Method matching is case-sensitive on purpose (D26): no dataset has a lowercase method, and live, an unusual
casing is itself a signal.

## What the features look like on the data

Means per class from the first full run (2026-12-14). They point the expected way before any training:

| Feature | CSIC benign | CSIC attack | SR-BH benign | SR-BH attack |
|---|---|---|---|---|
| `query_len` | 20.3 | 47.1 | 1.6 | 3.6 |
| `pct_count` | 0.27 | 1.90 | 0.78 | 6.83 |
| `double_enc_count` | 0 | 0.57 | 0 | 0.21 |
| `n_squote` | 0.001 | 0.21 | 0.05 | 0.47 |
| `n_rparen` | 0 | 0.03 | 0.03 | 0.91 |
| `kw_sql` | 0 | 0.06 | 0.03 | 0.99 |
| `kw_traversal` | 0 | 0.004 | 0.06 | 0.44 |
| `path_suspicious_ext` | 0 | 0.085 | 0.002 | 0.004 |

`kw_cmd` fires on 2,271 SR-BH rows labelled benign: they are Shellshock payloads (`() { :;}; /bin/sleep 15`),
mislabelled in the dataset (`docs/datasets.md`; P3 label audit).

## Known evasions

Hand-written features have blind spots, and an attacker who knows them can avoid them. Each row was checked against the
code (2026-12-14); most are still caught by another feature, which is why the model combines many weak signals:

| Evasion | What happens | What still catches it |
|---|---|---|
| `' OR '1'='1` | `kw_sql` 0: the keyword is `or 1=1`, without quotes | `n_squote` 4, `n_eq` 2 |
| `UN/**/ION SELECT` | `union` doesn't match | `kw_sql` still 2, from `/*` and `select` |
| `uni%0bon` (a control byte inside the keyword) | no keyword match | `special_ratio`, `pct_count` |
| `sel%2565ct` (double encoding) | decoded once to `sel%65ct`, so no `select` | `double_enc_count` 1, `n_percent` |
| `..\..\boot.ini` (Windows separators) | `kw_traversal` 0: `../` doesn't match `..\` | `path_suspicious_ext` 1 (`.ini`), `special_ratio`; `..\` is a candidate for v2 |
| attack in a POST body | invisible: access logs hold no bodies (D7, D25) | out of scope; measured in P3 |

## Output files

`go run ./cmd/featurize csic` and `go run ./cmd/featurize srbh` (from the repository root) write
`data/processed/<source>.features.csv.gz`: a header, then one row per request with the 37 features in order,
then `label` (0/1), `attack_type`, `source`, `has_body` (0/1), `time` (RFC 3339 UTC, empty if unknown), and the
raw `method`, `path` and `query`. Floats are written as the shortest text that reads back exactly. Read them
in pandas with `keep_default_na=False`, or empty strings in the text columns become NaN.

## Tests

`internal/features`: a table test per feature on hand-computed examples, a golden file with the whole vector of
11 invented requests (`testdata/vectors.golden.json`, by feature name), a shape test (37 values, deterministic,
no NaN or infinity), and `BenchmarkExtract` (about 1 µs and 6 allocations per request).
