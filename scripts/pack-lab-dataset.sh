#!/usr/bin/env bash
# Pack the lab dataset for the v1.0 GitHub release (P9, D58): the raw captures of every lab run, their feature files and
# the per-request scores of both exported models, with a datasheet and the license.
#
#   scripts/pack-lab-dataset.sh            -> data/release/underattack-lab-dataset-v1.tar.gz, and its SHA-256
#
# Unpack it at the repo root: `tar xzf underattack-lab-dataset-v1.tar.gz` puts the files where `cmd/featurize` and
# `cmd/tailer` read them (data/lab/<run>/, data/processed/). Packing the same files again gives the same bytes: fixed
# order, times and owner, and gzip without a name or time stamp.
#
# Left out on purpose: data/lab/recordings/ (the browser session the trafficgen templates were made from, D43: it
# holds a real browser's details). The privacy check that came before the first publication is in
# docs/phases/P9-wrapup.md.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
runs=(s1 a1 b1 c1 d1 e1 f1 g1 h1 i1 j1)
name="underattack-lab-dataset-v1"
out="data/release/$name.tar.gz"
stamp="2026-12-21 00:00:00Z"

files=()
for run in "${runs[@]}"; do
  [[ -f "data/lab/$run/traefik.log" ]] || { echo "missing data/lab/$run/traefik.log" >&2; exit 1; }
  while IFS= read -r f; do files+=("$f"); done < <(find "data/lab/$run" -type f | sort)
  [[ $run == j1 ]] || files+=("data/processed/lab-$run.features.csv.gz")  # j1 was only replayed, never featurized
  [[ $run == s1 ]] && continue                                               # the smoke run was never scored
  for model in lab-fastai-v3 lab-fastai-v2; do
    f="data/processed/lab-$run.$model.events.csv"
    [[ -f $f ]] && files+=("$f")
  done
done
files+=("data/processed/features.json")
for f in "${files[@]}"; do [[ -f $f ]] || { echo "missing $f" >&2; exit 1; }; done

staging="$(mktemp -d)"
trap 'rm -rf -- "${staging:?}"' EXIT
mkdir -p "$staging/data/lab"
cat > "$staging/data/lab/README.md" <<'EOF'
# underattack lab dataset, v1

HTTP access logs of OWASP Juice Shop on a three-node k3s cluster, December 2026: normal traffic from a traffic
generator and attacks from sqlmap, nikto, ffuf, a login brute force (labelled `hydra`) and an XSS payload replay, each
request labelled by the pod that sent it. Made for the project https://github.com/ivanwe2/underattack; how it was
recorded, the runs, sizes, known gaps and the label method are in that repo's `docs/datasets.md` ("Lab").

Unpack at the root of a clone of the repo; the programs then find the files where they expect them.

| Path | What |
|---|---|
| `data/lab/<run>/traefik.log` | Traefik's JSON access log during the run, as `kubectl logs --prefix --timestamps` wrote it |
| `data/lab/<run>/sources.csv` | the pods that sent traffic: pod, IP, source (the label), start, end |
| `data/lab/<run>/run.json` | capture times, images by digest, completeness (requests each source reported against those captured) |
| `data/lab/<run>/jobs/` | each traffic or attack Job's own log |
| `data/processed/lab-<run>.features.csv.gz` | `go run ./cmd/featurize traefik -run <run>`: 37 features per request, then label, attack type, source, has_body, time, method, path, query |
| `data/processed/lab-<run>.<model>.events.csv` | `go run ./cmd/tailer score -run <run>`: each request's score from the model service |
| `data/processed/features.json` | the feature names in order and the schema version |

Runs: `s1` smoke test; `a1` normal only; `b1`–`f1` normal plus one tool each (sqlmap, nikto, ffuf, login, XSS); `g1` all
five, staggered (the test run); `h1`, `i1` normal only with a changing load; `j1` the live demo (sqlmap, then the login).

Addresses: only the cluster's internal ones (pods in 10.42.0.0/16, the Traefik service in 10.43.0.0/16). The traffic is
synthetic: no real users. Paths contain words and payloads from SecLists (MIT license) and from the tools themselves.

License: CC BY 4.0 (`LICENSE.txt`). Cite as: Ivan Rusev, "underattack lab dataset v1", 2026,
https://github.com/ivanwe2/underattack.
EOF
cat > "$staging/data/lab/LICENSE.txt" <<'EOF'
underattack lab dataset v1, (c) 2026 Ivan Rusev.

Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0).
You may share and adapt it for any purpose, provided you give appropriate credit.
Full license text: https://creativecommons.org/licenses/by/4.0/legalcode
EOF
for f in "${files[@]}"; do
  mkdir -p "$staging/$(dirname "$f")"
  cp -p "$f" "$staging/$f"
done
(cd "$staging" && find data -type f ! -name SHA256SUMS | sort | xargs sha256sum > data/lab/SHA256SUMS)

mkdir -p data/release
tar -C "$staging" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$stamp" --format=gnu -cf - data \
  | gzip -n -9 > "$out"
echo "$out: $(du -h "$out" | cut -f1), $(tar tzf "$out" | grep -vc '/$') files"
sha256sum "$out"
