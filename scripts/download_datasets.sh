#!/usr/bin/env bash
# Download the public training datasets into data/raw/ and verify their SHA-256 checksums.
#
#   scripts/download_datasets.sh            download what's missing, verify everything
#   scripts/download_datasets.sh --verify   only verify files already on disk
#
# Run from anywhere; paths are relative to the repo root. About 1 GB in total.
# Sources, versions, licenses and citations: docs/datasets.md.
#
# Every URL is pinned (a Git commit, a fixed Dataverse file id or a Zenodo record) where the source allows it;
# either way a changed file fails the checksum check. The SHA-256 values were recorded on 2026-12-13 after checking
# each file against what its source publishes (Dataverse and Zenodo MD5, GitHub blob hashes) and,
# where one exists, against an independent copy (P0 step 6, P1 step 0d). The corrected CIC-IDS2017 and
# UWF-ZeekData24 publish no checksums: their SHA-256 is our record of the first download (P1, D23).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
raw="$repo_root/data/raw"

NSL="https://raw.githubusercontent.com/Jehuty4949/NSL_KDD/27bbbdf5c5cccf9970b8b6037a0f19dc09c5a0a9"
CSIC="https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets/csic_2010"
SRBH="https://dataverse.harvard.edu/api/access/datafile"
MODSEC="https://zenodo.org/api/records/17178461/files"
CIC="https://intrusion-detection.distrinet-research.be/CNS2022/Datasets"
UWF="https://datasets.uwf.edu/data/UWF-ZeekData24/parquet"

# path under data/raw | SHA-256 | URL
files=(
  "nsl-kdd/KDDTrain+.txt|1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95|$NSL/KDDTrain%2B.txt"
  "nsl-kdd/KDDTest+.txt|fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84|$NSL/KDDTest%2B.txt"
  "csic2010/normalTrafficTraining.txt|d51de812d9201ef2b173b6ae3e3e740c309047ac85545c06c51d6fb1ddbc1e63|$CSIC/normalTrafficTraining.txt"
  "csic2010/normalTrafficTest.txt|f05dfc312d5d14fd1ed8371de27a9e4deab3dc09265f5d7f9df2643df8385089|$CSIC/normalTrafficTest.txt"
  "csic2010/anomalousTrafficTest.txt|12fa4f0d496ceb859bb2652abf7f0f0ed8c59e1d9ce501b8a9a0ef38a625c046|$CSIC/anomalousTrafficTest.txt"
  "srbh2020/data_capec_multilabel.csv|9c73c90ce6564ae48b14f7179cd864d037a6a130ef69c68c1626ec5d7ce4a910|$SRBH/6319496"
  "modsec-30day/owasp.zip|3c4c976f58cd2da61a543a237ede770529ceee59cdb09295a5998d420a8b30b8|$MODSEC/owasp.zip/content"
  "cicids2017-improved/CICIDS2017_improved.zip|97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883|$CIC/CICIDS2017_improved.zip"
  "uwf-zeekdata24/parquet/2024-02-25_2024-03-03.parquet|4d833656b31d4d360691c2178c5c4d1b3c31f01db12c59f6779a08d55e5f0cc7|$UWF/2024-02-25%20-%202024-03-03/part-00000-8b838a85-76eb-4896-a0b6-2fc425e828c2-c000.snappy.parquet"
  "uwf-zeekdata24/parquet/2024-03-03_2024-03-10.parquet|5a085f2749556f2c711af6f9c2bca9d43b3f19bb43696ef9194869f4ea69eb21|$UWF/2024-03-03%20-%202024-03-10/part-00000-0955ed97-8460-41bd-872a-7375a7f0207e-c000.snappy.parquet"
  "uwf-zeekdata24/parquet/2024-03-10_2024-03-17.parquet|47bceaf2dd16aee21bd774513fa4549616c066bbe4a20e42f55378f688d9b414|$UWF/2024-03-10%20-%202024-03-17/part-00000-071774ae-97f3-4f31-9700-8bfcdf41305a-c000.snappy.parquet"
  "uwf-zeekdata24/parquet/2024-03-17_2024-03-24.parquet|97dda852f7240375ec76afcfc96964b4edcda3516ebc0f45a9cd92ae60319f63|$UWF/2024-03-17%20-%202024-03-24/part-00000-5f556208-a1fc-40a1-9cc2-a4e24c76aeb3-c000.snappy.parquet"
  "uwf-zeekdata24/parquet/2024-03-24_2024-03-31.parquet|f7e557a250502782c60b10b955e6d87724730be519006ce30418511bc5ecf512|$UWF/2024-03-24%20-%202024-03-31/part-00000-ea3a47a3-0973-4d6b-a3a2-8dd441ee7901-c000.snappy.parquet"
  "uwf-zeekdata24/parquet/2024-10-27_2024-11-03.parquet|cadcaf2084ab599d31a530a8cd5f93e010804b9e91ca1e3f8f2631a45ece2575|$UWF/2024-10-27%20-%202024-11-03/part-00000-69700ccb-c1c1-4763-beb7-cd0f1a61c268-c000.snappy.parquet"
  "uwf-zeekdata24/parquet/2024-11-03_2024-11-10.parquet|0a61b52c3527e6e2e2a5f277778752d89a8ab2bb03147da5aee5d923055ccb7a|$UWF/2024-11-03%20-%202024-11-10/part-00000-f078acc1-ab56-40a6-a6e1-99d780645c57-c000.snappy.parquet"
)

verify_only=false
case "${1:-}" in
  "") ;;
  --verify) verify_only=true ;;
  -h | --help) sed -n '2,6p' "$0"; exit 0 ;;
  *) echo "unknown argument: $1 (try --help)" >&2; exit 2 ;;
esac

# sha256_ok FILE EXPECTED: true if FILE exists and its SHA-256 is EXPECTED.
sha256_ok() {
  [[ -f "$1" ]] && [[ "$(sha256sum "$1" | cut -d' ' -f1)" == "$2" ]]
}

failed=0
for entry in "${files[@]}"; do
  IFS='|' read -r rel sha url <<<"$entry"
  dest="$raw/$rel"

  if sha256_ok "$dest" "$sha"; then
    echo "ok        $rel"
    continue
  fi
  if $verify_only; then
    if [[ -f "$dest" ]]; then echo "MISMATCH  $rel"; else echo "MISSING   $rel"; fi
    failed=1
    continue
  fi

  echo "download  $rel"
  mkdir -p "$(dirname "$dest")"
  # Download to .part and rename only after the checksum matches, so a broken or tampered
  # download never looks like a finished file.
  curl --fail --location --silent --show-error --retry 3 --output "$dest.part" "$url"
  if sha256_ok "$dest.part" "$sha"; then
    mv "$dest.part" "$dest"
    echo "ok        $rel"
  else
    echo "MISMATCH  $rel: SHA-256 is $(sha256sum "$dest.part" | cut -d' ' -f1), expected $sha" >&2
    echo "          kept as $dest.part for inspection" >&2
    failed=1
  fi
done

if [[ $failed -ne 0 ]]; then
  echo "Some files are missing or don't match their checksums." >&2
  exit 1
fi
echo "All datasets present and verified."
