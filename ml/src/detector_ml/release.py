"""Pack a trained model for a GitHub release (P7, D47): the archive the model service's image is built from.

    uv run python -m detector_ml.release ../models/lab-fastai-v3 --out ../dist

1. Scores the known requests and stores them next to the model (serve.KNOWN_FILE), for the service's self-check.
   Their vectors are Go's: internal/features/testdata/vectors.golden.json, which a Go test keeps up to date.
2. Writes <name>.tar.gz with the bundle's files, and prints its SHA-256. Packing the same bundle again gives the same
   bytes (fixed times and owner), so the checksum identifies the model and not the moment it was packed.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import tarfile
from pathlib import Path

import numpy as np

from detector_ml import bundle, data, serve

GOLDEN = data.REPO / "internal" / "features" / "testdata" / "vectors.golden.json"


def known_requests(model: bundle.Bundle, golden: Path = GOLDEN) -> list[dict]:
    """Go's known vectors in the model's feature order, with the model's score for each."""
    vectors = []
    for by_name in json.loads(golden.read_text()):
        if set(by_name) != set(model.names):
            raise data.SchemaError(f"{golden.name} and the model have different features")
        vectors.append([by_name[n] for n in model.names])
    return [{"vector": v, "p_attack": float(p)} for v, p in zip(vectors, model.scores(np.array(vectors)))]


def pack(folder: Path, out: Path) -> tuple[Path, str]:
    """Write <out>/<folder name>.tar.gz and return it with its SHA-256."""
    out.mkdir(parents=True, exist_ok=True)
    archive = out / f"{folder.name}.tar.gz"
    with open(archive, "wb") as raw, gzip.GzipFile("", "wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for file in sorted(folder.iterdir()):
            entry = tar.gettarinfo(file, arcname=file.name)
            entry.mtime, entry.mode, entry.uid, entry.gid, entry.uname, entry.gname = 0, 0o644, 0, 0, "", ""
            with open(file, "rb") as f:
                tar.addfile(entry, f)
    return archive, hashlib.sha256(archive.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("folder", type=Path, help="the bundle, e.g. ../models/lab-fastai-v3")
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args(argv)
    model = bundle.load(a.folder)
    known = known_requests(model)
    (a.folder / serve.KNOWN_FILE).write_text(json.dumps(known) + "\n")
    serve.self_check(bundle.load(a.folder), known)
    archive, digest = pack(a.folder, a.out)
    print(f"{archive} ({archive.stat().st_size / 1e6:.2f} MB)\nsha256 {digest}")


if __name__ == "__main__":
    main()
