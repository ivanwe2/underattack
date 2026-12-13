# Notebooks

Exploration and course exercises (P1 and later). Rules:
- **Thin:** code that other steps reuse moves into `src/detector_ml/`. Features are never computed here (D6).
- **Kernel:** `ml/.venv` (VS Code: "Select Kernel" → Python Environments → `.venv`). Run `uv sync` first.
- **Outputs are committed**, so GitHub shows results without running anything. Keep them small: no
  full DataFrame dumps, no huge plots. Restart and run top to bottom before committing, so the outputs
  match the code.
- **Nothing machine-specific in outputs:** no absolute paths, hostnames or IPs (print paths relative to the
  repo). A traceback contains absolute paths: clear error outputs before committing.
- **Splits are explicit** (`valid_idx` / `splits=`), never `from_df(valid_pct=..., seed=...)` (L5).
- **One notebook run at a time** in ml-lab: a full run of `01_warmup` peaks near 6 GB of the 8 (L9). Close a
  notebook tab (Don't Save) when you're done, so its kernel stops.
- **Headless run** (from `ml/`), which is how the committed outputs are produced:
  `uv run --with nbclient jupyter execute --inplace --timeout=1800 notebooks/01_warmup.ipynb`.
  It records start and end timestamps per cell; strip them (`metadata.execution`) before committing, so a
  diff shows only real changes.
