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
