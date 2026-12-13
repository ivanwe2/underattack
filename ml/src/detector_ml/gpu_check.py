"""GPU check: prove that CUDA, cuBLAS and fastai work on every visible GPU.

Run on the GPU machine after any driver, CUDA or torch change (P0 step 5):

    cd ml && uv run --extra cu132 python -m detector_ml.gpu_check

Free the GPUs first (unload the LLM container's model). Exits 1 if any check fails.
"""

from __future__ import annotations

import sys
import time

import torch

N = 4096  # matrix size for the matmul checks
# Relative error limits against the CPU fp32 result. bf16 keeps 8 bits of mantissa,
# so about 2-3 correct decimal digits; fp32 on the GPU should agree almost exactly.
MAX_REL_ERR = {torch.float32: 1e-4, torch.bfloat16: 2e-2}

# fastai check: 3 epochs at lr 1e-2. One epoch at fastai's default lr (1e-3) reached only
# about 0.87 in the first run, too little training rather than a GPU problem.
EPOCHS, LR, MIN_ACC = 3, 1e-2, 0.95

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  [{'ok' if ok else 'FAIL'}] {what}")
    if not ok:
        failures.append(what)


def rel_err(got: torch.Tensor, want: torch.Tensor) -> float:
    return (torch.linalg.norm(got.float().cpu() - want) / torch.linalg.norm(want)).item()


def matmul_checks(dev: torch.device, a: torch.Tensor, b: torch.Tensor, want: torch.Tensor) -> None:
    for dtype in (torch.float32, torch.bfloat16):
        ag, bg = a.to(dev, dtype), b.to(dev, dtype)
        got = ag @ bg
        torch.cuda.synchronize(dev)
        err = rel_err(got, want)
        check(err < MAX_REL_ERR[dtype], f"{dev} {str(dtype)[6:]:8} matmul, rel. error {err:.2e} (limit {MAX_REL_ERR[dtype]:.0e})")

        reps = 20
        torch.cuda.synchronize(dev)
        t0 = time.perf_counter()
        for _ in range(reps):
            ag @ bg
        torch.cuda.synchronize(dev)
        secs = (time.perf_counter() - t0) / reps
        print(f"         {2 * N**3 / secs / 1e12:6.1f} TFLOP/s")


def fastai_check(dev: torch.device) -> None:
    """A short tabular_learner run on random data whose label is a fixed function of the inputs.

    The label has no noise, so a working training loop gets close to 100% validation accuracy,
    far above always guessing the majority class.
    """
    import numpy as np
    import pandas as pd
    from fastai.tabular.all import (
        Categorify, CategoryBlock, FillMissing, Normalize, RandomSplitter, TabularDataLoaders, accuracy,
        set_seed, tabular_learner,
    )

    rng = np.random.default_rng(0)
    n = 20_000
    df = pd.DataFrame({
        "x1": rng.normal(size=n),
        "x2": rng.normal(size=n),
        "method": rng.choice(["GET", "POST", "PUT"], size=n),
    })
    df["label"] = np.where(df.x1 + 0.5 * df.x2 + (df.method == "POST") > 0.5, "attack", "benign")

    # from_df ignores valid_pct= and seed= (fastai 2.8.12: it calls an unseeded RandomSplitter() and
    # silently drops both arguments), so pass the validation rows explicitly. Lessons learned L5.
    _, valid_idx = RandomSplitter(valid_pct=0.2, seed=0)(df)
    set_seed(0)  # same model initialization and batch order on every run
    dls = TabularDataLoaders.from_df(
        df, y_names="label", y_block=CategoryBlock(), cat_names=["method"], cont_names=["x1", "x2"],
        procs=[Categorify, FillMissing, Normalize], valid_idx=valid_idx, bs=512, device=dev,
    )
    learn = tabular_learner(dls, metrics=accuracy)
    with learn.no_bar(), learn.no_logging():
        learn.fit_one_cycle(EPOCHS, LR)
        acc = learn.validate()[1]
    on_dev = next(learn.model.parameters()).device
    baseline = dls.valid_ds.items["label"].value_counts(normalize=True).max()
    check(on_dev == dev, f"{dev} fastai model parameters on {on_dev}")
    check(acc > MIN_ACC, f"{dev} fastai {EPOCHS} epochs, validation accuracy {acc:.3f} "
                         f"(limit {MIN_ACC}; majority-class baseline {baseline:.3f})")


def main() -> int:
    print(f"torch {torch.__version__}, CUDA {torch.version.cuda}, cuDNN {torch.backends.cudnn.version()}")
    check(torch.cuda.is_available(), "torch.cuda.is_available()")
    if not torch.cuda.is_available():
        return 1
    archs = torch.cuda.get_arch_list()
    check("sm_120" in archs, f"wheel built for sm_120 (arch list: {' '.join(archs)})")

    count = torch.cuda.device_count()
    check(count >= 1, f"{count} GPU(s) visible")
    for i in range(count):
        p = torch.cuda.get_device_properties(i)
        free, total = torch.cuda.mem_get_info(i)
        print(f"  cuda:{i} {p.name}, compute capability {p.major}.{p.minor}, "
              f"{total / 2**30:.1f} GiB, {free / 2**30:.1f} GiB free")

    torch.manual_seed(0)
    a, b = torch.randn(N, N), torch.randn(N, N)
    want = a @ b  # CPU fp32 reference

    for i in range(count):
        print(f"\nmatmul {N}x{N} on cuda:{i}")
        matmul_checks(torch.device("cuda", i), a, b, want)

    if count >= 2:
        print("\ncopy between GPUs")
        print(f"  peer access 0->1: {torch.cuda.can_device_access_peer(0, 1)}")
        x = torch.randn(N, N, device="cuda:0")
        y = x.to("cuda:1")
        check(torch.equal(x.cpu(), y.cpu()), "cuda:0 -> cuda:1 copy is exact")

    for i in range(count):
        print(f"\nfastai on cuda:{i}")
        fastai_check(torch.device("cuda", i))

    for i in range(count):
        print(f"\ncuda:{i} peak memory allocated by this run: {torch.cuda.max_memory_allocated(i) / 2**20:.0f} MiB")

    print(f"\n{'ALL CHECKS PASSED' if not failures else f'{len(failures)} CHECK(S) FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
