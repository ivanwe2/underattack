"""Smoke tests: the environment installs and the core libraries work on CPU.

They don't touch the GPU, so they pass in CI (CPU wheels) and in ml-lab (CUDA wheels) alike.
The GPU itself is checked by hand in P0 step 5.
"""

import detector_ml


def test_package_imports():
    assert detector_ml.__doc__


def test_torch_runs_on_cpu():
    import torch

    torch.manual_seed(0)
    a = torch.ones(2, 3)
    b = torch.ones(3, 4)
    assert (a @ b).tolist() == [[3.0] * 4] * 2


def test_fastai_tabular_imports():
    from fastai.tabular.all import TabularPandas, tabular_learner

    assert callable(tabular_learner)
    assert TabularPandas is not None
