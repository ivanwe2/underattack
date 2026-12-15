# syntax=docker/dockerfile:1
# The training image (D14, P3 step 3.3): `python -m detector_ml.train` in a container, so the same image can run as
# a Kubernetes GPU Job later. Built by hand in GitHub Actions (.github/workflows/train-image.yml); pushing to a
# registry comes in P7. Build from the repository root:
#
#   docker build -t underattack-train --build-arg GIT_COMMIT="$(git rev-parse HEAD)" ml/
#   docker run --rm --gpus all --user "$(id -u):$(id -g)" \
#     -v "$PWD/data:/app/data:ro" -v "$PWD/models:/app/models" underattack-train --config configs/lab-forest.toml
#
# Data and models are mounted, never built in (no datasets or models in images either). The torch build is picked
# like in pyproject.toml: --build-arg TORCH=cu132 (the default; needs the host's NVIDIA driver and container
# toolkit) or TORCH=cpu (much smaller). The CUDA libraries come in torch's own wheels, so the base is plain Python.
#
# Base images are pinned by digest as well as by tag: a tag can be moved, a digest can't. Checked 2026-12-15:
# uv 0.13.15 (latest), Python 3.12.16 (as in ml-lab) on Debian 13 (trixie).

ARG TORCH=cu132

FROM ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
# Bytecode compiled at build time (faster start); files copied out of the cache mount, not hard-linked;
# the image's Python, never a downloaded one.
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app/ml
ARG TORCH
# The dependencies first, in their own layer: rebuilt when the lock changes, not on every code change.
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-install-project --no-default-groups --group "$TORCH"
# Then the code. The project is installed editable (uv's default), so data.REPO resolves to /app, where the data
# and models folders are mounted.
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-default-groups --group "$TORCH"

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
# A fixed non-root user; `docker run --user` can override it so that written models belong to the caller.
RUN useradd --create-home --uid 10001 trainer
WORKDIR /app/ml
COPY --from=build /app/ml /app/ml
COPY configs ./configs
# There is no .git in the image: meta.json gets the commit from this build argument (train._git).
ARG GIT_COMMIT=""
# MPLCONFIGDIR: fastai imports matplotlib, which wants a writable config folder and a home may not exist.
ENV PATH="/app/ml/.venv/bin:$PATH" \
    UNDERATTACK_GIT_COMMIT=$GIT_COMMIT \
    MPLCONFIGDIR=/tmp/matplotlib \
    PYTHONUNBUFFERED=1
USER 10001
ENTRYPOINT ["python", "-m", "detector_ml.train"]
CMD ["--help"]
