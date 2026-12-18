# syntax=docker/dockerfile:1
# The model service (P7, D47): ml/src/detector_ml/serve.py with lab-fastai-v3 built in. Built by
# .github/workflows/lab-images.yml; by hand, from the repo root (the context is ml/, filtered by ml/.dockerignore):
#   docker build -f images/model-service/Dockerfile ml
#
# The model is a Python pickle, and loading a pickle runs code from it. So it is fetched by exact SHA-256: a replaced or
# damaged file fails the build. A new model means a new release, and its URL and checksum here.
# Base images: the same digests as ml/Dockerfile.

FROM ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
ADD --checksum=sha256:af4be1a511a02869e52a86e6548f38bf012b5734a4e49ffae56f7dd514571a1f \
    https://github.com/ivanwe2/underattack/releases/download/model-lab-fastai-v3/lab-fastai-v3.tar.gz /tmp/model.tar.gz
RUN mkdir /model && tar -xzf /tmp/model.tar.gz -C /model
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app/ml
# The dependencies first, in their own layer: rebuilt when the lock changes, not on every code change.
# The CPU build of PyTorch: same scores as the GPU build (measured, P7 plan section 3), a fraction of the size.
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-install-project --no-default-groups --group cpu --group serve
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-default-groups --group cpu --group serve

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN useradd --no-create-home --uid 10001 serve
WORKDIR /app/ml
COPY --from=build /app/ml /app/ml
COPY --from=build /model /model
# MPLCONFIGDIR: fastai imports matplotlib, which wants a writable folder; /tmp is the only one in the cluster.
ENV PATH="/app/ml/.venv/bin:$PATH" \
    MODEL_DIR=/model \
    MPLCONFIGDIR=/tmp/matplotlib \
    PYTHONUNBUFFERED=1
# Numeric, so the restricted Pod Security profile can check runAsNonRoot.
USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["python", "-m", "detector_ml.serve"]
