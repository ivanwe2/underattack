# tailer, the detector's second layer (P8, D54). Built by .github/workflows/lab-images.yml from the repo root, because
# it needs go.mod, go.sum, cmd/tailer and internal/:
#   docker build -f images/tailer/Dockerfile .
# A static Go binary on distroless, like trafficgen: no shell and no package manager. The base images are the ones
# trafficgen pins (P5).

FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
# The dependencies first, in their own layer: they change less often than the code.
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ ./internal/
COPY cmd/tailer/ ./cmd/tailer/
# CGO_ENABLED=0: a static binary that needs no C library, so it runs on distroless/static.
# -trimpath keeps local paths out of the binary; -s -w drop the debug symbols.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tailer ./cmd/tailer

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/tailer /tailer
# Numeric, so the restricted Pod Security profile can check runAsNonRoot (65532 is distroless's nonroot).
USER 65532:65532
ENTRYPOINT ["/tailer"]
