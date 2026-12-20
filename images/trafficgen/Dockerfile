# trafficgen, the benign traffic generator (P5, D42). Built by .github/workflows/lab-images.yml from the
# repo root, because it needs go.mod and cmd/trafficgen:
#   docker build -f images/trafficgen/Dockerfile .
# A static Go binary on distroless: no shell and no package manager, a few MB.

FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
# trafficgen uses the standard library only, but go.mod lists the tailer's dependencies (P8), and the go command
# wants their checksums to load the module.
COPY go.mod go.sum ./
COPY cmd/trafficgen/ ./cmd/trafficgen/
# CGO_ENABLED=0: a static binary that needs no C library, so it runs on distroless/static.
# -trimpath keeps local paths out of the binary; -s -w drop the debug symbols.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/trafficgen ./cmd/trafficgen

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/trafficgen /trafficgen
# Numeric, so the restricted Pod Security profile can check runAsNonRoot (65532 is distroless's nonroot).
USER 65532:65532
ENTRYPOINT ["/trafficgen"]
