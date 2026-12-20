#!/bin/sh
# Smoke test for the tailer image, run by lab-images.yml before the push: sh images/tailer/smoke.sh <image>
set -eu
image="$1"
user="$(docker inspect --format '{{.Config.User}}' "$image")"
echo "image user: $user"
[ "$user" = "65532:65532" ]
docker run --rm "$image" -h # prints the subcommands and exits 0
docker run --rm "$image" live -h # prints live mode's flags and exits 0
# Live mode without its window models is a usage error (exit code 2), before it tries to reach Kubernetes.
set +e
docker run --rm "$image" live
code=$?
set -e
echo "live without -models: exit code $code"
[ "$code" -eq 2 ]
