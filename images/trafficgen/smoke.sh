#!/bin/sh
# Smoke test for the trafficgen image, run by lab-images.yml before the push: sh images/trafficgen/smoke.sh <image>
set -eu
image="$1"
user="$(docker inspect --format '{{.Config.User}}' "$image")"
echo "image user: $user"
[ "$user" = "65532:65532" ]
docker run --rm "$image" -h # prints the flags and exits 0
