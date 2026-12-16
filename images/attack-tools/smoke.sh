#!/bin/sh
# Smoke test for the attack-tools image, run by lab-images.yml before the push: every tool starts, as the
# image's non-root user. Nothing is scanned: no tool gets a target.
#   sh images/attack-tools/smoke.sh <image>
set -eu
image="$1"
user="$(docker inspect --format '{{.Config.User}}' "$image")"
echo "image user: $user"
[ "$user" = "10001:10001" ]
docker run --rm "$image" sh -euc '
  id; echo "HOME=$HOME"
  cat /versions.txt
  sqlmap --version
  nikto -Version | head -5
  ffuf -V
  hydra -h | head -1
  curl --version | head -1
  perl -MJSON -MXML::Writer -MXML::LibXML -MNet::SSLeay -MIO::Socket::SSL -e "print qq(Perl modules for nikto: ok\n)"
  wc -l /lists/*
'
