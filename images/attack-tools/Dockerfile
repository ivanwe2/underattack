# attack-tools: the lab's attack tools in one image (P5, D40). For the lab only: the Jobs run in the attack-lab
# namespace, whose NetworkPolicy lets them reach Juice Shop on Traefik's lab entry point and nothing else.
#   docker build images/attack-tools
# Upstream releases and wordlists are pinned and checked against their SHA-256 before use. Debian packages
# aren't pinned (Debian drops old versions from its mirror); /versions.txt records what each build got.

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG SQLMAP_VERSION=1.10.12
ARG SQLMAP_SHA256=7a05c99470b7cef521250d7b84b47e52155464555363d3b8cd2986420dbf04fb
ARG NIKTO_VERSION=2.6.1
ARG NIKTO_SHA256=d1ca1acb05d81a5a6f374c0afdd76b33afa0089278631a20673c0210a71d992f
ARG FFUF_VERSION=2.3.0
ARG FFUF_SHA256=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
# SecLists (MIT license): https://github.com/danielmiessler/SecLists
ARG SECLISTS_COMMIT=057ec4cb6694a586a219787b97ad04b1507893f0

# hydra 9.5 from Debian (D40); Python for sqlmap; Perl with the modules nikto's own Dockerfile lists; curl for
# the downloads and for the XSS replay.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl hydra python3 \
      perl libnet-ssleay-perl libio-socket-ssl-perl libjson-perl libxml-writer-perl libxml-libxml-perl \
 && rm -rf /var/lib/apt/lists/*

# sqlmap, nikto and ffuf from their release tags. nikto's update check and data submission are switched off:
# UPDATES=no in its config, and -nocheck on every call (its check contacts the internet at start).
RUN set -eux; cd /tmp; \
    curl -fsSL -o sqlmap.tar.gz "https://github.com/sqlmapproject/sqlmap/archive/refs/tags/${SQLMAP_VERSION}.tar.gz"; \
    echo "${SQLMAP_SHA256}  sqlmap.tar.gz" | sha256sum -c -; \
    mkdir /opt/sqlmap; tar -xzf sqlmap.tar.gz -C /opt/sqlmap --strip-components=1; \
    curl -fsSL -o nikto.tar.gz "https://github.com/sullo/nikto/archive/refs/tags/${NIKTO_VERSION}.tar.gz"; \
    echo "${NIKTO_SHA256}  nikto.tar.gz" | sha256sum -c -; \
    mkdir /opt/nikto; tar -xzf nikto.tar.gz -C /opt/nikto --strip-components=2 "nikto-${NIKTO_VERSION}/program"; \
    sed -i 's/^UPDATES=yes/UPDATES=no/' /opt/nikto/nikto.conf.default; \
    grep -q '^UPDATES=no' /opt/nikto/nikto.conf.default; \
    curl -fsSL -o ffuf.tar.gz "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_amd64.tar.gz"; \
    echo "${FFUF_SHA256}  ffuf.tar.gz" | sha256sum -c -; \
    tar -xzf ffuf.tar.gz -C /usr/local/bin ffuf; \
    rm -f /tmp/*.tar.gz; \
    printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap; \
    printf '#!/bin/sh\nexec perl /opt/nikto/nikto.pl -nocheck "$@"\n' > /usr/local/bin/nikto; \
    chmod 755 /usr/local/bin/sqlmap /usr/local/bin/nikto

# Wordlists for ffuf (paths), hydra (passwords) and the XSS replay (payloads), from one SecLists commit.
RUN set -eux; mkdir /lists; cd /lists; \
    base="https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}"; \
    curl -fsSL -O "$base/Discovery/Web-Content/common.txt"; \
    curl -fsSL -O "$base/Passwords/Common-Credentials/xato-net-10-million-passwords-1000.txt"; \
    curl -fsSL -O "$base/Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt"; \
    printf '%s\n' \
      "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a  common.txt" \
      "6a23e801cac67769788726912d187ae569a681dc1da57f8dac1bcadcf546f33e  xato-net-10-million-passwords-1000.txt" \
      "1b7ec661af015daa7d8d67d3c9032099275e346b503ec8686f8b7df4dca3ca69  XSS-Jhaddix.txt" \
    | sha256sum -c -

# What this build contains; the capture script copies it into each run's folder.
RUN set -eu; { \
      echo "sqlmap ${SQLMAP_VERSION}"; echo "nikto ${NIKTO_VERSION}"; echo "ffuf ${FFUF_VERSION}"; \
      dpkg-query -W -f '${Package} ${Version} (Debian)\n' hydra python3 perl curl; \
      echo "SecLists ${SECLISTS_COMMIT}:"; cd /lists; sha256sum *; \
    } > /versions.txt

# A numeric non-root user for the restricted Pod Security profile; HOME=/tmp, where sqlmap and ffuf keep
# their state.
RUN groupadd --gid 10001 tools && useradd --uid 10001 --gid 10001 --home-dir /tmp --no-create-home \
      --shell /usr/sbin/nologin tools
ENV HOME=/tmp
WORKDIR /tmp
USER 10001:10001
CMD ["cat", "/versions.txt"]
