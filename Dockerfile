# The base image is part of the supply chain too: pinned by digest, updated deliberately.
# python:3.12-slim (linux/amd64+arm64 index), 2026-12-27.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

# git: clone and push the ledger. gnupg: verify OpenPGP signatures.
# curl + ca-certificates: download the pinned tool below. tini: reap subprocesses.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git gnupg curl ca-certificates tini \
 && rm -rf /var/lib/apt/lists/*

# Pinned by version and verified by its published checksum before installation.
ARG COSIGN_VERSION=v3.1.7
ARG COSIGN_SHA256=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
RUN curl -fsSL -o /usr/local/bin/cosign \
      "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64" \
 && echo "${COSIGN_SHA256}  /usr/local/bin/cosign" | sha256sum -c - \
 && chmod 0755 /usr/local/bin/cosign

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY common/ common/
COPY scripts/ scripts/
COPY run.sh ./
RUN chmod 0755 run.sh

# Observer version recorded in every cycle (overridable at runtime with OBSERVER_VERSION).
ARG OBSERVER_VERSION=unknown
ENV OBSERVER_VERSION=${OBSERVER_VERSION}

# Unprivileged user. Secrets (pull secret, GitHub App key) and the ledger working directory are
# mounted at runtime and never baked into the image.
RUN useradd --create-home --uid 1000 observer
USER observer
WORKDIR /home/observer

# Secrets and the ledger are passed by the runtime, e.g.:
#   -e LEDGER_GIT_URL=... -e GITHUB_TOKEN=... -e PULL_SECRET_FILE=/secrets/pull-secret.json \
#   -v $PWD/ledger:/ledger -v $PWD/pull-secret.json:/secrets/pull-secret.json:ro
ENV LEDGER=/ledger LOG_DIR=/tmp/observer-logs
ENTRYPOINT ["tini", "--", "/app/run.sh"]
