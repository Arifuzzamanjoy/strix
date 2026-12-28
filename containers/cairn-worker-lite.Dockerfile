# Slim Cairn worker image for benchmarking: node + the `pi` coding-agent CLI the
# Cairn worker runs, nothing else. ~0.5 GB vs the official ~7 GB Kali worker image.
# It has no pentest tooling, so use it for lab/benchmark targets, not real engagements.
#
#   docker build -t cairn-worker-lite:pi -f containers/cairn-worker-lite.Dockerfile containers/
#
# Point the benchmark at it with "cairn_image": "cairn-worker-lite:pi" in bench.json.
#
# Pinned by digest, which fixes Alpine 3.23.4, Node 20.20.2 and npm 10.8.2: a floating
# `node:20-alpine` would change the runtime under a comparison that is meant to be rerunnable.
FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293

# The apk repositories are pinned to the base image's own Alpine branch, so a later base image
# cannot silently bring a different repository set with it. Alpine serves only the current patch
# version of a package on a branch and has no archive of past ones, so these utilities are not
# version-pinned; what decides this worker's behaviour is the `pi` CLI below and the model, and
# that version is pinned.
RUN printf '%s\n' \
      'https://dl-cdn.alpinelinux.org/alpine/v3.23/main' \
      'https://dl-cdn.alpinelinux.org/alpine/v3.23/community' \
    > /etc/apk/repositories \
 && apk add --no-cache bash coreutils procps curl jq python3 git ripgrep fd \
 && npm install -g @mariozechner/pi-coding-agent@0.73.0 \
 && npm cache clean --force

# The Cairn worker runs as this user in this workspace.
RUN adduser -D -s /bin/bash kali && mkdir -p /home/kali/workspace
USER kali
ENV PYTHONUNBUFFERED=1
WORKDIR /home/kali/workspace
