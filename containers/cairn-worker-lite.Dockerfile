# Slim Cairn worker image for benchmarking: node + the `pi` coding-agent CLI the
# Cairn worker runs, nothing else. ~0.5 GB vs the official ~7 GB Kali worker image.
# It has no pentest tooling, so use it for lab/benchmark targets, not real engagements.
#
#   docker build -t cairn-worker-lite:pi -f containers/cairn-worker-lite.Dockerfile containers/
#
# Point the benchmark at it with "cairn_image": "cairn-worker-lite:pi" in bench.json.
FROM node:20-alpine

RUN apk add --no-cache bash coreutils procps curl jq python3 git ripgrep fd \
 && npm install -g @mariozechner/pi-coding-agent@0.73.0 \
 && npm cache clean --force

# The Cairn worker runs as this user in this workspace.
RUN adduser -D -s /bin/bash kali && mkdir -p /home/kali/workspace
USER kali
ENV PYTHONUNBUFFERED=1
WORKDIR /home/kali/workspace
