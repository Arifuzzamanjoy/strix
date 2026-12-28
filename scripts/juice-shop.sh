#!/usr/bin/env bash
# Start a local OWASP Juice Shop as the benchmark target.
#
# Juice Shop is deliberately vulnerable. The port is published on the Docker bridge
# gateway (172.17.0.1 by default), not on all interfaces, so the host scorer and the
# fenced gateway containers still reach it (the containers through host.docker.internal,
# which resolves to this same address — see lab_upstreams in scope-bench.json) while it
# is NOT reachable from the VM's public IP, where outside traffic could otherwise solve
# challenges. A loopback-only bind (127.0.0.1) is NOT reachable from inside the fence.
# Pass a bind address as the second argument to override (e.g. 0.0.0.0 for all interfaces).
set -euo pipefail
# Pinned by digest: a tag can be re-pushed, and every proven count in this repo was
# measured against this one. Keep it in step with harness/lab.py DEFAULT_IMAGE.
IMAGE="bkimminich/juice-shop:v17.1.0@sha256:57170ba190744b9e22469d9ab5934946cd3e53e2e66b12e4c0c1019e1bea7a6b"
NAME="juice-shop"
PORT="${1:-3001}"
BIND="${2:-172.17.0.1}"
if docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
  echo "$NAME already running on port $PORT"
  exit 0
fi
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "${BIND}:${PORT}:3000" "$IMAGE"
echo "Juice Shop starting on http://${BIND}:${PORT} (benchmark target host: juice.test)"
