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
IMAGE="bkimminich/juice-shop:v17.1.0"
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
