#!/usr/bin/env bash
# Start a local OWASP Juice Shop as the benchmark target.
#
# Juice Shop is deliberately vulnerable: run this only on a host you trust and that
# is not exposed to the internet. The port is published on all interfaces so the
# fenced gateway containers can reach it through host.docker.internal (see
# lab_upstreams in scope-bench.json); a loopback-only bind is NOT reachable from
# inside the fence.
set -euo pipefail
IMAGE="bkimminich/juice-shop:v17.1.0"
NAME="juice-shop"
PORT="${1:-3001}"
if docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
  echo "$NAME already running on port $PORT"
  exit 0
fi
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "${PORT}:3000" "$IMAGE"
echo "Juice Shop starting on http://127.0.0.1:${PORT} (benchmark target host: juice.test)"
