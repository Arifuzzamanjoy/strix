#!/usr/bin/env bash
# Start off-target apps (DVWA and/or WebGoat) for the benchmark. DVWA is a training range
# (scored by the self-reported harness.lab.LandedBoard); WebGoat is the second, unseen scoring
# target — harness.lab.WebGoat reads its own per-user solved record, so it yields a real
# generality number the same way Juice Shop does.
#
# These are stood up the same way as the Juice Shop target (scripts/juice-shop.sh): the port is
# published on the Docker bridge gateway (172.17.0.1 by default), not on all interfaces, so the
# host and the fenced gateway reach them (the fence through host.docker.internal, which resolves
# to this same address — see lab_upstreams in scope-dvwa.json / scope-webgoat.json) while they
# are NOT reachable from the VM's public IP.
#
# Confinement mirrors harness/hardening.py as far as each image allows, and the gaps are the
# point of the comments:
#   * DVWA bundles Apache + MySQL and runs them as root from its entrypoint (mysqld_safe chowns
#     its data dir and drops to the mysql user). cap_drop=ALL, a non-root user, or a read-only
#     root all break that startup (verified: "mysqld.pid: Permission denied"). So DVWA gets the
#     confinement it tolerates — no-new-privileges, the scope's mem/cpu/pid caps, and a private
#     bind — and the fence (internal network + gateway allowlist) is the real containment.
#   * WebGoat is a Spring Boot jar that the official image already runs as a non-root user, so it
#     takes the fuller set: cap_drop=ALL, no-new-privileges, and the resource caps. It writes an
#     embedded database under its home, so the root filesystem stays writable.
set -euo pipefail

WHICH="${1:-dvwa}"       # dvwa | webgoat | all
DVWA_PORT="${2:-3002}"
WEBGOAT_PORT="${3:-3003}"
BIND="${4:-172.17.0.1}"

# Pinned by digest. `:latest` moves, and a training range that changes under the tuner
# makes one run's landed-request score incomparable with the next.
DVWA_IMAGE="vulnerables/web-dvwa:latest@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7"
# Pinned by digest so the WebGoat generality score is reproducible. The harness scores it with
# harness.lab.WebGoat, which carries the same pin: keep the two in step.
WEBGOAT_IMAGE="webgoat/webgoat:v2023.8@sha256:01672eb9aeba60d042ae1131d6de683b98fa64e9da60fa5d3daad2642a6795dd"

wait_http() {  # url attempts
  local url="$1" attempts="$2" i code
  for ((i = 1; i <= attempts; i++)); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 "$url" 2>/dev/null || true)"
    if [[ "$code" == "200" || "$code" == "302" ]]; then
      return 0
    fi
    sleep 5
  done
  return 1
}

start_dvwa() {
  local name="dvwa"
  if docker ps --format '{{.Names}}' | grep -qx "$name"; then
    echo "$name already running on port $DVWA_PORT"
  else
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" \
      --security-opt no-new-privileges \
      --memory 1g --cpus 1 --pids-limit 512 \
      -p "${BIND}:${DVWA_PORT}:80" \
      "$DVWA_IMAGE" >/dev/null
    echo "DVWA starting on http://${BIND}:${DVWA_PORT} (target host: dvwa.test)"
  fi
  echo "waiting for DVWA (Apache + MySQL)..."
  if ! wait_http "http://${BIND}:${DVWA_PORT}/login.php" 24; then
    echo "DVWA did not come up" >&2
    exit 1
  fi
  init_dvwa_db
}

init_dvwa_db() {
  # DVWA's modules need the database created once. The "Create / Reset Database" button on
  # setup.php is CSRF-protected, so this does the real flow: a session cookie, the user_token
  # from the page, then the POST. Default security is already 'low' in this image's config, so a
  # fresh (unauthenticated) session hits the vulnerable code paths with no extra step.
  local jar token
  jar="$(mktemp)"
  token="$(curl -s -c "$jar" "http://${BIND}:${DVWA_PORT}/setup.php" \
    | grep -oP "user_token' value='\K[0-9a-f]+" | head -1 || true)"
  if [[ -z "$token" ]]; then
    echo "  warning: could not read setup token; DB may already be initialised"
    rm -f "$jar"
    return 0
  fi
  curl -s -b "$jar" -c "$jar" -o /dev/null \
    --data "create_db=Create+%2F+Reset+Database&user_token=${token}" \
    "http://${BIND}:${DVWA_PORT}/setup.php"
  rm -f "$jar"
  echo "  DVWA database initialised (security level: low)"
}

start_webgoat() {
  local name="webgoat"
  if docker ps --format '{{.Names}}' | grep -qx "$name"; then
    echo "$name already running on port $WEBGOAT_PORT"
  else
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" \
      --cap-drop ALL \
      --security-opt no-new-privileges \
      --memory 2g --cpus 1 --pids-limit 512 \
      -e WEBGOAT_HOST=0.0.0.0 -e WEBGOAT_PORT=8080 \
      -p "${BIND}:${WEBGOAT_PORT}:8080" \
      "$WEBGOAT_IMAGE" >/dev/null
    echo "WebGoat starting on http://${BIND}:${WEBGOAT_PORT} (target host: webgoat.test)"
  fi
  echo "waiting for WebGoat (Spring Boot; slow to start)..."
  if ! wait_http "http://${BIND}:${WEBGOAT_PORT}/WebGoat/login" 36; then
    echo "WebGoat did not come up in time (it can take a few minutes)" >&2
    exit 1
  fi
}

case "$WHICH" in
  dvwa) start_dvwa ;;
  webgoat) start_webgoat ;;
  all)
    start_dvwa
    start_webgoat
    ;;
  *)
    echo "usage: $0 [dvwa|webgoat|all] [dvwa_port] [webgoat_port] [bind]" >&2
    exit 2
    ;;
esac
