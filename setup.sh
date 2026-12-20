#!/usr/bin/env bash
# Set up the guarded pentest runner from a fresh clone, on Linux or WSL2.
#
#   bash setup.sh                 install what is missing
#   bash setup.sh --check         report only, change nothing
#   bash setup.sh --with-cairn    also fetch Cairn and its image (about 7 GB download)
#
# The OpenRouter key is read from LLM_API_KEY or asked for. It is never printed.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

MODEL="${STRIX_LLM:-openrouter/deepseek/deepseek-v4.1-flash}"
CONFIG="$HOME/.strix/cli-config.json"
CAIRN_REPO="https://github.com/oritera/Cairn.git"
CAIRN_COMMIT="8e7e0ea67552383851dfcabfba0c4e9c8d007878"
CAIRN_IMAGE="ghcr.io/oritera/cairn-worker-container:latest"
CAIRN_DISK_GB=35

CHECK=0 CAIRN=0
for arg in "$@"; do
  case "$arg" in
    --check) CHECK=1 ;;
    --with-cairn) CAIRN=1 ;;
    -h | --help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

MISSING=0
ok() { echo "ok       $*"; }
missing() { echo "MISSING  $*"; MISSING=1; }
die() { echo "ERROR    $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

for tool in git curl python3 timeout; do
  have "$tool" || die "$tool is not installed"
done

have docker || die "Docker is not installed. Linux: https://docs.docker.com/engine/install/  WSL2: install it inside the distro, or turn on WSL integration in Docker Desktop."
DOCKER_VERSION="$(docker version -f '{{.Server.Version}}' 2>/dev/null)" \
  || die "cannot reach Docker. Start it, and add your user to the docker group (then log in again)."
[ "${DOCKER_VERSION%%.*}" -ge 28 ] || die "Docker 28 or newer is needed for the network fence, found $DOCKER_VERSION"
ok "docker $DOCKER_VERSION"

# Rented instances are often containers whose Docker cannot build isolated
# networks. Try it once, the same way a run does.
PROBE="setup-fence-probe-$$"
if docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$PROBE" >/dev/null 2>&1; then
  docker network rm "$PROBE" >/dev/null
  ok "docker can build the network fence"
else
  die "this Docker cannot create an isolated internal network. Use a full VM with its own Docker daemon (see harness/README.md, Rented hosts)."
fi

free_gb="$(df -Pk . | awk 'NR==2 {print int($4 / 1048576)}')"
if [ "$free_gb" -ge 10 ]; then ok "disk: $free_gb GB free"; else missing "disk: $free_gb GB free, 10 GB needed"; fi

export PATH="$HOME/.local/bin:$PATH"
if have uv; then
  ok "uv"
elif [ "$CHECK" = 1 ]; then
  missing "uv"
else
  curl -LsSf https://astral.sh/uv/install.sh | sh
  have uv || die "uv was installed but is not on PATH, open a new shell and run this again"
fi

if [ "$CHECK" = 0 ]; then
  uv sync --frozen --no-dev
fi
if [ -x .venv/bin/strix ]; then ok "python environment"; else missing "python environment (.venv)"; fi

pull() {
  docker image inspect "$1" >/dev/null 2>&1 && { ok "image $1"; return; }
  [ "$CHECK" = 0 ] || { missing "image $1"; return; }
  docker pull "$1" && return
  echo "docker pull failed, trying again over IPv4 only"
  local dir
  dir="$(mktemp -d)"
  case "$(uname -m)" in aarch64 | arm64) export STRIX_FETCH_ARCH=arm64 ;; esac
  python3 -I scripts/fetch_image_ipv4.py "$dir" "$1" >/dev/null
  tar -C "$dir" -c oci-layout index.json blobs | docker load
  rm -rf "$dir"
  docker image inspect "$1" >/dev/null 2>&1 || die "could not load $1"
}

# The image version is the one this checkout of Strix expects.
IMAGE="$(sed -n 's/.*default="\(ghcr.io[^"]*strix-sandbox:[^"]*\)".*/\1/p' strix/config/settings.py)"
[ -n "$IMAGE" ] || die "cannot find the sandbox image name in strix/config/settings.py"
pull "$IMAGE"

if [ "$CAIRN" = 1 ]; then
  if ! docker image inspect "$CAIRN_IMAGE" >/dev/null 2>&1 && [ "$CHECK" = 0 ]; then
    free_gb="$(df -Pk . | awk 'NR==2 {print int($4 / 1048576)}')"
    [ "$free_gb" -ge "$CAIRN_DISK_GB" ] || die "Cairn's image needs about $CAIRN_DISK_GB GB free, found $free_gb GB"
  fi
  if [ ! -d .cairn/.git ] && [ "$CHECK" = 0 ]; then
    git clone --quiet "$CAIRN_REPO" .cairn
    git -C .cairn checkout --quiet "$CAIRN_COMMIT"
  fi
  if [ -d .cairn/.git ]; then ok "cairn source"; else missing "cairn source"; fi
  pull "$CAIRN_IMAGE"
fi

if [ -f "$CONFIG" ]; then
  ok "model settings in $CONFIG (kept)"
elif [ "$CHECK" = 1 ]; then
  missing "model settings in $CONFIG"
else
  KEY="${LLM_API_KEY:-}"
  if [ -z "$KEY" ] && [ -t 0 ]; then
    read -rsp "OpenRouter API key (hidden): " KEY
    echo
  fi
  if [ -n "$KEY" ]; then
    mkdir -p "$(dirname "$CONFIG")"
    MODEL="$MODEL" KEY="$KEY" python3 -I - "$CONFIG" <<'PY'
import json, os, sys

env = {"STRIX_LLM": os.environ["MODEL"], "LLM_API_KEY": os.environ["KEY"], "STRIX_TELEMETRY": "0"}
with open(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
    json.dump({"env": env}, file, indent=2)
PY
    ok "model settings saved to $CONFIG"
  else
    missing "OpenRouter key, run again with LLM_API_KEY set"
  fi
fi

if [ -f scope.json ]; then
  ok "scope.json"
elif [ "$CHECK" = 1 ]; then
  missing "scope.json"
else
  cp scope.example.json scope.json
  echo "created  scope.json, edit it before the first run"
fi

[ "$MISSING" = 0 ] || exit 1
echo "next: uv run --no-sync python -m harness verify-fence"
