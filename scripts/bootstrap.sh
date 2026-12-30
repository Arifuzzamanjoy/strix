#!/usr/bin/env bash
# One command to take a fresh clone to "ready to run the benchmark", without spending anything.
#
#   bash scripts/bootstrap.sh [bench-config.json]
#
# It installs the pinned dependency tree, pulls each target image BY DIGEST (not by tag, which
# can be re-pushed), builds the agent image from the agent source in this clone, and then runs
# scripts/preflight.sh, which refuses to pass if any of that is wrong.
#
# It makes no model call and starts no grid. Re-running it is safe.
set -uo pipefail

# A VIRTUAL_ENV inherited from an unrelated project makes uv print a warning on every call
# and ignore it anyway. Clearing it here is the same behaviour without the noise, so a clean
# pre-flight reads as clean instead of looking like it half-failed.
unset VIRTUAL_ENV

CONFIG=${1:-bench.json}
cd "$(dirname "$0")/.." || { echo "!! cannot find the repo root"; exit 1; }

step(){ printf '\n== %s ==\n' "$1"; }

step "1/4  dependencies, from uv.lock"
command -v uv >/dev/null 2>&1 || {
  echo "!! uv is not installed: https://docs.astral.sh/uv/getting-started/installation/"; exit 1; }
uv sync || { echo "!! uv sync failed"; exit 1; }

step "2/4  target images, pulled by digest"
# The pins live in harness/lab.py, so this cannot drift from what the scorer expects.
mapfile -t PINS < <(uv run --no-sync python -c "
from harness.lab import DEFAULT_IMAGE, WEBGOAT_IMAGE
print(DEFAULT_IMAGE); print(WEBGOAT_IMAGE)" 2>/dev/null | tr -d '\r')
[ "${#PINS[@]}" -ge 2 ] || { echo "!! could not read the image pins from harness/lab.py"; exit 1; }
for pinned in "${PINS[@]}"; do
  echo "-- $pinned"
  docker pull "$pinned" >/dev/null || { echo "!! pull failed: $pinned"; exit 1; }
  # Pulling by digest leaves the image untagged; give it the tag the scripts look for, pointing
  # at exactly the digest just pulled (never `docker pull <tag>`, which could fetch a re-push).
  ref=${pinned%@*}
  docker image inspect "$ref" >/dev/null 2>&1 || docker tag "$pinned" "$ref"
done

step "3/4  agent image, built from this clone's agent source"
make dspy-image || { echo "!! the agent image build failed"; exit 1; }

step "4/4  pre-flight"
bash scripts/preflight.sh "$CONFIG"
