#!/usr/bin/env bash
# Everything that must be true before a benchmark run, checked without spending a cent.
#
#   bash scripts/preflight.sh [bench-config.json]
#
# Exits non-zero, naming what is wrong, if any of these does not hold:
#   1. Docker is reachable and new enough.
#   2. Each target image is present AND resolves to the digest this repo pins. Presence alone is
#      not enough: a tag can be re-pushed, and a benchmark scored against a different app is not
#      the benchmark. The pins are read from harness/lab.py, so there is one source of truth.
#   3. The agent image was built from the agent source now on disk (the runner_sha256 guard).
#   4. The dependency tree is pinned: uv.lock is present and the Python version is fixed.
#   5. The host ports the target will be published on are free. Docker can exit 0 having
#      published nothing when a port is held, and the run would then score a stale listener.
#   6. The model key is set and has credit (the key is read but never printed).
#   7. There is enough free memory for the sandbox the scope asks for.
#   8. No leftovers of an earlier run, and the network fence actually holds.
#   9. A real sandbox container starts, writes to /out, is read back, and is torn down whole.
#
# Step 9 matters because `--dry-run` returns before any container is created, so by itself it
# cannot catch a sandbox that will not start.
set -uo pipefail

# A VIRTUAL_ENV inherited from an unrelated project makes uv print a warning on every call
# and ignore it anyway. Clearing it here is the same behaviour without the noise, so a clean
# pre-flight reads as clean instead of looking like it half-failed.
unset VIRTUAL_ENV

CONFIG=${1:-bench.json}
FAIL=0
ok(){   printf '  PASS  %s\n' "$1"; }
bad(){  printf '  FAIL  %s\n' "$1"; FAIL=1; }
note(){ printf '        %s\n' "$1"; }

echo "== 1. Docker =="
if docker info >/dev/null 2>&1; then
  ok "docker daemon reachable ($(docker version --format '{{.Server.Version}}' 2>/dev/null | tr -d '\r'))"
else
  bad "docker is not reachable"; echo; echo "PRE-FLIGHT: FAILED"; exit 1
fi

echo "== 2. target images, by digest =="
uv run --no-sync python - <<'PY'
import sys
from harness.lab import DEFAULT_IMAGE, WEBGOAT_IMAGE
from strix.runtime.docker_connection import connect_docker
from docker import errors

client = connect_docker()
bad = 0
for pinned in (DEFAULT_IMAGE, WEBGOAT_IMAGE):
    ref, _, digest = pinned.partition("@")
    try:
        image = client.images.get(ref)
    except errors.ImageNotFound:
        print(f"  FAIL  image missing: {ref}")
        print(f"        pull it by digest: docker pull {pinned}")
        bad = 1
        continue
    digests = {d.split("@", 1)[1] for d in (image.attrs.get("RepoDigests") or []) if "@" in d}
    if digest in digests:
        print(f"  PASS  {ref} matches the pinned digest ({digest[7:19]}...)")
    else:
        print(f"  FAIL  {ref} is NOT the pinned digest")
        print(f"        pinned: {digest}")
        print(f"        found:  {', '.join(sorted(digests)) or 'no repo digest (built locally?)'}")
        print(f"        fix: docker pull {pinned}")
        bad = 1
sys.exit(bad)
PY
[ ${PIPESTATUS[0]:-0} -ne 0 ] && FAIL=1

echo "== 3. agent image matches the agent source =="
WANT=$(cat containers/dspy-agent/runner.py containers/dspy-agent/browse.py | sha256sum | cut -d' ' -f1)
HAVE=$(docker image inspect strix-dspy-agent --format '{{index .Config.Labels "runner_sha256"}}' 2>/dev/null | tr -d '\r')
if [ -z "$HAVE" ]; then bad "the agent image is missing (or carries no guard label); build it: make dspy-image"
elif [ "$WANT" = "$HAVE" ]; then ok "agent image built from this agent source (${WANT:0:12}...)"
else bad "agent image is STALE: built from different runner.py/browse.py"; note "source ${WANT:0:12}... vs image ${HAVE:0:12}...; rebuild: make dspy-image"; fi

echo "== 4. pinned dependency tree =="
[ -s uv.lock ] && ok "uv.lock present ($(wc -l < uv.lock) lines)" || bad "uv.lock is missing: the dependency tree is not pinned"
if [ -s .python-version ]; then
  ok "Python pinned by .python-version: $(tr -d '\n' < .python-version)"
else
  bad "no .python-version: the host Python is not pinned (pyproject only says $(grep -m1 requires-python pyproject.toml | tr -d ' '))"
  note "the agent's own Python is fixed by the image, so this affects the harness and scorer only"
fi

echo "== 5. host ports free =="
uv run --no-sync python - "$CONFIG" <<'PY'
import json, socket, sys
from pathlib import Path

path = Path(sys.argv[1])
bind, ports = "172.17.0.1", []
if path.is_file():
    cfg = json.loads(path.read_text(encoding="utf-8"))
    bind = cfg.get("juice_bind", bind)
    ports.append(int(cfg.get("juice_port", 3001)))
else:
    print(f"  note  {path} not found; checking the defaults only")
    ports.append(3001)
# A port held by the harness's own target container is fine: a fresh_target run removes and
# recreates it. What must not happen is an unrelated listener answering there, because Docker
# can exit 0 having published nothing and the run would then score something it never reset.
from strix.runtime.docker_connection import connect_docker
from docker import errors

container_name = cfg.get("juice_container", "juice-shop") if path.is_file() else "juice-shop"
try:
    owned = connect_docker().containers.get(container_name)
    owned_ports = {
        int(binding["HostPort"])
        for mappings in (owned.attrs["NetworkSettings"]["Ports"] or {}).values()
        for binding in (mappings or [])
    }
except (errors.NotFound, errors.APIError, KeyError, ValueError):
    owned_ports = set()

bad = 0
for port in ports:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(2)
        busy = probe.connect_ex((bind, port)) == 0
    if not busy:
        print(f"  PASS  {bind}:{port} is free")
    elif port in owned_ports:
        print(f"  PASS  {bind}:{port} is the harness's own {container_name}, which a run replaces")
    else:
        print(f"  FAIL  an unrelated listener answers on {bind}:{port}")
        print("        free it, or point juice_port/juice_bind elsewhere: Docker can exit 0")
        print("        having published nothing, and the run would score a target it never reset")
        bad = 1
sys.exit(bad)
PY
[ ${PIPESTATUS[0]:-0} -ne 0 ] && FAIL=1

echo "== 6/7. key, credit and memory (via the harness's own check) =="
SCOPE=$(uv run --no-sync python -c "
import json,sys
from pathlib import Path
p=Path('$CONFIG')
print(json.loads(p.read_text())['scope'] if p.is_file() else 'scope-bench.json')" 2>/dev/null | tr -d '\r')
if [ -f "$SCOPE" ]; then
  OUT=$(uv run --no-sync python -m harness check --scope "$SCOPE" --framework dspy 2>&1)
  if printf '%s' "$OUT" | grep -q '^ready$'; then ok "harness check: ready (key set, credit available, memory sufficient)"
  else bad "harness check reported problems:"; printf '%s\n' "$OUT" | sed 's/^/        /'; fi
else
  bad "scope file not found: $SCOPE"
fi

echo "== 8. no leftovers, and the fence holds =="
if [ -z "$(docker ps -q --filter label=pentest-harness)" ]; then ok "no stale pentest-harness containers"
else bad "a pentest-harness container is still up; clear it: uv run --no-sync python -m harness cleanup"; fi
if timeout 600 uv run --no-sync python -m harness verify-fence 2>&1 | grep -q 'fence holds'; then
  ok "fence holds: host, internet, DNS, other hosts and POST all blocked"
else
  bad "the fence did NOT hold, or could not be verified; do not run until this passes"
fi

echo "== 9. a real sandbox: created, written, read back, torn down =="
uv run --no-sync python - "$SCOPE" <<'PY' 2>&1
import io, sys, tarfile
from pathlib import Path
from harness import hardening
from harness.fence import LABEL, remove_resources
from harness.scope import load_scope
from strix.runtime.docker_connection import connect_docker

try:  # the Docker Desktop accommodation, when this tree carries it
    from harness.frameworks.dspy_agent import name_bare_volumes
except ImportError:  # otherwise leave the guard alone and let the real failure show
    def name_bare_volumes(client, guard, run_id):  # type: ignore[misc]
        return None

run_id = "preflight"
client = connect_docker()
try:
    scope = load_scope(Path(sys.argv[1]))
    guard = hardening.sandbox_kwargs(
        scope, keep=["/out"], scratch={"/home/agent": "size=256m"}, user="agent"
    )
    name_bare_volumes(client, guard, run_id)
    container = client.containers.run(
        "strix-dspy-agent", name=f"pt-{run_id}-probe", labels={LABEL: run_id},
        entrypoint=["/bin/sh", "-c"], command=['echo \'{"findings":[]}\' > /out/findings.json'],
        detach=True, **guard,
    )
    print("  PASS  sandbox container created with the guard a run uses")
    container.wait(timeout=90)
    archive, _ = container.get_archive("/out/findings.json")
    with tarfile.open(fileobj=io.BytesIO(b"".join(archive))) as source:
        member = source.next()
        body = source.extractfile(member).read().decode().strip()
    print(f"  PASS  findings read back out of /out ({body})")
    print(f"  PASS  confinement: {hardening.describe(guard)}")
    removed = remove_resources(client, run_id)
    left = [v.name for v in client.volumes.list(filters={"label": f"{LABEL}={run_id}"})]
    if left:
        print(f"  FAIL  volume left behind: {left}")
        sys.exit(1)
    print(f"  PASS  teardown removed {len(removed)} resource(s), nothing left behind")
except Exception as exc:                                        # noqa: BLE001
    print(f"  FAIL  sandbox: {type(exc).__name__}: {exc}")
    remove_resources(client, run_id)
    sys.exit(1)
PY
[ ${PIPESTATUS[0]:-0} -ne 0 ] && FAIL=1

echo
if [ "$FAIL" -eq 0 ]; then
  echo "PRE-FLIGHT: ALL PASS -- nothing was spent. A run started now is reproducible."
else
  echo "PRE-FLIGHT: FAILURES above. Fix them before spending anything."
fi
exit "$FAIL"
