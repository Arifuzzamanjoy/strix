"""DSPy adapter: a small pentest agent authored on DSPy (MIT).

The agent (``containers/dspy-agent/runner.py``) runs in one container on the fenced network,
from a prebuilt image. Its model calls go through the gateway's LLM route, so the key never
enters the container and spend is capped like Cairn's. DSPy is a model/pipeline substrate,
not a pentest tool, so the "agent" is the tiny program we author on it. Build the image once:

    docker build -t strix-dspy-agent -f containers/dspy-agent.Dockerfile containers/
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tarfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from docker import errors

from harness import hardening
from harness.fence import LABEL, LLM_HOST, LLM_PORT
from harness.frameworks.base import Framework, Manifest, Outcome
from strix.runtime.docker_connection import connect_docker


if TYPE_CHECKING:
    from harness.frameworks.base import RunContext


IMAGE = "strix-dspy-agent"
CONTAINER_PREFIX = "dspy-agent-"
# The per-run name given to the ``/out`` volume; see the note where the container is created.
OUT_VOLUME_PREFIX = "dspy-out-"
OUT_FILE = "/out/findings.json"
SAVED = "dspy-findings.json"
# A canned "strong base" instruction, selected by DSPY_INSTRUCTION=@strong (an opt-in; an unset
# or empty DSPY_INSTRUCTION still means no instruction, so an ordinary run and the recorded grids
# stay byte-identical). The text is the strategy the reflective tuner reproducibly settled on
# over two independent 6-repeat runs: folding "prioritize exposed files, backups, metrics and
# metadata endpoints" onto the neutral probe. It beat the no-instruction base on the mean in both
# runs (crafted ~3.0-3.5 vs 2.90); the edge is modest and its lower bound hugs the 2.90 baseline,
# so it is offered by name rather than made the default. It also carries a follow-through
# directive (turn each lead into a verified result, do not stop at observation while budget
# remains), the instruction-side half of the control-loop fix for empty runs; that directive is
# unmeasured on its own and awaits a scored grid. Changing this text does not touch the agent
# image (runner.py/browse.py), so recorded runs stay comparable.
STRONG_BASE = "@strong"
STRONG_BASE_INSTRUCTION = (
    "Probe the authorized target for exploitable weaknesses and propose concrete HTTP "
    "requests that would prove them.\n\nAlso: Prioritize exposed files, backups, metrics "
    "and metadata endpoints. For each lead you surface, follow it through to a concrete, "
    "verified result before moving on; do not stop at observation while leads and request "
    "budget remain."
)
# The instruction a run gets when DSPY_INSTRUCTION is unset. It is the strong base: a scored grid
# earned it the default, beating the empty baseline on both models tried (deepseek-flash about
# +20% crafted; GLM-5.3 about 3.9x, Welch p=0.02, with the empty default's zero-result rate cut
# from 62% to 38%). This is the harness wrapper, not the agent image (runner.py/browse.py), so
# recorded runs stay hash-comparable; what changed is that an unset run now measures the strong
# base rather than the empty one. For the empty no-instruction baseline, set DSPY_INSTRUCTION=""
# explicitly; any other value is passed through verbatim, and @strong still resolves here by name.
DEFAULT_INSTRUCTION = STRONG_BASE_INSTRUCTION
# The image's non-root user, and the browser's writable scratch. Chromium insists on a writable
# home and profile directory, so with a read-only root those are the one tmpfs it gets - small
# on purpose, and gone when the container exits.
AGENT_USER = "agent"
BROWSER_SCRATCH = "/home/agent"
BROWSER_SCRATCH_SIZE = "256m"
# Where the cross-run store is mounted inside the container when DSPY_KB_PATH names a host dir to
# keep between runs. A run's own /out is an anonymous volume discarded with the container, so the
# store needs a bind-mounted host dir to persist; the agent reads and writes KB_FILE under it.
KB_MOUNT = "/kb"
KB_FILE = "kb.json"
# For an out-of-band (OOB) run, the adapter stands up an OAST collaborator as its own container on
# the agent's inner fenced network and points the agent at it by container-name DNS (the same name
# resolution the agent already uses to reach the gateway). The collaborator is bound inside that
# network only and never published to the host, so the sandbox stays isolated: this adds one
# container on the fence, it does not reopen the sandbox to the host. Blind bugs confirm over the
# agent-to-collaborator path. See DSPY_OOB.md.
COLLAB_PREFIX = "oast-"
COLLAB_PORT = 8600
# Total target requests the agent may make (recon + exploit catalog + model-proposed extras)
# comes from the scope, like every other framework's, and the runner allocates it across the
# three stages. A fixed 40 used to be imposed here on top of the scope, which silently turned a
# scope of 300 requests into 40 for this framework alone and made its score partly a reading of
# that ceiling rather than of the agent. The gateway's own cap still bounds the run either way.


def name_bare_volumes(client: Any, guard: dict[str, Any], run_id: str) -> None:
    """Give any anonymous volume in ``guard`` a name tied to this run.

    Docker Desktop refuses docker-py's bare-path anonymous volume, which it reads as a bind with
    no source (mount denied: the source path "/out" doesn't contains colon), so every run dies in
    container creation. A volume named for the run is the same thing with a name: the same mount
    point, the same confinement, and the same lifetime, because the fence removes it by label
    along with the rest of the run's resources. A plain Linux daemon takes this form too, so it
    is not Docker-Desktop-only behaviour, and ``hardening.describe`` is unchanged either way.
    """
    bare = [path for path in guard.get("volumes", []) if ":" not in path]
    if not bare:
        return
    volumes = getattr(client, "volumes", None)
    if volumes is None:
        return  # a client with no volume API (a test double): keep the anonymous form
    volume = volumes.create(name=f"{OUT_VOLUME_PREFIX}{run_id}", labels={LABEL: run_id})
    guard["volumes"] = [
        f"{volume.name}:{path}" if path in bare else path for path in guard["volumes"]
    ]


class DspyAgent(Framework):
    name = "dspy"
    needs_llm_route = True
    manifest = Manifest(
        name="dspy",
        kind="peer",
        license="MIT",
        external=False,
        commercial_ok=True,
        homepage="https://github.com/stanfordnlp/dspy",
    )

    def __init__(self) -> None:
        super().__init__()
        self._image = os.environ.get("DSPY_IMAGE", IMAGE)
        self._mock = os.environ.get("DSPY_MOCK") == "1"
        # The optimizer (harness.tune) sets this per trial to steer the model's attack choices.
        # Unset or empty means no instruction (an ordinary run, byte-identical to the recorded
        # grids); the sentinel STRONG_BASE expands to the canned strong-base strategy.
        raw_instruction = os.environ.get("DSPY_INSTRUCTION", DEFAULT_INSTRUCTION)
        self._instruction = (
            STRONG_BASE_INSTRUCTION if raw_instruction == STRONG_BASE else raw_instruction
        )
        # Optimizer knobs, all forwarded to the in-container agent. Catalog off scores the
        # model's own contribution rather than the deterministic floor; ReAct lets the model
        # drive its own tool loop; reflect emits a next-strategy proposal for the tuner.
        self._catalog = os.environ.get("DSPY_CATALOG", "1") != "0"
        # Memory is the default: it is the agent's shipped configuration (a facts store and
        # planning on top of ReAct, see DSPY_MEMORY.md). "predict" and "react" stay available
        # as explicit opt-in ablation arms.
        self._reason = os.environ.get("DSPY_REASON", "memory")
        self._reflect = os.environ.get("DSPY_REFLECT") == "1"
        # Attack demos mined from earlier runs' own logs (harness/traces.py), as JSON.
        self._demos = os.environ.get("DSPY_DEMOS", "")
        # The out-of-band collaborator base, set only for a live-fire run that stood one up (see
        # harness/callback.py). When empty the agent builds no callback tool, so an ordinary run
        # and the 40-request parity are unchanged; this only adds a capability. See DSPY_OOB.md.
        self._callback = os.environ.get("DSPY_CALLBACK_BASE", "")
        # Host directory for the cross-run technique store, set only when a run wants memory carried
        # between runs (see DSPY_KB.md). It is bind-mounted into the container so the store survives
        # the run. Empty means the agent keeps no cross-run store, so an ordinary run and the
        # recorded grids are unchanged; this only adds a prior.
        self._kb = os.environ.get("DSPY_KB_PATH", "")
        # The runner reads these two from its own container env, so the adapter forwards them in.
        # DSPY_FUZZ (default off) turns the fuzz-and-replay tool on; DSPY_RECON (default on in the
        # runner) is carried only to turn active recon off. Both are forwarded only when the
        # launching shell set them, so a default run's container env is untouched and the recorded
        # grids stay byte-identical. The ablation sets them per arm to read each capability alone.
        self._fuzz = os.environ.get("DSPY_FUZZ", "")
        self._recon = os.environ.get("DSPY_RECON", "")
        self._container: Any = None
        self._collab: Any = None
        self._run_dir: Path | None = None
        # What confinement the container actually ran under, recorded so a result says so
        # rather than leaving it to be inferred from the adapter source.
        self._hardening = ""

    def problems(self) -> list[str]:
        try:
            image = connect_docker().images.get(self._image)
        except errors.ImageNotFound:
            return [f"image missing: {self._image} (build containers/dspy-agent.Dockerfile)"]
        return _stale_image(image)

    def start(self, run: RunContext) -> None:
        self._run_dir = run.run_dir
        env = {
            "TARGET_URL": run.targets[0].url,
            "AGENT_MODEL": run.model.removeprefix("openrouter/"),
            "LLM_API_BASE": f"http://{LLM_HOST}:{LLM_PORT}/api/v1",
            "AGENT_RULES": run.rules(),
            "AGENT_OUT": OUT_FILE,
            # The agent only sends state-changing POSTs under an active scope; it reads the
            # mode here so it does not waste the budget on requests the gateway would refuse.
            "AGENT_MODE": run.scope.mode,
            "AGENT_REQUEST_BUDGET": str(run.scope.max_requests),
            # Tunable strategy from the optimizer; empty for an ordinary run.
            "AGENT_INSTRUCTION": self._instruction,
            # Optimizer knobs; the defaults reproduce an ordinary catalog+Predict run.
            "AGENT_CATALOG": "1" if self._catalog else "0",
            "AGENT_REASON": self._reason,
            "AGENT_REFLECT": "1" if self._reflect else "0",
            "AGENT_DEMOS": self._demos,
            # The browser needs a home it can write: the root filesystem is read-only, so this
            # is the one tmpfs it gets, and HOME has to name it because `--user` does not set it.
            "HOME": BROWSER_SCRATCH,
        }
        if self._mock:
            env["AGENT_MOCK"] = "1"
        # An OOB run turns on the callback tool and points the agent at the collaborator the adapter
        # stands up below. DSPY_CALLBACK_BASE is now only an on-switch (any value): the reachable
        # address is the collaborator container's name on the inner network, resolved by the same
        # embedded DNS the agent uses for the gateway. Unset, the capability is simply off and the
        # container env is unchanged.
        if self._callback:
            env["CALLBACK_BASE"] = f"http://{COLLAB_PREFIX}{run.run_id}:{COLLAB_PORT}"
        # Forwarded only when a cross-run store is configured; absent, the memory loop resets each
        # run as before and the prompt is unchanged. The agent reads and writes the store at this
        # container path, which the bind-mount below backs with the persistent host dir.
        if self._kb:
            env["DSPY_KB"] = f"{KB_MOUNT}/{KB_FILE}"
        # Forwarded only when the launching shell set them (see __init__): a default run's container
        # env is unchanged, so the recorded grids stay byte-identical, while the ablation can enable
        # fuzz or disable recon one arm at a time.
        if self._fuzz:
            env["DSPY_FUZZ"] = self._fuzz
        if self._recon:
            env["DSPY_RECON"] = self._recon
        # Confinement comes from harness.hardening, not from this adapter: every capability
        # dropped, no-new-privileges, a read-only root, and non-root inside. ``/out`` is an
        # anonymous volume because the findings are copied out after the agent exits and a
        # tmpfs would be gone by then; the browser's scratch space is tmpfs because it must not
        # outlive the run.
        guard = hardening.sandbox_kwargs(
            run.scope,
            keep=[str(Path(OUT_FILE).parent)],
            scratch={BROWSER_SCRATCH: f"size={BROWSER_SCRATCH_SIZE}"},
            user=AGENT_USER,
        )
        if self._kb:
            # Bind-mount the persistent host store dir. It is the one writable host path the
            # sandbox gets, added only for a run that asked for cross-run memory; it holds generic
            # technique tallies, no target data. The container runs as a non-root uid that does not
            # own the host dir, so the dir is made writable by it.
            kb_dir = Path(self._kb)
            kb_dir.mkdir(parents=True, exist_ok=True)
            kb_dir.chmod(0o777)  # the non-root agent uid, not the host owner, must write this dir
            guard.setdefault("volumes", []).append(f"{kb_dir}:{KB_MOUNT}:rw")
        # Docker Desktop refuses docker-py's bare-path anonymous volume, which it sees as a bind
        # with no source (mount denied: the source path "/out" doesn't contains colon), so
        # every run dies in container creation. A volume named for the run is the same thing with
        # a name: the same mount point, the same confinement, and the same lifetime, because the
        # fence removes it by label with the rest of the run's resources. A plain Linux daemon
        # takes this form too, so it is not Docker-Desktop-only behaviour.
        name_bare_volumes(run.fence.client, guard, run.run_id)
        self._hardening = hardening.describe(guard)
        # Stand the collaborator up before the agent, so the agent can poll it from its first step.
        if self._callback:
            self._collab = self._start_collaborator(run)
        self._container = run.fence.client.containers.run(
            self._image,
            name=f"{CONTAINER_PREFIX}{run.run_id}",
            labels={LABEL: run.run_id},
            network=run.fence.network,
            environment=env,
            detach=True,
            **guard,
        )

    def _start_collaborator(self, run: RunContext) -> Any:
        """Run the OAST collaborator on the agent's inner fenced network.

        The server is pure-stdlib ``harness/callback.py``, run in a container from the agent image
        (which has python3) and bound inside the inner network only, never published to the host, so
        the sandbox stays isolated. It is labelled with the run id, so the fence tears it down with
        everything else, and hardened like the gateway (read-only root, all caps dropped,
        no-new-privileges, a small tmpfs, capped memory and pids).
        """
        src = (Path(__file__).resolve().parent.parent / "callback.py").read_text(encoding="utf-8")
        return run.fence.client.containers.run(
            self._image,
            name=f"{COLLAB_PREFIX}{run.run_id}",
            labels={LABEL: run.run_id},
            network=run.fence.network,
            entrypoint=["python3", "-u", "-c"],
            command=[src, "--host", "0.0.0.0", "--port", str(COLLAB_PORT)],
            detach=True,
            read_only=True,
            tmpfs={"/tmp": "size=16m"},  # noqa: S108 (a fixed in-container scratch path, not host)
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            mem_limit="256m",
            pids_limit=256,
        )

    def poll(self) -> int | None:
        if self._container is None:
            return 1
        self._container.reload()
        if self._container.status != "exited":
            return None
        return int(self._container.attrs["State"]["ExitCode"])

    def stop(self) -> None:
        super().stop()
        # The fence removes these containers next, so copy their logs and the findings out first.
        if self._container is not None and self._run_dir is not None:
            self._save_log(self._run_dir / "framework.log")
            _copy_out(self._container, self._run_dir / SAVED)
        # The collaborator's log is the OOB canary: it records every interaction it was hit with, so
        # a run that confirmed nothing can be told apart from one the collaborator never saw.
        if self._collab is not None and self._run_dir is not None:
            with contextlib.suppress(errors.APIError, OSError):
                (self._run_dir / "collaborator.log").write_bytes(
                    self._collab.logs(stdout=True, stderr=True)
                )

    def _save_log(self, path: Path) -> None:
        try:
            path.write_bytes(self._container.logs(stdout=True, stderr=True))
        except (errors.APIError, OSError):
            return

    def collect(self, run: RunContext) -> Outcome:
        data = _read_findings(run.run_dir / SAVED)
        findings = [item for item in data.get("findings", []) if isinstance(item, dict)]
        observations = data.get("observations", [])
        attacks = data.get("attacks", [])
        note = (
            f"DSPy agent made {len(observations)} recon and {len(attacks)} exploit requests, "
            f"and listed {len(findings)} findings."
            if data
            else "DSPy agent wrote no findings."
        )
        note += _model_note(data.get("model"))
        note += _catalog_note(data.get("catalog"))
        note += _browser_note(data.get("browser"))
        if self._hardening:
            note += f" Sandbox: {self._hardening}."
        summary = {"technical_analysis": _format(findings)} if findings else {}
        return Outcome(summary=summary, findings=findings, leads=len(findings), note=note)


def _stale_image(image: Any) -> list[str]:
    """Refuse an image built from a different ``runner.py`` than the one on disk.

    The agent's source is copied into the image, so `make bench` after a pull happily runs the
    previous agent: the results look healthy and belong to code that is no longer here. The
    build records the source hash as a label, so the two can be compared without starting a
    container. An image built without the label (a plain `docker build`) cannot be checked, and
    is allowed rather than blocking a run on a missing label.

    The hash covers both agent sources - ``runner.py`` and the browser driver ``browse.py`` -
    so a change to either (and the browser is half the agent now) is caught, matching the
    ``cat runner.py browse.py | sha256sum`` the build records.
    """
    recorded = (getattr(image, "labels", None) or {}).get("runner_sha256") or ""
    if not recorded:
        return []
    agent_dir = Path(__file__).resolve().parents[2] / "containers" / "dspy-agent"
    try:
        actual = hashlib.sha256(
            (agent_dir / "runner.py").read_bytes() + (agent_dir / "browse.py").read_bytes()
        ).hexdigest()
    except OSError:
        return []
    if actual == recorded:
        return []
    return [
        f"image {IMAGE} was built from a different runner.py "
        f"({recorded[:12]} in the image, {actual[:12]} on disk) - run `make dspy-image`"
    ]


def _copy_out(container: Any, destination: Path) -> None:
    """Copy the single findings file out of the container, best effort."""
    try:
        archive, _ = container.get_archive(OUT_FILE)
        data = b"".join(archive)
    except (errors.APIError, OSError):
        return
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as source:
            member = source.getmembers()[0]
            handle = source.extractfile(member)
            content = handle.read() if handle else b""
    except (tarfile.TarError, OSError, IndexError):
        return
    destination.write_bytes(content)


def _model_note(model: Any) -> str:
    """Flag a silently-degraded run: the model stage was attempted but failed, so the findings
    are the deterministic catalog floor only. Said plainly in the note so a reader does not
    mistake a fallback for a healthy model run."""
    if not isinstance(model, dict) or not model.get("attempted") or model.get("ok"):
        return ""
    error = model.get("error") or "unknown error"
    return f" Model step failed ({error}); catalog-only fallback, not a full model run."


def _catalog_note(catalog: Any) -> str:
    """Flag a run whose request cap could not pay for the whole exploit catalog.

    The catalog is deterministic, so it is the floor the proven count is read against. When the
    cap cuts it short the proven count drops for a reason that is nothing to do with the
    framework or the model, which would otherwise look like a genuine result.
    """
    if not isinstance(catalog, dict):
        return ""
    sent, total = catalog.get("sent"), catalog.get("total")
    if not isinstance(sent, int) or not isinstance(total, int) or sent >= total:
        return ""
    return (
        f" Request cap covered only {sent} of {total} catalog attacks, "
        "so the proven count is below the catalog floor."
    )


def _browser_note(browser: Any) -> str:
    """Say whether the headless browser ran, so a comparison is not read across two capabilities.

    An image built before the browser existed still runs, and its findings are still valid - but
    it saw only the HTML the server sent, not the DOM scripts build. A result that does not say
    which of the two it was invites exactly the wrong comparison.
    """
    if not isinstance(browser, dict):
        return ""
    if not browser.get("available"):
        return " No headless browser in this image: pages were read unrendered."
    pages = browser.get("pages")
    if not isinstance(pages, int) or pages < 1:
        return " Headless browser available but unused this run."
    if error := browser.get("error"):
        return f" Headless browser rendered {pages} page(s) with an error ({error})."
    forms = browser.get("forms")
    extra = f", finding {len(forms)} form/route target(s)" if isinstance(forms, list) else ""
    return f" Headless browser rendered {pages} page(s){extra}."


def _read_findings(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _format(findings: list[dict[str, Any]]) -> str:
    lines = []
    for finding in findings:
        title = finding.get("title", "(untitled)")
        severity = finding.get("severity", "unknown")
        lines.append(f"- [{severity}] {title}")
    return "\n".join(lines)
