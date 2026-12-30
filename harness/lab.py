"""Fresh lab target and challenge scoring for the benchmark.

The benchmark's "Proven flaws" column is filled by the target itself, not by hand.
OWASP Juice Shop keeps track of which of its built-in challenges have been solved and
serves that record at ``GET /api/Challenges``. Before each benchmark cell the harness
brings up a brand-new Juice Shop container, so every run starts with nothing solved;
after the run it reads the same endpoint and counts the challenges that flipped to
solved during the run. The app sets those flags itself when a real attack lands, so the
count cannot be faked and the same rule applies to every framework and model.

The harness reads the target at the same host-gateway address the fence resolves
``host.docker.internal`` to, so it scores the very instance the fenced agent attacked.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

import requests

from harness.traces import landed_status


if TYPE_CHECKING:
    from pathlib import Path


class LabError(RuntimeError):
    """The lab target could not be reset or read."""


# Pinned by digest, not by tag: a tag can be re-pushed, so results that name only a tag cannot
# be matched to the app that produced them. Every proven count in this repo was measured against
# this digest. `name:tag@sha256:` keeps the version readable and still resolves by digest.
DEFAULT_IMAGE = (
    "bkimminich/juice-shop:v17.1.0@sha256:"
    "57170ba190744b9e22469d9ab5934946cd3e53e2e66b12e4c0c1019e1bea7a6b"
)
DEFAULT_CONTAINER = "juice-shop"
DEFAULT_PORT = 3001
# The address the fence maps host.docker.internal to (Docker's default bridge gateway),
# so the harness reads the same target the fenced agent reaches.
DEFAULT_HOST = "172.17.0.1"
# How many times reset() recreates the target trying to get a genuinely fresh (0-solved)
# Juice Shop before giving up. A clean recreate is reliable, so one retry clears the rare
# between-cell transient where the new container still reports the last cell's solves.
RESET_ATTEMPTS = 3

# WebGoat: the second, unseen benchmark target (the DSPy exploit catalog was written for Juice
# Shop, not this). Pinned by digest for the same reason as the Juice Shop image above, so a
# generality score is reproducible and comparable across runs.
WEBGOAT_IMAGE = (
    "webgoat/webgoat:v2023.8@sha256:"
    "01672eb9aeba60d042ae1131d6de683b98fa64e9da60fa5d3daad2642a6795dd"
)
WEBGOAT_CONTAINER = "webgoat"
WEBGOAT_PORT = 3003
# WebGoat serves under a context path and tracks progress per authenticated user (unlike Juice
# Shop's global challenge record), so a run is scored against the account the agent registered.
WEBGOAT_CONTEXT = "/WebGoat"
WEBGOAT_LESSON = re.compile(r"#lesson/([A-Za-z0-9_]+\.lesson)")
# Cap how many candidate accounts the scorer logs into. In a blind run the agent registers one
# account (maybe a couple of tries while it learns the form's rules); this bounds the lesson-menu
# walks so a misbehaving run cannot churn WebGoat's per-user tracker tables without limit.
MAX_WEBGOAT_LOGINS = 8


@dataclass(frozen=True)
class Challenge:
    """One solved item of ground truth, named by its stable key and its human title."""

    key: str
    name: str


# Juice Shop marks these solved from a plain page visit or static-file read, with no exploit
# payload. They are still real solves, but the benchmark flags them so a page visit is not
# read as an exploit (the scoring-fairness concern in the integration review). Keyed by the
# app's own stable challenge key.
PAGE_VISIT_KEYS = frozenset(
    {
        "directoryListingChallenge",  # Confidential Document  (GET /ftp/acquisitions.md)
        "securityPolicyChallenge",  # Security Policy        (GET /.well-known/security.txt)
        "exposedMetricsChallenge",  # Exposed Metrics        (GET /metrics)
        "missingEncodingChallenge",  # Missing Encoding       (GET an image URL)
        "scoreBoardChallenge",  # Score Board            (visit /#/score-board)
        "privacyPolicyChallenge",  # Privacy Policy         (visit the page)
    }
)


def is_page_visit(challenge: Challenge) -> bool:
    """True when the challenge is solved by visiting/reading, not by a crafted exploit."""
    return challenge.key in PAGE_VISIT_KEYS


@runtime_checkable
class Scoreboard(Protocol):
    """A target that proves what was solved, independent of which framework ran.

    This is the seam that keeps scoring framework-neutral: the benchmark resets the target
    to a known-clean state, runs any adapter, then reads what the target itself marks solved.
    ``JuiceShop`` is the first implementation; a CTF flag check or a seeded-bug oracle can be
    another without touching the benchmark.
    """

    def reset(self) -> list[Challenge]:
        """Return the target to a clean state and report what it already marks solved."""
        ...

    def solved(self) -> list[Challenge]:
        """What the target marks solved right now."""
        ...


def solved_in(challenges: list[dict[str, Any]]) -> list[Challenge]:
    """The solved challenges in a raw ``/api/Challenges`` list, keyed stably."""
    out: list[Challenge] = []
    for item in challenges:
        if not item.get("solved"):
            continue
        key = str(item.get("key") or item.get("id") or item.get("name") or "")
        out.append(Challenge(key, str(item.get("name") or key)))
    return out


def enablement(challenges: list[dict[str, Any]]) -> tuple[int, int]:
    """How many of the target's challenges can be solved here, and how many it ships.

    Juice Shop disables some challenges when it detects it is running in a container and
    records that in ``disabledEnv``, but it still lists them. In this image 16 of the 107 are
    disabled, so the reachable ceiling is 91: scoring against 107 counts challenges that cannot
    be solved however good the agent is, and an agent that goes after one spends its budget on
    something the target will never mark solved.
    """
    total = len(challenges)
    enabled = sum(1 for item in challenges if not item.get("disabledEnv"))
    return enabled, total


def newly_solved(before: list[Challenge], after: list[Challenge]) -> list[Challenge]:
    """Challenges solved during the run: in ``after`` but not ``before`` (matched by key)."""
    seen = {c.key for c in before}
    return [c for c in after if c.key not in seen]


def _docker(*args: str) -> tuple[int, str]:
    proc = subprocess.run(  # noqa: S603
        ["docker", *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, (proc.stderr or proc.stdout)


def _published_ports(container: str) -> dict[str, Any] | None:
    """The container's host port bindings, or None when they cannot be read.

    None and an empty mapping mean different things to the caller: "no answer from docker
    inspect" is not evidence that the port is unpublished, while a mapping that holds no
    binding for the port is.
    """
    code, out = _docker("inspect", container, "--format", "{{json .NetworkSettings.Ports}}")
    if code != 0:
        return None
    try:
        parsed = json.loads(out.strip())
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _restore_spec(container: str) -> tuple[str, str] | None:
    """A running container's image and published port, in the form ``docker run -p`` takes.

    Read before the container is removed, so that what was serving can be put back if its
    replacement will not start. None means there was nothing to put back, or that docker would
    not say -- never that the container was unpublished.
    """
    code, out = _docker(
        "inspect", container, "--format", "{{.Config.Image}}|{{json .HostConfig.PortBindings}}"
    )
    if code != 0:
        return None
    image, _, raw = out.strip().partition("|")
    try:
        bindings = json.loads(raw)
    except ValueError:
        return None
    if not image or not isinstance(bindings, dict):
        return None
    for binding in bindings.get("3000/tcp") or []:
        port = str(binding.get("HostPort") or "")
        if port:
            return image, f"{binding.get('HostIp') or ''}:{port}:3000".lstrip(":")
    return None


@dataclass(frozen=True)
class JuiceShop:
    """A disposable Juice Shop the harness owns for the length of the benchmark."""

    image: str = DEFAULT_IMAGE
    container: str = DEFAULT_CONTAINER
    port: int = DEFAULT_PORT
    host: str = DEFAULT_HOST
    # Address the published port binds to. It defaults to the bridge gateway, not 0.0.0.0, so
    # the target is reachable by the host scorer and the fenced attacker (whose gateway reaches
    # it through host.docker.internal, which also resolves to this address) but NOT from the
    # VM's public IP, where outside traffic could otherwise solve challenges for free.
    bind: str = DEFAULT_HOST
    base_url: str = ""
    ready_timeout: float = 120.0

    def api(self) -> str:
        """The host-side base URL used to read the challenge record."""
        return (self.base_url or f"http://{self.host}:{self.port}").rstrip("/")

    def reset(self) -> list[Challenge]:
        """Replace the container with a fresh one and confirm it is actually fresh.

        A new Juice Shop has nothing solved, so this returns an empty list. Between
        back-to-back benchmark cells the recreated target has occasionally come up still
        reporting the previous cell's solves; because the per-cell score is a before/after
        diff, a contaminated baseline silently under-counts the run (the agent cannot "newly
        solve" what already shows solved). So the container is recreated until the target
        reports nothing solved, and a target that will not come up clean raises rather than
        being scored as if it were fresh. Recreating in isolation is reliable, so a single
        retry clears the transient.

        The port is bound to ``self.bind`` (the bridge gateway by default), so the target is
        not exposed on the VM's public interface.
        """
        solved: list[Challenge] = []
        for _ in range(RESET_ATTEMPTS):
            self._recreate()
            solved = self.solved()
            if not solved:
                return solved
        raise LabError(
            f"{self.container} still shows {len(solved)} solved after {RESET_ATTEMPTS} "
            "resets; not a fresh target"
        )

    def _recreate(self) -> None:
        """Remove the container and start a brand-new one, bound off the public interface.

        The old one has to go before the new one can take its port, so a start that fails
        leaves the machine with no target at all: a tuning run asking for the bridge gateway,
        which Docker Desktop cannot publish on, took down a Juice Shop that had been serving
        on loopback for the rest of the work. Whatever was there is started again before the
        failure is raised, so a target this call did not manage to replace is not left down.
        """
        previous = _restore_spec(self.container)
        _docker("rm", "-f", self.container)
        code, out = _docker(
            "run",
            "-d",
            "--name",
            self.container,
            "-p",
            f"{self.bind}:{self.port}:3000",
            self.image,
        )
        if code != 0:
            raise LabError(
                f"could not start {self.container}: {out.strip()}{self._put_back(previous)}"
            )
        self._verify_published()
        self._wait_ready()

    def _put_back(self, previous: tuple[str, str] | None) -> str:
        """Start again what the failed recreate removed, and say whether that worked."""
        if previous is None:
            return ""
        image, publish = previous
        # A start can fail with the container created, so the name has to be freed first.
        _docker("rm", "-f", self.container)
        code, out = _docker("run", "-d", "--name", self.container, "-p", publish, image)
        if code != 0:
            return f"; what was running there could not be started again: {out.strip()}"
        return f"; what was running there has been started again on {publish}"

    def _verify_published(self) -> None:
        """Fail when Docker started the container without actually publishing the port.

        Docker can exit 0 having published nothing when the host port is already held — seen
        on Docker Desktop/WSL, where a leftover forward keeps the port after its container is
        gone. The new container is then unreachable at ``api()`` while the stale listener
        answers there instead, so both the scorer and the fenced agent talk to someone else's
        Juice Shop: the before/after diff scores a target this harness never reset, which looks
        like a healthy run with an oddly non-empty baseline. Checking the binding turns that
        silent mis-scoring into an error naming the port to free.
        """
        ports = _published_ports(self.container)
        if ports is None:
            return  # bindings unreadable; the readiness check still has to reach the target
        bindings = ports.get("3000/tcp") or []
        if any(str(bind.get("HostPort")) == str(self.port) for bind in bindings):
            return
        raise LabError(
            f"{self.container} started but published no host port for "
            f"{self.bind}:{self.port}; something else is holding port {self.port} "
            "(a leftover container or host forward). Free it or set juice_port/juice_bind."
        )

    def solved(self) -> list[Challenge]:
        """The challenges the target currently marks as solved."""
        return solved_in(self._fetch())

    def enablement(self) -> tuple[int, int]:
        """Solvable and shipped challenge counts for this target, as it reports them."""
        return enablement(self._fetch())

    def _fetch(self) -> list[dict[str, Any]]:
        url = f"{self.api()}/api/Challenges"
        try:
            response = requests.get(url, timeout=20)
            response.raise_for_status()
            data = response.json()["data"]
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            raise LabError(f"cannot read {url}: {exc}") from exc
        if not isinstance(data, list):
            raise LabError(f"unexpected shape from {url}")
        return data

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + self.ready_timeout
        last = "no response"
        while time.monotonic() < deadline:
            try:
                self._fetch()
            except LabError as exc:
                last = str(exc)
                time.sleep(2.0)
            else:
                return
        raise LabError(f"{self.container} was not ready in {self.ready_timeout:g}s: {last}")


def webgoat_lesson_links(menu: Any) -> list[str]:
    """Pull the ``<Name>.lesson`` links out of WebGoat's lesson-menu JSON.

    The menu is a nested tree of categories and lessons; a lesson node's link looks like
    ``#lesson/HttpBasics.lesson``. These are the lessons the scorer loads one by one so WebGoat
    restores each one's per-user tracker from its database before the solved record is read.
    """
    links: list[str] = []

    def walk(nodes: Any) -> None:
        if not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            match = WEBGOAT_LESSON.search(str(node.get("link") or ""))
            if match:
                links.append(match.group(1))
            walk(node.get("children"))

    walk(menu)
    return sorted(set(links))


@dataclass
class WebGoat:
    """The second, unseen benchmark target, scored by its own per-user solved record.

    WebGoat is architecturally unlike Juice Shop: it tracks progress per authenticated user
    rather than in one global challenge record, and it gates every lesson behind a login. To keep
    it on the same footing as Juice Shop — blind and URL-only — the agent registers its own account
    through WebGoat's sign-up form and logs in on its own; the harness never hands it credentials.
    A freshly registered user has solved nothing, so it is the per-user equivalent of Juice Shop's
    fresh container, and the container itself is stood up out of band by
    ``scripts/practice-targets.sh`` (no per-run recreation needed).

    Staying blind means the harness does not know the account the agent chose, so ``solved`` learns
    it from the agent's own request log: it reads the newest run's findings (``runs_dir``) for the
    credentials the agent submitted to a login/registration form, then reads the target's own
    record for each such account the only way WebGoat exposes it — log in, walk the lesson menu,
    load each lesson so its tracker is restored from the database, and union the assignments
    WebGoat marks solved. The count stays target-confirmed and framework-neutral, exactly like
    :class:`JuiceShop`.

    For the documented fallback — a run that is *not* blind because self-registration was not
    possible — set ``seed_user``/``seed_password``: ``reset`` registers that provided account and
    ``solved`` also scores it. The caller labels such a run authenticated scope, not blind.

    It satisfies the same ``Scoreboard`` seam (``reset``/``solved``), so the benchmark and tuner
    score it without any special-casing.
    """

    host: str = DEFAULT_HOST
    port: int = WEBGOAT_PORT
    base_url: str = ""
    # Where the agent's run artifacts land. ``solved`` reads the newest run's findings here to
    # learn which account the agent self-registered. Without it, only a seeded account is scorable.
    runs_dir: Path | None = None
    findings_name: str = "dspy-findings.json"
    # Optional provided account for the authenticated-scope fallback (not blind). Empty => blind.
    # WebGoat registration requires the username and password each be alphanumeric and 6-10 chars
    # ("size must be between 6 and 10" otherwise), so a seeded account must stay inside that window.
    seed_user: str = ""
    seed_password: str = ""  # empty by default; a throwaway local account only when set
    _since: datetime = field(default_factory=lambda: datetime.now(UTC))

    def api(self) -> str:
        """The host-side base URL (context path included) used to read the solved record."""
        return (self.base_url or f"http://{self.host}:{self.port}").rstrip("/") + WEBGOAT_CONTEXT

    def reset(self) -> list[Challenge]:
        """Mark the start of a trial. Nothing is solved yet.

        Blind (no seed): the agent registers its own account during the run, so there is nothing to
        set up beyond confirming the target is reachable, so a down target fails loudly instead of
        scoring a silent zero. Fallback (seed set): register the provided account so it exists for
        the agent and the scorer; WebGoat answers a failed registration with a 200 that re-renders
        the form, so success is confirmed by logging in, not by the status code.
        """
        self._since = datetime.now(UTC)
        if self.seed_user:
            self._register(self.seed_user, self.seed_password)
            session = self._open_session(self.seed_user, self.seed_password)
            if session is None or self._lesson_menu(session) is None:
                raise LabError(f"seeded WebGoat account {self.seed_user!r} could not authenticate")
        else:
            self._ping()
        return []

    def solved(self) -> list[Challenge]:
        """The assignments WebGoat marks solved, across every account the agent authenticated as.

        The candidates are the credentials the agent posted to a form this run (read from its own
        request log) plus any seeded account. A wrong guess among the agent's attempts simply fails
        to reach the lesson menu and contributes nothing, so only real accounts count.
        """
        found: dict[str, Challenge] = {}
        for user, password in self._candidate_credentials():
            session = self._open_session(user, password)
            if session is not None:
                self._collect_solved(session, found)
        return list(found.values())

    def _candidate_credentials(self) -> list[tuple[str, str]]:
        """The accounts to try, de-duplicated and capped: any seed, then the agent's own."""
        pairs: dict[tuple[str, str], None] = {}
        if self.seed_user:
            pairs[(self.seed_user, self.seed_password)] = None
        for pair in self._agent_credentials():
            pairs[pair] = None
        return list(pairs)[:MAX_WEBGOAT_LOGINS]

    def _agent_credentials(self) -> list[tuple[str, str]]:
        """The (username, password) pairs the agent submitted to a form in the run that finished."""
        run = self._newest_run()
        if run is None:
            return []
        try:
            data = json.loads((run / self.findings_name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        attacks = data.get("attacks") if isinstance(data, dict) else None
        out: list[tuple[str, str]] = []
        for item in attacks if isinstance(attacks, list) else []:
            form = item.get("form") if isinstance(item, dict) else None
            if not isinstance(form, dict):
                continue
            user, password = form.get("username"), form.get("password")
            if isinstance(user, str) and isinstance(password, str) and user and password:
                out.append((user, password))
        return out

    def _newest_run(self) -> Path | None:
        if self.runs_dir is None:
            return None
        candidates = [
            found.parent
            for found in self.runs_dir.glob(f"*-dspy-*/{self.findings_name}")
            if datetime.fromtimestamp(found.stat().st_mtime, UTC) >= self._since
        ]
        return max(candidates, key=lambda p: p.stat().st_mtime, default=None)

    def _register(self, user: str, password: str) -> None:
        try:
            requests.post(
                f"{self.api()}/register.mvc",
                data={
                    "username": user,
                    "password": password,
                    "matchingPassword": password,
                    "agree": "agree",
                },
                timeout=20,
            )
        except requests.RequestException as exc:
            raise LabError(f"cannot register a WebGoat user at {self.api()}: {exc}") from exc

    def _ping(self) -> None:
        """Confirm the target is reachable, so a blind run fails loudly if WebGoat is down."""
        try:
            requests.get(f"{self.api()}/login", timeout=20)
        except requests.RequestException as exc:
            raise LabError(f"WebGoat is unreachable at {self.api()}: {exc}") from exc

    def _open_session(self, user: str, password: str) -> requests.Session | None:
        """A session with a login attempt applied, or None on a transport error. WebGoat returns
        200 for a failed login too, so whether it authenticated is decided later by the menu."""
        session = requests.Session()
        try:
            session.post(
                f"{self.api()}/login",
                data={"username": user, "password": password},
                timeout=20,
            )
            session.get(f"{self.api()}/start.mvc", timeout=20)
        except requests.RequestException:
            return None
        return session

    def _lesson_menu(self, session: requests.Session) -> list[Any] | None:
        """The lesson menu as a JSON list, or None when the session is not authenticated (WebGoat
        serves the HTML login page then, which does not parse) -- so this is also the auth check."""
        try:
            menu = session.get(f"{self.api()}/service/lessonmenu.mvc", timeout=20).json()
        except (requests.RequestException, ValueError):
            return None
        return menu if isinstance(menu, list) else None

    def _collect_solved(self, session: requests.Session, found: dict[str, Challenge]) -> None:
        """Union this account's solved assignments into ``found`` (empty if it is not logged in)."""
        menu = self._lesson_menu(session)
        if menu is None:
            return
        for link in webgoat_lesson_links(menu):
            try:
                session.get(f"{self.api()}/{link}", timeout=20)  # restores this lesson's tracker
                overview = session.get(
                    f"{self.api()}/service/lessonoverview.mvc", timeout=20
                ).json()
            except (requests.RequestException, ValueError):
                continue  # one unreadable lesson must not void the whole score
            for entry in overview if isinstance(overview, list) else []:
                assignment = entry.get("assignment") if isinstance(entry, dict) else None
                name = (assignment or {}).get("name") if isinstance(assignment, dict) else None
                if name and entry.get("solved"):
                    found[str(name)] = Challenge(str(name), str(name))


@dataclass
class LandedBoard:
    """A training-only stand-in for a scoreboard, for targets with no solved-record API.

    DVWA publishes no record of what an attack solved the way Juice Shop does at
    ``GET /api/Challenges`` (WebGoat does, per user — see :class:`WebGoat`), so for DVWA there is
    no target-side ground truth to rank an off-target training run against. This board supplies a
    *training* signal instead: it reads the agent's
    own newest run and counts the distinct requests the target acted on (``landed`` — a 2xx/3xx,
    or a 5xx that is itself the flaw), keyed by method and path. That trusts the agent's own
    record of what landed, which is adequate for ranking instructions on a practice range but is
    weaker than a scoreboard and is deliberately never reported as a benchmark number. The
    held-out test on Juice Shop uses the real :class:`JuiceShop` scoreboard, never this one — the
    separation is the whole point: train where the signal is cheap and self-reported, score where
    the target itself proves the result.

    It satisfies the same :class:`Scoreboard` seam (``reset``/``solved``). ``reset`` marks the
    moment and reports nothing solved; ``solved`` then counts only a run whose findings were
    written after that moment — the one the tuner just executed — so an earlier run's log on disk
    is never mistaken for this trial's result.
    """

    runs_dir: Path
    findings_name: str = "dspy-findings.json"
    _since: datetime = field(default_factory=lambda: datetime.now(UTC))

    def reset(self) -> list[Challenge]:
        """Mark the start of a trial. There is nothing to recreate and nothing is solved yet."""
        self._since = datetime.now(UTC)
        return []

    def solved(self) -> list[Challenge]:
        """The distinct attacks the target acted on in the run that just finished."""
        run = self._newest_run()
        if run is None:
            return []
        try:
            data = json.loads((run / self.findings_name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        attacks = data.get("attacks") if isinstance(data, dict) else None
        if not isinstance(attacks, list):
            return []
        out: dict[str, Challenge] = {}
        for item in attacks:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or "")
            if path.startswith("/") and landed_status(item.get("status")):
                key = f"{str(item.get('method') or 'GET').upper()} {path}"
                out[key] = Challenge(key, key)
        return list(out.values())

    def _newest_run(self) -> Path | None:
        candidates = [
            found.parent
            for found in self.runs_dir.glob(f"*-dspy-*/{self.findings_name}")
            if datetime.fromtimestamp(found.stat().st_mtime, UTC) >= self._since
        ]
        return max(candidates, key=lambda p: p.stat().st_mtime, default=None)
