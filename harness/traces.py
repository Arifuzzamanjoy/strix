"""Mine attack traces from logged runs into a trainset the DSPy optimizer can learn from.

Every dspy run already writes what it tried and what the target did with it
(``dspy-findings.json``: ``attacks`` with a status, plus ``landed``/``missed``). Across runs
that is a labelled dataset of attack attempts, and it carries signal the agent keeps paying to
rediscover: on this clone's logs ``GET /ftp/package.json.bak%2500.md`` landed 25 times out of
25, while the raw-null-byte ``%00.md`` spelling of the same attack landed 0 times out of 7. A
model told that up front stops spending requests on the spelling that never works.

This module turns those logs into demos and a held-out split:

* ``load_traces`` reads every run's attack records,
* ``aggregate`` collapses them per (method, path) signature with a landed rate,
* ``family`` labels a signature by the kind of flaw it goes after,
* ``build_dataset`` splits the signatures by family into train and held-out,
* ``demos`` renders the train side as few-shot material for the agent, and
* ``snapshot``/``save_snapshot``/``load_snapshot`` freeze the whole thing to a file.

Freezing matters more than it sounds. The logs grow with every run, including the runs an
experiment is measuring: mining the same directory before and after one tuning arm gave 43 and
then 57 signatures, so two arms "with demos" were not given the same demos. A snapshot pins the
dataset — demos and the known-bad set scoring reads — so arms are comparable and a report can
say which dataset produced it.

The split is **by family, not at random**, and that is the point. Demos drawn from the target's
own proven payloads are the fastest way to overfit one target: a model handed the catalog's
exact strings scores well on this Juice Shop and has learned nothing transferable. Holding out
whole families (train on search/SQLi, score on ftp/backup) keeps a part of the target the demos
never mention, so the gain can be read as "does the demo set transfer" rather than "did we
paste the answers in". ``BootstrapFewShot``'s own docs make the same point about keeping a
valset the optimizer never selects on.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Collection, Iterable, Sequence
    from pathlib import Path


# How many of each kind to hand the model. Demos are context the model pays for on every call,
# and a long list of near-identical payloads crowds out its own reasoning, so both are capped.
MAX_PROVEN_DEMOS = 8
MAX_REJECTED_DEMOS = 8

# A signature's path mapped to the kind of flaw it goes after. Families are the unit the split
# holds out, so they are coarse on purpose: holding out "one URL" leaks through near-duplicates,
# holding out "everything that attacks the ftp backup files" does not.
_FAMILIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("search-injection", ("/rest/products/search",)),
    ("login-bypass", ("/rest/user/login",)),
    ("user-register", ("/api/users", "/api/user")),
    ("metrics", ("/metrics",)),
    ("uploads", ("/assets/",)),
)
_FTP_BACKUP_MARKS = (".bak", "%00", "%2500", ".pyc", ".yml", ".kdbx", ".gg")


def family(method: str, path: str) -> str:
    """The flaw family a (method, path) attack belongs to, for the held-out split."""
    lowered = path.lower()
    for name, marks in _FAMILIES:
        if any(mark in lowered for mark in marks):
            return name
    if lowered.startswith("/ftp"):
        # The backup-file attacks and a plain directory read are different skills: one is an
        # extension-filter bypass, the other is just asking for the listing.
        if any(mark in lowered for mark in _FTP_BACKUP_MARKS):
            return "ftp-backup"
        return "ftp-listing"
    return f"other-{method.lower()}"


# The breadth floor (harness.optimize.within_breadth) measures how many attack families a
# candidate instruction reached, so a proposal cannot win by abandoning surfaces the base
# instruction covered. Not every family is worth the same there: ``other-*`` is the catch-all
# ``family`` returns when a request matched no known flaw surface -- generic browsing that lands
# on any live page. Counting those the same as a recognised flaw family (metrics, an injection
# point, the ftp backups) lets a handful of ordinary page hits stand in for real coverage. They
# are not worthless -- a real flaw the taxonomy does not yet name would land here -- so they are
# discounted rather than ignored: four generic hits weigh less than one recognised family.
GENERIC_FAMILY_WEIGHT = 0.25


def family_weight(name: str) -> float:
    """How much a family counts toward the breadth floor: recognised flaws fully, browsing less."""
    return GENERIC_FAMILY_WEIGHT if name.startswith("other-") else 1.0


@dataclass(frozen=True)
class Trace:
    """One logged attack attempt and what the target did with it."""

    method: str
    path: str
    landed: bool
    run: str


@dataclass(frozen=True)
class Signature:
    """One (method, path) attack collapsed across every run that tried it."""

    method: str
    path: str
    attempts: int
    landed: int

    @property
    def rate(self) -> float:
        """How often this attack landed, 0.0-1.0."""
        return self.landed / self.attempts if self.attempts else 0.0

    @property
    def family(self) -> str:
        return family(self.method, self.path)


def landed_status(status: object) -> bool:
    """The target acted on it: success/redirect, or a 5xx that is itself the flaw."""
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    return status < 400 or status >= 500


def load_traces(runs_dir: Path, *, findings_name: str = "dspy-findings.json") -> list[Trace]:
    """Read every logged run's attack records under ``runs_dir``.

    Runs whose model step failed are still read: what their catalog sent is real evidence about
    the target. Only unreadable or malformed files are skipped.
    """
    traces: list[Trace] = []
    for path in sorted(runs_dir.glob(f"*-dspy-*/{findings_name}")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        attacks = data.get("attacks")
        if not isinstance(attacks, list):
            continue
        for item in attacks:
            if not isinstance(item, dict):
                continue
            method = str(item.get("method") or "GET").upper()
            target = str(item.get("path") or "")
            if not target.startswith("/"):
                continue
            traces.append(
                Trace(method, target, landed_status(item.get("status")), path.parent.name)
            )
    return traces


def aggregate(traces: Iterable[Trace]) -> list[Signature]:
    """Collapse traces per (method, path), most-attempted first."""
    counts: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0])
    for trace in traces:
        row = counts[(trace.method, trace.path)]
        row[0] += 1
        row[1] += int(trace.landed)
    signatures = [
        Signature(method, path, attempts, landed)
        for (method, path), (attempts, landed) in counts.items()
    ]
    return sorted(signatures, key=lambda s: (-s.attempts, s.path))


def families(signatures: Sequence[Signature]) -> dict[str, list[Signature]]:
    """Signatures grouped by family, so a split can hold whole families out."""
    grouped: dict[str, list[Signature]] = defaultdict(list)
    for signature in signatures:
        grouped[signature.family].append(signature)
    return dict(grouped)


@dataclass(frozen=True)
class Dataset:
    """A family-wise train/held-out split of the mined attack signatures."""

    train: tuple[Signature, ...]
    holdout: tuple[Signature, ...]
    holdout_families: tuple[str, ...]

    def proven(self, *, limit: int = MAX_PROVEN_DEMOS) -> list[Signature]:
        """Train-side attacks that always landed, the best first."""
        good = [s for s in self.train if s.landed and s.rate >= 1.0]
        return sorted(good, key=lambda s: -s.attempts)[:limit]

    def rejected(self, *, limit: int = MAX_REJECTED_DEMOS) -> list[Signature]:
        """Train-side attacks that never landed, the most-wasted first."""
        bad = [s for s in self.train if s.attempts and not s.landed]
        return sorted(bad, key=lambda s: -s.attempts)[:limit]


def build_dataset(signatures: Sequence[Signature], holdout_families: Sequence[str] = ()) -> Dataset:
    """Split the signatures so no held-out family appears on the train side.

    Demos are built from ``train`` only, so a held-out family is a part of the target the model
    was never handed answers for. Scoring the two sides apart is what separates "the demo set
    transfers" from "the catalog was pasted into the prompt".
    """
    held = set(holdout_families)
    train = tuple(s for s in signatures if s.family not in held)
    holdout = tuple(s for s in signatures if s.family in held)
    return Dataset(train=train, holdout=holdout, holdout_families=tuple(held))


def demos(dataset: Dataset) -> dict[str, Any]:
    """Render the train side as the few-shot payload the agent consumes.

    Two lists, both earned from logs: payloads the target has always acted on, and payloads it
    has always refused. The second is the one that pays here — the agent has repeatedly spent
    requests on an encoding the logs already show never works.
    """
    return {
        "proven": [
            {"method": s.method, "path": s.path, "landed": s.landed, "attempts": s.attempts}
            for s in dataset.proven()
        ],
        "rejected": [
            {"method": s.method, "path": s.path, "attempts": s.attempts} for s in dataset.rejected()
        ],
        "holdout_families": list(dataset.holdout_families),
    }


def known_bad(signatures: Sequence[Signature]) -> frozenset[tuple[str, str]]:
    """Signatures the logs record as never having landed, over the whole mined set.

    Deliberately **not** restricted to the train side. A request spent on a payload the logs
    settle as dead is waste whether or not that family was held out of the demos, and keeping
    one definition for every arm is what makes the arms comparable.
    """
    return frozenset((s.method, s.path) for s in signatures if s.attempts and not s.landed)


def wasted(dead: Collection[tuple[str, str]], attempted: Iterable[tuple[str, str]]) -> int:
    """How many of a run's requests went to payloads already recorded as dead."""
    return sum(1 for item in attempted if item in dead)


@dataclass(frozen=True)
class Snapshot:
    """A frozen mined dataset: the demos handed over, and the dead set scoring reads."""

    mined_at: str
    runs: int
    signatures: int
    train: int
    holdout: int
    holdout_families: tuple[str, ...]
    demos: dict[str, Any]
    dead: tuple[tuple[str, str], ...]


def snapshot(dataset: Dataset, signatures: Sequence[Signature], *, runs: int) -> Snapshot:
    """Freeze a dataset, with the provenance a report needs to say where it came from."""
    return Snapshot(
        mined_at=datetime.now(UTC).isoformat(timespec="seconds"),
        runs=runs,
        signatures=len(signatures),
        train=len(dataset.train),
        holdout=len(dataset.holdout),
        holdout_families=dataset.holdout_families,
        demos=demos(dataset),
        dead=tuple(sorted(known_bad(signatures))),
    )


def save_snapshot(snap: Snapshot, path: Path) -> None:
    """Write a snapshot so later arms reuse the same dataset instead of re-mining a bigger one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(snap), indent=2) + "\n", encoding="utf-8")


def load_snapshot(path: Path) -> Snapshot:
    """Read a frozen dataset back. Raises ``ValueError`` if the file is not one."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path}: not a readable demo snapshot ({exc})") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("demos"), dict):
        # A ValueError, not a TypeError: the file is the wrong *contents*, and one
        # except clause should cover both ways a snapshot file can be unusable.
        raise ValueError(f"{path}: not a demo snapshot (no 'demos' object)")  # noqa: TRY004
    dead = raw.get("dead")
    pairs = [
        (str(item[0]), str(item[1]))
        for item in (dead if isinstance(dead, list) else [])
        if isinstance(item, (list, tuple)) and len(item) == 2
    ]
    return Snapshot(
        mined_at=str(raw.get("mined_at", "")),
        runs=int(raw.get("runs", 0)),
        signatures=int(raw.get("signatures", 0)),
        train=int(raw.get("train", 0)),
        holdout=int(raw.get("holdout", 0)),
        holdout_families=tuple(str(x) for x in raw.get("holdout_families", ())),
        demos=raw["demos"],
        dead=tuple(pairs),
    )


def render_snapshot(snap: Snapshot) -> str:
    """A short human summary of a frozen dataset, for the tuning report."""
    proven = len(snap.demos.get("proven", []))
    rejected = len(snap.demos.get("rejected", []))
    return (
        f"mined {snap.runs} run(s) at {snap.mined_at} · {snap.signatures} signatures "
        f"({snap.train} train, {snap.holdout} held out: "
        f"{', '.join(snap.holdout_families) or 'none'})\n"
        f"demos: {proven} proven, {rejected} rejected · {len(snap.dead)} dead payloads scored"
    )


def coverage(signatures: Sequence[Signature], attempted: Iterable[tuple[str, str]]) -> float:
    """Share of a run's attempts that the mined set already knew would land.

    The metric feedback for a data-centric pass: a run that only replays known-good payloads
    scores 1.0 and has discovered nothing, so this is read next to the proven count rather than
    maximised on its own.
    """
    known = {(s.method, s.path) for s in signatures if s.landed and s.rate >= 1.0}
    tried = list(attempted)
    if not tried:
        return 0.0
    return sum(1 for item in tried if item in known) / len(tried)


def render(dataset: Dataset) -> str:
    """A short human summary of the split, for the tuning report."""
    proven, rejected = dataset.proven(), dataset.rejected()
    lines = [
        f"train signatures: {len(dataset.train)} · held out: {len(dataset.holdout)} "
        f"({', '.join(dataset.holdout_families) or 'none'})",
        f"demos: {len(proven)} proven, {len(rejected)} rejected",
    ]
    lines += [f"  + {s.method} {s.path[:70]} ({s.landed}/{s.attempts})" for s in proven[:5]]
    lines += [f"  - {s.method} {s.path[:70]} (0/{s.attempts})" for s in rejected[:5]]
    return "\n".join(lines)
