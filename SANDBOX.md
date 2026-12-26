# The agent sandbox: how it is confined, and what it can reach

Status: **implemented** for everything this host can enforce; two items need a host-level change
and are listed as such rather than claimed.

The harness runs other people's agent code, and increasingly code that a model chose at
runtime, against a target. Two questions decide whether that is safe: what the container may
**reach**, and what it may **do**. The fence and the gateway answered the first from the start.
This document is about the second, which had a hole in it, and about the tools the sandbox
carries.

## 1. What was already right

- **Reachability.** Each run gets an internal Docker network with `gateway_mode_ipv4: isolated`,
  so the host is not a neighbour. The only other container is a gateway that answers for the
  in-scope hosts, applies the scope (method, path exclusions, rate, request cap, deadline) per
  request, and holds the model key so it never enters the agent container. `verify-fence`
  attacks the fence from a throwaway sandbox with `NET_ADMIN` and asserts that the host, the
  internet, DNS, other hosts and `POST` are all refused.
- **The gateway itself** already ran read-only, with every capability dropped,
  `no-new-privileges`, a 256 MB cap and a pid cap.

## 2. The hole

The containers that run **agent** code — Cairn's worker, the DSPy agent — got the scope's
memory, CPU and pid caps and nothing else. No dropped capabilities, no `no-new-privileges`, a
writable root filesystem, root inside.

That is backwards. The gateway runs code from this repo and holds the key. The agent container
runs whatever a model decided to do next, which is the one part of the system whose behaviour
nobody can enumerate in advance. Docker's default capability set — `CHOWN`, `SETUID`,
`NET_RAW`, `MKNOD` and the rest — was being handed to it for no reason: this agent speaks HTTP.

## 3. What the state of the art says

Searched on arXiv and GitHub. The honest summary is that the strongest isolation available in
2026 is a different *kernel*, not a better-configured container — and that this host cannot
offer one without a change outside this repo.

**Isolation strength.** [*AI Code Sandboxes: A Comparative Security Study*
(arXiv:2606.08433)](https://arxiv.org/pdf/2606.08433) ranks microVMs above gVisor for
class-level isolation strength, while giving gVisor the stronger upstream fuzzing posture — so
the two trade off rather than order cleanly. It also documents the operational trap: a
self-hosted e2b deployment pinned to Firecracker v1.14.1 left an escape-class CVE unpatched for
at least 44 days. An isolation technology you do not patch is not isolation.
[*AgentBridged Sandbox* (arXiv:2612.38059)](https://arxiv.org/pdf/2612.38059) argues that
managed container hosts often forbid the namespaces Landlock-style confinement needs, so trust
domains have to be separated *below* the kernel; its prototype gives each one its own
Firecracker microVM. [*Tracekit Box* (arXiv:2610.38458)](https://arxiv.org/pdf/2610.38458) runs
agents in microVMs where every exit is decided and signed, and
[*Airlock* (arXiv:2611.31010)](https://arxiv.org/pdf/2611.31010) and
[*Kairos* (arXiv:2610.18457)](https://arxiv.org/pdf/2610.18457) cover governing a rogue agent
and enforcing policy at the system boundary. The egress-decision idea in those papers is what
this harness already does with the gateway.

**Container-level controls.** The [OWASP Docker Security cheat
sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html) and the
[CIS Docker Benchmark](https://www.aquasec.com/cloud-native-academy/docker-container/docker-cis-benchmark/)
agree on the baseline: run everything with `no-new-privileges`, drop all capabilities and add
back only what is needed, never run `seccomp=unconfined` or `apparmor=unconfined`, and pair a
read-only root with narrow tmpfs mounts for the paths that must be writable. Red Hat's
[hardening guide](https://www.redhat.com/en/blog/hardening-docker-containers-images-and-host-security-toolkit)
covers the same ground from the image side. None of this is novel; all of it was missing from
the containers that most needed it.

**What leading pentest agents ship inside the sandbox.** Converging on the same toolset:
[pwnagent](https://github.com/punitdarji/pwnagent) ships a Kali-based image with an intercepting
proxy and a headless Chromium; [ctf-agent](https://github.com/dctxv/ctf-agent) pairs an
orchestrator with a Kali container holding nmap, sqlmap, ffuf, nuclei and dirsearch plus
Playwright and Chromium, and applies its scope checks to browser URLs as well as to HTTP;
[PentestAgent](https://github.com/GH05TCREW/pentestagent) ships a base and a Kali image and a
browser tool; [autopentest-ai](https://github.com/bhavsec/autopentest-ai) runs 27 tools in one
container with optional proxy routing and Playwright for browser testing. A
[write-up reaching ~78% on the XBOW benchmarks](https://xoxruns.medium.com/feedback-driven-iteration-and-fully-local-webapp-pentesting-ai-agent-achieving-78-on-xbow-199ef719bf01)
uses a Docker sandbox for shell work and Playwright for HTTP.
[ARTEX](https://github.com/baarai/artex) states the trade this forces plainly: on Linux its
shared browser runs Chromium with `--no-sandbox`, like Playwright MCP and playwright-cli, which
makes *the container* the isolation boundary. That is the same trade made here, and it is the
reason the container-level controls above stopped being optional.

## 4. What fits this host

Checked, not assumed. Docker 29.1.3, cgroup v2, `SecurityOptions`
`["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"]`, **`Runtimes: runc` only**,
7 GB RAM (~2 GB free), 13 GB disk free.

| SOTA item | Here | Status |
|---|---|---|
| Drop all capabilities | runc supports it | **done** |
| `no-new-privileges` | supported | **done** |
| Read-only root + narrow tmpfs | supported | **done** (DSPy agent) |
| Non-root user | image provides one | **done** (uid 10001) |
| Resource caps (mem/CPU/pid) | supported | already there, now in one place |
| Default seccomp + AppArmor | `profile=builtin` and `apparmor` both active | kept; never `unconfined` |
| Egress allowlist proxy | the gateway | already there, now covers the browser too |
| Headless browser in the sandbox | Chromium + Playwright in the image | **done**, driven in the ReAct loop |
| Per-tool scoping | one request budget, browser charged at its real rate | **done** |
| gVisor (`runsc`) | **not installed** | needs a host change (see below) |
| Kata / Firecracker microVM | **not installed**; nested virtualisation unverified | needs a host change |
| `userns-remap` | daemon-wide setting | needs a daemon restart (see below) |
| Custom tighter seccomp profile | possible | not done: the builtin profile plus `cap_drop=ALL` covers the same syscalls this agent uses; a bespoke profile would be untested surface |

**Not done, deliberately.** Installing gVisor or Kata, or turning on `userns-remap`, each means
editing `/etc/docker/daemon.json` and restarting the Docker daemon. That kills every running
container on this machine, including other people's work, and is not reversible inside a run.
Both are the right next step for a host dedicated to this harness, and neither is mine to do
unasked. The comparative study's own warning applies if they are adopted: pin a version and
then actually patch it, or the stronger boundary becomes a worse one.

## 5. What was implemented

`harness/hardening.py` holds the whole decision, so a new adapter inherits confinement rather
than re-deciding it, and a result can state what it ran under. `sandbox_kwargs()` returns the
Docker arguments; `describe()` renders them into the run's note:

```
Sandbox: caps dropped=ALL added=none no-new-privileges=True read-only-root=True
user=agent mem=1536m pids=512
```

Two details are load-bearing, and each was found by it breaking:

- **`keep` paths become anonymous volumes, never tmpfs.** The harness copies findings out
  *after* the agent exits, and a tmpfs is gone by then. Verified both ways on this host:
  `docker cp` reports "could not find the file" for a tmpfs path after exit, and recovers it
  from an anonymous volume. Volumes are removed with the container (`remove(v=True)`), so
  nothing is left behind.
- **`scratch` paths are mounted mode 1777.** Docker mounts a tmpfs root-owned `0755`. A
  container that has dropped to a non-root user therefore cannot write its own scratch — and
  the failure is silent and expensive: Chromium could not create a profile directory, spawned
  its crash handler with no database path, died on a SIGTRAP, and the run reported a *rendered
  page* with an empty DOM. The browser now reports its exit code and the browser's own last
  words instead of an empty success.

Cairn gets the capability and privilege controls but keeps a writable root: it is an external
image running its own server, and claiming a read-only root whose writable paths we cannot
enumerate would be worse than saying so.

## 6. The browser, in the attack loop

Two things use the browser. Before the model runs, Chromium renders one recon page: on this
target that is 82 KB of DOM and eight client-side routes (`#/login`, `#/contact`,
`./redirect?to=…`) that `GET /` does not contain — the gap a browser exists to close. Then the
ReAct agent gets the browser as two tools of its own, `browse(path)` and
`interact(path, selector, text)`, alongside `http_get`/`http_post`. They are how it reaches the
challenges `requests` cannot: a client-side flaw only proves itself when a script *runs*, and
the signal for that is a JavaScript dialog. Every visit installs a dialog handler, so a
reflected payload (a lead) and an executed one (`alert` fired — proof) are different results,
and the executed one is recorded as an XSS attack and scored like any other.

The driver is `containers/dspy-agent/browse.py`, run as a subprocess rather than in process:
Playwright's sync API refuses to start inside the event loop the model path may already be in,
and a browser that hangs or crashes then costs one tool call, not the run.

It inherits the fence instead of being trusted with it. Verified in a real run: the page's own
request to `/api/Challenges/?name=Score Board` was refused by the gateway with *path excluded*,
and its `cdnjs.cloudflare.com` fetch never reached the gateway at all, because that host does
not resolve on an internal network. There is no "browser path" around the allowlist to get
wrong, because the browser has no route the gateway does not grant. An `alert` firing under the
full confinement (caps dropped, read-only root, non-root user) was confirmed end-to-end before
this shipped.

Four things the implementation had to get right:

1. **Requests.** A full render cost ~42 gateway requests. Images, fonts and autoplay are off,
   which brought it to 8. A browser call is charged 8 against the agent's own request budget and
   is refused when the budget cannot pay — without that the browser silently spends budget the
   agent's arithmetic cannot see.
2. **Time.** `--virtual-time-budget` hangs: virtual time only advances while the renderer is
   idle, and this target polls, so the browser was still running after 250 seconds. The driver
   uses an explicit page-load timeout and a bounded settle instead; the same render takes 6
   seconds direct, under a minute through the fence's 2 requests/second.
3. **A writable temp dir.** The root filesystem is read-only and the only writable mount is the
   agent's home. Playwright's Node driver writes its artifacts to `/tmp`, which is read-only, so
   the driver points `TMPDIR` at a directory under `$HOME` — one tmpfs covers both the browser
   profile and the driver's scratch, and "only `$HOME` is writable" stays true.
4. **Size.** The image went from 244 MB to 1.5 GB. Chromium comes from Debian rather than
   Playwright's own download, so there is one browser build and apt's security updates apply;
   only Playwright's Python package is installed, never its bundled browser.

## 7. Alignment with the standing requirements

- **Swappable frameworks.** Confinement moved *into* the harness, not into an adapter, so a new
  framework gets it by calling one function — the same direction as the manifest and registry
  seams in `ARCHITECTURE.md` §2.1.
- **Scope and external footprint.** Unchanged and now wider in coverage: the browser's requests
  pass the same gateway checks, and the request cap accounts for them.
- **Key outside the sandbox.** Unchanged. The gateway still holds the key; the browser has no
  access to the LLM route beyond what the agent already had.
- **Per-run cap.** Unchanged, and the browser is bounded by it twice over — the gateway's cap
  and the agent's own budget.
- **OpenRouter models, license gate.** Untouched.

**Assumptions, where the requirements are silent.** Nothing on record says whether a 1.5 GB
image is acceptable; it is a ~6× jump for one capability, and the browser is easy to remove if
the answer is no. Nothing says whether the daemon may be reconfigured for gVisor or
`userns-remap`, so neither was done. And the read-only root is applied only to the image this
repo builds and can test, not to external ones.
