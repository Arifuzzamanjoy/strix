# Image for the DSPy benchmark adapter: Python, DSPy (MIT), requests, and a headless Chromium
# the agent can drive. The agent runs only inside the harness fence; it reaches the target and
# the model through the gateway, and the fenced network is internal, so the browser has no route
# out that the gateway does not grant. Build once:
#   make dspy-image        (records the agent source hash; plain docker build also works)
#
# Everything here is pinned, because a benchmark result that names an agent is worth little if
# the agent cannot be rebuilt. Unpinned, this file installed whatever Debian and PyPI served on
# the day: the browser version decides what DOM the agent sees, and DSPy's major versions change
# which API it calls (runner.py forces Chat Completions for that reason). The versions below are
# the ones every published figure in this repo was measured against.
#
# To move to newer versions, change all of these together and re-measure the catalog floor in
# mock mode (no model call, no spend) before reporting anything against the new image:
# the base digest, SNAPSHOT, CHROMIUM_VERSION, CA_CERTIFICATES_VERSION and the pip pins.
FROM python:3.12-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1

# Debian's archive serves only the current version of a package, so pinning a version on its own
# stops working the day the next security update lands. snapshot.debian.org serves the archive as
# it stood at a timestamp, which is what makes the pin hold. Valid-Until is switched off because
# a snapshot's Release file ages out by design.
ARG SNAPSHOT=20261227T000000Z
ARG CHROMIUM_VERSION=156.0.8078.159-1~deb13u1
ARG CA_CERTIFICATES_VERSION=20250419+deb13u1

# A headless browser is what the leading pentest agents ship, for the reason this one wants it:
# a page's real attack surface is the DOM after scripts run, not the HTML the server sent.
# Chromium comes from Debian rather than from Playwright's own download, so the image carries
# one browser build instead of two and apt's security updates apply to it.
RUN printf '%s\n' \
      'Types: deb' \
      "URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}" \
      'Suites: trixie trixie-updates' \
      'Components: main' \
      'Check-Valid-Until: no' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' \
      '' \
      'Types: deb' \
      "URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}" \
      'Suites: trixie-security' \
      'Components: main' \
      'Check-Valid-Until: no' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' \
    > /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      "chromium=${CHROMIUM_VERSION}" \
      "ca-certificates=${CA_CERTIFICATES_VERSION}" \
 && rm -rf /var/lib/apt/lists/*

# Playwright drives the Debian Chromium above through its browser automation API. Only the
# Python package is installed, never `playwright install`, which would pull a second, bundled
# Chromium; the driver launches the system one by executable_path instead.
RUN pip install --no-cache-dir \
      "dspy==3.5.1" \
      "requests==2.34.2" \
      "playwright==1.66.1"

COPY dspy-agent/runner.py /agent/runner.py
COPY dspy-agent/browse.py /agent/browse.py

# Non-root, so the harness can drop to it. The container's root filesystem is read-only and the
# only writable paths are the findings volume and this user's home (Chromium insists on a
# writable profile directory). Both are made here, because a read-only root cannot make them
# later.
RUN useradd --create-home --uid 10001 agent \
 && mkdir -p /out \
 && chown agent:agent /out

# The agent's source lives in the image, so a pull that changes runner.py leaves a stale image
# behind and the benchmark silently keeps running the old agent. The build records the source
# hash here and the adapter refuses to start when it no longer matches the file on disk. That
# hash covers the two agent sources only, so the pins above carry labels of their own.
ARG RUNNER_SHA256=""
LABEL runner_sha256=$RUNNER_SHA256
LABEL debian_snapshot=$SNAPSHOT
LABEL chromium_version=$CHROMIUM_VERSION

USER agent
ENTRYPOINT ["python", "/agent/runner.py"]
