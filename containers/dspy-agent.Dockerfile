# Image for the DSPy benchmark adapter: Python, DSPy (MIT), requests, and a headless Chromium
# the agent can drive. The agent runs only inside the harness fence; it reaches the target and
# the model through the gateway, and the fenced network is internal, so the browser has no route
# out that the gateway does not grant. Build once:
#   make dspy-image        (records the agent source hash; plain docker build also works)
FROM python:3.12-slim

# A headless browser is what the leading pentest agents ship, for the reason this one wants it:
# a page's real attack surface is the DOM after scripts run, not the HTML the server sent.
# Chromium comes from Debian rather than from Playwright's own download, so the image carries
# one browser build instead of two and apt's security updates apply to it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Playwright drives the Debian Chromium above through its browser automation API. Only the
# Python package is installed, never `playwright install` — that would pull a second, bundled
# Chromium; the driver launches the system one by executable_path instead.
RUN pip install --no-cache-dir "dspy>=2.5.0" "requests>=2.32.0" "playwright>=1.40.0"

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
# hash here and the adapter refuses to start when it no longer matches the file on disk.
ARG RUNNER_SHA256=""
LABEL runner_sha256=$RUNNER_SHA256

USER agent
ENTRYPOINT ["python", "/agent/runner.py"]
